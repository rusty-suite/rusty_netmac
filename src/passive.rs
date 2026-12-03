//! Écoute passive (réglage facultatif, désactivé par défaut) : ce que les appareils annoncent
//! d'eux-mêmes sur le réseau, et comment cela nourrit la topologie.
//!
//! - voisins LLDP / CDP : lien « certain » (le protocole ne traverse pas un pont : l'émetteur
//!   est directement raccordé à cette carte) et type annoncé (commutateur, borne, téléphone) ;
//! - trames de gestion CPL : adaptateurs CPL de type « certain » ;
//! - DHCP, mDNS, SSDP : noms, modèles et classes de fabricant, qui précisent le type ;
//! - BPDU STP / RSTP / PVST+ : un commutateur qui fait du STP est raccordé à cette carte
//!   (même sans adresse IP) ; plusieurs ponts différents vus d'ici trahissent un commutateur
//!   non administrable ou un concentrateur entre eux et cet ordinateur ;
//! - MNDP (MikroTik), EDP (Extreme) : identité et rôle de l'équipement ;
//! - ARP : couples IP ↔ MAC annoncés, pour repérer conflits d'adresses et adresses virtuelles.
//!
//! Rien n'est émis, aucune trame n'est conservée : seules les métadonnées lues restent en
//! mémoire le temps du balayage. La fusion (`Capture::apply`) est pure et testée ; la capture
//! elle-même (`listen`) passe par `pcap`, chargée à l'exécution.

use crate::device::{Device, Kind};
use crate::frames::{self, BridgeId, Caps, Info, Observation, Stp};
use crate::links;
use crate::mac::Mac;
use crate::pcap::{self, Pcap, Read, Unavailable};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Durée d'écoute par défaut (s) et bornes du réglage.
pub const DEFAULT_SECONDS: u32 = 30;
pub const MIN_SECONDS: u32 = 5;
pub const MAX_SECONDS: u32 = 120;
/// Page de téléchargement de Npcap : seulement affichée, jamais téléchargée par le programme.
pub const NPCAP_URL: &str = "https://npcap.com";

/// Filtre BPF : uniquement les protocoles lus (compilé par la bibliothèque, pas par nous).
/// CDP : adresse multicast Cisco, le SNAP est vérifié à la lecture.
pub const FILTER: &str = "ether proto 0x88cc or ether proto 0x88e1 or ether proto 0x8912 \
    or ether dst 01:00:0c:cc:cc:cc or udp port 5353 or udp port 67 or udp port 68 or udp port 1900 \
    or ether dst 01:80:c2:00:00:00 or ether dst 01:00:0c:cc:cc:cd or ether dst 00:e0:2b:00:00:00 \
    or udp port 5678 or arp";

/// Adresses MAC retenues par adresse IP (ARP) : au-delà, l'adresse est de toute façon suspecte.
const MAX_MACS_PER_IP: usize = 4;
/// Adresses IP retenues en tout (ARP) : borne la mémoire sur un très grand réseau.
const MAX_ARP_IPS: usize = 4096;
/// Écart maximal entre l'adresse MAC d'un pont STP et celle d'un appareil pour les rapprocher :
/// l'adresse d'un port est souvent l'adresse de base du commutateur plus son numéro.
const BRIDGE_MAC_SPREAD: u64 = 64;

/// Réglages d'une écoute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub seconds: u32,
    /// Mode promiscuité : voir les trames d'autres appareils. Désactivé par défaut.
    pub promiscuous: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { seconds: DEFAULT_SECONDS, promiscuous: false }
    }
}

/// Voisin annoncé par un protocole de découverte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Protocol {
    Lldp,
    Cdp,
    /// MikroTik : diffusion UDP, qui traverse les commutateurs (pas un voisin direct).
    Mndp,
    /// Extreme Networks.
    Edp,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Protocol::Lldp => "LLDP",
            Protocol::Cdp => "CDP",
            Protocol::Mndp => "MNDP",
            Protocol::Edp => "EDP",
        }
    }

    /// Protocole limité au lien (adresse multicast non relayée par un commutateur qui le
    /// respecte) : l'émetteur est raccordé directement à cette carte.
    pub fn is_link_local(self) -> bool {
        !matches!(self, Protocol::Mndp)
    }
}

/// Commutateur vu par ses BPDU STP : `port_mac` est l'adresse du port qui les émet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct BridgeSeen {
    pub port_mac: Mac,
    pub stp: Stp,
}

impl BridgeSeen {
    /// Ce commutateur est la racine de l'arbre STP.
    pub fn is_root(&self) -> bool {
        self.stp.root == self.stp.bridge || self.stp.root_cost == 0
    }

    /// Nombre de liaisons entre ce commutateur et la racine, estimé d'après le coût :
    /// coût d'un lien selon la norme (802.1D-1998 : 4 à 1 Gbit/s, 19 à 100 Mbit/s ;
    /// 802.1t : 20 000 à 1 Gbit/s, 200 000 à 100 Mbit/s). Estimation, jamais affirmée.
    pub fn hops_to_root(&self) -> u32 {
        let c = self.stp.root_cost;
        if c == 0 {
            return 0;
        }
        let per_hop = if c >= 2_000 { 20_000 } else if c >= 19 { 19 } else { 4 };
        (c as f32 / per_hop as f32).round().max(1.0) as u32
    }
}

/// Adresse MAC comme entier (rapprochement d'adresses proches d'un même fabricant).
fn mac_value(m: &Mac) -> u64 {
    m.0.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64)
}

/// Même fabricant (3 premiers octets) et adresses voisines.
pub fn macs_close(a: &Mac, b: &Mac) -> bool {
    a.0[..3] == b.0[..3] && mac_value(a).abs_diff(mac_value(b)) <= BRIDGE_MAC_SPREAD
}

/// Capacités d'après le modèle MikroTik : CRS / CSS sont des commutateurs, cAP / wAP / hAP des
/// bornes ; le reste (RB…) des routeurs.
fn mikrotik_caps(board: Option<&str>) -> Caps {
    let b = board.unwrap_or("").to_ascii_lowercase();
    if b.starts_with("crs") || b.starts_with("css") {
        Caps { switch: true, ..Caps::default() }
    } else if ["cap", "wap", "hap", "audience", "chateau"].iter().any(|p| b.starts_with(p)) {
        Caps { access_point: true, ..Caps::default() }
    } else {
        Caps { router: true, ..Caps::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Neighbor {
    pub mac: Mac,
    pub protocol: Protocol,
    pub chassis: Option<String>,
    pub name: Option<String>,
    pub port: Option<String>,
    pub platform: Option<String>,
    pub caps: Caps,
}

/// Ce qu'un appareil annonce de lui (DHCP, mDNS, SSDP), regroupé par adresse MAC.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Announced {
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
    pub model: Option<String>,
}

/// Tout ce qu'une écoute a appris.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Capture {
    pub seconds: u32,
    /// Trames de protocoles suivis lues (pas le trafic total).
    pub frames: u32,
    pub neighbors: Vec<Neighbor>,
    /// Adaptateurs CPL vus (adresses MAC), même hors de la table ARP.
    pub powerline: Vec<Mac>,
    pub announced: BTreeMap<Mac, Announced>,
    /// Commutateurs vus par leurs BPDU, un par (pont, port).
    pub bridges: Vec<BridgeSeen>,
    /// Adresses MAC vues pour chaque adresse IP dans les trames ARP.
    pub arp: BTreeMap<Ipv4Addr, Vec<Mac>>,
}

/// Résultat visible à l'écran : une écoute faite, ou la raison pour laquelle elle ne l'a pas été.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Outcome {
    Done(Capture),
    Failed(Unavailable),
}

impl Neighbor {
    /// Nom à afficher : nom système annoncé, sinon identifiant de châssis.
    pub fn label(&self) -> String {
        self.name.clone().or_else(|| self.chassis.clone()).unwrap_or_else(|| self.mac.to_string())
    }
}

impl Caps {
    /// Type d'appareil que ces capacités annoncent, s'il y en a un. « Routeur » reste
    /// réservé à la passerelle : un autre routeur annoncé est un équipement réseau.
    pub fn kind(&self) -> Option<Kind> {
        if self.phone {
            Some(Kind::Phone)
        } else if self.switch {
            Some(Kind::Switch)
        } else if self.access_point || self.repeater || self.router {
            Some(Kind::NetworkGear)
        } else {
            None
        }
    }
}

/// Type d'appareil d'après un texte annoncé (nom d'hôte, classe de fabricant, modèle, SERVER).
/// Un seul tableau pour étendre la reconnaissance. Les mots sont cherchés en minuscules.
const KIND_WORDS: &[(Kind, &[&str])] = &[
    (Kind::Printer, &["printer", "laserjet", "officejet", "deskjet", "imprimante", "epson", "brother", "canon"]),
    (Kind::Camera, &["camera", "ipcam", "hikvision", "dahua", "reolink"]),
    (Kind::Nas, &["synology", "diskstation", "qnap", "readynas"]),
    (Kind::Phone, &["iphone", "ipad", "android", "galaxy", "pixel", "ip phone"]),
    (Kind::Media, &["chromecast", "sonos", "roku", "appletv", "apple tv", "smarttv", "bravia", "firetv", "kodi"]),
    (Kind::Iot, &["esp32", "esp8266", "shelly", "tasmota", "tuya", "homekit"]),
    (Kind::Computer, &["msft", "windows", "desktop-", "laptop", "macbook", "imac", "ubuntu", "dhcpcd", "systemd-networkd"]),
];

pub fn kind_from_text(text: &str) -> Option<Kind> {
    let t = text.to_ascii_lowercase();
    KIND_WORDS.iter().find(|(_, words)| words.iter().any(|w| t.contains(w))).map(|(k, _)| *k)
}

impl Capture {
    /// Retient une observation. `own` : notre propre carte, dont les trames ne disent rien
    /// du réseau (outils de gestion CPL lancés ici, requêtes mDNS…).
    pub fn add(&mut self, obs: Observation, own: Option<Mac>) {
        if Some(obs.src) == own {
            return;
        }
        self.frames += 1;
        match obs.info {
            Info::Lldp(l) => self.add_neighbor(Neighbor {
                mac: obs.src,
                protocol: Protocol::Lldp,
                chassis: l.chassis,
                name: l.system_name,
                port: l.port,
                platform: None,
                caps: l.caps,
            }),
            Info::Cdp(c) => self.add_neighbor(Neighbor {
                mac: obs.src,
                protocol: Protocol::Cdp,
                chassis: None,
                name: c.device_id,
                port: c.port,
                platform: c.platform,
                caps: c.caps,
            }),
            Info::Powerline => {
                if !self.powerline.contains(&obs.src) {
                    self.powerline.push(obs.src);
                }
            }
            Info::Dhcp(d) => {
                // L'émetteur de la trame peut être un relais ; le client est dans le message.
                let Some(client) = d.client else { return };
                let a = self.announced.entry(client).or_default();
                a.hostname = d.hostname.or(a.hostname.take());
                a.vendor_class = d.vendor_class.or(a.vendor_class.take());
            }
            Info::Mdns(m) => {
                let a = self.announced.entry(obs.src).or_default();
                a.hostname = a.hostname.take().or(m.name);
                a.model = a.model.take().or(m.model);
            }
            Info::Ssdp(s) => {
                let a = self.announced.entry(obs.src).or_default();
                a.model = a.model.take().or(s.server);
            }
            Info::Stp(stp) => {
                let seen = BridgeSeen { port_mac: obs.src, stp };
                match self.bridges.iter_mut().find(|b| b.stp.bridge == stp.bridge && b.stp.port == stp.port) {
                    Some(b) => *b = seen,
                    None => self.bridges.push(seen),
                }
            }
            Info::Mndp(m) => {
                let caps = mikrotik_caps(m.board.as_deref());
                let platform = [m.platform, m.board, m.version].into_iter().flatten().collect::<Vec<_>>().join(" ");
                self.add_neighbor(Neighbor {
                    mac: obs.src,
                    protocol: Protocol::Mndp,
                    chassis: None,
                    name: m.identity,
                    port: m.interface,
                    platform: (!platform.is_empty()).then_some(platform),
                    caps,
                });
            }
            Info::Edp(e) => self.add_neighbor(Neighbor {
                mac: obs.src,
                protocol: Protocol::Edp,
                chassis: None,
                name: e.name,
                port: None,
                platform: Some("Extreme Networks".into()),
                caps: Caps { switch: true, ..Caps::default() },
            }),
            Info::Arp(a) => {
                if !self.arp.contains_key(&a.ip) && self.arp.len() >= MAX_ARP_IPS {
                    return;
                }
                let macs = self.arp.entry(a.ip).or_default();
                if !macs.contains(&a.mac) && macs.len() < MAX_MACS_PER_IP {
                    macs.push(a.mac);
                }
            }
        }
    }

    /// Ponts STP distincts vus depuis cette carte. Un commutateur qui fait du STP ne relaie
    /// pas les BPDU d'un autre : en voir plusieurs signifie qu'un équipement non administrable
    /// (commutateur bas de gamme, concentrateur) les laisse passer jusqu'ici.
    pub fn distinct_bridges(&self) -> Vec<BridgeId> {
        let mut ids: Vec<BridgeId> = self.bridges.iter().map(|b| b.stp.bridge).collect();
        ids.sort();
        ids.dedup();
        ids
    }

    /// Voisins directs distincts (LLDP, CDP, EDP) : plusieurs sur une même carte = même
    /// raisonnement que pour STP.
    pub fn direct_neighbors(&self) -> usize {
        self.neighbors.iter().filter(|n| n.protocol.is_link_local()).count()
    }

    /// Un voisin par adresse MAC : l'annonce la plus récente remplace la précédente.
    fn add_neighbor(&mut self, n: Neighbor) {
        match self.neighbors.iter_mut().find(|e| e.mac == n.mac) {
            Some(e) => *e = n,
            None => self.neighbors.push(n),
        }
    }

    /// Fusionne l'écoute dans les appareils trouvés par le balayage. Les rôles (passerelle,
    /// cet ordinateur) gardent leur type ; le reste prend le type annoncé. Les liens sont
    /// ensuite posés par `links::base_link` d'après `extra.neighbor` et `extra.powerline`.
    pub fn apply(&self, devices: &mut [Device]) {
        for d in devices.iter_mut() {
            let role = links::is_role(d);
            if let Some(n) = self.neighbors.iter().find(|n| n.mac == d.mac || n.chassis.as_deref().and_then(Mac::parse) == Some(d.mac)) {
                d.extra.neighbor = Some(n.clone());
                if let (false, Some(kind)) = (role, n.caps.kind()) {
                    d.kind = kind;
                    d.certain = true; // l'appareil déclare lui-même ce qu'il est
                }
            }
            // Pont STP : adresse exacte (certain) ou adresse voisine du même fabricant (probable).
            let exact = self.bridges.iter().find(|b| b.stp.bridge.mac == d.mac || b.port_mac == d.mac);
            let near = || self.bridges.iter().find(|b| macs_close(&b.stp.bridge.mac, &d.mac) || macs_close(&b.port_mac, &d.mac));
            if let Some(b) = exact.or_else(near) {
                d.extra.stp = Some(*b);
                if !role {
                    d.kind = Kind::Switch;
                    d.certain = exact.is_some();
                }
            }
            if !role && self.powerline.contains(&d.mac) {
                d.extra.powerline = true;
                d.kind = Kind::Powerline;
                d.certain = true;
            }
            let Some(a) = self.announced.get(&d.mac) else { continue };
            d.extra.announced = d.extra.announced.take().or(a.hostname.clone());
            d.extra.model = d.extra.model.take().or(a.model.clone());
            d.extra.vendor_class = d.extra.vendor_class.take().or(a.vendor_class.clone());
            // Le texte annoncé ne précise que les types qu'on ne connaissait pas.
            if !role && !d.certain && d.kind == Kind::Unknown {
                let hint = [&a.vendor_class, &a.model, &a.hostname].into_iter().flatten().find_map(|t| kind_from_text(t));
                if let Some(kind) = hint {
                    d.kind = kind;
                }
            }
        }
    }
}

/// Écoute passive de la carte `device_id` (identifiant système) pendant `options.seconds`.
/// `own` : adresse MAC de cette carte, dont les trames sont ignorées.
pub fn listen(device_id: &str, own: Option<Mac>, options: Options) -> Outcome {
    match run(device_id, own, options) {
        Ok(c) => Outcome::Done(c),
        Err(e) => Outcome::Failed(e),
    }
}

fn run(device_id: &str, own: Option<Mac>, options: Options) -> Result<Capture, Unavailable> {
    let pcap = Pcap::load()?;
    let devices = pcap.devices()?;
    let name = pcap::find_device(&devices, device_id).ok_or(Unavailable::NoDevice)?;
    let mut session = pcap.open(name, FILTER, options.promiscuous)?;
    let seconds = options.seconds.clamp(MIN_SECONDS, MAX_SECONDS);
    let end = Instant::now() + Duration::from_secs(seconds as u64);
    let mut capture = Capture { seconds, ..Default::default() };
    while Instant::now() < end {
        match session.next_frame() {
            Read::Frame(bytes) => {
                if let Some(obs) = frames::parse(bytes) {
                    capture.add(obs, own);
                }
            }
            Read::Timeout => {}
            Read::End => break,
        }
    }
    Ok(capture)
}

/// La bibliothèque de capture est-elle présente ? (Sans ouvrir de carte.)
pub fn available() -> bool {
    Pcap::load().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{classify, Extras};
    use crate::frames::{Cdp, Dhcp, Lldp, Mdns, Ssdp};
    use crate::links::{Clue, Confidence, LinkKind};
    use crate::scan::AdapterKind;

    fn mac(last: u8) -> Mac {
        Mac([0x00, 0x11, 0x22, 0x33, 0x44, last])
    }

    fn dev(ip: &str, m: Mac, gateway: bool, me: bool) -> Device {
        let (kind, certain, link) = classify(&m, None, &Default::default(), gateway, me);
        Device { ip: ip.parse().unwrap(), mac: m, vendor: None, name: None, ports: Default::default(), kind, certain, link, extra: Extras::default(), link_info: Default::default() }
    }

    fn obs(src: Mac, info: Info) -> Observation {
        Observation { src, ip: None, info }
    }

    fn lldp_switch() -> Info {
        Info::Lldp(Lldp { chassis: Some("00:11:22:33:44:02".into()), port: Some("Gi1/0/7".into()), system_name: Some("sw-bureau".into()), caps: Caps { switch: true, ..Caps::default() } })
    }

    #[test]
    fn voisin_lldp_donne_un_lien_certain_et_le_type() {
        let mut cap = Capture::default();
        cap.add(obs(mac(2), lldp_switch()), Some(mac(9)));
        let mut v = vec![dev("192.168.1.1", mac(1), true, false), dev("192.168.1.2", mac(2), false, false), dev("192.168.1.9", mac(9), false, true)];
        cap.apply(&mut v);
        links::recompute(&mut v, AdapterKind::Ethernet, true, &Default::default(), Default::default());
        assert_eq!(v[1].kind, Kind::Switch);
        assert!(v[1].certain);
        assert_eq!(v[1].extra.neighbor.as_ref().and_then(|n| n.port.as_deref()), Some("Gi1/0/7"));
        assert_eq!(v[1].link_info.kind, LinkKind::Cable);
        assert_eq!(v[1].link_info.confidence, Confidence::Certain);
        assert_eq!(v[1].link_info.clue, Clue::Lldp);
        // La passerelle garde son rôle.
        assert_eq!(v[0].kind, Kind::Router);
    }

    #[test]
    fn voisin_retrouve_par_le_chassis_et_cdp() {
        let mut cap = Capture::default();
        // Trame émise par l'adresse ...99 (non vue au balayage), châssis = ...02 (vu).
        let mut l = Lldp { chassis: Some("00:11:22:33:44:02".into()), ..Default::default() };
        l.caps.access_point = true;
        cap.add(obs(mac(0x99), Info::Lldp(l)), None);
        cap.add(obs(mac(3), Info::Cdp(Cdp { device_id: Some("SW".into()), platform: Some("cisco".into()), ..Default::default() })), None);
        let mut v = vec![dev("192.168.1.2", mac(2), false, false), dev("192.168.1.3", mac(3), false, false)];
        cap.apply(&mut v);
        assert_eq!(v[0].kind, Kind::NetworkGear);
        assert_eq!(v[1].extra.neighbor.as_ref().map(|n| n.protocol), Some(Protocol::Cdp));
        // Sans capacités annoncées, le type n'est pas touché mais le voisin est noté.
        assert!(!v[1].certain);
        assert_eq!(cap.neighbors.len(), 2);
    }

    #[test]
    fn cpl_vu_en_trames_devient_certain() {
        let mut cap = Capture::default();
        cap.add(obs(mac(5), Info::Powerline), None);
        cap.add(obs(mac(5), Info::Powerline), None);
        cap.add(obs(mac(6), Info::Powerline), Some(mac(6))); // notre propre carte : ignoré
        assert_eq!(cap.powerline, vec![mac(5)]);
        let mut v = vec![dev("192.168.1.5", mac(5), false, false), dev("192.168.1.6", mac(6), false, true)];
        cap.apply(&mut v);
        links::recompute(&mut v, AdapterKind::Ethernet, false, &Default::default(), Default::default());
        assert_eq!(v[0].kind, Kind::Powerline);
        assert!(v[0].certain);
        assert_eq!(v[0].link_info, links::LinkInfo::new(LinkKind::Powerline, Confidence::Certain, Clue::HomePlug));
        assert_eq!(v[1].kind, Kind::ThisComputer);
    }

    #[test]
    fn annonces_precisent_un_type_inconnu_seulement() {
        let mut cap = Capture::default();
        cap.add(obs(mac(1), Info::Mdns(Mdns { name: Some("Salon".into()), model: Some("Chromecast".into()) })), None);
        cap.add(obs(mac(7), Info::Dhcp(Dhcp { client: Some(mac(2)), hostname: Some("Pixel-8".into()), vendor_class: Some("android-dhcp-14".into()) })), None);
        cap.add(obs(mac(3), Info::Ssdp(Ssdp { server: Some("Linux/4.9 UPnP/1.0 Sonos/70.3".into()) })), None);
        let mut known = dev("192.168.1.4", mac(4), false, false);
        known.kind = Kind::Printer;
        cap.add(obs(mac(4), Info::Mdns(Mdns { name: None, model: Some("Chromecast".into()) })), None);
        let mut v = vec![dev("192.168.1.1", mac(1), true, false), dev("192.168.1.2", mac(2), false, false), dev("192.168.1.3", mac(3), false, false), known];
        assert_eq!(v[1].kind, Kind::Unknown);
        cap.apply(&mut v);
        assert_eq!(v[1].kind, Kind::Phone);
        assert_eq!(v[1].extra.announced.as_deref(), Some("Pixel-8"));
        assert_eq!(v[1].extra.vendor_class.as_deref(), Some("android-dhcp-14"));
        assert_eq!(v[2].kind, Kind::Media);
        // Le type déjà connu et la passerelle ne bougent pas, mais le nom est retenu.
        assert_eq!(v[3].kind, Kind::Printer);
        assert_eq!(v[0].kind, Kind::Router);
        assert_eq!(v[0].extra.announced.as_deref(), Some("Salon"));
        assert_eq!(v[1].title(), "Pixel-8");
    }

    #[test]
    fn le_client_dhcp_prime_sur_l_emetteur_et_les_annonces_se_completent() {
        let mut cap = Capture::default();
        cap.add(obs(mac(50), Info::Dhcp(Dhcp { client: Some(mac(2)), hostname: Some("a".into()), vendor_class: None })), None);
        cap.add(obs(mac(50), Info::Dhcp(Dhcp { client: Some(mac(2)), hostname: None, vendor_class: Some("MSFT 5.0".into()) })), None);
        let a = &cap.announced[&mac(2)];
        assert_eq!((a.hostname.as_deref(), a.vendor_class.as_deref()), (Some("a"), Some("MSFT 5.0")));
        assert!(!cap.announced.contains_key(&mac(50)));
    }

    #[test]
    fn un_lien_certain_n_est_pas_reecrit_par_la_latence() {
        let mut cap = Capture::default();
        cap.add(obs(mac(2), lldp_switch()), None);
        let mut v = vec![dev("192.168.1.2", mac(2), false, false)];
        v[0].extra.latency = Some(crate::probe::Latency::steady(5.0, 0.5));
        cap.apply(&mut v);
        links::recompute(&mut v, AdapterKind::Ethernet, true, &Default::default(), Default::default());
        assert_eq!(v[0].link_info.clue, Clue::Lldp);
    }

    fn stp(bridge_last: u8, port: u16, cost: u32) -> Info {
        let id = |last: u8, prio: u16| BridgeId { priority: prio, mac: Mac([0x00, 0x1B, 0x54, 0x00, 0x00, last]) };
        Info::Stp(Stp { version: 2, root: id(1, 0x1000), root_cost: cost, bridge: id(bridge_last, 0x8000), port, pvst: false })
    }

    #[test]
    fn pont_stp_devient_un_commutateur_et_plusieurs_ponts_se_remarquent() {
        let mut cap = Capture::default();
        // Le port 3 du pont ...10 émet depuis ...13 ; même pont, même port : une seule entrée.
        cap.add(obs(Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x13]), stp(0x10, 0x8003, 40_000)), None);
        cap.add(obs(Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x13]), stp(0x10, 0x8003, 40_000)), None);
        assert_eq!(cap.bridges.len(), 1);
        assert_eq!(cap.distinct_bridges().len(), 1);
        let b = cap.bridges[0];
        assert!(!b.is_root());
        assert_eq!(b.hops_to_root(), 2);
        // Adresse de gestion = adresse de base du commutateur, voisine du port : rapprochée.
        let mut v = vec![dev("192.168.1.10", Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x10]), false, false), dev("192.168.1.11", mac(0x11), false, false)];
        cap.apply(&mut v);
        assert_eq!(v[0].kind, Kind::Switch);
        assert!(v[0].certain); // adresse du pont lui-même
        assert!(v[1].extra.stp.is_none());
        // Un second pont vu d'ici : un équipement non administrable les relaie.
        cap.add(obs(Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x22]), stp(0x20, 0x8001, 20_000)), None);
        assert_eq!(cap.distinct_bridges().len(), 2);
    }

    #[test]
    fn pont_proche_mais_pas_identique_reste_probable() {
        let mut cap = Capture::default();
        cap.add(obs(Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x30]), stp(0x30, 0x8001, 0)), None);
        assert!(cap.bridges[0].is_root());
        let mut v = vec![dev("192.168.1.5", Mac([0x00, 0x1B, 0x54, 0x00, 0x00, 0x2A]), false, false)];
        cap.apply(&mut v);
        assert_eq!(v[0].kind, Kind::Switch);
        assert!(!v[0].certain);
        assert!(macs_close(&Mac([0, 1, 2, 0, 0, 0x10]), &Mac([0, 1, 2, 0, 0, 0x40])));
        assert!(!macs_close(&Mac([0, 1, 2, 0, 0, 0x10]), &Mac([0, 1, 3, 0, 0, 0x10])));
    }

    #[test]
    fn mndp_et_edp_donnent_le_type_sans_lien_direct_pour_mndp() {
        use crate::frames::{Edp, Mndp};
        let mut cap = Capture::default();
        cap.add(obs(mac(2), Info::Mndp(Mndp { identity: Some("sw-cave".into()), board: Some("CRS326-24G".into()), platform: Some("MikroTik".into()), ..Default::default() })), None);
        cap.add(obs(mac(3), Info::Edp(Edp { name: Some("X460".into()) })), None);
        cap.add(obs(mac(4), Info::Mndp(Mndp { identity: Some("hap".into()), board: Some("hAP ax3".into()), ..Default::default() })), None);
        let mut v = vec![dev("192.168.1.2", mac(2), false, false), dev("192.168.1.3", mac(3), false, false), dev("192.168.1.4", mac(4), false, false)];
        cap.apply(&mut v);
        links::recompute(&mut v, AdapterKind::Ethernet, false, &Default::default(), Default::default());
        assert_eq!(v[0].kind, Kind::Switch);
        assert_eq!(v[0].extra.neighbor.as_ref().and_then(|n| n.platform.as_deref()), Some("MikroTik CRS326-24G"));
        // MNDP traverse les commutateurs : pas de lien direct affirmé.
        assert_ne!(v[0].link_info.confidence, Confidence::Certain);
        assert_eq!(v[1].kind, Kind::Switch);
        assert_eq!(v[1].link_info.clue, Clue::Edp);
        assert_eq!(v[2].kind, Kind::NetworkGear);
        assert_eq!(cap.direct_neighbors(), 1);
    }

    #[test]
    fn arp_retient_les_adresses_par_ip_avec_bornes() {
        use crate::frames::Arp;
        let mut cap = Capture::default();
        let ip: Ipv4Addr = "192.168.1.50".parse().unwrap();
        for last in [1, 2, 2, 3, 4, 5, 6] {
            cap.add(obs(mac(last), Info::Arp(Arp { ip, mac: mac(last), reply: true })), None);
        }
        assert_eq!(cap.arp[&ip], vec![mac(1), mac(2), mac(3), mac(4)]);
    }

    #[test]
    fn mots_cles() {
        assert_eq!(kind_from_text("HP LaserJet Pro"), Some(Kind::Printer));
        assert_eq!(kind_from_text("MSFT 5.0"), Some(Kind::Computer));
        assert_eq!(kind_from_text("quelque chose"), None);
    }

    #[test]
    fn filtre_couvre_tous_les_protocoles() {
        for part in ["0x88cc", "0x88e1", "0x8912", "01:00:0c:cc:cc:cc", "5353", "udp port 67", "udp port 68", "1900", "01:80:c2:00:00:00", "01:00:0c:cc:cc:cd", "00:e0:2b:00:00:00", "5678", "arp"] {
            assert!(FILTER.contains(part), "{part}");
        }
    }

    /// Bibliothèque absente (machine de test sans Npcap / libpcap) : échec propre, pas de panique.
    /// Si elle est présente, une carte inconnue donne « aucune carte » sans rien ouvrir.
    #[test]
    fn bibliotheque_absente_ou_carte_inconnue() {
        match listen("carte-inexistante-xyz", None, Options { seconds: MIN_SECONDS, promiscuous: false }) {
            Outcome::Failed(Unavailable::NotInstalled) | Outcome::Failed(Unavailable::NoDevice) | Outcome::Failed(Unavailable::Failed) | Outcome::Failed(Unavailable::Permission) => {}
            other => panic!("résultat inattendu : {other:?}"),
        }
    }

    /// Machine réelle (Npcap / libpcap installée) : écoute courte de la carte principale.
    /// Affiche seulement des comptes. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_listen_on_default_interface() {
        let net = crate::scan::local_nets().into_iter().next().expect("carte");
        let out = listen(&net.id, net.mac, Options { seconds: MIN_SECONDS, promiscuous: false });
        match &out {
            Outcome::Done(c) => println!("trames={} voisins={} cpl={} annonces={}", c.frames, c.neighbors.len(), c.powerline.len(), c.announced.len()),
            Outcome::Failed(e) => println!("indisponible : {e:?}"),
        }
    }

    #[test]
    fn seconds_par_defaut() {
        assert_eq!(Options::default(), Options { seconds: 30, promiscuous: false });
    }
}
