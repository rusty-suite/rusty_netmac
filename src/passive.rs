//! Écoute passive (réglage facultatif, désactivé par défaut) : ce que les appareils annoncent
//! d'eux-mêmes sur le réseau, et comment cela nourrit la topologie.
//!
//! - voisins LLDP / CDP : lien « certain » (le protocole ne traverse pas un pont : l'émetteur
//!   est directement raccordé à cette carte) et type annoncé (commutateur, borne, téléphone) ;
//! - trames de gestion CPL : adaptateurs CPL de type « certain » ;
//! - DHCP, mDNS, SSDP : noms, modèles et classes de fabricant, qui précisent le type.
//!
//! Rien n'est émis, aucune trame n'est conservée : seules les métadonnées lues restent en
//! mémoire le temps du balayage. La fusion (`Capture::apply`) est pure et testée ; la capture
//! elle-même (`listen`) passe par `pcap`, chargée à l'exécution.

use crate::device::{Device, Kind};
use crate::frames::{self, Caps, Info, Observation};
use crate::links;
use crate::mac::Mac;
use crate::pcap::{self, Pcap, Read, Unavailable};
use std::collections::BTreeMap;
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
    or ether dst 01:00:0c:cc:cc:cc or udp port 5353 or udp port 67 or udp port 68 or udp port 1900";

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

/// Voisin annoncé par LLDP ou CDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Protocol {
    Lldp,
    Cdp,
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
        }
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
        links::recompute(&mut v, AdapterKind::Ethernet, true, &Default::default());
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
        links::recompute(&mut v, AdapterKind::Ethernet, false, &Default::default());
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
        v[0].extra.latency = Some(crate::probe::Latency { mean_ms: 5.0, jitter_ms: 0.5, loss: 0.0 });
        cap.apply(&mut v);
        links::recompute(&mut v, AdapterKind::Ethernet, true, &Default::default());
        assert_eq!(v[0].link_info.clue, Clue::Lldp);
    }

    #[test]
    fn mots_cles() {
        assert_eq!(kind_from_text("HP LaserJet Pro"), Some(Kind::Printer));
        assert_eq!(kind_from_text("MSFT 5.0"), Some(Kind::Computer));
        assert_eq!(kind_from_text("quelque chose"), None);
    }

    #[test]
    fn filtre_couvre_tous_les_protocoles() {
        for part in ["0x88cc", "0x88e1", "0x8912", "01:00:0c:cc:cc:cc", "5353", "udp port 67", "udp port 68", "1900"] {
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
