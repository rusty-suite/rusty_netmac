//! Nature des liens et déduction de topologie (« ce qui est derrière quoi »).
//!
//! Depuis le réseau, sans droits sur les équipements, la topologie exacte n'est pas
//! observable : on combine des indices légers et sûrs (fabricant, adresse MAC, latence
//! et gigue de quelques échos, TTL / sauts) et chaque lien porte un niveau de confiance
//! et l'indice utilisé. Rien n'est affirmé sans preuve : seuls la passerelle et cet
//! ordinateur sont « certains ».
//!
//! Les liens « certains » viennent aussi de l'écoute passive facultative de trames (LLDP, CDP,
//! HomePlug AV : module `passive`, qui demande Npcap sous Windows ou les droits root sous Linux).
//! Tout ici est pur et testé ; les mesures viennent de `probe`.

use crate::device::{Device, Kind, Link};
use crate::probe::Latency;
use crate::scan::AdapterKind;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Gigue (ms) à partir de laquelle on soupçonne le Wi-Fi : le câble reste sous la milliseconde.
pub const WIFI_JITTER_MS: f32 = 6.0;
/// Latence moyenne (ms) en dessous de laquelle, avec peu de gigue, on soupçonne un câble.
pub const CABLE_MEAN_MS: f32 = 2.0;
pub const CABLE_JITTER_MS: f32 = 1.5;
/// Latence supplémentaire stable (ms) qui évoque un saut CPL ou répéteur.
pub const EXTRA_HOP_MEAN_MS: f32 = 3.0;
pub const EXTRA_HOP_JITTER_MS: f32 = 2.5;
/// Écart de latence maximal (ms) entre un point de passage et un appareil « derrière lui ».
pub const BEHIND_WINDOW_MS: f32 = 3.0;
/// Écart de gigue maximal (ms) dans le même groupe de latence.
pub const BEHIND_JITTER_MS: f32 = 2.0;

/// Nature d'un lien.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub enum LinkKind {
    Cable,
    Wifi,
    Powerline,
    #[default]
    Unknown,
}

impl LinkKind {
    pub const ALL: [LinkKind; 4] = [LinkKind::Cable, LinkKind::Wifi, LinkKind::Powerline, LinkKind::Unknown];

    pub fn key(self) -> &'static str {
        match self {
            LinkKind::Cable => "link.cable",
            LinkKind::Wifi => "link.wifi",
            LinkKind::Powerline => "link.powerline",
            LinkKind::Unknown => "link.unknown",
        }
    }
}

/// Niveau de confiance d'une déduction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Confidence {
    /// Indice faible (une mesure, un type habituel).
    #[default]
    Low,
    /// Indice net (fabricant, adresse MAC aléatoire, doublon de MAC).
    Medium,
    /// Rôle connu : passerelle, cet ordinateur.
    Certain,
}

impl Confidence {
    pub fn key(self) -> &'static str {
        match self {
            Confidence::Low => "confidence.low",
            Confidence::Medium => "confidence.medium",
            Confidence::Certain => "confidence.certain",
        }
    }
}

/// Indice qui a mené à la déduction (affiché en info-bulle).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub enum Clue {
    #[default]
    NoClue,
    /// Route par défaut du système.
    Gateway,
    /// Type de carte réseau de cet ordinateur.
    OwnAdapter,
    /// Le fabricant fait des adaptateurs CPL.
    VendorPowerline,
    /// Adresse MAC aléatoire : typique d'un téléphone en Wi-Fi.
    RandomMac,
    /// Ce type d'appareil est le plus souvent en Wi-Fi.
    TypicalWifi,
    HighJitter,
    LowLatency,
    StableExtraLatency,
    /// Même profil de latence qu'un point de passage (CPL, répéteur).
    LatencyGroup,
    /// Même adresse MAC pour plusieurs adresses IP : répéteur ou mandataire ARP.
    SameMac,
    /// Adresses IP répondues par la MAC de la passerelle : mandataire ARP du routeur.
    ProxyArp,
    /// Un routeur privé se trouve avant Internet : double NAT.
    DoubleNat,
    /// Placement choisi à la main par l'utilisateur.
    Manual,
    /// Voisin annoncé en LLDP : raccordé directement à cette carte.
    Lldp,
    /// Voisin annoncé en CDP : raccordé directement à cette carte.
    Cdp,
    /// Trames de gestion d'adaptateur CPL (HomePlug AV, MediaXtream) vues sur le réseau.
    HomePlug,
}

impl Clue {
    pub fn key(self) -> &'static str {
        match self {
            Clue::NoClue => "clue.none",
            Clue::Gateway => "clue.gateway",
            Clue::OwnAdapter => "clue.own_adapter",
            Clue::VendorPowerline => "clue.vendor_powerline",
            Clue::RandomMac => "clue.random_mac",
            Clue::TypicalWifi => "clue.typical_wifi",
            Clue::HighJitter => "clue.high_jitter",
            Clue::LowLatency => "clue.low_latency",
            Clue::StableExtraLatency => "clue.extra_latency",
            Clue::LatencyGroup => "clue.latency_group",
            Clue::SameMac => "clue.same_mac",
            Clue::ProxyArp => "clue.proxy_arp",
            Clue::DoubleNat => "clue.double_nat",
            Clue::Manual => "clue.manual",
            Clue::Lldp => "clue.lldp",
            Clue::Cdp => "clue.cdp",
            Clue::HomePlug => "clue.homeplug",
        }
    }
}

/// Lien d'un appareil vers ce qui le porte (passerelle, point de passage…).
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct LinkInfo {
    pub kind: LinkKind,
    pub confidence: Confidence,
    pub clue: Clue,
    /// Adresse du point de passage (CPL, répéteur) derrière lequel l'appareil serait.
    pub behind: Option<Ipv4Addr>,
}

impl LinkInfo {
    pub fn new(kind: LinkKind, confidence: Confidence, clue: Clue) -> Self {
        Self { kind, confidence, clue, behind: None }
    }

    /// Lien déduit (donc dessiné en pointillés) : tout ce qui n'est pas certain, et tout
    /// lien dont la nature est inconnue.
    pub fn is_probable(&self) -> bool {
        self.confidence != Confidence::Certain || self.kind == LinkKind::Unknown
    }
}

/// Lien de base d'après le rôle, le type et l'adresse MAC, avant toute mesure.
pub fn base_link(d: &Device, own: AdapterKind) -> LinkInfo {
    match d.kind {
        Kind::Router => LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::Gateway),
        Kind::ThisComputer => match own {
            AdapterKind::Ethernet => LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::OwnAdapter),
            AdapterKind::Wifi => LinkInfo::new(LinkKind::Wifi, Confidence::Certain, Clue::OwnAdapter),
            _ => LinkInfo::new(LinkKind::Unknown, Confidence::Certain, Clue::OwnAdapter),
        },
        // Écoute passive : annonces des appareils eux-mêmes, donc certaines.
        _ if d.extra.neighbor.is_some() => {
            let clue = match d.extra.neighbor.as_ref().map(|n| n.protocol) {
                Some(crate::passive::Protocol::Cdp) => Clue::Cdp,
                _ => Clue::Lldp,
            };
            LinkInfo::new(LinkKind::Cable, Confidence::Certain, clue)
        }
        Kind::Powerline if d.extra.powerline => LinkInfo::new(LinkKind::Powerline, Confidence::Certain, Clue::HomePlug),
        Kind::Powerline => LinkInfo::new(LinkKind::Powerline, Confidence::Medium, Clue::VendorPowerline),
        _ if d.mac.is_local() => LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::RandomMac),
        Kind::Phone | Kind::Iot => LinkInfo::new(LinkKind::Wifi, Confidence::Low, Clue::TypicalWifi),
        _ => LinkInfo::default(),
    }
}

/// Lien d'après une mesure de latence, pour un appareil dont on ne sait rien d'autre.
pub fn link_from_latency(l: &Latency) -> Option<LinkInfo> {
    if l.jitter_ms >= WIFI_JITTER_MS {
        Some(LinkInfo::new(LinkKind::Wifi, Confidence::Low, Clue::HighJitter))
    } else if l.mean_ms >= EXTRA_HOP_MEAN_MS && l.jitter_ms < EXTRA_HOP_JITTER_MS {
        // Trop d'appareils lents sont stables : l'indice est montré, mais sans affirmer un CPL
        // (la nature reste inconnue ; le CPL n'est retenu que par le fabricant).
        Some(LinkInfo::new(LinkKind::Unknown, Confidence::Low, Clue::StableExtraLatency))
    } else if l.mean_ms < CABLE_MEAN_MS && l.jitter_ms < CABLE_JITTER_MS {
        Some(LinkInfo::new(LinkKind::Cable, Confidence::Low, Clue::LowLatency))
    } else {
        None
    }
}

/// Même profil de latence ? (moyenne dans la fenêtre au-dessus du point de passage,
/// gigue comparable).
fn same_latency_group(pass: &Latency, d: &Latency) -> bool {
    d.mean_ms >= pass.mean_ms && d.mean_ms <= pass.mean_ms + BEHIND_WINDOW_MS && (d.jitter_ms - pass.jitter_ms).abs() <= BEHIND_JITTER_MS
}

/// Corrections de l'utilisateur : adresse MAC de l'appareil → adresse MAC de ce derrière quoi
/// il se trouve. Clé par MAC (et non par IP) : le choix survit aux changements de bail.
pub type Placements = BTreeMap<String, String>;

/// Applique les placements manuels par-dessus les déductions. Un placement est ignoré si son
/// parent a disparu, s'il se désigne lui-même, ou s'il ferait une boucle (A derrière B et
/// B derrière A) ; un parent lui-même placé derrière un autre n'est pas suivi (un seul niveau).
pub fn apply_placements(devices: &mut [Device], placements: &Placements) {
    for i in 0..devices.len() {
        let mac = devices[i].mac.to_string();
        let Some(parent_mac) = placements.get(&mac) else { continue };
        if *parent_mac == mac || placements.contains_key(parent_mac) || is_role(&devices[i]) {
            continue;
        }
        let Some(parent_ip) = devices.iter().find(|p| p.mac.to_string() == *parent_mac && p.ip != devices[i].ip).map(|p| p.ip) else { continue };
        let kind = devices[i].link_info.kind;
        devices[i].link_info = LinkInfo { kind, confidence: Confidence::Certain, clue: Clue::Manual, behind: Some(parent_ip) };
    }
}

/// Lien de chaque appareil : déduction complète ou lien de base seul, puis corrections manuelles.
/// Rejouable sur un résultat existant (le placement change sans nouveau balayage).
pub fn recompute(devices: &mut [Device], own: AdapterKind, deduce_links: bool, placements: &Placements) {
    if deduce_links {
        deduce(devices, own);
    } else {
        for d in devices.iter_mut() {
            d.link_info = base_link(d, own);
        }
    }
    apply_placements(devices, placements);
}

/// Rôle fixé (passerelle, cet ordinateur) : jamais réinterprété par les déductions.
pub fn is_role(d: &Device) -> bool {
    matches!(d.kind, Kind::Router | Kind::ThisComputer)
}

/// Applique toutes les déductions : lien de chaque appareil, répéteurs (même MAC pour
/// plusieurs IP), appareils derrière un CPL ou un répéteur (même profil de latence).
/// `devices` doit déjà porter `extra.latency` quand les mesures existent.
pub fn deduce(devices: &mut [Device], own: AdapterKind) {
    // 1. Lien de base puis affinage par la latence.
    for d in devices.iter_mut() {
        let base = base_link(d, own);
        d.link_info = base;
        if base.confidence == Confidence::Low && base.kind == LinkKind::Unknown && !is_role(d) {
            if let Some(l) = d.extra.latency.as_ref().and_then(link_from_latency) {
                d.link_info = l;
            }
        } else if base.clue == Clue::TypicalWifi && d.extra.latency.map(|l| l.jitter_ms >= WIFI_JITTER_MS).unwrap_or(false) {
            // La mesure confirme le type : la confiance monte d'un cran.
            d.link_info = LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::HighJitter);
        }
    }

    // 2. Même MAC pour plusieurs IP : mandataire ARP de la passerelle, ou répéteur.
    let gateway_mac = devices.iter().find(|d| d.kind == Kind::Router).map(|d| d.mac);
    let mut by_mac: BTreeMap<_, Vec<usize>> = BTreeMap::new();
    for (i, d) in devices.iter().enumerate() {
        by_mac.entry(d.mac).or_default().push(i);
    }
    for (mac, group) in by_mac.into_iter().filter(|(_, g)| g.len() > 1) {
        if Some(mac) == gateway_mac {
            let others: Vec<usize> = group.iter().copied().filter(|i| devices[*i].kind != Kind::Router).collect();
            for i in others {
                devices[i].link_info = LinkInfo::new(LinkKind::Unknown, Confidence::Low, Clue::ProxyArp);
            }
            continue;
        }
        // Propriétaire de la MAC : celui qui sert une page web, sinon la plus petite IP.
        let owner = group
            .iter()
            .copied()
            .find(|i| devices[*i].ports.contains(&80) || devices[*i].ports.contains(&443))
            .unwrap_or_else(|| *group.iter().min_by_key(|i| devices[**i].ip).unwrap_or(&group[0]));
        if is_role(&devices[owner]) {
            continue; // cet ordinateur ne se fait pas passer pour un répéteur
        }
        let owner_ip = devices[owner].ip;
        devices[owner].kind = Kind::Repeater;
        devices[owner].certain = false;
        devices[owner].link_info = LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::SameMac);
        for i in group.into_iter().filter(|i| *i != owner) {
            let mut info = LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::SameMac);
            info.behind = Some(owner_ip);
            devices[i].link_info = info;
            devices[i].link = Link::WifiProbable;
        }
    }

    // 3. Appareils au profil de latence d'un CPL ou d'un répéteur : probablement derrière lui.
    let passes: Vec<(Ipv4Addr, Kind, Latency)> = devices
        .iter()
        .filter(|d| matches!(d.kind, Kind::Powerline | Kind::Repeater))
        .filter_map(|d| d.extra.latency.filter(|l| l.mean_ms >= EXTRA_HOP_MEAN_MS).map(|l| (d.ip, d.kind, l)))
        .collect();
    for d in devices.iter_mut().filter(|d| !is_role(d) && !d.kind.is_pass_through() && d.link_info.behind.is_none() && d.link_info.confidence != Confidence::Certain) {
        let Some(lat) = d.extra.latency else { continue };
        // Le point de passage le plus proche en latence (au-dessous de l'appareil).
        let best = passes.iter().filter(|(_, _, p)| same_latency_group(p, &lat)).max_by(|a, b| a.2.mean_ms.total_cmp(&b.2.mean_ms));
        if let Some((ip, kind, _)) = best {
            // Entre un CPL et son voisin : un câble ; derrière un répéteur : on ne sait pas.
            let link_kind = if *kind == Kind::Powerline { LinkKind::Cable } else { LinkKind::Unknown };
            d.link_info = LinkInfo { kind: link_kind, confidence: Confidence::Low, clue: Clue::LatencyGroup, behind: Some(*ip) };
        }
    }

    // 4. Le raccordement du schéma suit la déduction.
    for d in devices.iter_mut().filter(|d| !is_role(d) && d.link_info.kind == LinkKind::Wifi) {
        d.link = Link::WifiProbable;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::{classify, Extras};
    use crate::mac::Mac;

    fn dev(ip: &str, mac: &str, vendor: Option<&str>, gateway: bool, me: bool) -> Device {
        let mac = Mac::parse(mac).unwrap();
        let (kind, certain, link) = classify(&mac, vendor, &Default::default(), gateway, me);
        Device {
            ip: ip.parse().unwrap(),
            mac,
            vendor: vendor.map(str::to_owned),
            name: None,
            ports: Default::default(),
            kind,
            certain,
            link,
            extra: Extras::default(),
            link_info: LinkInfo::default(),
        }
    }

    fn lat(mean: f32, jitter: f32) -> Option<Latency> {
        Some(Latency { mean_ms: mean, jitter_ms: jitter, loss: 0.0 })
    }

    #[test]
    fn roles_are_certain() {
        let mut v = vec![dev("192.168.1.1", "00:11:22:33:44:01", None, true, false), dev("192.168.1.20", "00:11:22:33:44:02", None, false, true)];
        deduce(&mut v, AdapterKind::Wifi);
        assert_eq!(v[0].link_info, LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::Gateway));
        assert_eq!(v[1].link_info, LinkInfo::new(LinkKind::Wifi, Confidence::Certain, Clue::OwnAdapter));
        assert!(!v[0].link_info.is_probable());
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[1].link_info.kind, LinkKind::Cable);
        deduce(&mut v, AdapterKind::Virtual);
        assert_eq!(v[1].link_info.kind, LinkKind::Unknown);
    }

    #[test]
    fn link_classification_from_type_and_mac() {
        let mut v = vec![
            dev("192.168.1.30", "DA:11:22:33:44:03", None, false, false),            // MAC aléatoire
            dev("192.168.1.31", "00:11:22:33:44:04", Some("devolo AG"), false, false), // CPL
            dev("192.168.1.32", "00:11:22:33:44:05", Some("Espressif Inc."), false, false), // objet connecté
            dev("192.168.1.33", "00:11:22:33:44:06", Some("Some Maker"), false, false), // rien
        ];
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!((v[0].link_info.kind, v[0].link_info.confidence, v[0].link_info.clue), (LinkKind::Wifi, Confidence::Medium, Clue::RandomMac));
        assert_eq!((v[1].link_info.kind, v[1].link_info.clue), (LinkKind::Powerline, Clue::VendorPowerline));
        assert_eq!((v[2].link_info.kind, v[2].link_info.confidence), (LinkKind::Wifi, Confidence::Low));
        assert_eq!(v[3].link_info.kind, LinkKind::Unknown);
        assert!(v[3].link_info.is_probable());
    }

    #[test]
    fn latency_decides_when_nothing_else_is_known() {
        assert_eq!(link_from_latency(&lat(4.0, 9.0).unwrap()).unwrap().kind, LinkKind::Wifi);
        assert_eq!(link_from_latency(&lat(8.0, 1.0).unwrap()).unwrap().kind, LinkKind::Unknown);
        assert_eq!(link_from_latency(&lat(8.0, 1.0).unwrap()).unwrap().clue, Clue::StableExtraLatency);
        assert_eq!(link_from_latency(&lat(0.5, 0.3).unwrap()).unwrap().kind, LinkKind::Cable);
        assert!(link_from_latency(&lat(2.5, 2.0).unwrap()).is_none());
        let mut v = vec![dev("192.168.1.33", "00:11:22:33:44:06", Some("Some Maker"), false, false)];
        v[0].extra.latency = lat(0.4, 0.2);
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[0].link_info.clue, Clue::LowLatency);
    }

    #[test]
    fn measure_confirms_a_typical_wifi_device() {
        let mut v = vec![dev("192.168.1.32", "00:11:22:33:44:05", Some("Espressif Inc."), false, false)];
        v[0].extra.latency = lat(5.0, 12.0);
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!((v[0].link_info.confidence, v[0].link_info.clue), (Confidence::Medium, Clue::HighJitter));
    }

    #[test]
    fn same_mac_for_several_ips_is_a_repeater() {
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),
            dev("192.168.1.50", "00:AA:BB:CC:DD:01", None, false, false),
            dev("192.168.1.51", "00:AA:BB:CC:DD:01", None, false, false),
            dev("192.168.1.52", "00:AA:BB:CC:DD:01", None, false, false),
        ];
        v[2].ports.insert(80); // c'est lui qui sert la page web
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[2].kind, Kind::Repeater);
        assert_eq!(v[1].link_info.behind, Some("192.168.1.51".parse().unwrap()));
        assert_eq!(v[3].link_info.clue, Clue::SameMac);
        assert_eq!(v[1].link, Link::WifiProbable);
    }

    #[test]
    fn same_mac_as_the_gateway_is_proxy_arp() {
        let mut v = vec![dev("192.168.1.1", "00:11:22:33:44:01", None, true, false), dev("192.168.1.77", "00:11:22:33:44:01", None, false, false)];
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[1].link_info.clue, Clue::ProxyArp);
        assert_eq!(v[1].kind, Kind::Unknown); // pas de faux répéteur
        assert_eq!(v[0].kind, Kind::Router);
    }

    #[test]
    fn devices_with_a_powerline_latency_profile_are_placed_behind_it() {
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),
            dev("192.168.1.31", "00:11:22:33:44:04", Some("devolo AG"), false, false),
            dev("192.168.1.40", "00:11:22:33:44:07", Some("Some Maker"), false, false), // même profil
            dev("192.168.1.41", "00:11:22:33:44:08", Some("Some Maker"), false, false), // câble direct
        ];
        v[1].extra.latency = lat(6.0, 1.0);
        v[2].extra.latency = lat(7.0, 1.5);
        v[3].extra.latency = lat(0.5, 0.2);
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[2].link_info.behind, Some("192.168.1.31".parse().unwrap()));
        assert_eq!(v[2].link_info.clue, Clue::LatencyGroup);
        assert_eq!(v[3].link_info.behind, None);
    }

    #[test]
    fn a_low_latency_pass_through_groups_nobody() {
        // Un CPL à 1 ms n'ajoute pas de saut : pas de regroupement.
        let mut v = vec![dev("192.168.1.31", "00:11:22:33:44:04", Some("devolo AG"), false, false), dev("192.168.1.40", "00:11:22:33:44:07", None, false, false)];
        v[0].extra.latency = lat(1.0, 0.5);
        v[1].extra.latency = lat(1.2, 0.5);
        deduce(&mut v, AdapterKind::Ethernet);
        assert_eq!(v[1].link_info.behind, None);
    }

    #[test]
    fn manual_placement_overrides_and_is_keyed_by_mac() {
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),
            dev("192.168.1.31", "00:11:22:33:44:04", Some("devolo AG"), false, false),
            dev("192.168.1.40", "00:11:22:33:44:07", None, false, false),
        ];
        let mut p = Placements::new();
        p.insert(v[2].mac.to_string(), v[1].mac.to_string());
        recompute(&mut v, AdapterKind::Ethernet, true, &p);
        assert_eq!(v[2].link_info.behind, Some("192.168.1.31".parse().unwrap()));
        assert_eq!(v[2].link_info.clue, Clue::Manual);
        assert_eq!(v[2].link_info.confidence, Confidence::Certain);
        // Une IP qui change ne casse pas le placement : la clé est la MAC.
        v[1].ip = "192.168.1.99".parse().unwrap();
        recompute(&mut v, AdapterKind::Ethernet, false, &p);
        assert_eq!(v[2].link_info.behind, Some("192.168.1.99".parse().unwrap()));
        // Réinitialisation : le placement disparaît.
        recompute(&mut v, AdapterKind::Ethernet, false, &Placements::new());
        assert_eq!(v[2].link_info.behind, None);
    }

    #[test]
    fn invalid_placements_are_ignored() {
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),
            dev("192.168.1.40", "00:11:22:33:44:07", None, false, false),
            dev("192.168.1.41", "00:11:22:33:44:08", None, false, false),
        ];
        let (a, b) = (v[1].mac.to_string(), v[2].mac.to_string());
        let mut p = Placements::new();
        p.insert(a.clone(), a.clone()); // sur lui-même
        p.insert(b.clone(), "AA:AA:AA:AA:AA:AA".into()); // parent disparu
        apply_placements(&mut v, &p);
        assert!(v.iter().all(|d| d.link_info.behind.is_none()));
        // Boucle : a derrière b et b derrière a.
        let mut p = Placements::new();
        p.insert(a.clone(), b.clone());
        p.insert(b, a);
        apply_placements(&mut v, &p);
        assert!(v.iter().all(|d| d.link_info.behind.is_none()));
        // La passerelle et cet ordinateur ne se placent pas.
        let mut p = Placements::new();
        p.insert(v[0].mac.to_string(), v[1].mac.to_string());
        apply_placements(&mut v, &p);
        assert!(v[0].link_info.behind.is_none());
    }
}
