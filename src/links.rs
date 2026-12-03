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
use crate::snmp::SwitchTable;
use std::collections::{BTreeMap, HashMap};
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
/// Réveil d'une carte Wi-Fi en économie d'énergie : première réponse d'au moins 15 ms,
/// plus de 4 fois la plus rapide et au moins 10 ms au-dessus (un câble ne dort jamais).
pub const POWER_SAVE_MIN_MS: f32 = 15.0;
pub const POWER_SAVE_RATIO: f32 = 4.0;
pub const POWER_SAVE_GAP_MS: f32 = 10.0;

/// Ce qui, en plus des appareils, aide à déduire les liens : trames CPL vues en écoute
/// passive, tables de transfert lues en SNMP.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hints<'a> {
    pub powerline_seen: bool,
    pub switches: &'a [SwitchTable],
}

/// Regroupement d'appareils derrière un équipement que le réseau ne montre pas (sans IP,
/// ou non administrable) : le schéma ajoute un en-tête « probable » au-dessus d'eux.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
pub enum GroupHint {
    /// Même port d'un commutateur administrable (numéro de port de pont) : commutateur non
    /// administrable, borne Wi-Fi ou hyperviseur derrière ce port.
    SwitchPort(u16),
    /// Même latence supplémentaire stable, trames CPL vues : derrière un même CPL.
    Powerline,
    /// Même latence supplémentaire stable : derrière un même équipement intermédiaire.
    ExtraHop,
}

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
    /// Voisin annoncé en EDP (Extreme Networks) : raccordé directement à cette carte.
    Edp,
    /// BPDU STP émis vers cette carte : commutateur raccordé directement.
    Stp,
    /// Table de transfert du commutateur (SNMP) : l'appareil est appris sur un de ses ports.
    Snmp,
    /// Plusieurs appareils appris sur le même port d'un commutateur (SNMP).
    SnmpSharedPort,
    /// Première réponse beaucoup plus lente : réveil d'une carte Wi-Fi en économie d'énergie.
    WifiPowerSave,
    /// Adresse MAC d'une plateforme de virtualisation.
    VirtualMac,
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
            Clue::Edp => "clue.edp",
            Clue::Stp => "clue.stp",
            Clue::Snmp => "clue.snmp",
            Clue::SnmpSharedPort => "clue.snmp_shared_port",
            Clue::WifiPowerSave => "clue.wifi_power_save",
            Clue::VirtualMac => "clue.virtual_mac",
        }
    }
}

/// Lien d'un appareil vers ce qui le porte (passerelle, point de passage…).
#[derive(Clone, Copy, Debug, Default, PartialEq, serde::Serialize)]
pub struct LinkInfo {
    pub kind: LinkKind,
    pub confidence: Confidence,
    pub clue: Clue,
    /// Adresse du point de passage (CPL, répéteur, commutateur) derrière lequel l'appareil serait.
    pub behind: Option<Ipv4Addr>,
    /// Équipement invisible partagé avec d'autres appareils (port de commutateur, CPL sans IP…).
    pub group: Option<GroupHint>,
}

impl LinkInfo {
    pub fn new(kind: LinkKind, confidence: Confidence, clue: Clue) -> Self {
        Self { kind, confidence, clue, behind: None, group: None }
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
        // Écoute passive : annonces limitées au lien, émises par les appareils eux-mêmes,
        // donc certaines (MNDP, diffusé à tout le réseau, ne dit rien du raccordement).
        _ if d.extra.neighbor.as_ref().is_some_and(|n| n.protocol.is_link_local()) => {
            let clue = match d.extra.neighbor.as_ref().map(|n| n.protocol) {
                Some(crate::passive::Protocol::Cdp) => Clue::Cdp,
                Some(crate::passive::Protocol::Edp) => Clue::Edp,
                _ => Clue::Lldp,
            };
            LinkInfo::new(LinkKind::Cable, Confidence::Certain, clue)
        }
        // Pont STP qui émet ses BPDU vers cette carte : raccordé directement (câble).
        _ if d.extra.stp.is_some() && d.certain => LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::Stp),
        Kind::Powerline if d.extra.powerline => LinkInfo::new(LinkKind::Powerline, Confidence::Certain, Clue::HomePlug),
        Kind::Powerline => LinkInfo::new(LinkKind::Powerline, Confidence::Medium, Clue::VendorPowerline),
        // Machine virtuelle : portée par un hôte physique, son lien est celui de l'hôte.
        Kind::Virtual => LinkInfo::new(LinkKind::Unknown, Confidence::Medium, Clue::VirtualMac),
        _ if d.mac.is_local() => LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::RandomMac),
        Kind::Phone | Kind::Iot => LinkInfo::new(LinkKind::Wifi, Confidence::Low, Clue::TypicalWifi),
        _ => LinkInfo::default(),
    }
}

/// Réveil d'économie d'énergie Wi-Fi au premier écho.
pub fn power_save_wakeup(l: &Latency) -> bool {
    l.first_ms >= POWER_SAVE_MIN_MS && l.first_ms >= POWER_SAVE_RATIO * l.min_ms.max(0.5) && l.first_ms - l.min_ms >= POWER_SAVE_GAP_MS
}

/// Mesure relative à la passerelle : quand cet ordinateur est en Wi-Fi, chaque écho traverse
/// d'abord notre propre lien radio ; on retire sa part (moyenne, gigue) pour juger le lien de
/// l'appareil lui-même. Le pic de réveil n'est gardé que si la passerelle n'en montre pas.
pub fn relative_to(l: &Latency, base: &Latency) -> Latency {
    let wake = if power_save_wakeup(base) { l.min_ms } else { l.first_ms };
    Latency {
        mean_ms: (l.mean_ms - base.mean_ms).max(0.0),
        jitter_ms: (l.jitter_ms - base.jitter_ms).max(0.0),
        loss: l.loss,
        first_ms: (wake - base.min_ms).max(0.0),
        min_ms: (l.min_ms - base.min_ms).max(0.0),
    }
}

/// Lien d'après une mesure de latence, pour un appareil dont on ne sait rien d'autre.
pub fn link_from_latency(l: &Latency) -> Option<LinkInfo> {
    if power_save_wakeup(l) {
        // Un câble ne dort pas : indice net, même si la gigue reste faible ensuite.
        Some(LinkInfo::new(LinkKind::Wifi, Confidence::Medium, Clue::WifiPowerSave))
    } else if l.jitter_ms >= WIFI_JITTER_MS {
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
        devices[i].link_info = LinkInfo { kind, confidence: Confidence::Certain, clue: Clue::Manual, behind: Some(parent_ip), group: None };
    }
}

/// Lien de chaque appareil : déduction complète ou lien de base seul, puis tables de
/// transfert SNMP (des faits, appliqués même sans déduction), puis corrections manuelles.
/// Rejouable sur un résultat existant (le placement change sans nouveau balayage).
pub fn recompute(devices: &mut [Device], own: AdapterKind, deduce_links: bool, placements: &Placements, hints: Hints) {
    if deduce_links {
        deduce(devices, own, hints);
    } else {
        for d in devices.iter_mut() {
            d.link_info = base_link(d, own);
        }
    }
    place_by_fdb(devices, hints.switches);
    apply_placements(devices, placements);
}

/// Place les appareils d'après les tables de transfert des commutateurs administrables.
///
/// Pour chaque appareil, on retient le commutateur et le port où il est appris en excluant
/// le port vers la passerelle (le port montant), et parmi eux le port qui porte le moins
/// d'adresses : c'est le commutateur le plus proche de l'appareil. Plusieurs appareils sur
/// ce même port : un équipement non administrable (commutateur, borne, hyperviseur) est
/// derrière, signalé par un regroupement « probable ».
pub fn place_by_fdb(devices: &mut [Device], tables: &[SwitchTable]) {
    let tables: Vec<&SwitchTable> = tables.iter().filter(|t| !t.fdb.is_empty()).collect();
    if tables.is_empty() {
        return;
    }
    // Un appareil qui expose une table de transfert est un commutateur (ou fait pont).
    for d in devices.iter_mut().filter(|d| !is_role(d)) {
        if tables.iter().any(|t| t.ip == d.ip) {
            d.kind = Kind::Switch;
            d.certain = true;
        }
    }
    let gateway_mac = devices.iter().find(|d| d.kind == Kind::Router).map(|d| d.mac);
    let uplink = |t: &SwitchTable| gateway_mac.and_then(|g| t.port_of(&g));
    let chosen: Vec<Option<(Ipv4Addr, u16)>> = devices
        .iter()
        .map(|d| {
            if is_role(d) {
                return None;
            }
            tables
                .iter()
                .filter(|t| t.ip != d.ip)
                .filter_map(|t| t.port_of(&d.mac).filter(|p| Some(*p) != uplink(t)).map(|p| (t.port_size(p), t.ip, p)))
                .min()
                .map(|(_, ip, p)| (ip, p))
        })
        .collect();
    let mut count: HashMap<(Ipv4Addr, u16), usize> = HashMap::new();
    for c in chosen.iter().flatten() {
        *count.entry(*c).or_default() += 1;
    }
    for (d, c) in devices.iter_mut().zip(chosen) {
        let Some((ip, port)) = c else { continue };
        let shared = count[&(ip, port)] >= 2;
        let group = shared.then_some(GroupHint::SwitchPort(port));
        if d.link_info.confidence == Confidence::Certain {
            // Lien déjà prouvé (annonce LLDP, CPL…) : on ajoute seulement l'emplacement.
            d.link_info.behind = Some(ip);
            d.link_info.group = group;
            continue;
        }
        // Un appareil jugé Wi-Fi le reste (borne derrière le port) ; sinon câble.
        let kind = if d.link_info.kind == LinkKind::Wifi { LinkKind::Wifi } else if shared { LinkKind::Unknown } else { LinkKind::Cable };
        d.link_info = if shared {
            LinkInfo { kind, confidence: Confidence::Medium, clue: Clue::SnmpSharedPort, behind: Some(ip), group }
        } else {
            LinkInfo { kind, confidence: Confidence::Certain, clue: Clue::Snmp, behind: Some(ip), group: None }
        };
        d.link = if kind == LinkKind::Wifi { Link::WifiProbable } else { Link::Undetermined };
    }
}

/// Rôle fixé (passerelle, cet ordinateur) : jamais réinterprété par les déductions.
pub fn is_role(d: &Device) -> bool {
    matches!(d.kind, Kind::Router | Kind::ThisComputer)
}

/// Mesure de chaque appareil telle qu'on la juge : brute, ou relative à la passerelle quand
/// cet ordinateur est lui-même en Wi-Fi (voir `relative_to`).
fn effective_latencies(devices: &[Device], own: AdapterKind) -> Vec<Option<Latency>> {
    let base = devices.iter().find(|d| d.kind == Kind::Router).and_then(|d| d.extra.latency);
    devices
        .iter()
        .map(|d| match (d.extra.latency, base) {
            (Some(l), Some(b)) if own == AdapterKind::Wifi && d.kind != Kind::Router => Some(relative_to(&l, &b)),
            (l, _) => l,
        })
        .collect()
}

/// Applique toutes les déductions : lien de chaque appareil, répéteurs (même MAC pour
/// plusieurs IP), appareils derrière un CPL ou un répéteur (même profil de latence),
/// groupes derrière un équipement sans adresse IP.
/// `devices` doit déjà porter `extra.latency` quand les mesures existent.
pub fn deduce(devices: &mut [Device], own: AdapterKind, hints: Hints) {
    let lat = effective_latencies(devices, own);
    // 1. Lien de base puis affinage par la latence.
    for (d, l) in devices.iter_mut().zip(&lat) {
        let base = base_link(d, own);
        d.link_info = base;
        if base.confidence == Confidence::Low && base.kind == LinkKind::Unknown && !is_role(d) {
            if let Some(info) = l.as_ref().and_then(link_from_latency) {
                d.link_info = info;
            }
        } else if base.clue == Clue::TypicalWifi && l.map(|l| l.jitter_ms >= WIFI_JITTER_MS || power_save_wakeup(&l)).unwrap_or(false) {
            // La mesure confirme le type : la confiance monte d'un cran.
            let clue = if l.is_some_and(|l| power_save_wakeup(&l)) { Clue::WifiPowerSave } else { Clue::HighJitter };
            d.link_info = LinkInfo::new(LinkKind::Wifi, Confidence::Medium, clue);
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

    // 3. Appareils au profil de latence d'un CPL, d'un répéteur ou d'une borne : probablement
    // derrière lui.
    let passes: Vec<(Ipv4Addr, Kind, Latency)> = devices
        .iter()
        .zip(&lat)
        .filter(|(d, _)| matches!(d.kind, Kind::Powerline | Kind::Repeater | Kind::NetworkGear))
        .filter_map(|(d, l)| l.filter(|l| l.mean_ms >= EXTRA_HOP_MEAN_MS).map(|l| (d.ip, d.kind, l)))
        .collect();
    for (d, l) in devices.iter_mut().zip(&lat).filter(|(d, _)| !is_role(d) && !d.kind.is_pass_through() && d.link_info.behind.is_none() && d.link_info.confidence != Confidence::Certain) {
        let Some(lat) = *l else { continue };
        // Le point de passage le plus proche en latence (au-dessous de l'appareil).
        let best = passes.iter().filter(|(_, _, p)| same_latency_group(p, &lat)).max_by(|a, b| a.2.mean_ms.total_cmp(&b.2.mean_ms));
        if let Some((ip, kind, _)) = best {
            // Entre un CPL et son voisin : un câble ; derrière un répéteur : on ne sait pas.
            let link_kind = if *kind == Kind::Powerline { LinkKind::Cable } else { LinkKind::Unknown };
            d.link_info = LinkInfo { kind: link_kind, confidence: Confidence::Low, clue: Clue::LatencyGroup, behind: Some(*ip), group: None };
        }
    }

    // 3b. Même latence supplémentaire stable sans point de passage visible (CPL sans adresse
    // IP, commutateur ou pont sans gestion) : regroupés derrière un équipement « probable ».
    let powerline = hints.powerline_seen || devices.iter().any(|d| d.kind == Kind::Powerline);
    let mut slow: Vec<(usize, Latency)> = devices
        .iter()
        .zip(&lat)
        .enumerate()
        .filter(|(_, (d, _))| !is_role(d) && d.link_info.clue == Clue::StableExtraLatency && d.link_info.behind.is_none())
        .filter_map(|(i, (_, l))| l.map(|l| (i, l)))
        .collect();
    slow.sort_by(|a, b| a.1.mean_ms.total_cmp(&b.1.mean_ms));
    for cluster in latency_clusters(&slow) {
        let (hint, kind) = if powerline { (GroupHint::Powerline, LinkKind::Cable) } else { (GroupHint::ExtraHop, LinkKind::Unknown) };
        for i in cluster {
            devices[i].link_info = LinkInfo { kind, confidence: Confidence::Low, clue: Clue::LatencyGroup, behind: None, group: Some(hint) };
        }
    }

    // 4. Le raccordement du schéma suit la déduction.
    for d in devices.iter_mut().filter(|d| !is_role(d) && d.link_info.kind == LinkKind::Wifi) {
        d.link = Link::WifiProbable;
    }
}

/// Groupes d'au moins deux mesures voisines (triées par moyenne) : moyenne dans la fenêtre
/// du premier du groupe et gigue comparable.
fn latency_clusters(sorted: &[(usize, Latency)]) -> Vec<Vec<usize>> {
    let mut out = vec![];
    let mut start = 0;
    while start < sorted.len() {
        let first = sorted[start].1;
        let mut end = start + 1;
        while end < sorted.len() && same_latency_group(&first, &sorted[end].1) {
            end += 1;
        }
        if end - start >= 2 {
            out.push(sorted[start..end].iter().map(|(i, _)| *i).collect());
        }
        start = end;
    }
    out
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
        Some(Latency::steady(mean, jitter))
    }

    #[test]
    fn roles_are_certain() {
        let mut v = vec![dev("192.168.1.1", "00:11:22:33:44:01", None, true, false), dev("192.168.1.20", "00:11:22:33:44:02", None, false, true)];
        deduce(&mut v, AdapterKind::Wifi, Hints::default());
        assert_eq!(v[0].link_info, LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::Gateway));
        assert_eq!(v[1].link_info, LinkInfo::new(LinkKind::Wifi, Confidence::Certain, Clue::OwnAdapter));
        assert!(!v[0].link_info.is_probable());
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_eq!(v[1].link_info.kind, LinkKind::Cable);
        deduce(&mut v, AdapterKind::Virtual, Hints::default());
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
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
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
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_eq!(v[0].link_info.clue, Clue::LowLatency);
    }

    #[test]
    fn measure_confirms_a_typical_wifi_device() {
        let mut v = vec![dev("192.168.1.32", "00:11:22:33:44:05", Some("Espressif Inc."), false, false)];
        v[0].extra.latency = lat(5.0, 12.0);
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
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
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_eq!(v[2].kind, Kind::Repeater);
        assert_eq!(v[1].link_info.behind, Some("192.168.1.51".parse().unwrap()));
        assert_eq!(v[3].link_info.clue, Clue::SameMac);
        assert_eq!(v[1].link, Link::WifiProbable);
    }

    #[test]
    fn same_mac_as_the_gateway_is_proxy_arp() {
        let mut v = vec![dev("192.168.1.1", "00:11:22:33:44:01", None, true, false), dev("192.168.1.77", "00:11:22:33:44:01", None, false, false)];
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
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
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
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
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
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
        recompute(&mut v, AdapterKind::Ethernet, true, &p, Hints::default());
        assert_eq!(v[2].link_info.behind, Some("192.168.1.31".parse().unwrap()));
        assert_eq!(v[2].link_info.clue, Clue::Manual);
        assert_eq!(v[2].link_info.confidence, Confidence::Certain);
        // Une IP qui change ne casse pas le placement : la clé est la MAC.
        v[1].ip = "192.168.1.99".parse().unwrap();
        recompute(&mut v, AdapterKind::Ethernet, false, &p, Hints::default());
        assert_eq!(v[2].link_info.behind, Some("192.168.1.99".parse().unwrap()));
        // Réinitialisation : le placement disparaît.
        recompute(&mut v, AdapterKind::Ethernet, false, &Placements::new(), Hints::default());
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

    fn table(ip: &str, rows: &[(&Device, u16)], extra: &[(Mac, u16)]) -> SwitchTable {
        let mut fdb: Vec<(Mac, u16)> = rows.iter().map(|(d, p)| (d.mac, *p)).collect();
        fdb.extend(extra);
        SwitchTable { ip: ip.parse().unwrap(), name: None, descr: None, fdb, ports: Default::default() }
    }

    #[test]
    fn fdb_places_devices_on_the_closest_switch_and_spots_shared_ports() {
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),   // passerelle
            dev("192.168.1.2", "00:11:22:33:44:02", None, false, false),  // commutateur A
            dev("192.168.1.3", "00:11:22:33:44:03", None, false, false),  // commutateur B (sur A port 2)
            dev("192.168.1.10", "00:11:22:33:44:10", None, false, false), // sur A port 5, seul
            dev("192.168.1.20", "00:11:22:33:44:20", None, false, false), // sur B port 7, avec 21
            dev("192.168.1.21", "00:11:22:33:44:21", None, false, false),
        ];
        let a = table("192.168.1.2", &[(&v[0], 1), (&v[2], 2), (&v[3], 5), (&v[4], 2), (&v[5], 2)], &[]);
        let b = table("192.168.1.3", &[(&v[0], 1), (&v[1], 1), (&v[3], 1), (&v[4], 7), (&v[5], 7)], &[]);
        let tables = [a, b];
        recompute(&mut v, AdapterKind::Ethernet, true, &Placements::new(), Hints { powerline_seen: false, switches: &tables });
        assert_eq!((v[1].kind, v[2].kind), (Kind::Switch, Kind::Switch));
        // B est sur le port 2 de A (le port 1 de B mène vers la passerelle : écarté).
        assert_eq!(v[2].link_info.behind, Some("192.168.1.2".parse().unwrap()));
        assert_eq!((v[2].link_info.clue, v[2].link_info.confidence), (Clue::Snmp, Confidence::Certain));
        assert_eq!(v[3].link_info.behind, Some("192.168.1.2".parse().unwrap()));
        assert_eq!(v[3].link_info.kind, LinkKind::Cable);
        // 20 et 21 : le port 7 de B (2 adresses) est plus proche que le port 2 de A (3 adresses).
        for d in &v[4..] {
            assert_eq!(d.link_info.behind, Some("192.168.1.3".parse().unwrap()));
            assert_eq!(d.link_info.group, Some(GroupHint::SwitchPort(7)));
            assert_eq!(d.link_info.clue, Clue::SnmpSharedPort);
        }
        // La passerelle n'est jamais replacée.
        assert_eq!(v[0].link_info.behind, None);
    }

    #[test]
    fn power_save_wakeup_reveals_wifi_even_with_low_jitter_after() {
        let wake = Latency { mean_ms: 22.0, jitter_ms: 5.0, loss: 0.0, first_ms: 95.0, min_ms: 2.0 };
        assert!(power_save_wakeup(&wake));
        assert_eq!(link_from_latency(&wake).unwrap().clue, Clue::WifiPowerSave);
        // Un écho un peu plus lent au départ n'est pas un réveil.
        assert!(!power_save_wakeup(&Latency { first_ms: 6.0, min_ms: 1.0, ..Latency::steady(2.0, 1.0) }));
    }

    #[test]
    fn on_wifi_the_gateway_link_is_subtracted() {
        // Cet ordinateur est en Wi-Fi : la passerelle elle-même montre 3 ms de gigue.
        let mut v = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", None, true, false),
            dev("192.168.1.40", "00:11:22:33:44:40", Some("Some Maker"), false, false), // câblé derrière la borne
            dev("192.168.1.41", "00:11:22:33:44:41", Some("Some Maker"), false, false), // Wi-Fi aussi
        ];
        v[0].extra.latency = Some(Latency::steady(4.0, 3.0));
        v[1].extra.latency = Some(Latency::steady(4.5, 3.4));
        v[2].extra.latency = Some(Latency::steady(12.0, 11.0));
        deduce(&mut v, AdapterKind::Wifi, Hints::default());
        assert_eq!(v[1].link_info.clue, Clue::LowLatency);
        assert_eq!(v[1].link_info.kind, LinkKind::Cable);
        assert_eq!(v[2].link_info.kind, LinkKind::Wifi);
        // Sur câble, rien n'est retiré : 4,5 ms de moyenne n'est pas « basse latence ».
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_ne!(v[1].link_info.clue, Clue::LowLatency);
    }

    #[test]
    fn stable_extra_latency_without_a_visible_box_forms_a_probable_group() {
        let mut v = vec![
            dev("192.168.1.50", "00:11:22:33:44:50", Some("Some Maker"), false, false),
            dev("192.168.1.51", "00:11:22:33:44:51", Some("Some Maker"), false, false),
            dev("192.168.1.52", "00:11:22:33:44:52", Some("Some Maker"), false, false), // trop loin
        ];
        v[0].extra.latency = Some(Latency::steady(6.0, 1.0));
        v[1].extra.latency = Some(Latency::steady(7.5, 1.2));
        v[2].extra.latency = Some(Latency::steady(15.0, 1.0));
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_eq!(v[0].link_info.group, Some(GroupHint::ExtraHop));
        assert_eq!(v[1].link_info.group, Some(GroupHint::ExtraHop));
        assert_eq!(v[2].link_info.group, None);
        // Avec des trames CPL vues pendant l'écoute : derrière un CPL.
        deduce(&mut v, AdapterKind::Ethernet, Hints { powerline_seen: true, switches: &[] });
        assert_eq!(v[0].link_info.group, Some(GroupHint::Powerline));
        assert_eq!(v[0].link_info.kind, LinkKind::Cable);
    }

    #[test]
    fn virtual_machines_are_recognised() {
        let mut v = vec![dev("192.168.1.60", "00:15:5D:01:02:03", None, false, false)];
        assert_eq!(v[0].kind, Kind::Virtual);
        deduce(&mut v, AdapterKind::Ethernet, Hints::default());
        assert_eq!(v[0].link_info.clue, Clue::VirtualMac);
    }
}
