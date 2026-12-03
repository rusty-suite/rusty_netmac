//! Appareils trouvés et déduction de leur type.
//!
//! Le type est déduit du fabricant (registre IEEE, « OUI »), des ports ouverts et du rôle
//! (passerelle, cet ordinateur). Une déduction n'est jamais présentée comme certaine :
//! seuls la passerelle et cet ordinateur sont « sûrs », le reste est « probable ».

use crate::links::LinkInfo;
use crate::mac::Mac;
use crate::probe::Latency;
use std::collections::BTreeSet;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Kind {
    Router,
    ThisComputer,
    Computer,
    Phone,
    Printer,
    Nas,
    Camera,
    Media,
    Iot,
    /// Point d'accès ou équipement réseau dont le rôle exact n'est pas connu.
    NetworkGear,
    Switch,
    /// Adaptateur CPL (courant porteur) : point de passage, pas une extrémité.
    Powerline,
    /// Répéteur Wi-Fi ou point d'accès relais (déduit, jamais lu par le fabricant).
    Repeater,
    /// Machine virtuelle ou conteneur (adresse MAC d'une plateforme de virtualisation).
    Virtual,
    Unknown,
}

impl Kind {
    pub fn key(self) -> &'static str {
        match self {
            Kind::Router => "kind.router",
            Kind::ThisComputer => "kind.this_computer",
            Kind::Computer => "kind.computer",
            Kind::Phone => "kind.phone",
            Kind::Printer => "kind.printer",
            Kind::Nas => "kind.nas",
            Kind::Camera => "kind.camera",
            Kind::Media => "kind.media",
            Kind::Iot => "kind.iot",
            Kind::NetworkGear => "kind.network_gear",
            Kind::Switch => "kind.switch",
            Kind::Powerline => "kind.powerline",
            Kind::Repeater => "kind.repeater",
            Kind::Virtual => "kind.virtual",
            Kind::Unknown => "kind.unknown",
        }
    }

    /// Équipement qui relaie le trafic d'autres appareils : des appareils peuvent être
    /// « derrière » lui.
    pub fn is_pass_through(self) -> bool {
        matches!(self, Kind::Switch | Kind::Powerline | Kind::Repeater | Kind::NetworkGear)
    }
}

/// Où l'appareil est probablement raccordé.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub enum Link {
    /// Passerelle ou cet ordinateur : rôle connu.
    Known,
    /// Appareil mobile ou objet connecté : Wi-Fi probable.
    WifiProbable,
    /// Impossible à dire depuis le réseau (filaire derrière un switch non
    /// administrable, ou Wi-Fi) : « probable » sur le schéma.
    Undetermined,
}

/// Famille de système d'exploitation devinée (jamais certaine).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Os {
    /// Linux, Android, macOS, iOS : durée de vie initiale 64.
    Unix,
    /// Windows : durée de vie initiale 128.
    Windows,
    /// Routeurs et équipements réseau : durée de vie initiale 255.
    NetworkGear,
}

impl Os {
    /// Famille d'après la durée de vie (TTL) d'une réponse d'écho. Sur un réseau local
    /// la réponse n'a traversé aucun routeur : le TTL reçu est le TTL initial de l'appareil,
    /// (au plus une marche d'écart si un routeur s'interpose).
    pub fn from_ttl(ttl: u8) -> Option<Os> {
        match ttl {
            0 => None,
            1..=64 => Some(Os::Unix),
            65..=128 => Some(Os::Windows),
            _ => Some(Os::NetworkGear),
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Os::Unix => "os.unix",
            Os::Windows => "os.windows",
            Os::NetworkGear => "os.network",
        }
    }
}

/// Informations facultatives, remplies seulement quand le réglage correspondant est actif.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Extras {
    /// Durée de vie vue dans la réponse d'écho.
    pub ttl: Option<u8>,
    pub os: Option<Os>,
    /// Nom annoncé en mDNS (Bonjour).
    pub mdns: Option<String>,
    /// Nom NetBIOS (Windows, Samba, NAS).
    pub netbios: Option<String>,
    /// Latence et gigue de quelques échos (déduction de topologie).
    pub latency: Option<Latency>,
    /// Voisin LLDP / CDP : cet appareil est raccordé directement à la carte (écoute passive).
    pub neighbor: Option<crate::passive::Neighbor>,
    /// Trames de gestion CPL émises par cet appareil (écoute passive).
    pub powerline: bool,
    /// Nom annoncé par l'appareil (DHCP, mDNS), vu en écoute passive.
    pub announced: Option<String>,
    /// Modèle ou produit annoncé (mDNS, SSDP).
    pub model: Option<String>,
    /// Classe de fabricant DHCP (option 60).
    pub vendor_class: Option<String>,
    /// Commutateur vu par ses BPDU STP (écoute passive).
    pub stp: Option<crate::passive::BridgeSeen>,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Device {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub vendor: Option<String>,
    pub name: Option<String>,
    pub ports: BTreeSet<u16>,
    pub kind: Kind,
    /// `true` si le type est certain (passerelle, cet ordinateur).
    pub certain: bool,
    pub link: Link,
    /// Nature du lien vers ce qui porte l'appareil, avec confiance et indice.
    pub link_info: LinkInfo,
    pub extra: Extras,
}

impl Device {
    /// Nom à afficher : DNS, mDNS, NetBIOS, sinon fabricant, sinon adresse.
    pub fn title(&self) -> String {
        self.name
            .clone()
            .or_else(|| self.extra.mdns.clone())
            .or_else(|| self.extra.netbios.clone())
            .or_else(|| self.extra.announced.clone())
            .or_else(|| self.vendor.clone())
            .unwrap_or_else(|| self.ip.to_string())
    }

    /// Complète le type avec le système deviné quand le fabricant n'a rien appris :
    /// un appareil inconnu qui répond comme Windows est probablement un ordinateur.
    pub fn refine_with_os(&mut self) {
        if self.kind == Kind::Unknown && !self.certain && self.extra.os == Some(Os::Windows) {
            self.kind = Kind::Computer;
            self.link = Link::Undetermined;
        }
    }
}

/// Mots du nom de fabricant (en minuscules) qui désignent un type d'appareil.
/// Un seul endroit pour étendre la reconnaissance : ajouter un mot ici.
fn vendor_words(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Printer => &["brother", "canon", "epson", "lexmark", "xerox", "kyocera", "ricoh", "konica"],
        Kind::Camera => &["hikvision", "dahua", "axis communications", "reolink", "foscam", "hanwha"],
        Kind::Nas => &["synology", "qnap", "asustor", "buffalo"],
        Kind::Powerline => &["devolo", "gigle", "homeplug", "powerline"],
        Kind::Switch => &["procurve", "extreme networks", "brocade", "allied telesis", "hirschmann", "planet technology", "juniper"],
        Kind::Media => &["sonos", "roku", "lg electronics", "vizio", "tcl", "philips", "bose", "denon", "hisense", "panasonic", "sharp corp", "amazon"],
        Kind::Iot => &["espressif", "tuya", "shelly", "allterco", "sonoff", "itead", "nest", "ring", "ecobee", "signify"],
        Kind::NetworkGear => {
            &["tp-link", "tplink", "netgear", "ubiquiti", "cisco", "d-link", "aruba", "mikrotik", "zyxel", "routerboard", "avm", "ruckus", "lancom", "engenius"]
        }
        Kind::Computer => &["intel", "dell", "lenovo", "micro-star", "giga-byte", "asustek", "hewlett", "realtek", "liteon", "azurewave"],
        Kind::Phone => &["apple", "samsung", "xiaomi", "oneplus", "huawei", "oppo", "motorola", "google"],
        _ => &[],
    }
}

fn has(vendor: &str, kind: Kind) -> bool {
    vendor_words(kind).iter().any(|w| vendor.contains(w))
}

/// Déduit le type et le raccordement probable d'un appareil.
pub fn classify(mac: &Mac, vendor: Option<&str>, ports: &BTreeSet<u16>, is_gateway: bool, is_self: bool) -> (Kind, bool, Link) {
    if is_gateway {
        return (Kind::Router, true, Link::Known);
    }
    if is_self {
        return (Kind::ThisComputer, true, Link::Known);
    }
    let v = vendor.unwrap_or("").to_ascii_lowercase();
    let p = |port| ports.contains(&port);
    // Carte virtuelle : le fabricant est celui de la plateforme, pas de la machine.
    if mac.virtual_platform().is_some() {
        return (Kind::Virtual, false, Link::Undetermined);
    }
    let kind = if p(9100) || p(631) || has(&v, Kind::Printer) {
        Kind::Printer
    } else if p(554) || has(&v, Kind::Camera) {
        Kind::Camera
    } else if has(&v, Kind::Nas) {
        Kind::Nas
    } else if p(62078) || mac.is_local() {
        // Port de synchronisation iOS, ou adresse aléatoire de confidentialité.
        Kind::Phone
    } else if let Some(k) = [Kind::Powerline, Kind::Switch, Kind::Media, Kind::Iot, Kind::NetworkGear].into_iter().find(|k| has(&v, *k)) {
        k
    } else if p(3389) || p(445) || p(139) || p(22) || has(&v, Kind::Computer) {
        Kind::Computer
    } else if has(&v, Kind::Phone) {
        Kind::Phone
    } else {
        Kind::Unknown
    };
    let link = match kind {
        Kind::Phone | Kind::Iot => Link::WifiProbable,
        _ => Link::Undetermined,
    };
    (kind, false, link)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ports(list: &[u16]) -> BTreeSet<u16> {
        list.iter().copied().collect()
    }

    fn mac() -> Mac {
        Mac::parse("00:11:22:33:44:55").unwrap()
    }

    #[test]
    fn roles_are_certain() {
        assert_eq!(classify(&mac(), None, &ports(&[]), true, false), (Kind::Router, true, Link::Known));
        assert_eq!(classify(&mac(), None, &ports(&[]), false, true), (Kind::ThisComputer, true, Link::Known));
    }

    #[test]
    fn printers_by_port_or_vendor() {
        assert_eq!(classify(&mac(), Some("Unknown"), &ports(&[9100]), false, false).0, Kind::Printer);
        assert_eq!(classify(&mac(), Some("Brother Industries"), &ports(&[]), false, false).0, Kind::Printer);
    }

    #[test]
    fn random_mac_is_a_probable_wifi_phone() {
        let random = Mac::parse("DA:A1:19:00:00:01").unwrap();
        assert_eq!(classify(&random, None, &ports(&[]), false, false), (Kind::Phone, false, Link::WifiProbable));
    }

    #[test]
    fn unknown_stays_unknown_and_undetermined() {
        assert_eq!(classify(&mac(), Some("Some Maker"), &ports(&[]), false, false), (Kind::Unknown, false, Link::Undetermined));
    }

    #[test]
    fn computers_by_ports() {
        assert_eq!(classify(&mac(), None, &ports(&[445, 3389]), false, false).0, Kind::Computer);
    }

    #[test]
    fn oui_maps_to_a_device_type() {
        let cases = [
            ("Devolo AG", Kind::Powerline),
            ("Hewlett Packard ProCurve", Kind::Switch),
            ("Extreme Networks, Inc.", Kind::Switch),
            ("Synology Incorporated", Kind::Nas),
            ("LG Electronics (Mobile)", Kind::Media),
            ("Sonos, Inc.", Kind::Media),
            ("Espressif Inc.", Kind::Iot),
            ("TP-LINK TECHNOLOGIES", Kind::NetworkGear),
            ("Apple, Inc.", Kind::Phone),
            ("Dell Inc.", Kind::Computer),
            ("Canon Inc.", Kind::Printer),
            ("Hikvision Digital", Kind::Camera),
        ];
        for (vendor, kind) in cases {
            // Sans ports ni adresse aléatoire : le seul fabricant (OUI) donne le type.
            assert_eq!(classify(&mac(), Some(vendor), &ports(&[]), false, false).0, kind, "{vendor}");
        }
        assert_eq!(classify(&mac(), Some("Totally Unknown Co"), &ports(&[]), false, false).0, Kind::Unknown);
    }

    #[test]
    fn powerline_and_switch_are_pass_through() {
        assert!(Kind::Powerline.is_pass_through() && Kind::Switch.is_pass_through() && Kind::Repeater.is_pass_through());
        assert!(!Kind::Phone.is_pass_through() && !Kind::Router.is_pass_through());
    }

    #[test]
    fn ttl_gives_the_os_family() {
        assert_eq!(Os::from_ttl(64), Some(Os::Unix));
        assert_eq!(Os::from_ttl(57), Some(Os::Unix));
        assert_eq!(Os::from_ttl(128), Some(Os::Windows));
        assert_eq!(Os::from_ttl(120), Some(Os::Windows));
        assert_eq!(Os::from_ttl(255), Some(Os::NetworkGear));
        assert_eq!(Os::from_ttl(0), None);
    }

    #[test]
    fn windows_ttl_turns_unknown_into_probable_computer() {
        let mut d = Device {
            ip: "192.168.1.9".parse().unwrap(),
            mac: mac(),
            vendor: None,
            name: None,
            ports: ports(&[]),
            kind: Kind::Unknown,
            certain: false,
            link: Link::Undetermined,
            link_info: Default::default(),
            extra: Extras { os: Some(Os::Windows), ..Default::default() },
        };
        d.refine_with_os();
        assert_eq!(d.kind, Kind::Computer);
        // Un type déjà trouvé n'est jamais écrasé.
        d.kind = Kind::Printer;
        d.refine_with_os();
        assert_eq!(d.kind, Kind::Printer);
    }

    #[test]
    fn title_prefers_dns_then_announced_names() {
        let mut d = Device {
            ip: "192.168.1.9".parse().unwrap(),
            mac: mac(),
            vendor: Some("Maker".into()),
            name: None,
            ports: ports(&[]),
            kind: Kind::Unknown,
            certain: false,
            link: Link::Undetermined,
            link_info: Default::default(),
            extra: Extras { netbios: Some("PC-SALON".into()), ..Default::default() },
        };
        assert_eq!(d.title(), "PC-SALON");
        d.name = Some("salon.lan".into());
        assert_eq!(d.title(), "salon.lan");
    }
}
