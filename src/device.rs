//! Appareils trouvés et déduction de leur type.
//!
//! Le type est déduit du fabricant (registre IEEE), des ports ouverts et du rôle
//! (passerelle, cet ordinateur). Une déduction n'est jamais présentée comme certaine :
//! seuls la passerelle et cet ordinateur sont « sûrs », le reste est « probable ».

use crate::mac::Mac;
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
    NetworkGear,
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
            Kind::Unknown => "kind.unknown",
        }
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
}

impl Device {
    /// Nom à afficher : DNS, sinon fabricant, sinon adresse.
    pub fn title(&self) -> String {
        self.name.clone().or_else(|| self.vendor.clone()).unwrap_or_else(|| self.ip.to_string())
    }
}

fn has(vendor: &str, words: &[&str]) -> bool {
    words.iter().any(|w| vendor.contains(w))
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
    let kind = if p(9100) || p(631) || has(&v, &["brother", "canon", "epson", "lexmark", "xerox", "kyocera", "ricoh", "konica"]) {
        Kind::Printer
    } else if p(554) || has(&v, &["hikvision", "dahua", "axis communications", "reolink", "foscam", "hanwha"]) {
        Kind::Camera
    } else if has(&v, &["synology", "qnap", "asustor", "buffalo"]) {
        Kind::Nas
    } else if p(62078) || mac.is_local() {
        // Port de synchronisation iOS, ou adresse aléatoire de confidentialité.
        Kind::Phone
    } else if has(&v, &["sonos", "roku", "lg electronics", "vizio", "tcl", "philips", "bose", "denon"]) {
        Kind::Media
    } else if has(&v, &["espressif", "tuya", "shelly", "allterco", "sonoff", "itead", "nest", "ring", "ecobee", "signify"]) {
        Kind::Iot
    } else if has(&v, &["tp-link", "tplink", "netgear", "ubiquiti", "cisco", "d-link", "aruba", "mikrotik", "zyxel", "routerboard", "avm", "devolo"]) {
        Kind::NetworkGear
    } else if p(3389) || p(445) || p(139) || p(22)
        || has(&v, &["intel", "dell", "lenovo", "micro-star", "giga-byte", "asustek", "hewlett", "realtek", "liteon", "azurewave"])
    {
        Kind::Computer
    } else if has(&v, &["apple", "samsung", "xiaomi", "oneplus", "huawei", "oppo", "motorola", "google"]) {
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
}
