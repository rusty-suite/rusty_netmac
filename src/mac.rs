//! Adresses MAC et fabricants (registre IEEE, via le fichier « manuf » de Wireshark).

use std::collections::HashMap;
use std::fmt;
use std::sync::OnceLock;

/// Adresse MAC (6 octets).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Lit `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff` ou `aabb.ccdd.eeff`.
    pub fn parse(s: &str) -> Option<Self> {
        let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() != 12 || s.chars().any(|c| !(c.is_ascii_hexdigit() || ":-. ".contains(c))) {
            return None;
        }
        let mut b = [0u8; 6];
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(Self(b))
    }

    /// Adresse attribuée localement (bit 1 du premier octet) : souvent une adresse
    /// aléatoire de confidentialité (téléphones, tablettes, ordinateurs portables récents).
    pub fn is_local(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    pub fn is_broadcast(&self) -> bool {
        self.0 == [0xFF; 6]
    }

    /// Fabricant d'après le registre IEEE (blocs de 36, 28 puis 24 bits).
    pub fn vendor(&self) -> Option<&'static str> {
        if self.is_local() {
            return None;
        }
        let hex = self.key();
        let db = oui_db();
        [(36, 9), (28, 7), (24, 6)].iter().find_map(|(bits, len)| db.get(&(*bits, hex[..*len].to_string())).map(String::as_str))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(f, "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", b[0], b[1], b[2], b[3], b[4], b[5])
    }
}

/// Base des fabricants, décompressée une seule fois à la première recherche.
fn oui_db() -> &'static HashMap<(u32, String), String> {
    static DB: OnceLock<HashMap<(u32, String), String>> = OnceLock::new();
    DB.get_or_init(|| {
        use std::io::Read;
        let mut text = String::new();
        let gz = include_bytes!("../data/oui.tsv.gz");
        if flate2::read::GzDecoder::new(&gz[..]).read_to_string(&mut text).is_err() {
            log::error!("Base des fabricants illisible");
            return HashMap::new();
        }
        text.lines()
            .filter_map(|l| {
                let mut it = l.splitn(3, '\t');
                let prefix = it.next()?.to_string();
                let bits: u32 = it.next()?.parse().ok()?;
                Some(((bits, prefix), it.next()?.to_string()))
            })
            .collect()
    })
}

/// Préfixes d'adresses de cartes virtuelles (machines virtuelles, conteneurs) : plusieurs
/// adresses MAC peuvent alors appartenir à une seule machine physique.
const VIRTUAL_PREFIXES: &[(&[u8], &str)] = &[
    (&[0x00, 0x50, 0x56], "VMware"),
    (&[0x00, 0x0C, 0x29], "VMware"),
    (&[0x00, 0x05, 0x69], "VMware"),
    (&[0x00, 0x1C, 0x14], "VMware"),
    (&[0x00, 0x15, 0x5D], "Hyper-V"),
    (&[0x08, 0x00, 0x27], "VirtualBox"),
    (&[0x0A, 0x00, 0x27], "VirtualBox"),
    (&[0x52, 0x54, 0x00], "QEMU / KVM"),
    (&[0x00, 0x16, 0x3E], "Xen"),
    (&[0x00, 0x1C, 0x42], "Parallels"),
    (&[0x02, 0x42], "Docker"),
];

/// Adresses MAC virtuelles des protocoles de redondance de passerelle : une même adresse IP
/// portée tour à tour par plusieurs routeurs (ce n'est pas un conflit).
const REDUNDANCY_PREFIXES: &[(&[u8], &str)] = &[
    (&[0x00, 0x00, 0x5E, 0x00, 0x01], "VRRP"),
    (&[0x00, 0x00, 0x0C, 0x07, 0xAC], "HSRP"),
    (&[0x00, 0x00, 0x0C, 0x9F], "HSRPv2"),
    (&[0x00, 0x07, 0xB4, 0x00], "GLBP"),
];

impl Mac {
    /// Plateforme de virtualisation d'après le préfixe (VMware, Hyper-V, QEMU…).
    pub fn virtual_platform(&self) -> Option<&'static str> {
        VIRTUAL_PREFIXES.iter().find(|(p, _)| self.0.starts_with(p)).map(|(_, n)| *n)
    }

    /// Protocole de redondance dont c'est l'adresse virtuelle (VRRP, HSRP, GLBP).
    pub fn redundancy_protocol(&self) -> Option<&'static str> {
        REDUNDANCY_PREFIXES.iter().find(|(p, _)| self.0.starts_with(p)).map(|(_, n)| *n)
    }

    /// Clé de recherche : 12 chiffres hexadécimaux majuscules, sans séparateur.
    fn key(&self) -> String {
        self.0.iter().map(|b| format!("{b:02X}")).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_notations() {
        let m = Mac::parse("00-1B-63-84-45-E6").unwrap();
        assert_eq!(m.to_string(), "00:1B:63:84:45:E6");
        assert_eq!(Mac::parse("001b.6384.45e6"), Some(m));
        assert_eq!(Mac::parse("00:1b:63:84:45:e6"), Some(m));
        assert_eq!(Mac::parse("00:1b:63:84:45"), None);
        assert_eq!(Mac::parse("zz:1b:63:84:45:e6"), None);
    }

    #[test]
    fn vendors_are_found_by_block_size() {
        // Bloc de 24 bits.
        assert_eq!(Mac::parse("00:00:0C:12:34:56").unwrap().vendor(), Some("Cisco Systems, Inc"));
        // Adresse aléatoire : pas de fabricant, signalée comme locale.
        let random = Mac::parse("DA:A1:19:00:00:01").unwrap();
        assert!(random.is_local());
        assert_eq!(random.vendor(), None);
    }

    #[test]
    fn virtual_and_redundancy_addresses() {
        assert_eq!(Mac::parse("00:15:5D:01:02:03").unwrap().virtual_platform(), Some("Hyper-V"));
        assert_eq!(Mac::parse("52:54:00:AB:CD:EF").unwrap().virtual_platform(), Some("QEMU / KVM"));
        assert_eq!(Mac::parse("00:11:22:33:44:55").unwrap().virtual_platform(), None);
        assert_eq!(Mac::parse("00:00:5E:00:01:0A").unwrap().redundancy_protocol(), Some("VRRP"));
        assert_eq!(Mac::parse("00:00:0C:07:AC:01").unwrap().redundancy_protocol(), Some("HSRP"));
        assert_eq!(Mac::parse("00:00:5E:00:02:0A").unwrap().redundancy_protocol(), None);
    }

    #[test]
    fn special_addresses() {
        assert!(Mac::parse("FF:FF:FF:FF:FF:FF").unwrap().is_broadcast());
        assert!(Mac::parse("01:00:5E:00:00:FB").unwrap().is_multicast());
    }
}
