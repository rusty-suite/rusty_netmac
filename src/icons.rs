//! Icône de chaque type d'appareil, partagée par l'écran et les exports.
//!
//! On part du catalogue du kit (`rusty_ui::icons`) ; pour les types qu'il ne couvre pas
//! encore (imprimante, téléviseur, CPL…), on prend le jeu Phosphor complet que le kit
//! expose (`icons::phosphor`) : même police, même style de trait.

use crate::device::Kind;
use rusty_ui::icons as kit;
use rusty_ui::icons::phosphor as ph;

/// Octets de la police d'icônes, à intégrer aux exports (même glyphes qu'à l'écran).
pub fn font_bytes() -> &'static [u8] {
    egui_phosphor::Variant::Regular.font_bytes()
}

/// Nom de famille de la police d'icônes dans le SVG.
pub const SVG_FAMILY: &str = "Phosphor";

/// Icône d'Internet (en-tête du schéma).
pub const INTERNET: &str = kit::GLOBE;

pub fn for_kind(kind: Kind) -> &'static str {
    match kind {
        Kind::Router => kit::ROUTER,
        Kind::ThisComputer => ph::LAPTOP,
        Kind::Computer => ph::DESKTOP,
        Kind::Phone => ph::DEVICE_MOBILE,
        Kind::Printer => ph::PRINTER,
        Kind::Nas => kit::SERVER,
        Kind::Camera => ph::VIDEO_CAMERA,
        Kind::Media => ph::TELEVISION,
        Kind::Iot => ph::CPU,
        Kind::NetworkGear => kit::NETWORK,
        Kind::Switch => kit::ETHERNET,
        Kind::Powerline => ph::PLUG,
        Kind::Repeater => kit::ANTENNA,
        Kind::Virtual => ph::CUBE,
        Kind::Unknown => ph::QUESTION,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_kind_has_a_distinct_nonempty_icon_except_shared_catalog_ones() {
        let all = [
            Kind::Router, Kind::ThisComputer, Kind::Computer, Kind::Phone, Kind::Printer, Kind::Nas, Kind::Camera, Kind::Media,
            Kind::Iot, Kind::NetworkGear, Kind::Switch, Kind::Powerline, Kind::Repeater, Kind::Virtual, Kind::Unknown,
        ];
        let icons: std::collections::BTreeSet<_> = all.iter().map(|k| for_kind(*k)).collect();
        assert!(all.iter().all(|k| !for_kind(*k).is_empty()));
        assert_eq!(icons.len(), all.len(), "deux types ne doivent pas partager la même icône");
    }

    #[test]
    fn icon_font_is_embedded() {
        assert!(font_bytes().len() > 10_000);
    }
}
