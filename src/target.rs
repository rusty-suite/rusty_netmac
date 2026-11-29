//! Choix de la cible du balayage : interface principale (par défaut), une carte au choix
//! ou une plage saisie à la main. Logique pure : la liste des cartes est passée en
//! paramètre, ce qui la rend testable sans toucher au réseau.

use crate::range::{self, IpRange, RangeError};
use crate::scan::LocalNet;
use std::net::Ipv4Addr;

/// Mode de sélection, enregistré dans les réglages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TargetMode {
    /// Interface principale, celle qui a une passerelle vers Internet.
    #[default]
    Auto,
    /// Une carte de la liste.
    Interface,
    /// Plage saisie (CIDR ou début–fin).
    Manual,
}

/// Choix de l'utilisateur, tel qu'enregistré.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TargetChoice {
    #[serde(default)]
    pub mode: TargetMode,
    /// Clé de la carte choisie (`LocalNet::key`).
    #[serde(default)]
    pub interface: String,
    /// Texte de la plage manuelle.
    #[serde(default)]
    pub range: String,
}

/// Cible résolue : la carte qui sert de point de vue et les adresses à balayer.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub net: LocalNet,
    pub hosts: Vec<Ipv4Addr>,
    /// Texte affiché et repris dans les exports (« 192.168.1.20/24 » ou la plage).
    pub scope: String,
    /// Plage hors du sous-réseau de la carte : les adresses MAC ne seront pas lisibles.
    pub off_link: bool,
}

/// Erreurs de résolution, converties en clés de langue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetError {
    NoNetwork,
    Range(RangeError),
}

impl TargetError {
    pub fn key(self) -> &'static str {
        match self {
            TargetError::NoNetwork => "error.no_network",
            TargetError::Range(e) => e.key(),
        }
    }
}

/// Carte principale : celle qui porte la route par défaut, sinon la première avec
/// passerelle, sinon la première.
pub fn default_net(nets: &[LocalNet]) -> Option<&LocalNet> {
    nets.iter().find(|n| n.is_default).or_else(|| nets.iter().find(|n| n.gateway.is_some())).or_else(|| nets.first())
}

/// Résout le choix en cible de balayage.
pub fn resolve(choice: &TargetChoice, nets: &[LocalNet]) -> Result<Resolved, TargetError> {
    let main = default_net(nets).ok_or(TargetError::NoNetwork)?;
    match choice.mode {
        TargetMode::Auto => Ok(from_net(main)),
        // Carte disparue depuis l'enregistrement (câble débranché…) : retour à la principale.
        TargetMode::Interface => Ok(from_net(nets.iter().find(|n| n.key() == choice.interface).unwrap_or(main))),
        TargetMode::Manual => {
            let r: IpRange = range::parse(&choice.range).map_err(TargetError::Range)?;
            // Point de vue : la carte dont le sous-réseau contient la plage, sinon la principale.
            let net = nets.iter().find(|n| n.on_link(r.first) && n.on_link(r.last)).unwrap_or(main);
            let off_link = !(net.on_link(r.first) && net.on_link(r.last));
            let hosts = r.hosts().into_iter().filter(|ip| *ip != net.address).collect();
            Ok(Resolved { net: net.clone(), hosts, scope: format!("{}\u{2013}{}", r.first, r.last), off_link })
        }
    }
}

fn from_net(net: &LocalNet) -> Resolved {
    Resolved { net: net.clone(), hosts: net.hosts(), scope: format!("{}/{}", net.address, net.prefix), off_link: false }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::AdapterKind;

    fn net(id: &str, addr: &str, prefix: u8, gw: bool, default: bool, kind: AdapterKind) -> LocalNet {
        LocalNet {
            id: id.into(),
            address: addr.parse().unwrap(),
            prefix,
            gateway: gw.then(|| Ipv4Addr::new(10, 0, 0, 1)),
            is_default: default,
            kind,
            ..LocalNet::example()
        }
    }

    fn nets() -> Vec<LocalNet> {
        vec![
            net("vm", "172.20.0.2", 20, false, false, AdapterKind::Virtual),
            net("lan", "192.168.1.20", 24, true, true, AdapterKind::Ethernet),
            net("wifi", "10.0.0.5", 24, true, false, AdapterKind::Wifi),
        ]
    }

    #[test]
    fn auto_picks_the_default_interface() {
        let r = resolve(&TargetChoice::default(), &nets()).unwrap();
        assert_eq!(r.net.id, "lan");
        assert_eq!(r.scope, "192.168.1.20/24");
        assert_eq!(r.hosts.len(), 253);
    }

    #[test]
    fn default_falls_back_to_gateway_then_first() {
        let mut list = nets();
        list[1].is_default = false;
        assert_eq!(default_net(&list).unwrap().id, "lan"); // première avec passerelle
        let only_vm = vec![list[0].clone()];
        assert_eq!(default_net(&only_vm).unwrap().id, "vm");
        assert!(default_net(&[]).is_none());
    }

    #[test]
    fn chosen_interface_is_used_and_missing_one_falls_back() {
        let list = nets();
        let key = list[2].key();
        let choice = TargetChoice { mode: TargetMode::Interface, interface: key, range: String::new() };
        assert_eq!(resolve(&choice, &list).unwrap().net.id, "wifi");
        let gone = TargetChoice { mode: TargetMode::Interface, interface: "absent|1.2.3.4".into(), range: String::new() };
        assert_eq!(resolve(&gone, &list).unwrap().net.id, "lan");
    }

    #[test]
    fn manual_range_uses_the_matching_interface() {
        let choice = TargetChoice { mode: TargetMode::Manual, interface: String::new(), range: "10.0.0.0/24".into() };
        let r = resolve(&choice, &nets()).unwrap();
        assert_eq!(r.net.id, "wifi");
        assert!(!r.off_link);
        assert_eq!(r.hosts.len(), 253); // 254 hôtes moins l'adresse locale
        assert!(!r.hosts.contains(&"10.0.0.5".parse().unwrap()));
    }

    #[test]
    fn manual_range_outside_every_subnet_is_flagged() {
        let choice = TargetChoice { mode: TargetMode::Manual, interface: String::new(), range: "192.168.9.10-20".into() };
        let r = resolve(&choice, &nets()).unwrap();
        assert!(r.off_link);
        assert_eq!(r.net.id, "lan");
        assert_eq!(r.hosts.len(), 11);
        assert_eq!(r.scope, "192.168.9.10\u{2013}192.168.9.20");
    }

    #[test]
    fn errors_are_reported_by_key() {
        let bad = TargetChoice { mode: TargetMode::Manual, interface: String::new(), range: "nope".into() };
        assert_eq!(resolve(&bad, &nets()).unwrap_err().key(), "target.err_syntax");
        assert_eq!(resolve(&TargetChoice::default(), &[]).unwrap_err(), TargetError::NoNetwork);
    }

    #[test]
    fn choice_survives_a_settings_round_trip_and_old_files() {
        let c = TargetChoice { mode: TargetMode::Manual, interface: "x|1.1.1.1".into(), range: "10.0.0.0/24".into() };
        let json = serde_json::to_string(&c).unwrap();
        assert_eq!(serde_json::from_str::<TargetChoice>(&json).unwrap(), c);
        assert_eq!(serde_json::from_str::<TargetChoice>("{}").unwrap(), TargetChoice::default());
    }
}
