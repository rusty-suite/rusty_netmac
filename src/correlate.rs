//! Analyse croisée des indices : ce que l'on peut affirmer, ou soupçonner, en rapprochant
//! adresses MAC, adresses IP, noms, annonces des commutateurs et tables de transfert.
//!
//! Aucun indice seul n'est une preuve ; chaque constat dit ce qu'il signifie le plus souvent
//! et ce qu'il peut aussi être. Tout est pur (calculé depuis un résultat de balayage) et
//! sert à l'écran comme aux exports.

use crate::device::{Device, Kind};
use crate::job::ScanResult;
use crate::mac::Mac;
use crate::passive::{self, BridgeSeen};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

/// Une même adresse IP annoncée par plusieurs adresses MAC (trames ARP), ou portée par une
/// adresse virtuelle de redondance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpConflict {
    pub ip: Ipv4Addr,
    pub macs: Vec<Mac>,
    /// VRRP, HSRP, GLBP : adresse partagée par des routeurs, pas un conflit.
    pub redundancy: Option<&'static str>,
}

/// Port d'un commutateur administrable qui porte plusieurs adresses MAC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedPort {
    pub switch: Ipv4Addr,
    pub switch_name: String,
    pub port: String,
    /// Adresses apprises sur ce port.
    pub macs: usize,
    /// Appareils du balayage parmi elles.
    pub devices: Vec<Ipv4Addr>,
}

/// Indice d'un équipement non administrable entre cet ordinateur et le réseau.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiddenSwitch {
    /// Plusieurs ponts STP différents s'annoncent jusqu'ici.
    Bridges(usize),
    /// Plusieurs voisins directs (LLDP, CDP, EDP) sur la même carte.
    Neighbors(usize),
}

/// Commutateur ou équipement réseau identifié, et d'où vient l'information.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwitchSeen {
    pub ip: Option<Ipv4Addr>,
    pub name: String,
    /// « LLDP », « STP », « SNMP »… séparés par des virgules.
    pub sources: String,
    /// Adresses MAC apprises (SNMP), s'il y a une table.
    pub learned: Option<usize>,
}

/// Traduction d'une clé avec ses variables (`Lang::tf`).
pub type Translate<'a> = &'a dyn Fn(&str, &[(&str, &str)]) -> String;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub switches: Vec<SwitchSeen>,
    pub bridges: Vec<BridgeSeen>,
    pub hidden: Vec<HiddenSwitch>,
    pub shared_ports: Vec<SharedPort>,
    pub conflicts: Vec<IpConflict>,
    /// Une adresse MAC qui répond pour plusieurs adresses IP.
    pub shared_macs: Vec<(Mac, Vec<Ipv4Addr>)>,
    /// Même nom annoncé par plusieurs adresses MAC : (nom, adresses IP).
    pub same_machine: Vec<(String, Vec<Ipv4Addr>)>,
    /// Cartes virtuelles : (adresse IP, plateforme).
    pub virtual_machines: Vec<(Ipv4Addr, &'static str)>,
}

/// Noms trop génériques pour rapprocher deux appareils.
const GENERIC_NAMES: &[&str] = &["localhost", "android", "unknown", "espressif", "iphone", "ipad", "galaxy", "host"];

/// Nom comparable : minuscules, sans domaine (`.local`, `.lan`, `.home`…).
fn base_name(name: &str) -> Option<String> {
    let n = name.trim().to_ascii_lowercase();
    let n = n.split('.').next().unwrap_or("").trim().to_owned();
    (n.len() >= 3 && !GENERIC_NAMES.contains(&n.as_str()) && n.parse::<Ipv4Addr>().is_err()).then_some(n)
}

/// Noms d'un appareil, toutes sources confondues (DNS, mDNS, NetBIOS, annonce DHCP).
fn names(d: &Device) -> Vec<String> {
    let mut v: Vec<String> = [&d.name, &d.extra.mdns, &d.extra.netbios, &d.extra.announced].into_iter().flatten().filter_map(|n| base_name(n)).collect();
    v.sort();
    v.dedup();
    v
}

pub fn findings(r: &ScanResult) -> Findings {
    let mut f = Findings::default();
    let capture = match &r.capture {
        Some(passive::Outcome::Done(c)) => Some(c),
        _ => None,
    };

    // Commutateurs identifiés.
    for d in r.devices.iter().filter(|d| matches!(d.kind, Kind::Switch | Kind::NetworkGear) || d.extra.stp.is_some()) {
        let mut sources = vec![];
        if let Some(n) = &d.extra.neighbor {
            sources.push(n.protocol.label().to_string());
        }
        if d.extra.stp.is_some() {
            sources.push("STP".into());
        }
        let table = r.switches.iter().find(|t| t.ip == d.ip && !t.fdb.is_empty());
        if table.is_some() {
            sources.push("SNMP".into());
        }
        if sources.is_empty() {
            continue; // type déduit du fabricant seulement : rien de plus à dire ici
        }
        let name = table.and_then(|t| t.name.clone()).or_else(|| d.extra.neighbor.as_ref().map(|n| n.label())).unwrap_or_else(|| d.title());
        f.switches.push(SwitchSeen { ip: Some(d.ip), name, sources: sources.join(", "), learned: table.map(|t| t.fdb.len()) });
    }
    if let Some(c) = capture {
        // Voisins annoncés sans adresse IP connue (commutateurs sans gestion IP).
        for n in c.neighbors.iter().filter(|n| n.caps.kind().is_some() && !r.devices.iter().any(|d| d.mac == n.mac)) {
            f.switches.push(SwitchSeen { ip: None, name: n.label(), sources: n.protocol.label().into(), learned: None });
        }
        f.bridges = c.bridges.clone();
        let bridges = c.distinct_bridges().len();
        if bridges >= 2 {
            f.hidden.push(HiddenSwitch::Bridges(bridges));
        }
        let neighbors = c.direct_neighbors();
        if neighbors >= 2 {
            f.hidden.push(HiddenSwitch::Neighbors(neighbors));
        }
        for (ip, macs) in c.arp.iter().filter(|(_, m)| m.len() >= 2) {
            let redundancy = macs.iter().find_map(|m| m.redundancy_protocol());
            f.conflicts.push(IpConflict { ip: *ip, macs: macs.clone(), redundancy });
        }
    }
    // Adresse virtuelle de redondance vue dans la table ARP, même seule.
    for d in &r.devices {
        if let Some(proto) = d.mac.redundancy_protocol() {
            if !f.conflicts.iter().any(|c| c.ip == d.ip) {
                f.conflicts.push(IpConflict { ip: d.ip, macs: vec![d.mac], redundancy: Some(proto) });
            }
        }
    }

    // Ports partagés des commutateurs administrables (hors port montant et ports vers un
    // autre commutateur administrable, qui portent naturellement beaucoup d'adresses).
    let gateway_mac = r.devices.iter().find(|d| d.kind == Kind::Router).map(|d| d.mac);
    let managed: Vec<Mac> = r.switches.iter().filter_map(|t| r.devices.iter().find(|d| d.ip == t.ip).map(|d| d.mac)).collect();
    for t in r.switches.iter().filter(|t| !t.fdb.is_empty()) {
        let uplink = gateway_mac.and_then(|g| t.port_of(&g));
        let mut by_port: BTreeMap<u16, Vec<Mac>> = BTreeMap::new();
        for (m, p) in &t.fdb {
            by_port.entry(*p).or_default().push(*m);
        }
        for (port, macs) in by_port {
            if Some(port) == uplink || macs.len() < 2 || macs.iter().any(|m| managed.contains(m)) {
                continue;
            }
            let devices = r.devices.iter().filter(|d| macs.contains(&d.mac)).map(|d| d.ip).collect();
            let switch_name = t.name.clone().unwrap_or_else(|| t.ip.to_string());
            f.shared_ports.push(SharedPort { switch: t.ip, switch_name, port: t.port_name(port), macs: macs.len(), devices });
        }
    }

    // Même MAC pour plusieurs IP.
    let mut by_mac: BTreeMap<Mac, Vec<Ipv4Addr>> = BTreeMap::new();
    for d in &r.devices {
        by_mac.entry(d.mac).or_default().push(d.ip);
    }
    f.shared_macs = by_mac.into_iter().filter(|(_, ips)| ips.len() >= 2).collect();

    // Même nom, adresses MAC différentes : une machine à plusieurs cartes (ou un nom réutilisé).
    let mut by_name: BTreeMap<String, Vec<&Device>> = BTreeMap::new();
    for d in &r.devices {
        for n in names(d) {
            by_name.entry(n).or_default().push(d);
        }
    }
    for (name, list) in by_name {
        let mut macs: Vec<Mac> = list.iter().map(|d| d.mac).collect();
        macs.sort();
        macs.dedup();
        if macs.len() >= 2 {
            let mut ips: Vec<Ipv4Addr> = list.iter().map(|d| d.ip).collect();
            ips.sort();
            ips.dedup();
            f.same_machine.push((name, ips));
        }
    }

    f.virtual_machines = r.devices.iter().filter_map(|d| d.mac.virtual_platform().map(|p| (d.ip, p))).collect();
    f
}

impl Findings {
    /// Constats en phrases (écran et export), traduites par `tf(clé, variables)`.
    pub fn describe(&self, tf: Translate) -> Vec<String> {
        let ips = |v: &[Ipv4Addr]| v.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", ");
        let macs = |v: &[Mac]| v.iter().map(|m| m.to_string()).collect::<Vec<_>>().join(", ");
        let mut out = vec![];
        for s in &self.switches {
            let where_ = s.ip.map(|i| i.to_string()).unwrap_or_else(|| tf("info.no_ip", &[]));
            let mut line = tf("info.switch_line", &[("name", &s.name), ("ip", &where_), ("sources", &s.sources)]);
            if let Some(n) = s.learned {
                line.push_str(&tf("info.switch_learned", &[("count", &n.to_string())]));
            }
            out.push(line);
        }
        for b in &self.bridges {
            let (bridge, port) = (b.stp.bridge.mac.to_string(), (b.stp.port & 0x0FFF).to_string());
            out.push(if b.is_root() {
                tf("info.stp_root", &[("bridge", &bridge), ("port", &port)])
            } else {
                tf("info.stp_bridge", &[("bridge", &bridge), ("port", &port), ("root", &b.stp.root.mac.to_string()), ("hops", &b.hops_to_root().to_string())])
            });
        }
        for h in &self.hidden {
            out.push(match h {
                HiddenSwitch::Bridges(n) => tf("info.hidden_bridges", &[("count", &n.to_string())]),
                HiddenSwitch::Neighbors(n) => tf("info.hidden_neighbors", &[("count", &n.to_string())]),
            });
        }
        for p in &self.shared_ports {
            out.push(tf("info.shared_port", &[("switch", &p.switch_name), ("port", &p.port), ("macs", &p.macs.to_string()), ("devices", &ips(&p.devices))]));
        }
        for c in &self.conflicts {
            out.push(match c.redundancy {
                Some(proto) => tf("info.redundancy", &[("ip", &c.ip.to_string()), ("proto", proto), ("macs", &macs(&c.macs))]),
                None => tf("info.conflict", &[("ip", &c.ip.to_string()), ("macs", &macs(&c.macs))]),
            });
        }
        for (m, list) in &self.shared_macs {
            out.push(tf("info.shared_mac", &[("mac", &m.to_string()), ("ips", &ips(list))]));
        }
        for (name, list) in &self.same_machine {
            out.push(tf("info.same_machine", &[("name", name), ("ips", &ips(list))]));
        }
        for (ip, platform) in &self.virtual_machines {
            out.push(tf("info.vm", &[("ip", &ip.to_string()), ("platform", platform)]));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::classify;
    use crate::frames::{BridgeId, Stp};
    use crate::passive::{BridgeSeen, Capture, Outcome};
    use crate::snmp::SwitchTable;

    fn dev(ip: &str, mac: &str, gateway: bool) -> Device {
        let mac = Mac::parse(mac).unwrap();
        let (kind, certain, link) = classify(&mac, None, &Default::default(), gateway, false);
        Device { ip: ip.parse().unwrap(), mac, vendor: None, name: None, ports: Default::default(), kind, certain, link, extra: Default::default(), link_info: Default::default() }
    }

    fn result(devices: Vec<Device>, capture: Option<Capture>, switches: Vec<SwitchTable>) -> ScanResult {
        ScanResult {
            net: crate::scan::LocalNet::example(),
            scope: String::new(),
            devices,
            upstream: None,
            neighbors6: vec![],
            dns: vec![],
            dhcp: None,
            deduced: true,
            capture: capture.map(Outcome::Done),
            switches,
            when: String::new(),
        }
    }

    fn tf(key: &str, vars: &[(&str, &str)]) -> String {
        let mut s = key.to_string();
        for (k, v) in vars {
            s.push_str(&format!(" {k}={v}"));
        }
        s
    }

    #[test]
    fn conflicts_redundancy_and_shared_macs() {
        let mut cap = Capture::default();
        let ip: Ipv4Addr = "192.168.1.30".parse().unwrap();
        cap.arp.insert(ip, vec![Mac::parse("00:11:22:33:44:30").unwrap(), Mac::parse("00:11:22:33:44:31").unwrap()]);
        let vip: Ipv4Addr = "192.168.1.254".parse().unwrap();
        cap.arp.insert(vip, vec![Mac::parse("00:00:5E:00:01:01").unwrap(), Mac::parse("00:11:22:33:44:02").unwrap()]);
        let devices = vec![dev("192.168.1.1", "00:11:22:33:44:01", true), dev("192.168.1.50", "00:AA:BB:CC:DD:01", false), dev("192.168.1.51", "00:AA:BB:CC:DD:01", false)];
        let f = findings(&result(devices, Some(cap), vec![]));
        assert_eq!(f.conflicts.len(), 2);
        assert_eq!(f.conflicts.iter().find(|c| c.ip == ip).unwrap().redundancy, None);
        assert_eq!(f.conflicts.iter().find(|c| c.ip == vip).unwrap().redundancy, Some("VRRP"));
        assert_eq!(f.shared_macs.len(), 1);
        let text = f.describe(&tf);
        assert!(text.iter().any(|l| l.starts_with("info.redundancy") && l.contains("proto=VRRP")));
        assert!(text.iter().any(|l| l.starts_with("info.conflict")));
    }

    #[test]
    fn same_name_on_two_cards_and_virtual_machines() {
        let mut a = dev("192.168.1.20", "00:11:22:33:44:20", false);
        a.name = Some("PORTABLE-ALICE.home".into());
        let mut b = dev("192.168.1.21", "00:11:22:33:44:21", false);
        b.extra.netbios = Some("portable-alice".into());
        let mut generic = dev("192.168.1.22", "00:11:22:33:44:22", false);
        generic.name = Some("android".into());
        let mut generic2 = dev("192.168.1.23", "00:11:22:33:44:23", false);
        generic2.name = Some("android.local".into());
        let vm = dev("192.168.1.24", "52:54:00:12:34:56", false);
        let f = findings(&result(vec![a, b, generic, generic2, vm], None, vec![]));
        assert_eq!(f.same_machine, vec![("portable-alice".to_string(), vec!["192.168.1.20".parse().unwrap(), "192.168.1.21".parse().unwrap()])]);
        assert_eq!(f.virtual_machines, vec![("192.168.1.24".parse().unwrap(), "QEMU / KVM")]);
    }

    #[test]
    fn hidden_switch_shared_ports_and_switch_list() {
        let mut cap = Capture::default();
        let id = |last: u8| BridgeId { priority: 0x8000, mac: Mac([0, 0x1B, 0x54, 0, 0, last]) };
        for last in [0x10, 0x20] {
            cap.bridges.push(BridgeSeen { port_mac: Mac([0, 0x1B, 0x54, 0, 0, last + 1]), stp: Stp { version: 2, root: id(0x10), root_cost: if last == 0x10 { 0 } else { 20_000 }, bridge: id(last), port: 0x8001, pvst: false } });
        }
        let gw = dev("192.168.1.1", "00:11:22:33:44:01", true);
        let mut sw = dev("192.168.1.2", "00:11:22:33:44:02", false);
        sw.kind = Kind::Switch;
        let (a, b) = (dev("192.168.1.40", "00:11:22:33:44:40", false), dev("192.168.1.41", "00:11:22:33:44:41", false));
        let table = SwitchTable {
            ip: sw.ip,
            name: Some("sw-bureau".into()),
            descr: None,
            fdb: vec![(gw.mac, 1), (a.mac, 4), (b.mac, 4), (Mac([2, 0, 0, 0, 0, 9]), 4), (Mac([2, 0, 0, 0, 0, 8]), 1)],
            ports: [(4u16, "g4".to_string())].into_iter().collect(),
        };
        let f = findings(&result(vec![gw, sw, a, b], Some(cap), vec![table]));
        assert_eq!(f.hidden, vec![HiddenSwitch::Bridges(2)]);
        assert_eq!(f.shared_ports.len(), 1); // le port 1 (vers la passerelle) n'est pas compté
        assert_eq!((f.shared_ports[0].port.as_str(), f.shared_ports[0].macs, f.shared_ports[0].devices.len()), ("g4", 3, 2));
        assert_eq!(f.switches.len(), 1);
        assert_eq!((f.switches[0].sources.as_str(), f.switches[0].learned, f.switches[0].name.as_str()), ("SNMP", Some(5), "sw-bureau"));
        let text = f.describe(&tf);
        assert!(text.iter().any(|l| l.starts_with("info.stp_root")));
        assert!(text.iter().any(|l| l.starts_with("info.stp_bridge") && l.contains("hops=1")));
        assert!(text.iter().any(|l| l.starts_with("info.hidden_bridges")));
    }
}
