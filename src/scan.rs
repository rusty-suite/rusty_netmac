//! Découverte du réseau local, sans droits administrateur :
//!
//! 1. interface active (adresse, masque, passerelle) ;
//! 2. « réveil » de chaque adresse du sous-réseau : un datagramme UDP vers le port 9
//!    (discard) oblige le système à résoudre l'adresse MAC (ARP), que l'appareil
//!    réponde ou non ; en même temps, quelques ports TCP courants sont essayés pour
//!    deviner le type d'appareil ;
//! 3. lecture de la table des voisins du système (`arp -a` sous Windows,
//!    `/proc/net/arp` sous Linux) : adresse IP ↔ adresse MAC ;
//! 4. noms : DNS inverse.
//!
//! Le balayage est limité à 1024 adresses (un /22) pour rester rapide et discret.

use crate::mac::Mac;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Nombre maximal d'adresses balayées.
pub const MAX_HOSTS: u32 = 1024;
/// Ports essayés pour deviner le type d'appareil.
pub const PROBE_PORTS: [u16; 12] = [22, 53, 80, 139, 443, 445, 554, 631, 3389, 8080, 9100, 62078];
const PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const WORKERS: usize = 64;

/// Nature d'une carte réseau, déduite du type système puis du nom (cartes virtuelles).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    /// Carte de machine virtuelle, conteneur, VPN : rarement le réseau voulu.
    Virtual,
    Other,
}

impl AdapterKind {
    /// Clé de langue du libellé.
    pub fn key(self) -> &'static str {
        match self {
            AdapterKind::Ethernet => "adapter.ethernet",
            AdapterKind::Wifi => "adapter.wifi",
            AdapterKind::Virtual => "adapter.virtual",
            AdapterKind::Other => "adapter.other",
        }
    }
}

/// Fragments de nom (en minuscules) qui trahissent une carte virtuelle.
const VIRTUAL_HINTS: [&str; 10] =
    ["vmware", "virtualbox", "vethernet", "hyper-v", "docker", "wsl", "tailscale", "zerotier", "vpn", "tap-"];

/// Type d'une carte à partir de son type système et de ses noms.
pub fn adapter_kind(if_type: netdev::interface::InterfaceType, names: &[&str]) -> AdapterKind {
    use netdev::interface::InterfaceType as T;
    let lower = names.join(" ").to_lowercase();
    if VIRTUAL_HINTS.iter().any(|h| lower.contains(h)) || matches!(if_type, T::Tunnel | T::Bridge) {
        return AdapterKind::Virtual;
    }
    match if_type {
        T::Wireless80211 => AdapterKind::Wifi,
        T::Ethernet | T::Ethernet3Megabit | T::FastEthernetT | T::FastEthernetFx | T::GigabitEthernet => AdapterKind::Ethernet,
        _ => AdapterKind::Other,
    }
}

/// Réseau local d'une interface (une entrée par adresse IPv4).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LocalNet {
    /// Identifiant système stable de la carte (sert à mémoriser le choix).
    pub id: String,
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: Option<Mac>,
    pub kind: AdapterKind,
    /// Interface principale (celle qui porte la route vers Internet).
    pub is_default: bool,
    /// Serveurs DNS configurés sur la carte.
    pub dns: Vec<IpAddr>,
    /// Adresses IPv6 de la carte (pour reconnaître un DNS local).
    pub ipv6: Vec<Ipv6Addr>,
}

impl LocalNet {
    /// Clé du choix enregistré : carte + adresse (une carte peut en avoir plusieurs).
    pub fn key(&self) -> String {
        format!("{}|{}", self.id, self.address)
    }

    /// Adresses hôtes du sous-réseau (sans réseau ni diffusion), limitées à `MAX_HOSTS`
    /// autour de l'adresse locale.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.clamp(8, 30).max(32 - MAX_HOSTS.trailing_zeros() as u8);
        let mask = u32::MAX << (32 - prefix);
        let base = u32::from(self.address) & mask;
        let size = 1u32 << (32 - prefix);
        (1..size - 1).map(|i| Ipv4Addr::from(base + i)).filter(|ip| *ip != self.address).collect()
    }

    /// L'adresse est-elle dans le sous-réseau de la carte (donc joignable sans routeur) ?
    pub fn on_link(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix.min(32)) };
        u32::from(ip) & mask == u32::from(self.address) & mask
    }
}

/// Toutes les cartes utilisables : actives, avec une adresse IPv4, sans bouclage ni
/// adresse auto-attribuée (169.254.x.x). La carte principale vient en premier.
pub fn local_nets() -> Vec<LocalNet> {
    let mut nets: Vec<LocalNet> = netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .flat_map(|iface| {
            let names = [iface.name.as_str(), iface.friendly_name.as_deref().unwrap_or(""), iface.description.as_deref().unwrap_or("")];
            let kind = adapter_kind(iface.if_type, &names);
            let label = iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone());
            let gateway = iface.gateway.as_ref().and_then(|g| g.ipv4.first().copied());
            let gateway_mac = iface.gateway.as_ref().and_then(|g| Mac::parse(&g.mac_addr.to_string())).filter(|m| m.0 != [0; 6]);
            let mac = iface.mac_addr.and_then(|m| Mac::parse(&m.to_string()));
            let (id, is_default, dns) = (iface.name.clone(), iface.default, iface.dns_servers.clone());
            let ipv6: Vec<Ipv6Addr> = iface.ipv6.iter().map(|n| n.addr()).collect();
            iface
                .ipv4
                .into_iter()
                .filter(|n| !n.addr().is_link_local() && !n.addr().is_loopback())
                .map(|n| LocalNet {
                    id: id.clone(),
                    interface: label.clone(),
                    address: n.addr(),
                    prefix: n.prefix_len(),
                    mac,
                    gateway,
                    gateway_mac,
                    kind,
                    is_default,
                    dns: dns.clone(),
                    ipv6: ipv6.clone(),
                })
                .collect::<Vec<_>>()
        })
        .collect();
    // Principale d'abord, puis celles qui ont une passerelle, puis les cartes virtuelles en dernier.
    nets.sort_by_key(|n| (!n.is_default, n.gateway.is_none(), n.kind == AdapterKind::Virtual));
    nets
}

/// Lit la sortie de `arp -a` (Windows ; les en-têtes traduits sont ignorés).
/// Testé sur toutes les plateformes, utilisé seulement sous Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_arp_windows(text: &str) -> Vec<(Ipv4Addr, Mac)> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let ip: Ipv4Addr = it.next()?.parse().ok()?;
            let mac = Mac::parse(it.next()?)?;
            Some((ip, mac))
        })
        .collect()
}

/// Lit `/proc/net/arp` (Linux) : entrées complètes seulement (drapeau 0x2).
/// Testé sur toutes les plateformes, utilisé seulement sous Linux.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_proc_arp(text: &str) -> Vec<(Ipv4Addr, Mac)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            let ip: Ipv4Addr = cols.first()?.parse().ok()?;
            let flags = u32::from_str_radix(cols.get(2)?.trim_start_matches("0x"), 16).ok()?;
            if flags & 0x2 == 0 {
                return None;
            }
            Some((ip, Mac::parse(cols.get(3)?)?))
        })
        .collect()
}

/// Table des voisins du système, sans les adresses de diffusion et de multidiffusion.
pub fn neighbors() -> Vec<(Ipv4Addr, Mac)> {
    #[cfg(windows)]
    let list = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("arp")
            .arg("-a")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| parse_arp_windows(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    };
    #[cfg(not(windows))]
    let list = std::fs::read_to_string("/proc/net/arp").map(|t| parse_proc_arp(&t)).unwrap_or_default();
    list.into_iter().filter(|(_, m)| !m.is_multicast() && !m.is_broadcast() && m.0 != [0; 6]).collect()
}

/// Avancement du balayage.
#[derive(Clone, Debug, PartialEq)]
pub enum Progress {
    /// Étape ARP : réveil des adresses de la plage.
    Probed { done: usize, total: usize },
    /// Noms DNS inverses.
    Naming,
    /// Quelques échos par appareil (système, latence, gigue).
    Pinging,
    /// Suivi de route court (double NAT).
    Tracing,
    /// Noms annoncés mDNS / NetBIOS (réglage activé).
    Identifying,
    /// Lecture SNMP des commutateurs administrables (réglage activé).
    Querying,
    /// Écoute passive de trames (réglage facultatif) : attente de la fin de la durée choisie.
    Listening,
    /// Terminé : l'état final reste affiché un court instant (charte, animations).
    Finished,
}

/// Étapes dans l'ordre, selon les réglages : (étape, clé de langue).
/// Une seule source pour l'écran : la liste ne contient que ce qui sera réellement fait.
pub fn stages(os_detect: bool, deduce: bool, capture: bool, snmp: bool) -> Vec<(Progress, &'static str)> {
    let mut v = vec![(Progress::Probed { done: 0, total: 0 }, "scan.step_arp"), (Progress::Naming, "scan.step_names")];
    if os_detect || deduce {
        v.push((Progress::Pinging, "scan.step_pings"));
    }
    if deduce {
        v.push((Progress::Tracing, "scan.step_trace"));
    }
    if os_detect {
        v.push((Progress::Identifying, "scan.step_announced"));
    }
    if snmp {
        v.push((Progress::Querying, "scan.step_snmp"));
    }
    if capture {
        v.push((Progress::Listening, "scan.step_listening"));
    }
    v
}

impl Progress {
    /// Rang de l'étape dans la liste (`usize::MAX` pour « terminé »).
    pub fn rank(&self) -> usize {
        match self {
            Progress::Probed { .. } => 0,
            Progress::Naming => 1,
            Progress::Pinging => 2,
            Progress::Tracing => 3,
            Progress::Identifying => 4,
            Progress::Querying => 5,
            Progress::Listening => 6,
            Progress::Finished => usize::MAX,
        }
    }
}

/// Balaye le sous-réseau : réveil ARP et ports ouverts par adresse.
pub fn sweep(hosts: &[Ipv4Addr], tx: &Sender<Progress>) -> BTreeMap<Ipv4Addr, BTreeSet<u16>> {
    let queue = Arc::new(Mutex::new(hosts.to_vec()));
    let open = Arc::new(Mutex::new(BTreeMap::<Ipv4Addr, BTreeSet<u16>>::new()));
    let done = Arc::new(Mutex::new(0usize));
    let total = hosts.len();
    let udp = UdpSocket::bind("0.0.0.0:0").ok().map(Arc::new);
    std::thread::scope(|scope| {
        for _ in 0..WORKERS.min(total.max(1)) {
            let (queue, open, done, udp, tx) = (queue.clone(), open.clone(), done.clone(), udp.clone(), tx.clone());
            scope.spawn(move || loop {
                let Some(ip) = queue.lock().ok().and_then(|mut q| q.pop()) else { break };
                if let Some(sock) = &udp {
                    let _ = sock.send_to(b"rusty_netmac", SocketAddr::new(IpAddr::V4(ip), 9));
                }
                for port in PROBE_PORTS {
                    let addr = SocketAddr::new(IpAddr::V4(ip), port);
                    if TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok() {
                        if let Ok(mut map) = open.lock() {
                            map.entry(ip).or_default().insert(port);
                        }
                    }
                }
                if let Ok(mut d) = done.lock() {
                    *d += 1;
                    if *d % 8 == 0 || *d == total {
                        let _ = tx.send(Progress::Probed { done: *d, total });
                    }
                }
            });
        }
    });
    Arc::try_unwrap(open).ok().and_then(|m| m.into_inner().ok()).unwrap_or_default()
}

/// Nom DNS inverse (sans le suffixe de domaine local s'il n'apporte rien).
pub fn reverse_name(ip: Ipv4Addr) -> Option<String> {
    reverse_addr(IpAddr::V4(ip))
}

/// Nom DNS inverse d'une adresse IPv4 ou IPv6.
pub fn reverse_addr(ip: IpAddr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&ip).ok()?;
    if name == ip.to_string() {
        return None;
    }
    Some(name.trim_end_matches('.').to_string())
}

#[cfg(test)]
impl LocalNet {
    /// Réseau fictif 192.168.1.20/24 pour les tests.
    pub fn example() -> Self {
        LocalNet {
            id: "eth0".into(),
            interface: "eth0".into(),
            address: "192.168.1.20".parse().unwrap(),
            prefix: 24,
            mac: None,
            gateway: Some("192.168.1.1".parse().unwrap()),
            gateway_mac: None,
            kind: AdapterKind::Ethernet,
            is_default: true,
            dns: vec![],
            ipv6: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Machine réelle : interface active trouvée, table des voisins lue (passerelle
    /// comprise). Aucune adresse n'est affichée. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_interface_and_neighbor_table() {
        let net = local_nets().into_iter().next().expect("interface active");
        assert!(net.prefix > 0 && net.prefix <= 32);
        assert!(!net.hosts().is_empty());
        let table = neighbors();
        assert!(!table.is_empty(), "table ARP vide");
        if let Some(gw) = net.gateway {
            assert!(table.iter().any(|(ip, _)| *ip == gw), "passerelle absente de la table");
        }
    }

    #[test]
    fn windows_arp_output_is_read_in_any_language() {
        let text = "\nInterface : 192.168.1.20 --- 0xb\n  Adresse Internet      Adresse physique      Type\n  192.168.1.1           f4-ca-e5-11-22-33     dynamique\n  192.168.1.255         ff-ff-ff-ff-ff-ff     statique\n  224.0.0.22            01-00-5e-00-00-16     statique\n";
        let list = parse_arp_windows(text);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0], ("192.168.1.1".parse().unwrap(), Mac::parse("f4:ca:e5:11:22:33").unwrap()));
    }

    #[test]
    fn proc_net_arp_keeps_complete_entries() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.1      0x1         0x2         f4:ca:e5:11:22:33     *        eth0\n192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let list = parse_proc_arp(text);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "192.168.1.1".parse::<Ipv4Addr>().unwrap());
    }

    #[test]
    fn hosts_skip_network_broadcast_and_self_and_are_capped() {
        let net = LocalNet::example();
        let hosts = net.hosts();
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&"192.168.1.0".parse().unwrap()));
        assert!(!hosts.contains(&"192.168.1.255".parse().unwrap()));
        let big = LocalNet { prefix: 16, ..net };
        assert_eq!(big.hosts().len() as u32, MAX_HOSTS - 3);
    }

    #[test]
    fn adapter_kind_from_type_and_name() {
        use netdev::interface::InterfaceType as T;
        assert_eq!(adapter_kind(T::Ethernet, &["Ethernet"]), AdapterKind::Ethernet);
        assert_eq!(adapter_kind(T::Wireless80211, &["Wi-Fi"]), AdapterKind::Wifi);
        assert_eq!(adapter_kind(T::Ethernet, &["vEthernet (WSL)"]), AdapterKind::Virtual);
        assert_eq!(adapter_kind(T::Ethernet, &["VMware Network Adapter"]), AdapterKind::Virtual);
        assert_eq!(adapter_kind(T::Tunnel, &["x"]), AdapterKind::Virtual);
        assert_eq!(adapter_kind(T::Unknown, &["x"]), AdapterKind::Other);
    }

    #[test]
    fn on_link_follows_the_prefix() {
        let net = LocalNet::example();
        assert!(net.on_link("192.168.1.200".parse().unwrap()));
        assert!(!net.on_link("192.168.2.1".parse().unwrap()));
    }

    #[test]
    fn stages_follow_the_settings_in_order() {
        let keys = |o, d| stages(o, d, false, false).iter().map(|(_, k)| *k).collect::<Vec<_>>();
        assert_eq!(keys(false, false), ["scan.step_arp", "scan.step_names"]);
        assert_eq!(keys(false, true), ["scan.step_arp", "scan.step_names", "scan.step_pings", "scan.step_trace"]);
        assert_eq!(keys(true, true).len(), 5);
        // Les rangs augmentent le long de la liste complète.
        let ranks: Vec<_> = stages(true, true, true, true).iter().map(|(p, _)| p.rank()).collect();
        assert!(ranks.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(ranks.len(), 7);
        assert!(Progress::Finished.rank() > ranks[6]);
    }
}
