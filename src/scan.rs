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
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Nombre maximal d'adresses balayées.
pub const MAX_HOSTS: u32 = 1024;
/// Ports essayés pour deviner le type d'appareil.
pub const PROBE_PORTS: [u16; 12] = [22, 53, 80, 139, 443, 445, 554, 631, 3389, 8080, 9100, 62078];
const PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const WORKERS: usize = 64;

/// Réseau local de l'interface active.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct LocalNet {
    pub interface: String,
    pub address: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<Mac>,
    pub gateway: Option<Ipv4Addr>,
    pub gateway_mac: Option<Mac>,
}

impl LocalNet {
    /// Adresses hôtes du sous-réseau (sans réseau ni diffusion), limitées à `MAX_HOSTS`
    /// autour de l'adresse locale.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let prefix = self.prefix.clamp(8, 30).max(32 - MAX_HOSTS.trailing_zeros() as u8);
        let mask = u32::MAX << (32 - prefix);
        let base = u32::from(self.address) & mask;
        let size = 1u32 << (32 - prefix);
        (1..size - 1).map(|i| Ipv4Addr::from(base + i)).filter(|ip| *ip != self.address).collect()
    }
}

/// Interface par défaut (celle qui porte la route vers Internet).
pub fn local_net() -> Option<LocalNet> {
    let iface = netdev::get_default_interface().ok()?;
    let net = iface.ipv4.first()?;
    Some(LocalNet {
        interface: iface.friendly_name.clone().unwrap_or_else(|| iface.name.clone()),
        address: net.addr(),
        prefix: net.prefix_len(),
        mac: iface.mac_addr.and_then(|m| Mac::parse(&m.to_string())),
        gateway: iface.gateway.as_ref().and_then(|g| g.ipv4.first().copied()),
        gateway_mac: iface.gateway.as_ref().and_then(|g| Mac::parse(&g.mac_addr.to_string())).filter(|m| m.0 != [0; 6]),
    })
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
    Probed { done: usize, total: usize },
    Naming,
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
    let name = dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()?;
    if name == ip.to_string() {
        return None;
    }
    Some(name.trim_end_matches('.').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Machine réelle : interface active trouvée, table des voisins lue (passerelle
    /// comprise). Aucune adresse n'est affichée. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_interface_and_neighbor_table() {
        let net = local_net().expect("interface active");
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
        let net = LocalNet {
            interface: "eth0".into(),
            address: "192.168.1.20".parse().unwrap(),
            prefix: 24,
            mac: None,
            gateway: None,
            gateway_mac: None,
        };
        let hosts = net.hosts();
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&"192.168.1.0".parse().unwrap()));
        assert!(!hosts.contains(&"192.168.1.255".parse().unwrap()));
        let big = LocalNet { prefix: 16, ..net };
        assert_eq!(big.hosts().len() as u32, MAX_HOSTS - 3);
    }
}
