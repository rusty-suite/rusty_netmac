//! Balayage complet en arrière-plan : réseau local, réveil des voisins, table ARP,
//! noms, types déduits.

use crate::device::{classify, Device, Os};
use crate::scan::{self, LocalNet, Progress};
use crate::target::Resolved;
use std::collections::HashSet;
use std::sync::mpsc::Sender;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ScanResult {
    pub net: LocalNet,
    /// Réseau ou plage balayé (affiché et repris dans les exports).
    pub scope: String,
    pub devices: Vec<Device>,
    /// Date du balayage (affichée et reprise dans les exports).
    pub when: String,
}

pub enum Event {
    Progress(Progress),
    Done(Result<ScanResult, &'static str>),
}

/// Réglages qui changent ce que fait le balayage.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    /// Lecture du système (TTL) et des noms mDNS / NetBIOS : désactivée par défaut.
    pub os_detect: bool,
}

/// Balaie la cible choisie (carte ou plage) et rien d'autre.
pub fn run(tx: Sender<Event>, target: Resolved, options: Options) {
    let Resolved { net, hosts, scope, .. } = target;
    let (ptx, prx) = std::sync::mpsc::channel();
    let forward = {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for p in prx {
                let _ = tx.send(Event::Progress(p));
            }
        })
    };
    let open = scan::sweep(&hosts, &ptx);
    let _ = ptx.send(Progress::Naming);
    drop(ptx);
    let _ = forward.join();

    let mut table = scan::neighbors();
    // Les entrées hors de la cible (autres interfaces) ne font pas partie du schéma.
    let scanned: HashSet<_> = hosts.into_iter().collect();
    let in_net = |ip: &std::net::Ipv4Addr| scanned.contains(ip) || Some(*ip) == net.gateway;
    table.retain(|(ip, _)| in_net(ip));
    if let Some(mac) = net.mac {
        table.push((net.address, mac));
    }
    table.sort();
    table.dedup_by_key(|(ip, _)| *ip);

    // Noms en parallèle : le DNS inverse peut être lent.
    let names: Vec<Option<String>> = std::thread::scope(|s| {
        let handles: Vec<_> = table.iter().map(|(ip, _)| s.spawn(move || scan::reverse_name(*ip))).collect();
        handles.into_iter().map(|h| h.join().ok().flatten()).collect()
    });

    let devices = table
        .into_iter()
        .zip(names)
        .map(|((ip, mac), name)| {
            let vendor = mac.vendor().map(str::to_owned);
            let ports = open.get(&ip).cloned().unwrap_or_default();
            let is_gateway = Some(ip) == net.gateway;
            let is_self = ip == net.address;
            let (kind, certain, link) = classify(&mac, vendor.as_deref(), &ports, is_gateway, is_self);
            Device { ip, mac, vendor, name, ports, kind, certain, link, extra: Default::default() }
        })
        .collect();
    let mut devices: Vec<Device> = devices;
    if options.os_detect {
        let _ = tx.send(Event::Progress(Progress::Identifying));
        identify(&mut devices, net.address);
    }
    let when = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let _ = tx.send(Event::Done(Ok(ScanResult { net, scope, devices, when })));
}

/// Lecture facultative : un écho par appareil (TTL → famille de système) et les noms
/// annoncés en mDNS et NetBIOS. Cet ordinateur est ignoré (on connaît déjà son rôle).
fn identify(devices: &mut [Device], own: std::net::Ipv4Addr) {
    let ips: Vec<_> = devices.iter().map(|d| d.ip).filter(|ip| *ip != own).collect();
    let pings = crate::probe::ping_all(&ips, 1);
    let names: Vec<(Option<String>, Option<String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = devices
            .iter()
            .map(|d| {
                let ip = d.ip;
                s.spawn(move || if ip == own { (None, None) } else { (crate::names::mdns_name(ip), crate::names::netbios_name(ip)) })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or((None, None))).collect()
    });
    for (d, (mdns, netbios)) in devices.iter_mut().zip(names) {
        d.extra.ttl = pings.get(&d.ip).and_then(|p| p.ttl);
        d.extra.os = d.extra.ttl.and_then(Os::from_ttl);
        d.extra.mdns = mdns;
        d.extra.netbios = netbios;
        d.refine_with_os();
    }
}
