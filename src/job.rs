//! Balayage complet en arrière-plan : réseau local, réveil des voisins, table ARP,
//! noms, types déduits.

use crate::device::{classify, Device};
use crate::scan::{self, LocalNet, Progress};
use std::net::Ipv4Addr;
use std::sync::mpsc::Sender;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ScanResult {
    pub net: LocalNet,
    pub devices: Vec<Device>,
    /// Date du balayage (affichée et reprise dans les exports).
    pub when: String,
}

pub enum Event {
    Progress(Progress),
    Done(Result<ScanResult, &'static str>),
}

pub fn run(tx: Sender<Event>) {
    let Some(net) = scan::local_net() else {
        let _ = tx.send(Event::Done(Err("error.no_network")));
        return;
    };
    let (ptx, prx) = std::sync::mpsc::channel();
    let forward = {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for p in prx {
                let _ = tx.send(Event::Progress(p));
            }
        })
    };
    let open = scan::sweep(&net.hosts(), &ptx);
    let _ = ptx.send(Progress::Naming);
    drop(ptx);
    let _ = forward.join();

    let mut table = scan::neighbors();
    // Les entrées hors du sous-réseau (autres interfaces) ne font pas partie du schéma.
    let in_net = |ip: &Ipv4Addr| net.hosts().contains(ip) || Some(*ip) == net.gateway;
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
            Device { ip, mac, vendor, name, ports, kind, certain, link }
        })
        .collect();
    let when = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let _ = tx.send(Event::Done(Ok(ScanResult { net, devices, when })));
}
