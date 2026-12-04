//! Balayage complet en arrière-plan : réseau local, réveil des voisins, table ARP,
//! noms, types déduits.

use crate::device::{classify, Device, Os};
use crate::netinfo::{self, DnsServer, Neighbor6};
use crate::{links, names, passive, probe, snmp};
use crate::scan::{self, LocalNet, Progress};
use crate::target::Resolved;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::mpsc::Sender;

#[derive(Clone, Debug, serde::Serialize)]
pub struct ScanResult {
    pub net: LocalNet,
    /// Réseau ou plage balayé (affiché et repris dans les exports).
    pub scope: String,
    pub devices: Vec<Device>,
    /// Routeur privé entre la passerelle et Internet (double NAT), si le suivi de route en a vu un.
    pub upstream: Option<Ipv4Addr>,
    /// Voisins IPv6 connus du système (NDP).
    pub neighbors6: Vec<Neighbor6>,
    /// Serveurs DNS de la carte, internes ou externes.
    pub dns: Vec<DnsServer>,
    /// Bail DHCP de la carte (absent en adresse fixe).
    pub dhcp: Option<netinfo::DhcpInfo>,
    /// La déduction de topologie était active à ce balayage (pour rejouer les placements).
    pub deduced: bool,
    /// Écoute passive de trames : ce qu'elle a appris, ou pourquoi elle n'a pas eu lieu
    /// (absente si le réglage est désactivé).
    pub capture: Option<passive::Outcome>,
    /// Commutateurs administrables lus en SNMP (vide si le réglage est désactivé).
    pub switches: Vec<snmp::SwitchTable>,
    /// Date du balayage (affichée et reprise dans les exports).
    pub when: String,
}

impl ScanResult {
    /// Trames CPL vues pendant l'écoute passive.
    pub fn powerline_seen(&self) -> bool {
        matches!(&self.capture, Some(passive::Outcome::Done(c)) if !c.powerline.is_empty())
    }
}

pub enum Event {
    Progress(Progress),
    Done(Result<ScanResult, &'static str>),
}

/// Réglages qui changent ce que fait le balayage.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Lecture du système (TTL) et des noms mDNS / NetBIOS : désactivée par défaut.
    pub os_detect: bool,
    /// Déduction de topologie : plusieurs échos par appareil (latence, gigue) et suivi de route.
    pub deduce: bool,
    /// Corrections manuelles « placé derrière… », appliquées après les déductions.
    pub placements: links::Placements,
    /// Écoute passive de trames, lancée en parallèle du balayage : `None` = désactivée.
    pub capture: Option<passive::Options>,
    /// Lecture SNMP des commutateurs avec cette communauté : `None` = désactivée.
    pub snmp: Option<String>,
}

/// Échos par appareil pour mesurer latence et gigue.
const PINGS_FOR_LATENCY: u32 = 5;

/// Balaie la cible choisie (carte ou plage) et rien d'autre.
pub fn run(tx: Sender<Event>, target: Resolved, options: Options) {
    let Resolved { net, hosts, scope, .. } = target;
    // L'écoute court pendant le balayage (elle ne coûte alors que son reste) ; rien n'est émis.
    let listener = options.capture.map(|o| {
        let (id, own) = (net.id.clone(), net.mac);
        std::thread::spawn(move || passive::listen(&id, own, o))
    });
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
    let in_net = |ip: &Ipv4Addr| scanned.contains(ip) || Some(*ip) == net.gateway;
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
            Device { ip, mac, vendor, name, ports, kind, certain, link, extra: Default::default(), link_info: Default::default() }
        })
        .collect();
    let mut devices: Vec<Device> = devices;
    let mut upstream = None;
    if options.os_detect || options.deduce {
        let _ = tx.send(Event::Progress(Progress::Pinging));
        measure(&mut devices, net.address, &options);
    }
    if options.deduce {
        // Étape propre pour que l'écran dise ce qui se passe ; quelques secondes au plus.
        let _ = tx.send(Event::Progress(Progress::Tracing));
        let hops = probe::trace();
        upstream = net.gateway.and_then(|gw| probe::upstream_router(&hops, gw));
    }
    if options.os_detect {
        let _ = tx.send(Event::Progress(Progress::Identifying));
        read_names(&mut devices, net.address);
    }
    // Commutateurs administrables : nom, description et table de transfert (lecture seule).
    let mut switches = vec![];
    if let Some(community) = &options.snmp {
        let _ = tx.send(Event::Progress(Progress::Querying));
        let ips: Vec<Ipv4Addr> = devices.iter().map(|d| d.ip).filter(|ip| *ip != net.address).collect();
        switches = snmp::query_all(&ips, community);
    }
    // Écoute passive : fusion des annonces dans les appareils, avant la déduction des liens.
    let mut capture = None;
    if let Some(handle) = listener {
        let _ = tx.send(Event::Progress(Progress::Listening));
        let outcome = handle.join().unwrap_or(passive::Outcome::Failed(crate::pcap::Unavailable::Failed));
        if let passive::Outcome::Done(c) = &outcome {
            c.apply(&mut devices);
        }
        capture = Some(outcome);
    }
    // Déduction complète, ou lien de base seul (rôles, type, MAC) si elle est désactivée ;
    // les placements manuels de l'utilisateur passent par-dessus.
    let powerline_seen = matches!(&capture, Some(passive::Outcome::Done(c)) if !c.powerline.is_empty());
    links::recompute(&mut devices, net.kind, options.deduce, &options.placements, links::Hints { powerline_seen, switches: &switches });
    let when = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let neighbors6 = netinfo::neighbors6();
    let dns = dns_servers(&net);
    let dhcp = netinfo::dhcp_lease(net.address, &net.id);
    let _ = tx.send(Event::Progress(Progress::Finished));
    let _ = tx.send(Event::Done(Ok(ScanResult { net, scope, devices, upstream, neighbors6, dns, dhcp, deduced: options.deduce, capture, switches, when })));
}

/// Quelques échos par appareil (TTL pour le système, latence et gigue pour la topologie).
/// Cet ordinateur est ignoré.
fn measure(devices: &mut [Device], own: Ipv4Addr, options: &Options) {
    let ips: Vec<_> = devices.iter().map(|d| d.ip).filter(|ip| *ip != own).collect();
    let count = if options.deduce { PINGS_FOR_LATENCY } else { 1 };
    let pings = probe::ping_all(&ips, count);
    for d in devices.iter_mut() {
        let Some(p) = pings.get(&d.ip) else { continue };
        d.extra.latency = p.latency();
        if options.os_detect {
            d.extra.ttl = p.ttl;
            d.extra.os = p.ttl.and_then(Os::from_ttl);
            d.refine_with_os();
        }
    }
}

/// Noms annoncés par les appareils eux-mêmes (mDNS, NetBIOS), une requête chacun.
fn read_names(devices: &mut [Device], own: Ipv4Addr) {
    let names: Vec<(Option<String>, Option<String>)> = std::thread::scope(|s| {
        let handles: Vec<_> = devices
            .iter()
            .map(|d| {
                let ip = d.ip;
                s.spawn(move || if ip == own { (None, None) } else { (names::mdns_name(ip), names::netbios_name(ip)) })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or((None, None))).collect()
    });
    for (d, (mdns, netbios)) in devices.iter_mut().zip(names) {
        d.extra.mdns = mdns;
        d.extra.netbios = netbios;
    }
}

/// Serveurs DNS de la carte avec leur position (interne ou non) et leur nom inverse.
fn dns_servers(net: &LocalNet) -> Vec<DnsServer> {
    // Adresses de cet ordinateur, toutes cartes confondues : un DNS « local » peut être
    // porté par une autre carte (résolveur du système).
    let local: Vec<_> = scan::local_nets()
        .iter()
        .flat_map(|n| std::iter::once(std::net::IpAddr::V4(n.address)).chain(n.ipv6.iter().map(|a| std::net::IpAddr::V6(*a))).collect::<Vec<_>>())
        .collect();
    std::thread::scope(|s| {
        let handles: Vec<_> = net.dns.iter().map(|addr| s.spawn(move || scan::reverse_addr(*addr))).collect();
        net.dns
            .iter()
            .zip(handles)
            .map(|(addr, h)| DnsServer { addr: *addr, kind: netinfo::classify_dns(*addr, net.gateway, &local), name: h.join().ok().flatten() })
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Machine réelle : balayage complet de bout en bout avec toutes les options.
    /// Rien d'adressé n'est affiché, seulement des comptes. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_full_scan_with_all_options() {
        let nets = scan::local_nets();
        let target = crate::target::resolve(&Default::default(), &nets).expect("cible");
        let (tx, rx) = std::sync::mpsc::channel();
        run(tx, target, Options { os_detect: true, deduce: true, ..Default::default() });
        let result = rx.iter().find_map(|e| if let Event::Done(r) = e { Some(r) } else { None }).unwrap().expect("balayage");
        assert!(!result.devices.is_empty());
        let gw = result.devices.iter().find(|d| d.kind == crate::device::Kind::Router).expect("passerelle");
        assert_eq!(gw.link_info.confidence, links::Confidence::Certain);
        let measured = result.devices.iter().filter(|d| d.extra.latency.is_some()).count();
        let kinds: Vec<_> = result.devices.iter().map(|d| d.link_info.kind).collect();
        println!(
            "appareils={} mesures={} liens={:?} double_nat={} dns={:?} voisins_ipv6={}",
            result.devices.len(),
            measured,
            kinds,
            result.upstream.is_some(),
            result.dns.iter().map(|d| d.kind).collect::<Vec<_>>(),
            result.neighbors6.len()
        );
        assert!(measured > 0);
    }
}
