//! Windows : lectures réseau par l'API IP Helper, sans programme externe.
//!
//! Voisins IPv4 et IPv6 (`GetIpNetTable2`), échos ICMP et suivi de route (`IcmpSendEcho`,
//! durée de vie croissante), bail DHCP (`GetAdaptersInfo`). Avant, ces valeurs étaient
//! lues dans la sortie de `arp`, `netsh`, `ping`, `tracert` et PowerShell : des
//! lancements d'outils système que les antivirus signalent, et des sorties qui changent
//! avec la langue de Windows.

use crate::mac::Mac;
use crate::netinfo::{DhcpInfo, Neighbor6};
use crate::probe::PingResult;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersInfo, GetIpNetTable2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_ADAPTER_INFO, IP_ADDR_STRING, IP_OPTION_INFORMATION, MIB_IPNET_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

/// Entrée de la table des voisins : adresse, MAC, état (nom anglais de Windows).
fn neighbor_table() -> Vec<(IpAddr, Mac, &'static str)> {
    let mut out = Vec::new();
    // SAFETY : table allouée par GetIpNetTable2 et libérée par FreeMibTable ; lecture
    // des `NumEntries` lignes contiguës seulement.
    unsafe {
        let mut table: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        if GetIpNetTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return out;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for r in rows {
            if r.PhysicalAddressLength != 6 {
                continue;
            }
            // États : 0 injoignable, 1 incomplet (sans MAC fiable) ; les autres sont gardés,
            // comme `arp -a` et `netsh`.
            let state = match r.State {
                2 => "Probe",
                3 => "Delay",
                4 => "Stale",
                5 => "Reachable",
                6 => "Permanent",
                _ => continue,
            };
            let mut m = [0u8; 6];
            m.copy_from_slice(&r.PhysicalAddress[..6]);
            let ip = match r.Address.si_family {
                AF_INET => IpAddr::V4(Ipv4Addr::from(u32::from_be(r.Address.Ipv4.sin_addr.S_un.S_addr))),
                AF_INET6 => IpAddr::V6(Ipv6Addr::from(r.Address.Ipv6.sin6_addr.u.Byte)),
                _ => continue,
            };
            out.push((ip, Mac(m), state));
        }
        FreeMibTable(table.cast());
    }
    out
}

/// Voisins IPv4 (équivalent de `arp -a`).
pub fn neighbors4() -> Vec<(Ipv4Addr, Mac)> {
    neighbor_table()
        .into_iter()
        .filter_map(|(ip, m, _)| match ip {
            IpAddr::V4(v4) => Some((v4, m)),
            IpAddr::V6(_) => None,
        })
        .collect()
}

/// Voisins IPv6 (équivalent de `netsh interface ipv6 show neighbors`).
pub fn neighbors6() -> Vec<Neighbor6> {
    neighbor_table()
        .into_iter()
        .filter_map(|(ip, mac, state)| match ip {
            IpAddr::V6(ip) => Some(Neighbor6 { ip, mac, state: state.to_string() }),
            IpAddr::V4(_) => None,
        })
        .collect()
}

/// Réponse d'un écho : (adresse qui répond, état, temps en ms, durée de vie).
fn echo(handle: windows_sys::Win32::Foundation::HANDLE, ip: Ipv4Addr, ttl: u8, timeout_ms: u32) -> Option<(Ipv4Addr, u32, u32, u8)> {
    let data = [0x61u8; 32];
    // Tampon : une réponse, ses données, et la marge demandée par la documentation.
    let mut reply = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 64];
    let options = IP_OPTION_INFORMATION { Ttl: ttl, Tos: 0, Flags: 0, OptionsSize: 0, OptionsData: std::ptr::null_mut() };
    // SAFETY : tampons vivants pendant l'appel (synchrone) ; la réponse est lue seulement
    // si une réponse au moins a été écrite.
    unsafe {
        let n = IcmpSendEcho(handle, u32::from(ip).to_be(), data.as_ptr().cast(), data.len() as u16, &options, reply.as_mut_ptr().cast(), reply.len() as u32, timeout_ms);
        if n == 0 {
            return None;
        }
        let r = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
        Some((Ipv4Addr::from(u32::from_be(r.Address)), r.Status, r.RoundTripTime, r.Options.Ttl))
    }
}

/// Échos ICMP (équivalent de `ping -n count`), une fois par 200 ms.
pub fn ping(ip: Ipv4Addr, count: u32, timeout_ms: u32) -> PingResult {
    let mut out = PingResult { sent: count, ..Default::default() };
    // SAFETY : poignée ICMP fermée en fin de fonction.
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        return out;
    }
    for i in 0..count {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        // État 0 : réponse de la cible (IP_SUCCESS).
        if let Some((_, 0, rtt, ttl)) = echo(handle, ip, 128, timeout_ms) {
            // Moins d'une milliseconde : même valeur que « <1ms » de ping.
            out.rtts_ms.push(if rtt == 0 { 0.5 } else { rtt as f32 });
            out.ttl.get_or_insert(ttl);
        }
    }
    // SAFETY : poignée ouverte ci-dessus.
    unsafe { IcmpCloseHandle(handle) };
    out
}

/// Suivi de route (équivalent de `tracert -d -h max`) : un écho par durée de vie, le
/// routeur qui la voit expirer répond. `None` pour un saut muet.
pub fn trace(target: Ipv4Addr, max_hops: u32, timeout_ms: u32) -> Vec<Option<Ipv4Addr>> {
    const IP_TTL_EXPIRED_TRANSIT: u32 = 11013;
    // SAFETY : poignée ICMP fermée en fin de fonction.
    let handle = unsafe { IcmpCreateFile() };
    if handle.is_null() || handle as isize == -1 {
        return Vec::new();
    }
    let mut hops = Vec::new();
    for ttl in 1..=max_hops.min(255) as u8 {
        match echo(handle, target, ttl, timeout_ms) {
            Some((from, 0, _, _)) => {
                hops.push(Some(from));
                break; // cible atteinte
            }
            Some((from, IP_TTL_EXPIRED_TRANSIT, _, _)) => hops.push(Some(from)),
            _ => hops.push(None),
        }
    }
    // SAFETY : poignée ouverte ci-dessus.
    unsafe { IcmpCloseHandle(handle) };
    hops
}

/// Texte C d'une adresse de `IP_ADDR_STRING`.
fn addr_text(a: &IP_ADDR_STRING) -> String {
    let bytes: Vec<u8> = a.IpAddress.String.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Date d'un bail (secondes Unix) en heure locale « AAAA-MM-JJ HH:MM ».
fn lease_time(t: i64) -> Option<String> {
    (t > 0).then(|| chrono::DateTime::from_timestamp(t, 0)).flatten().map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string())
}

/// Bail DHCP de la carte qui porte l'adresse `own` (`None` : adresse fixe ou introuvable).
pub fn dhcp_lease(own: Ipv4Addr) -> Option<DhcpInfo> {
    let own = own.to_string();
    let mut size = 0u32;
    // SAFETY : premier appel pour la taille, second dans un tampon de cette taille,
    // aligné pour IP_ADAPTER_INFO ; parcours de la liste chaînée qu'il contient.
    unsafe {
        GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let first = buf.as_mut_ptr() as *mut IP_ADAPTER_INFO;
        if GetAdaptersInfo(first, &mut size) != 0 {
            return None;
        }
        let mut a = first;
        while !a.is_null() {
            let info = &*a;
            let mut ip = &info.IpAddressList as *const IP_ADDR_STRING;
            let mut mine = false;
            while !ip.is_null() {
                mine |= addr_text(&*ip) == own;
                ip = (*ip).Next;
            }
            if mine {
                if info.DhcpEnabled == 0 {
                    return None;
                }
                let d = DhcpInfo { server: addr_text(&info.DhcpServer).parse().ok(), obtained: lease_time(info.LeaseObtained), expires: lease_time(info.LeaseExpires) };
                return (!d.is_empty()).then_some(d);
            }
            a = info.Next;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Machine réelle : boucle locale (pas de réseau nécessaire), table des voisins lisible.
    #[test]
    fn loopback_answers_and_tables_are_readable() {
        let r = ping(Ipv4Addr::LOCALHOST, 2, 1000);
        assert_eq!(r.sent, 2);
        assert_eq!(r.rtts_ms.len(), 2, "{r:?}");
        assert!(r.ttl.is_some());
        let _ = neighbors4();
        let _ = neighbors6();
        assert_eq!(trace(Ipv4Addr::LOCALHOST, 2, 1000), vec![Some(Ipv4Addr::LOCALHOST)]);
    }
}

#[cfg(test)]
mod real {
    use super::*;

    /// Machine réelle, réseau local : résumé sans aucune adresse affichée.
    #[test]
    #[ignore]
    fn real_lan_summary() {
        let n4 = neighbors4();
        let n6 = neighbors6();
        let gw = n4.first().map(|(ip, _)| *ip);
        let own = netdev::get_default_interface().ok().and_then(|i| i.ipv4.first().map(|n| n.addr()));
        let dhcp = own.and_then(dhcp_lease);
        let hops = trace("1.1.1.1".parse().unwrap(), 4, 600);
        let p = gw.map(|g| ping(g, 3, 1000));
        eprintln!(
            "v4={} v6={} dhcp_server={} obtained={} expires={} hops={} answered={} ping_replies={:?}",
            n4.len(),
            n6.len(),
            dhcp.as_ref().is_some_and(|d| d.server.is_some()),
            dhcp.as_ref().is_some_and(|d| d.obtained.is_some()),
            dhcp.as_ref().is_some_and(|d| d.expires.is_some()),
            hops.len(),
            hops.iter().flatten().count(),
            p.map(|p| p.rtts_ms.len())
        );
        assert!(!n4.is_empty());
        assert!(hops.iter().flatten().count() > 0);
    }
}
