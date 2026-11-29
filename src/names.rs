//! Noms annoncés par les appareils eux-mêmes : NetBIOS (UDP 137) et mDNS (UDP 5353).
//!
//! Une seule requête de nom par appareil déjà trouvé, sans balayage : c'est une question
//! d'identité de la même nature qu'un DNS inverse. Les paquets sont construits et lus ici,
//! à la main, et testés sans réseau.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

const REPLY_WAIT: Duration = Duration::from_millis(700);
const NETBIOS_PORT: u16 = 137;
const MDNS_PORT: u16 = 5353;
/// Suffixe NetBIOS du nom de la machine (service « poste de travail »).
const NETBIOS_WORKSTATION: u8 = 0x00;

/// Requête « état du nœud » NetBIOS : demande la liste des noms de la machine.
pub fn netbios_request() -> Vec<u8> {
    let mut p = vec![0x52, 0x4E, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]; // id, drapeaux, 1 question
    p.push(0x20);
    p.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); // « * » encodé
    p.push(0);
    p.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // type NBSTAT, classe IN
    p
}

/// Saute un nom DNS (étiquettes ou pointeur de compression) ; renvoie la position suivante.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

/// Nom de la machine dans une réponse NetBIOS (premier nom non groupe de suffixe 0x00).
pub fn parse_netbios(buf: &[u8]) -> Option<String> {
    let answers = u16::from_be_bytes([*buf.get(6)?, *buf.get(7)?]);
    if answers == 0 {
        return None;
    }
    let pos = skip_name(buf, 12)? + 10; // type, classe, TTL, longueur de données
    let count = *buf.get(pos)? as usize;
    (0..count).find_map(|i| {
        let e = buf.get(pos + 1 + i * 18..pos + 1 + (i + 1) * 18)?;
        let flags = u16::from_be_bytes([e[16], e[17]]);
        let group = flags & 0x8000 != 0;
        (e[15] == NETBIOS_WORKSTATION && !group).then(|| String::from_utf8_lossy(&e[..15]).trim().to_string()).filter(|n| !n.is_empty())
    })
}

/// Requête mDNS « PTR » inverse pour `ip` (« 9.1.168.192.in-addr.arpa »).
pub fn mdns_request(ip: Ipv4Addr) -> Vec<u8> {
    let o = ip.octets();
    let name = format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]);
    let mut p = vec![0x4D, 0x44, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // type PTR, classe IN
    p
}

/// Lit un nom DNS avec compression, à partir de `pos`.
fn read_name(buf: &[u8], mut pos: usize) -> Option<String> {
    let mut parts = vec![];
    // Garde-fou : une réponse malveillante ne doit pas nous faire boucler.
    for _ in 0..32 {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(parts.join("."));
        }
        if len & 0xC0 == 0xC0 {
            pos = ((len & 0x3F) << 8) | *buf.get(pos + 1)? as usize;
            continue;
        }
        parts.push(String::from_utf8_lossy(buf.get(pos + 1..pos + 1 + len)?).to_string());
        pos += 1 + len;
    }
    None
}

/// Premier nom PTR d'une réponse mDNS (sans le suffixe « .local »).
pub fn parse_mdns(buf: &[u8]) -> Option<String> {
    let qd = u16::from_be_bytes([*buf.get(4)?, *buf.get(5)?]);
    let an = u16::from_be_bytes([*buf.get(6)?, *buf.get(7)?]);
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let rtype = u16::from_be_bytes([*buf.get(pos)?, *buf.get(pos + 1)?]);
        let rdlen = u16::from_be_bytes([*buf.get(pos + 8)?, *buf.get(pos + 9)?]) as usize;
        if rtype == 12 {
            let name = read_name(buf, pos + 10)?;
            return Some(name.trim_end_matches(".local").to_string()).filter(|n| !n.is_empty());
        }
        pos += 10 + rdlen;
    }
    None
}

/// Envoie `request` à `ip:port` et lit une réponse (délai court : l'appareil répond ou non).
fn exchange(ip: Ipv4Addr, port: u16, request: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(REPLY_WAIT)).ok()?;
    sock.send_to(request, SocketAddr::new(ip.into(), port)).ok()?;
    let mut buf = [0u8; 1024];
    let n = sock.recv(&mut buf).ok()?;
    Some(buf[..n].to_vec())
}

pub fn netbios_name(ip: Ipv4Addr) -> Option<String> {
    parse_netbios(&exchange(ip, NETBIOS_PORT, &netbios_request())?)
}

pub fn mdns_name(ip: Ipv4Addr) -> Option<String> {
    parse_mdns(&exchange(ip, MDNS_PORT, &mdns_request(ip))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Réponse NetBIOS fabriquée : une machine « PC-SALON » et un groupe « WORKGROUP ».
    fn netbios_reply() -> Vec<u8> {
        let mut p = vec![0x52, 0x4E, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.push(0x20);
        p.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        p.push(0);
        p.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0]);
        p.push(2);
        for (name, suffix, flags) in [("WORKGROUP", 0u8, 0x8400u16), ("PC-SALON", 0u8, 0x0400u16)] {
            let mut n = format!("{name:<15}").into_bytes();
            n.push(suffix);
            n.extend_from_slice(&flags.to_be_bytes());
            p.extend_from_slice(&n);
        }
        p
    }

    #[test]
    fn netbios_request_is_a_node_status_query() {
        let r = netbios_request();
        assert_eq!(r.len(), 50);
        assert_eq!(&r[r.len() - 4..], &[0, 0x21, 0, 1]);
    }

    #[test]
    fn netbios_reply_gives_the_machine_name_not_the_group() {
        assert_eq!(parse_netbios(&netbios_reply()).as_deref(), Some("PC-SALON"));
        assert_eq!(parse_netbios(&[0; 5]), None);
        assert_eq!(parse_netbios(&netbios_request()), None); // aucune réponse dedans
    }

    #[test]
    fn mdns_reply_with_compressed_name() {
        let req = mdns_request("192.168.1.9".parse().unwrap());
        assert!(req.windows(7).any(|w| w == b"in-addr"));
        // Réponse : la question recopiée, puis un PTR « iphone-de-x.local ».
        let mut p = vec![0x4D, 0x44, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&req[12..]);
        p.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 120]);
        let mut name = vec![];
        for l in ["iphone-de-x", "local"] {
            name.push(l.len() as u8);
            name.extend_from_slice(l.as_bytes());
        }
        name.push(0);
        p.extend_from_slice(&(name.len() as u16).to_be_bytes());
        p.extend_from_slice(&name);
        assert_eq!(parse_mdns(&p).as_deref(), Some("iphone-de-x"));
    }

    #[test]
    fn malformed_and_looping_packets_do_not_hang_or_panic() {
        assert_eq!(parse_mdns(&[]), None);
        assert_eq!(parse_mdns(&[0; 12]), None);
        // Pointeur de compression qui renvoie sur lui-même.
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        p.extend_from_slice(&[0xC0, 0x0C, 0, 12, 0, 1, 0, 0, 0, 1, 0, 2, 0xC0, 0x0C]);
        assert_eq!(parse_mdns(&p), None);
    }
}
