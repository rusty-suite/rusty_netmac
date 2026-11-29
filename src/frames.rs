//! Lecture des trames observées passivement (octets bruts d'une trame Ethernet).
//!
//! Module pur : aucune E/S, aucun accès au système. Il ne conserve rien des trames,
//! seulement les métadonnées utiles à la topologie (noms, ports, modèles). Chaque lecteur
//! est tolérant : une trame tronquée ou mal formée donne `None`, jamais une panique.
//!
//! Protocoles lus : LLDP (0x88CC), CDP (SNAP Cisco), HomePlug AV (0x88E1) et MediaXtream
//! (0x8912) pour lister les adaptateurs CPL, DHCP (options 12 et 60), mDNS, SSDP.

use crate::mac::Mac;
use std::net::Ipv4Addr;

pub const ETHERTYPE_LLDP: u16 = 0x88CC;
pub const ETHERTYPE_HOMEPLUG: u16 = 0x88E1;
pub const ETHERTYPE_MEDIAXTREAM: u16 = 0x8912;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_VLAN: u16 = 0x8100;
/// Adresse de destination de CDP (et d'autres protocoles Cisco : le SNAP les distingue).
pub const CDP_MULTICAST: [u8; 6] = [0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC];
const MDNS_PORT: u16 = 5353;
const SSDP_PORT: u16 = 1900;
const DHCP_PORTS: [u16; 2] = [67, 68];
/// Longueur maximale d'un texte retenu (un appareil mal élevé ne remplit pas la mémoire).
const MAX_TEXT: usize = 120;

/// Capacités annoncées par un voisin LLDP ou CDP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Caps {
    pub router: bool,
    pub switch: bool,
    pub access_point: bool,
    pub repeater: bool,
    pub phone: bool,
    pub station: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Lldp {
    pub chassis: Option<String>,
    pub port: Option<String>,
    pub system_name: Option<String>,
    pub caps: Caps,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Cdp {
    pub device_id: Option<String>,
    pub port: Option<String>,
    pub platform: Option<String>,
    pub caps: Caps,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Dhcp {
    /// Adresse MAC du client (champ « chaddr »), pas celle de l'émetteur de la trame.
    pub client: Option<Mac>,
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Mdns {
    /// Nom d'hôte (enregistrement A) ou nom d'instance de service.
    pub name: Option<String>,
    /// Modèle annoncé dans les enregistrements TXT.
    pub model: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Ssdp {
    /// En-tête SERVER ou USER-AGENT : système, version UPnP, produit.
    pub server: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Info {
    Lldp(Lldp),
    Cdp(Cdp),
    /// Trame de gestion d'un adaptateur CPL (réponse ou indication, pas une requête de PC).
    Powerline,
    Dhcp(Dhcp),
    Mdns(Mdns),
    Ssdp(Ssdp),
}

/// Ce qu'une trame a appris : qui l'a émise (MAC, et IP quand la trame en porte une).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Observation {
    pub src: Mac,
    pub ip: Option<Ipv4Addr>,
    pub info: Info,
}

/// Lit une trame Ethernet. `None` si elle n'est d'aucun protocole suivi ou est illisible.
pub fn parse(frame: &[u8]) -> Option<Observation> {
    let dst: [u8; 6] = frame.get(0..6)?.try_into().ok()?;
    let src = Mac(frame.get(6..12)?.try_into().ok()?);
    let mut ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
    let mut body = frame.get(14..)?;
    if ethertype == ETHERTYPE_VLAN {
        // Étiquette 802.1Q : 2 octets de VLAN puis le vrai type.
        ethertype = u16::from_be_bytes([*body.get(2)?, *body.get(3)?]);
        body = body.get(4..)?;
    }
    let obs = |ip, info| Some(Observation { src, ip, info });
    match ethertype {
        ETHERTYPE_LLDP => obs(None, Info::Lldp(parse_lldp(body)?)),
        ETHERTYPE_HOMEPLUG | ETHERTYPE_MEDIAXTREAM => parse_powerline(ethertype, body).then_some(Observation { src, ip: None, info: Info::Powerline }),
        ETHERTYPE_IPV4 => parse_ipv4(src, body),
        // Longueur 802.3 (CDP) : le type vient du SNAP.
        len if len <= 1500 && dst == CDP_MULTICAST => obs(None, Info::Cdp(parse_cdp(body)?)),
        _ => None,
    }
}

// --- Texte ---------------------------------------------------------------------------------

/// Texte lisible : UTF-8 sans caractères de commande, tronqué ; vide donne `None`.
fn text(bytes: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(bytes).ok()?;
    let s: String = s.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// Identifiant LLDP : adresse MAC (sous-type donné), sinon texte, sinon hexadécimal.
fn lldp_id(subtype: u8, value: &[u8], mac_subtype: u8) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    if subtype == mac_subtype && value.len() == 6 {
        return Some(hex(value));
    }
    text(value).or_else(|| Some(hex(value)))
}

// --- LLDP ----------------------------------------------------------------------------------

fn lldp_caps(bits: u16) -> Caps {
    Caps {
        repeater: bits & 0x02 != 0,
        switch: bits & 0x04 != 0,
        access_point: bits & 0x08 != 0,
        router: bits & 0x10 != 0,
        phone: bits & 0x20 != 0,
        station: bits & 0x80 != 0,
    }
}

/// TLV : 7 bits de type, 9 bits de longueur. Un LLDPDU doit commencer par le châssis (type 1).
fn parse_lldp(mut b: &[u8]) -> Option<Lldp> {
    let mut out = Lldp::default();
    let mut first = true;
    while b.len() >= 2 {
        let head = u16::from_be_bytes([b[0], b[1]]);
        let (kind, len) = ((head >> 9) as u8, (head & 0x1FF) as usize);
        let value = b.get(2..2 + len)?;
        if first && kind != 1 {
            return None;
        }
        first = false;
        match kind {
            0 => break,
            // Sous-type 4 = adresse MAC.
            1 => out.chassis = lldp_id(*value.first()?, &value[1..], 4),
            // Sous-type 3 = adresse MAC.
            2 => out.port = lldp_id(*value.first()?, &value[1..], 3),
            5 => out.system_name = text(value),
            7 if len >= 4 => {
                // Capacités activées ; à défaut, celles que l'appareil sait faire.
                let (have, enabled) = (u16::from_be_bytes([value[0], value[1]]), u16::from_be_bytes([value[2], value[3]]));
                out.caps = lldp_caps(if enabled != 0 { enabled } else { have });
            }
            _ => {}
        }
        b = &b[2 + len..];
    }
    // Sans châssis, le message n'est pas un LLDPDU.
    out.chassis.is_some().then_some(out)
}

// --- CDP -----------------------------------------------------------------------------------

fn cdp_caps(bits: u32) -> Caps {
    Caps { router: bits & 0x01 != 0, switch: bits & 0x08 != 0, repeater: bits & 0x40 != 0, station: bits & 0x10 != 0, ..Caps::default() }
}

/// `body` commence après le champ de longueur 802.3 : LLC/SNAP (AA AA 03, OUI Cisco, 0x2000).
fn parse_cdp(b: &[u8]) -> Option<Cdp> {
    const SNAP: [u8; 8] = [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00];
    if b.get(0..8)? != SNAP {
        return None;
    }
    // Version, durée de vie, somme de contrôle : 4 octets, puis les TLV (type 2, longueur 2
    // avec l'en-tête compris).
    let mut t = b.get(12..)?;
    let mut out = Cdp::default();
    while t.len() >= 4 {
        let kind = u16::from_be_bytes([t[0], t[1]]);
        let len = u16::from_be_bytes([t[2], t[3]]) as usize;
        if len < 4 || len > t.len() {
            break;
        }
        let value = &t[4..len];
        match kind {
            0x0001 => out.device_id = text(value),
            0x0003 => out.port = text(value),
            0x0004 if value.len() >= 4 => out.caps = cdp_caps(u32::from_be_bytes([value[0], value[1], value[2], value[3]])),
            0x0006 => out.platform = text(value),
            _ => {}
        }
        t = &t[len..];
    }
    out.device_id.is_some().then_some(out)
}

// --- CPL -----------------------------------------------------------------------------------

/// HomePlug AV : version (1), type de message (2, petit-boutiste), puis FMI. Les deux bits de
/// poids faible du type disent le rôle : 0 requête, 1 confirmation, 2 indication, 3 réponse.
/// Seules confirmations et indications viennent d'un adaptateur ; une requête vient d'un
/// outil sur un ordinateur, qui ne doit pas passer pour un CPL.
/// MediaXtream : trames propriétaires, l'émetteur suffit.
///
/// L'appartenance à un réseau CPL (identifiant NID) n'est pas lue : sa disposition dans les
/// messages n'est pas vérifiée sur une vraie capture.
fn parse_powerline(ethertype: u16, b: &[u8]) -> bool {
    if ethertype == ETHERTYPE_MEDIAXTREAM {
        return !b.is_empty();
    }
    let Some(head) = b.get(0..3) else { return false };
    let mmtype = u16::from_le_bytes([head[1], head[2]]);
    head[0] <= 2 && matches!(mmtype & 0x3, 1 | 2)
}

// --- IPv4 / UDP ----------------------------------------------------------------------------

fn parse_ipv4(src: Mac, b: &[u8]) -> Option<Observation> {
    let ihl = (*b.first()? & 0x0F) as usize * 4;
    if b.first()? >> 4 != 4 || ihl < 20 || b.get(9) != Some(&17) {
        return None; // pas IPv4 ou pas UDP
    }
    // Fragment autre que le premier : pas d'en-tête UDP.
    if u16::from_be_bytes([b[6], b[7]]) & 0x1FFF != 0 {
        return None;
    }
    let ip = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
    let udp = b.get(ihl..)?;
    let (sport, dport) = (u16::from_be_bytes([*udp.first()?, *udp.get(1)?]), u16::from_be_bytes([*udp.get(2)?, *udp.get(3)?]));
    let payload = udp.get(8..)?;
    let ip = (!ip.is_unspecified()).then_some(ip);
    let info = if DHCP_PORTS.contains(&sport) && DHCP_PORTS.contains(&dport) {
        Info::Dhcp(parse_dhcp(payload)?)
    } else if sport == MDNS_PORT || dport == MDNS_PORT {
        Info::Mdns(parse_mdns(payload)?)
    } else if sport == SSDP_PORT || dport == SSDP_PORT {
        Info::Ssdp(parse_ssdp(payload)?)
    } else {
        return None;
    };
    Some(Observation { src, ip, info })
}

/// BOOTP : 236 octets fixes, cookie magique, puis options (code, longueur, valeur).
/// Seules les requêtes de client portent le nom (12) et la classe de fabricant (60) du client.
fn parse_dhcp(b: &[u8]) -> Option<Dhcp> {
    if *b.first()? != 1 || b.get(236..240)? != [0x63, 0x82, 0x53, 0x63] {
        return None;
    }
    let mut out = Dhcp::default();
    if b[1] == 1 && b[2] == 6 {
        out.client = Some(Mac(b[28..34].try_into().ok()?));
    }
    let mut o = &b[240..];
    while let Some(&code) = o.first() {
        match code {
            0 => o = &o[1..],
            255 => break,
            _ => {
                let len = *o.get(1)? as usize;
                let v = o.get(2..2 + len)?;
                match code {
                    12 => out.hostname = text(v),
                    60 => out.vendor_class = text(v),
                    _ => {}
                }
                o = &o[2 + len..];
            }
        }
    }
    out.client.is_some().then_some(out)
}

// --- mDNS ----------------------------------------------------------------------------------

/// Nom DNS à `pos` (étiquettes et pointeurs de compression) : le texte et la position suivante.
fn dns_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let (mut name, mut next, mut jumps) = (String::new(), None, 0);
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some((name, next.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            // Pointeur : borné pour ne pas tourner en boucle sur un message piégé.
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            let target = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            next.get_or_insert(pos + 2);
            pos = target;
            continue;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        pos += 1 + len;
    }
}

/// Clés TXT qui donnent un modèle (Chromecast, AirPrint, AirPlay, HomeKit).
const MODEL_KEYS: [&str; 5] = ["md", "usb_mdl", "ty", "model", "am"];

fn parse_mdns(b: &[u8]) -> Option<Mdns> {
    let flags = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]);
    if flags & 0x8000 == 0 {
        return None; // question : rien à apprendre de l'émetteur
    }
    let count = |i: usize| -> Option<usize> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize) };
    let (qd, records) = (count(4)?, count(6)? + count(8)? + count(10)?);
    let mut pos = 12;
    for _ in 0..qd {
        pos = dns_name(b, pos)?.1 + 4;
    }
    let (mut host, mut instance, mut out) = (None, None, Mdns::default());
    for _ in 0..records.min(64) {
        let (owner, p) = dns_name(b, pos)?;
        let head = b.get(p..p + 10)?;
        let (rtype, rdlen) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[8], head[9]]) as usize);
        let rdata = b.get(p + 10..p + 10 + rdlen)?;
        pos = p + 10 + rdlen;
        match rtype {
            // A : le propriétaire est le nom d'hôte « nom.local ».
            1 => host = host.or_else(|| owner.strip_suffix(".local").map(str::to_owned)),
            // SRV : le propriétaire est « instance._service._tcp.local ».
            33 => instance = instance.or_else(|| owner.split("._").next().filter(|s| !s.is_empty()).map(str::to_owned)),
            16 => {
                let mut t = rdata;
                while let Some((&n, rest)) = t.split_first() {
                    let Some(entry) = rest.get(..n as usize) else { break };
                    if let Some((k, v)) = std::str::from_utf8(entry).ok().and_then(|e| e.split_once('=')) {
                        if out.model.is_none() && MODEL_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                            out.model = text(v.as_bytes());
                        }
                    }
                    t = &rest[n as usize..];
                }
            }
            _ => {}
        }
    }
    out.name = host.or(instance).and_then(|n| text(n.as_bytes()));
    (out.name.is_some() || out.model.is_some()).then_some(out)
}

// --- SSDP ----------------------------------------------------------------------------------

/// Annonces (NOTIFY) et réponses : l'en-tête SERVER donne système et produit. Les recherches
/// (M-SEARCH) viennent d'un client curieux, pas de l'appareil décrit.
fn parse_ssdp(b: &[u8]) -> Option<Ssdp> {
    let s = std::str::from_utf8(b).ok()?;
    let mut lines = s.lines();
    let first = lines.next()?;
    if !(first.starts_with("NOTIFY") || first.starts_with("HTTP/1.1 200")) {
        return None;
    }
    let server = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("server"))
        .and_then(|(_, v)| text(v.trim().as_bytes()));
    server.map(|server| Ssdp { server: Some(server) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: [u8; 6] = [0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC];

    fn eth(dst: [u8; 6], ethertype: u16, body: &[u8]) -> Vec<u8> {
        let mut f = dst.to_vec();
        f.extend(SRC);
        f.extend(ethertype.to_be_bytes());
        f.extend(body);
        f
    }

    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut v = ((kind << 9) | value.len() as u16).to_be_bytes().to_vec();
        v.extend(value);
        v
    }

    fn lldp_frame() -> Vec<u8> {
        let mut b = tlv(1, &[4, 0x00, 0x1B, 0x21, 0xAA, 0xBB, 0xCC]); // châssis : MAC
        b.extend(tlv(2, &[5, b'G', b'i', b'1', b'/', b'0', b'/', b'7'])); // port : nom d'interface
        b.extend(tlv(3, &[0x00, 0x78]));
        b.extend(tlv(5, b"switch-bureau"));
        b.extend(tlv(7, &[0x00, 0x14, 0x00, 0x04])); // sait : pont + routeur ; actif : pont
        b.extend(tlv(0, &[]));
        eth([0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E], ETHERTYPE_LLDP, &b)
    }

    #[test]
    fn lldp_voisin() {
        let o = parse(&lldp_frame()).unwrap();
        assert_eq!(o.src, Mac(SRC));
        let Info::Lldp(l) = o.info else { panic!("LLDP attendu") };
        assert_eq!(l.chassis.as_deref(), Some("00:1B:21:AA:BB:CC"));
        assert_eq!(l.port.as_deref(), Some("Gi1/0/7"));
        assert_eq!(l.system_name.as_deref(), Some("switch-bureau"));
        assert_eq!(l.caps, Caps { switch: true, ..Caps::default() });
    }

    #[test]
    fn lldp_tronque_ou_sans_chassis() {
        let f = lldp_frame();
        assert!(parse(&f[..20]).is_none());
        // Le premier TLV doit être le châssis.
        let b = tlv(5, b"x");
        assert!(parse(&eth([1, 0x80, 0xC2, 0, 0, 0x0E], ETHERTYPE_LLDP, &b)).is_none());
    }

    #[test]
    fn cdp_voisin() {
        let mut b = vec![0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00, 2, 180, 0, 0];
        let mut add = |kind: u16, v: &[u8]| {
            b.extend(kind.to_be_bytes());
            b.extend((v.len() as u16 + 4).to_be_bytes());
            b.extend(v);
        };
        add(1, b"SW-ETAGE");
        add(3, b"FastEthernet0/3");
        add(4, &0x0000_0009u32.to_be_bytes()); // routeur + commutateur
        add(6, b"cisco WS-C2960");
        let len = b.len() as u16;
        let mut body = len.to_be_bytes().to_vec(); // champ de longueur 802.3 à la place du type
        body.extend(&b);
        let mut f = CDP_MULTICAST.to_vec();
        f.extend(SRC);
        f.extend(&body);
        let Info::Cdp(c) = parse(&f).unwrap().info else { panic!("CDP attendu") };
        assert_eq!(c.device_id.as_deref(), Some("SW-ETAGE"));
        assert_eq!(c.port.as_deref(), Some("FastEthernet0/3"));
        assert_eq!(c.platform.as_deref(), Some("cisco WS-C2960"));
        assert!(c.caps.router && c.caps.switch);
    }

    #[test]
    fn cdp_sans_snap_cisco_est_ignore() {
        // Même adresse multicast, mais un autre protocole (VTP : PID 0x2003).
        let b = [0, 20, 0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x03, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut f = CDP_MULTICAST.to_vec();
        f.extend(SRC);
        f.extend(b);
        assert!(parse(&f).is_none());
    }

    #[test]
    fn cpl_confirmation_oui_requete_non() {
        let bcast = [0xFF; 6];
        // CM_NW_INFO.CNF (0x6039) : un adaptateur répond.
        let cnf = eth(bcast, ETHERTYPE_HOMEPLUG, &[1, 0x39, 0x60, 0, 0, 0]);
        assert_eq!(parse(&cnf).unwrap().info, Info::Powerline);
        // CM_NW_INFO.REQ (0x6038) : un outil de gestion sur un PC.
        let req = eth(bcast, ETHERTYPE_HOMEPLUG, &[1, 0x38, 0x60, 0, 0, 0]);
        assert!(parse(&req).is_none());
        // MediaXtream : l'émetteur suffit.
        assert_eq!(parse(&eth(bcast, ETHERTYPE_MEDIAXTREAM, &[0x00, 0x01, 0x02])).unwrap().info, Info::Powerline);
    }

    fn udp_frame(sport: u16, dport: u16, src_ip: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0];
        ip.extend(src_ip);
        ip.extend([255, 255, 255, 255]);
        ip.extend(sport.to_be_bytes());
        ip.extend(dport.to_be_bytes());
        ip.extend((payload.len() as u16 + 8).to_be_bytes());
        ip.extend([0, 0]);
        ip.extend(payload);
        eth([0xFF; 6], ETHERTYPE_IPV4, &ip)
    }

    #[test]
    fn dhcp_nom_et_classe_du_client() {
        let mut b = vec![0u8; 240];
        b[0] = 1; // requête
        b[1] = 1;
        b[2] = 6;
        b[28..34].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]);
        b[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        b.extend([53, 1, 1]); // DISCOVER
        b.extend([12, 6]);
        b.extend(b"laptop");
        b.extend([60, 8]);
        b.extend(b"MSFT 5.0");
        b.push(255);
        let o = parse(&udp_frame(68, 67, [0, 0, 0, 0], &b)).unwrap();
        assert_eq!(o.ip, None);
        let Info::Dhcp(d) = o.info else { panic!("DHCP attendu") };
        assert_eq!(d.client, Some(Mac([0xDE, 0xAD, 0xBE, 0xEF, 0, 1])));
        assert_eq!(d.hostname.as_deref(), Some("laptop"));
        assert_eq!(d.vendor_class.as_deref(), Some("MSFT 5.0"));
        // Une réponse du serveur (op 2) n'apporte rien sur le client.
        b[0] = 2;
        assert!(parse(&udp_frame(67, 68, [192, 168, 1, 1], &b)).is_none());
    }

    fn name(n: &str) -> Vec<u8> {
        let mut v: Vec<u8> = n.split('.').flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes().collect::<Vec<_>>())).collect();
        v.push(0);
        v
    }

    fn record(owner: &str, rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut r = name(owner);
        r.extend(rtype.to_be_bytes());
        r.extend([0x80, 0x01, 0, 0, 0, 120]);
        r.extend((rdata.len() as u16).to_be_bytes());
        r.extend(rdata);
        r
    }

    #[test]
    fn mdns_reponse_nom_et_modele() {
        let mut m = vec![0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0];
        m.extend(record("Salon._googlecast._tcp.local", 33, &[0, 0, 0, 0, 0x1F, 0x49, 0xC0, 0x0C]));
        let txt: Vec<u8> = [&b"md=Chromecast"[..], &b"id=abc"[..]].iter().flat_map(|e| std::iter::once(e.len() as u8).chain(e.iter().copied())).collect();
        m.extend(record("Salon._googlecast._tcp.local", 16, &txt));
        m.extend(record("Chromecast-1234.local", 1, &[192, 168, 1, 50]));
        let o = parse(&udp_frame(5353, 5353, [192, 168, 1, 50], &m)).unwrap();
        assert_eq!(o.ip, Some(Ipv4Addr::new(192, 168, 1, 50)));
        let Info::Mdns(d) = o.info else { panic!("mDNS attendu") };
        assert_eq!(d.model.as_deref(), Some("Chromecast"));
        // Le nom d'hôte (enregistrement A) l'emporte sur l'instance de service.
        assert_eq!(d.name.as_deref(), Some("Chromecast-1234"));
    }

    #[test]
    fn mdns_pointeur_en_boucle_ne_boucle_pas() {
        // Pointeur de compression qui renvoie sur lui-même.
        let m = [0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(parse(&udp_frame(5353, 5353, [10, 0, 0, 2], &m)).is_none());
    }

    #[test]
    fn mdns_question_ignoree() {
        let m = [0u8, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(parse(&udp_frame(5353, 5353, [10, 0, 0, 2], &m)).is_none());
    }

    #[test]
    fn ssdp_annonce_et_recherche() {
        let notify = b"NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nSERVER: Linux/4.9 UPnP/1.0 Sonos/70.3\r\n\r\n";
        let Info::Ssdp(s) = parse(&udp_frame(1900, 1900, [192, 168, 1, 60], notify)).unwrap().info else { panic!("SSDP attendu") };
        assert_eq!(s.server.as_deref(), Some("Linux/4.9 UPnP/1.0 Sonos/70.3"));
        let search = b"M-SEARCH * HTTP/1.1\r\nUSER-AGENT: x\r\n\r\n";
        assert!(parse(&udp_frame(40000, 1900, [192, 168, 1, 9], search)).is_none());
    }

    #[test]
    fn trame_vide_ou_inconnue() {
        assert!(parse(&[]).is_none());
        assert!(parse(&[0; 13]).is_none());
        assert!(parse(&eth([0xFF; 6], 0x0806, &[0; 28])).is_none()); // ARP
    }
}
