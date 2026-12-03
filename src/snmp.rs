//! Lecture SNMP v2c des commutateurs administrables (réglage facultatif, désactivé par défaut).
//!
//! Un commutateur administrable connaît, port par port, les adresses MAC qu'il a apprises
//! (table de transfert, BRIDGE-MIB / Q-BRIDGE-MIB). C'est la seule preuve, vue d'un poste
//! ordinaire, de « qui est branché où » :
//!   - un appareil appris sur un port est derrière ce commutateur ;
//!   - plusieurs appareils appris sur un même port (hors port vers la passerelle) : un
//!     commutateur non administrable, une borne Wi-Fi ou un hyperviseur se trouve derrière.
//!
//! Lecture seule : uniquement des requêtes GET / GETBULK, avec la communauté choisie
//! (« public » par défaut). La communauté circule en clair sur le réseau local (SNMP v2c).
//! L'encodage BER est fait ici (quelques types suffisent) et testé contre un agent factice.

use crate::mac::Mac;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Communauté par défaut (lecture seule, valeur d'usine la plus courante).
pub const DEFAULT_COMMUNITY: &str = "public";
/// Délai d'attente d'une réponse.
const TIMEOUT: Duration = Duration::from_millis(700);
/// Appareils interrogés en parallèle (une requête UDP chacun au départ).
const WORKERS: usize = 32;
/// Lignes lues au plus par table (un très grand commutateur reste borné).
const MAX_ROWS: usize = 8192;
/// Requêtes au plus par table.
const MAX_REQUESTS: usize = 600;
/// Lignes demandées par GETBULK.
const BULK: i64 = 30;

/// OID des valeurs lues.
mod oid {
    pub const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
    pub const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
    /// Q-BRIDGE-MIB dot1qTpFdbPort : index = VLAN puis les 6 octets de la MAC.
    pub const Q_FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2];
    /// BRIDGE-MIB dot1dTpFdbPort : index = les 6 octets de la MAC.
    pub const FDB_PORT: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 4, 3, 1, 2];
    /// dot1dBasePortIfIndex : port de pont → interface.
    pub const BASE_PORT_IFINDEX: &[u32] = &[1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2];
    /// IF-MIB ifName : interface → nom court (« Gi1/0/7 », « port 5 »).
    pub const IF_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1];
}

/// Ce qu'un commutateur administrable a dit de lui et de sa table de transfert.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SwitchTable {
    pub ip: Ipv4Addr,
    pub name: Option<String>,
    pub descr: Option<String>,
    /// (adresse MAC apprise, port de pont), sans doublon (une MAC peut être dans plusieurs VLAN).
    pub fdb: Vec<(Mac, u16)>,
    /// Port de pont → nom d'interface.
    pub ports: BTreeMap<u16, String>,
}

impl SwitchTable {
    /// Port où `mac` a été apprise.
    pub fn port_of(&self, mac: &Mac) -> Option<u16> {
        self.fdb.iter().find(|(m, _)| m == mac).map(|(_, p)| *p)
    }

    /// Nombre d'adresses apprises sur `port`.
    pub fn port_size(&self, port: u16) -> usize {
        self.fdb.iter().filter(|(_, p)| *p == port).count()
    }

    /// Nom du port (« Gi1/0/7 »), sinon son numéro.
    pub fn port_name(&self, port: u16) -> String {
        self.ports.get(&port).cloned().unwrap_or_else(|| port.to_string())
    }
}

// ── BER (sous-ensemble) ──────────────────────────────────────────────────────────

const T_INTEGER: u8 = 0x02;
const T_OCTETS: u8 = 0x04;
const T_NULL: u8 = 0x05;
const T_OID: u8 = 0x06;
const T_SEQUENCE: u8 = 0x30;
const T_GET: u8 = 0xA0;
const T_RESPONSE: u8 = 0xA2;
const T_GETBULK: u8 = 0xA5;
/// Fin de la base (réponse à une lecture au-delà du dernier objet).
const T_END_OF_MIB: u8 = 0x82;

/// Valeur reçue (seuls les types utiles sont distingués).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    Octets(Vec<u8>),
    /// Objet absent, fin de base ou type non lu.
    Other,
    EndOfMib,
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.extend([0x81, len as u8]);
    } else {
        out.extend([0x82, (len >> 8) as u8, len as u8]);
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    push_len(&mut out, value.len());
    out.extend(value);
    out
}

fn int(v: i64) -> Vec<u8> {
    // Complément à deux minimal.
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0) || (bytes[start] == 0xFF && bytes[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    tlv(T_INTEGER, &bytes[start..])
}

fn encode_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = vec![];
    if arcs.len() >= 2 {
        body.push((arcs[0] * 40 + arcs[1]) as u8);
    }
    for &a in arcs.iter().skip(2) {
        let mut chunk = vec![(a & 0x7F) as u8];
        let mut rest = a >> 7;
        while rest > 0 {
            chunk.push(0x80 | (rest & 0x7F) as u8);
            rest >>= 7;
        }
        chunk.reverse();
        body.extend(chunk);
    }
    tlv(T_OID, &body)
}

/// Requête SNMP v2c : `pdu` (GET ou GETBULK), `a` / `b` = statut / index d'erreur, ou
/// non-répéteurs / répétitions pour GETBULK.
fn request(community: &str, pdu: u8, id: i32, a: i64, b: i64, oids: &[&[u32]]) -> Vec<u8> {
    let binds: Vec<u8> = oids.iter().flat_map(|o| tlv(T_SEQUENCE, &[encode_oid(o), tlv(T_NULL, &[])].concat())).collect();
    let pdu = tlv(pdu, &[int(id as i64), int(a), int(b), tlv(T_SEQUENCE, &binds)].concat());
    tlv(T_SEQUENCE, &[int(1), tlv(T_OCTETS, community.as_bytes()), pdu].concat())
}

/// Lit un TLV : (étiquette, valeur, reste).
fn read_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)? as usize;
    let (len, head) = match first {
        l if l < 0x80 => (l, 2),
        0x81 => (*b.get(2)? as usize, 3),
        0x82 => (u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize, 4),
        _ => return None,
    };
    let value = b.get(head..head + len)?;
    Some((tag, value, &b[head + len..]))
}

fn decode_int(v: &[u8]) -> Option<i64> {
    if v.is_empty() || v.len() > 8 {
        return None;
    }
    let mut n: i64 = if v[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in v {
        n = (n << 8) | x as i64;
    }
    Some(n)
}

fn decode_oid(v: &[u8]) -> Option<Vec<u32>> {
    let first = *v.first()?;
    let mut arcs = vec![(first / 40) as u32, (first % 40) as u32];
    let mut cur: u32 = 0;
    for &x in &v[1..] {
        cur = cur.checked_mul(128)? | (x & 0x7F) as u32;
        if x & 0x80 == 0 {
            arcs.push(cur);
            cur = 0;
        }
    }
    Some(arcs)
}

/// (OID, valeur) dans l'ordre de la réponse.
type Binds = Vec<(Vec<u32>, Value)>;

/// Réponse : identifiant de requête, statut d'erreur et (OID, valeur) dans l'ordre.
fn parse_response(b: &[u8]) -> Option<(i32, i64, Binds)> {
    let (_, msg, _) = read_tlv(b).filter(|(t, _, _)| *t == T_SEQUENCE)?;
    let (_, _version, rest) = read_tlv(msg)?;
    let (_, _community, rest) = read_tlv(rest)?;
    let (tag, pdu, _) = read_tlv(rest)?;
    if tag != T_RESPONSE {
        return None;
    }
    let (_, id, rest) = read_tlv(pdu)?;
    let (_, status, rest) = read_tlv(rest)?;
    let (_, _index, rest) = read_tlv(rest)?;
    let (_, mut binds, _) = read_tlv(rest)?;
    let mut out = vec![];
    while !binds.is_empty() {
        let (_, bind, next) = read_tlv(binds)?;
        binds = next;
        let (_, o, rest) = read_tlv(bind)?;
        let (vtag, v, _) = read_tlv(rest)?;
        let value = match vtag {
            T_INTEGER | 0x41 | 0x42 | 0x43 => decode_int(v).map(Value::Int).unwrap_or(Value::Other),
            T_OCTETS => Value::Octets(v.to_vec()),
            T_END_OF_MIB => Value::EndOfMib,
            _ => Value::Other,
        };
        out.push((decode_oid(o)?, value));
    }
    Some((decode_int(id)? as i32, decode_int(status)?, out))
}

fn text(v: &Value) -> Option<String> {
    let Value::Octets(b) = v else { return None };
    let s: String = String::from_utf8_lossy(b).chars().filter(|c| !c.is_control()).take(160).collect();
    let s = s.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

// ── Transport ────────────────────────────────────────────────────────────────────

/// Session vers un agent : une socket UDP, un numéro de requête croissant.
struct Agent {
    socket: UdpSocket,
    addr: SocketAddr,
    community: String,
    next_id: i32,
}

impl Agent {
    fn new(addr: SocketAddr, community: &str) -> Option<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
        socket.set_read_timeout(Some(TIMEOUT)).ok()?;
        Some(Self { socket, addr, community: community.to_owned(), next_id: 1 })
    }

    /// Envoie une requête et attend la réponse qui porte son numéro (les autres sont ignorées).
    fn exchange(&mut self, pdu: u8, a: i64, b: i64, oids: &[&[u32]]) -> Option<Binds> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.socket.send_to(&request(&self.community, pdu, id, a, b, oids), self.addr).ok()?;
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, from) = self.socket.recv_from(&mut buf).ok()?;
            if from != self.addr {
                continue;
            }
            match parse_response(&buf[..n]) {
                Some((rid, status, binds)) if rid == id => return (status == 0).then_some(binds),
                _ => continue,
            }
        }
    }

    fn get(&mut self, oids: &[&[u32]]) -> Option<Binds> {
        self.exchange(T_GET, 0, 0, oids)
    }

    /// Parcourt la table sous `base` : (suffixe d'index, valeur).
    fn walk(&mut self, base: &[u32]) -> Binds {
        let mut out = vec![];
        let mut cursor = base.to_vec();
        for _ in 0..MAX_REQUESTS {
            let Some(binds) = self.exchange(T_GETBULK, 0, BULK, &[&cursor]) else { break };
            let mut advanced = false;
            for (o, v) in binds {
                if v == Value::EndOfMib || !o.starts_with(base) || o <= cursor {
                    return out;
                }
                cursor = o.clone();
                advanced = true;
                out.push((o[base.len()..].to_vec(), v));
                if out.len() >= MAX_ROWS {
                    return out;
                }
            }
            if !advanced {
                break;
            }
        }
        out
    }
}

/// Interroge un appareil ; `None` s'il ne répond pas en SNMP avec cette communauté.
pub fn query(addr: SocketAddr, community: &str) -> Option<SwitchTable> {
    let mut agent = Agent::new(addr, community)?;
    let sys = agent.get(&[oid::SYS_NAME, oid::SYS_DESCR])?;
    let ip = match addr.ip() {
        std::net::IpAddr::V4(v4) => v4,
        std::net::IpAddr::V6(_) => return None,
    };
    let mut table = SwitchTable {
        ip,
        name: sys.first().and_then(|(_, v)| text(v)),
        descr: sys.get(1).and_then(|(_, v)| text(v)),
        fdb: vec![],
        ports: BTreeMap::new(),
    };
    // Q-BRIDGE (commutateurs à VLAN, la plupart aujourd'hui), sinon BRIDGE-MIB.
    let mut rows = fdb_rows(&agent.walk(oid::Q_FDB_PORT), 1);
    if rows.is_empty() {
        rows = fdb_rows(&agent.walk(oid::FDB_PORT), 0);
    }
    rows.sort();
    rows.dedup();
    table.fdb = rows;
    if !table.fdb.is_empty() {
        let if_index: BTreeMap<u32, u16> = agent
            .walk(oid::BASE_PORT_IFINDEX)
            .into_iter()
            .filter_map(|(idx, v)| match (idx.first(), v) {
                (Some(&port), Value::Int(i)) if i > 0 => Some((i as u32, port as u16)),
                _ => None,
            })
            .collect();
        for (idx, v) in agent.walk(oid::IF_NAME) {
            if let (Some(port), Some(name)) = (idx.first().and_then(|i| if_index.get(i)), text(&v)) {
                table.ports.insert(*port, name);
            }
        }
    }
    Some(table)
}

/// Lignes de table de transfert : `skip` arcs d'index avant la MAC (1 pour le VLAN de
/// Q-BRIDGE). Le port 0 (adresses du commutateur lui-même) est écarté.
fn fdb_rows(rows: &[(Vec<u32>, Value)], skip: usize) -> Vec<(Mac, u16)> {
    rows.iter()
        .filter_map(|(idx, v)| {
            let m = idx.get(skip..skip + 6)?;
            let bytes: Vec<u8> = m.iter().map(|x| u8::try_from(*x).ok()).collect::<Option<_>>()?;
            let port = match v {
                Value::Int(p) if *p > 0 && *p <= u16::MAX as i64 => *p as u16,
                _ => return None,
            };
            Some((Mac(bytes.try_into().ok()?), port))
        })
        .collect()
}

/// Interroge tous les appareils en parallèle ; seuls ceux qui répondent sont gardés.
pub fn query_all(ips: &[Ipv4Addr], community: &str) -> Vec<SwitchTable> {
    let queue = Arc::new(Mutex::new(ips.to_vec()));
    let out = Arc::new(Mutex::new(vec![]));
    std::thread::scope(|s| {
        for _ in 0..WORKERS.min(ips.len().max(1)) {
            let (queue, out) = (queue.clone(), out.clone());
            s.spawn(move || loop {
                let Some(ip) = queue.lock().ok().and_then(|mut q| q.pop()) else { break };
                if let Some(t) = query(SocketAddr::from((ip, 161)), community) {
                    if let Ok(mut o) = out.lock() {
                        o.push(t);
                    }
                }
            });
        }
    });
    let mut tables = Arc::try_unwrap(out).ok().and_then(|m| m.into_inner().ok()).unwrap_or_default();
    tables.sort_by_key(|t| t.ip);
    tables
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_and_oids_round_trip() {
        for v in [0i64, 1, 127, 128, 255, 256, 65_535, -1, -129, 2_147_483_647] {
            let e = int(v);
            let (tag, body, rest) = read_tlv(&e).unwrap();
            assert_eq!((tag, decode_int(body), rest.len()), (T_INTEGER, Some(v), 0), "{v}");
        }
        let o = [1, 3, 6, 1, 2, 1, 17, 7, 1, 2, 2, 1, 2, 100, 0, 17, 34, 51, 68, 85, 300, 70_000];
        let encoded = encode_oid(&o);
        let (_, body, _) = read_tlv(&encoded).unwrap();
        assert_eq!(decode_oid(body).unwrap(), o);
        // Longueur sur deux octets.
        let long = tlv(T_OCTETS, &[b'x'; 300]);
        assert_eq!(read_tlv(&long).unwrap().1.len(), 300);
    }

    #[test]
    fn malformed_answers_do_not_panic() {
        assert!(parse_response(&[]).is_none());
        assert!(parse_response(&[0x30, 0x05, 0x02, 0x01]).is_none());
        let req = request("public", T_GET, 1, 0, 0, &[oid::SYS_NAME]);
        assert!(parse_response(&req).is_none()); // une requête n'est pas une réponse
        for cut in 0..req.len() {
            let _ = parse_response(&req[..cut]);
        }
    }

    /// Agent SNMP factice : répond aux GET et GETBULK d'après une table triée.
    fn fake_agent(rows: Vec<(Vec<u32>, Vec<u8>)>, community: &'static str) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_535];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { return };
                let b = &buf[..n];
                let (_, msg, _) = read_tlv(b).unwrap();
                let (_, _, rest) = read_tlv(msg).unwrap();
                let (_, comm, rest) = read_tlv(rest).unwrap();
                if comm != community.as_bytes() {
                    continue; // mauvaise communauté : silence, comme un vrai agent
                }
                let (pdu_tag, pdu, _) = read_tlv(rest).unwrap();
                let (_, id, rest) = read_tlv(pdu).unwrap();
                let (_, _, rest) = read_tlv(rest).unwrap();
                let (_, reps, rest) = read_tlv(rest).unwrap();
                let (_, binds, _) = read_tlv(rest).unwrap();
                let (_, bind, _) = read_tlv(binds).unwrap();
                let (_, first, _) = read_tlv(bind).unwrap();
                let first = decode_oid(first).unwrap();
                let mut answers: Vec<Vec<u8>> = vec![];
                let bind_of = |o: &[u32], v: Vec<u8>| tlv(T_SEQUENCE, &[encode_oid(o), v].concat());
                if pdu_tag == T_GET {
                    // Tous les OID demandés.
                    let mut rest_binds = binds;
                    while let Some((_, bnd, next)) = read_tlv(rest_binds) {
                        let (_, o, _) = read_tlv(bnd).unwrap();
                        let o = decode_oid(o).unwrap();
                        let v = rows.iter().find(|(k, _)| *k == o).map(|(_, v)| v.clone()).unwrap_or(tlv(0x80, &[]));
                        answers.push(bind_of(&o, v));
                        rest_binds = next;
                    }
                } else {
                    let reps = decode_int(reps).unwrap() as usize;
                    let next: Vec<_> = rows.iter().filter(|(k, _)| *k > first).take(reps).collect();
                    for (k, v) in &next {
                        answers.push(bind_of(k, v.clone()));
                    }
                    if next.len() < reps {
                        answers.push(bind_of(&first, tlv(T_END_OF_MIB, &[])));
                    }
                }
                let pdu = tlv(T_RESPONSE, &[tlv(T_INTEGER, id), int(0), int(0), tlv(T_SEQUENCE, &answers.concat())].concat());
                let msg = tlv(T_SEQUENCE, &[int(1), tlv(T_OCTETS, community.as_bytes()), pdu].concat());
                let _ = socket.send_to(&msg, from);
            }
        });
        addr
    }

    fn with(base: &[u32], idx: &[u32]) -> Vec<u32> {
        [base, idx].concat()
    }

    #[test]
    fn reads_name_fdb_and_port_names_from_an_agent() {
        let mac_a = [0x00, 0x11, 0x22, 0x33, 0x44, 0x01];
        let mac_b = [0x00, 0x11, 0x22, 0x33, 0x44, 0x02];
        let idx = |vlan: u32, m: [u8; 6]| -> Vec<u32> { std::iter::once(vlan).chain(m.iter().map(|x| *x as u32)).collect() };
        let mut rows = vec![
            (oid::SYS_DESCR.to_vec(), tlv(T_OCTETS, b"GS308E Smart Switch")),
            (oid::SYS_NAME.to_vec(), tlv(T_OCTETS, b"sw-bureau")),
            (with(oid::Q_FDB_PORT, &idx(1, mac_a)), int(3)),
            (with(oid::Q_FDB_PORT, &idx(1, mac_b)), int(5)),
            (with(oid::Q_FDB_PORT, &idx(20, mac_b)), int(5)), // même MAC dans un autre VLAN
            (with(oid::BASE_PORT_IFINDEX, &[3]), int(103)),
            (with(oid::BASE_PORT_IFINDEX, &[5]), int(105)),
            (with(oid::IF_NAME, &[103]), tlv(T_OCTETS, b"g3")),
            (with(oid::IF_NAME, &[105]), tlv(T_OCTETS, b"g5")),
        ];
        // Beaucoup d'autres adresses sur le port 8 : plusieurs GETBULK pour tout lire.
        for i in 0..70u8 {
            rows.push((with(oid::Q_FDB_PORT, &idx(1, [0x02, 0, 0, 0, 1, i])), int(8)));
        }
        rows.sort();
        let addr = fake_agent(rows, "public");
        let t = query(addr, "public").expect("réponse de l'agent");
        assert_eq!(t.name.as_deref(), Some("sw-bureau"));
        assert_eq!(t.descr.as_deref(), Some("GS308E Smart Switch"));
        assert_eq!(t.port_of(&Mac(mac_a)), Some(3));
        assert_eq!(t.port_of(&Mac(mac_b)), Some(5));
        assert_eq!(t.fdb.len(), 72);
        assert_eq!(t.port_size(8), 70);
        assert_eq!(t.port_name(3), "g3");
        assert_eq!(t.port_name(8), "8");
    }

    #[test]
    fn falls_back_to_bridge_mib_and_wrong_community_gets_nothing() {
        let rows = vec![
            (oid::SYS_NAME.to_vec(), tlv(T_OCTETS, b"vieux")),
            (with(oid::FDB_PORT, &[0, 0x11, 0x22, 0x33, 0x44, 0x09]), int(2)),
            (with(oid::FDB_PORT, &[0, 0x11, 0x22, 0x33, 0x44, 0x0A]), int(0)), // le commutateur lui-même
        ];
        let addr = fake_agent(rows, "secret");
        assert!(query(addr, "public").is_none());
        let t = query(addr, "secret").unwrap();
        assert_eq!(t.fdb, vec![(Mac([0, 0x11, 0x22, 0x33, 0x44, 0x09]), 2)]);
        assert_eq!(t.descr, None);
    }
}
