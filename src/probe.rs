//! Sondes légères : écho ICMP (commande `ping` du système, sans droits particuliers).
//!
//! Sert à lire le TTL (famille de système) et à mesurer latence et gigue sur plusieurs
//! échos. Aucun balayage agressif : quelques échos par appareil déjà trouvé, jamais sur
//! toute la plage. Les analyseurs de sortie sont purs et testés ; seul `ping` touche le système.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};

/// Délai d'attente d'une réponse, en millisecondes.
const REPLY_TIMEOUT_MS: u32 = 1000;
/// Appareils sondés en parallèle.
const PING_WORKERS: usize = 16;

/// Résultat de quelques échos vers un appareil.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PingResult {
    pub sent: u32,
    /// TTL de la première réponse.
    pub ttl: Option<u8>,
    /// Durées d'aller-retour des réponses reçues, en ms.
    pub rtts_ms: Vec<f32>,
}

/// Statistiques de latence.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
pub struct Latency {
    pub mean_ms: f32,
    /// Gigue : écart moyen entre deux réponses successives.
    pub jitter_ms: f32,
    /// Part des échos sans réponse, 0 à 1.
    pub loss: f32,
    /// Durée de la première réponse : une carte Wi-Fi en économie d'énergie se réveille au
    /// premier écho, beaucoup plus lent que les suivants.
    pub first_ms: f32,
    /// Plus courte réponse (le trajet sans attente).
    pub min_ms: f32,
}

// Réservé aux tests : une fonction inutilisée hors des tests produisait un avertissement
// « code mort » dont l'affichage faisait planter rustc 1.94.1 sous Linux (compilation
// optimisée de la v0.5.0).
#[cfg(test)]
impl Latency {
    /// Mesure régulière (sans pic au premier écho), pour les tests.
    pub fn steady(mean_ms: f32, jitter_ms: f32) -> Self {
        Self { mean_ms, jitter_ms, loss: 0.0, first_ms: mean_ms, min_ms: mean_ms }
    }
}

impl PingResult {
    /// Latence moyenne et gigue ; `None` sans aucune réponse.
    pub fn latency(&self) -> Option<Latency> {
        if self.rtts_ms.is_empty() {
            return None;
        }
        let n = self.rtts_ms.len() as f32;
        let mean = self.rtts_ms.iter().sum::<f32>() / n;
        let jitter = if self.rtts_ms.len() > 1 {
            self.rtts_ms.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f32>() / (n - 1.0)
        } else {
            0.0
        };
        let min = self.rtts_ms.iter().copied().fold(f32::MAX, f32::min);
        Some(Latency { mean_ms: mean, jitter_ms: jitter, loss: 1.0 - n / self.sent.max(1) as f32, first_ms: self.rtts_ms[0], min_ms: min })
    }
}

/// Nombre lu juste avant « ms » (« temps<1ms », « time=0.345 ms », « Zeit=12ms »).
/// Les langues de Windows changent le mot mais pas le suffixe « ms ».
fn rtt_ms(line: &str) -> Option<f32> {
    let lower = line.to_ascii_lowercase();
    let end = lower.rfind("ms")?;
    let before = lower[..end].trim_end();
    let digits: String = before.chars().rev().take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ',').collect::<Vec<_>>().into_iter().rev().collect();
    let value: f32 = digits.replace(',', ".").parse().ok()?;
    // « <1ms » : inférieur à la résolution de Windows, on prend une demi-milliseconde.
    if before[..before.len() - digits.len()].ends_with('<') {
        Some(value / 2.0)
    } else {
        Some(value)
    }
}

/// Lit la sortie de `ping` (Windows ou Linux, dans toutes les langues). Testé partout,
/// utilisé sous Linux (Windows passe par l'API ICMP, voir `win_net`).
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_ping(text: &str, sent: u32) -> PingResult {
    let mut out = PingResult { sent, ..Default::default() };
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        let Some(pos) = lower.find("ttl=") else { continue };
        let Some(rtt) = rtt_ms(line) else { continue };
        let ttl: String = lower[pos + 4..].chars().take_while(|c| c.is_ascii_digit()).collect();
        if out.ttl.is_none() {
            out.ttl = ttl.parse().ok();
        }
        out.rtts_ms.push(rtt);
    }
    out
}

/// Envoie `count` échos ICMP à `ip` : API ICMP sous Windows, commande `ping` sous Linux
/// (sans droits root, seule voie pour un écho ICMP).
pub fn ping(ip: Ipv4Addr, count: u32) -> PingResult {
    #[cfg(windows)]
    return crate::win_net::ping(ip, count, REPLY_TIMEOUT_MS);
    #[cfg(not(windows))]
    ping_command(ip, count)
}

#[cfg(not(windows))]
fn ping_command(ip: Ipv4Addr, count: u32) -> PingResult {
    let mut cmd = std::process::Command::new("ping");
    cmd.args(["-c", &count.to_string(), "-i", "0.2", "-W", &(REPLY_TIMEOUT_MS / 1000).max(1).to_string()]);
    cmd.arg(ip.to_string());
    match cmd.output() {
        Ok(o) => parse_ping(&String::from_utf8_lossy(&o.stdout), count),
        Err(_) => PingResult { sent: count, ..Default::default() },
    }
}

/// Sonde plusieurs appareils en parallèle (quelques fils, pas un par adresse).
pub fn ping_all(ips: &[Ipv4Addr], count: u32) -> HashMap<Ipv4Addr, PingResult> {
    let queue = Arc::new(Mutex::new(ips.to_vec()));
    let out = Arc::new(Mutex::new(HashMap::new()));
    std::thread::scope(|s| {
        for _ in 0..PING_WORKERS.min(ips.len().max(1)) {
            let (queue, out) = (queue.clone(), out.clone());
            s.spawn(move || loop {
                let Some(ip) = queue.lock().ok().and_then(|mut q| q.pop()) else { break };
                let r = ping(ip, count);
                if let Ok(mut m) = out.lock() {
                    m.insert(ip, r);
                }
            });
        }
    });
    Arc::try_unwrap(out).ok().and_then(|m| m.into_inner().ok()).unwrap_or_default()
}

/// Cible fixe du suivi de route : une adresse publique connue, jamais une saisie.
/// Seuls les premiers sauts sont demandés, pour voir ce qu'il y a derrière la passerelle.
pub const TRACE_TARGET: &str = "1.1.1.1";
const TRACE_MAX_HOPS: u32 = 4;

/// Adresse non routable sur Internet : privée (RFC 1918) ou partagée des opérateurs
/// (100.64.0.0/10, NAT de l'opérateur).
pub fn is_private_or_shared(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() || (o[0] == 100 && (64..128).contains(&o[1]))
}

/// Lit la sortie de `tracert` / `traceroute` : une entrée par saut, `None` si sans réponse.
/// Testé partout, utilisé sous Linux.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_trace(text: &str) -> Vec<Option<Ipv4Addr>> {
    text.lines()
        .filter_map(|line| {
            let mut tokens = line.split_whitespace();
            // Une ligne de saut commence par son numéro.
            tokens.next()?.parse::<u32>().ok()?;
            Some(line.split_whitespace().skip(1).filter_map(|t| t.trim_matches(['[', ']']).parse::<Ipv4Addr>().ok()).last())
        })
        .collect()
}

/// Routeur privé situé entre la passerelle et Internet (double NAT), s'il y en a un :
/// premier saut répondant après la passerelle, tant qu'on n'a pas vu d'adresse publique.
pub fn upstream_router(hops: &[Option<Ipv4Addr>], gateway: Ipv4Addr) -> Option<Ipv4Addr> {
    let start = hops.iter().position(|h| *h == Some(gateway)).map(|i| i + 1).unwrap_or(1);
    hops.iter().skip(start).flatten().next().copied().filter(|ip| is_private_or_shared(*ip))
}

/// Suivi de route vers `TRACE_TARGET` (écho ICMP à durée de vie croissante, sans nom).
pub fn trace() -> Vec<Option<Ipv4Addr>> {
    #[cfg(windows)]
    {
        let target: Ipv4Addr = TRACE_TARGET.parse().expect("adresse fixe valide");
        crate::win_net::trace(target, TRACE_MAX_HOPS, 600)
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("traceroute");
        c.args(["-n", "-m", &TRACE_MAX_HOPS.to_string(), "-q", "1", "-w", "1", TRACE_TARGET]);
        c.output().map(|o| parse_trace(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_english_output() {
        let t = "Pinging 192.168.1.1 with 32 bytes of data:\nReply from 192.168.1.1: bytes=32 time=2ms TTL=64\nReply from 192.168.1.1: bytes=32 time<1ms TTL=64\nRequest timed out.\nReply from 192.168.1.1: bytes=32 time=4ms TTL=64\n";
        let r = parse_ping(t, 4);
        assert_eq!(r.ttl, Some(64));
        assert_eq!(r.rtts_ms, vec![2.0, 0.5, 4.0]);
        let l = r.latency().unwrap();
        assert!((l.loss - 0.25).abs() < 1e-6);
        assert!((l.jitter_ms - 2.5).abs() < 1e-6); // (1.5 + 3.5) / 2
    }

    #[test]
    fn windows_french_and_german_output() {
        let fr = "Réponse de 192.168.1.20 : octets=32 temps=12ms TTL=128\n";
        assert_eq!(parse_ping(fr, 1).rtts_ms, vec![12.0]);
        assert_eq!(parse_ping(fr, 1).ttl, Some(128));
        let de = "Antwort von 192.168.1.20: Bytes=32 Zeit<1ms TTL=128\n";
        assert_eq!(parse_ping(de, 1).rtts_ms, vec![0.5]);
    }

    #[test]
    fn linux_output_with_decimals() {
        let t = "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=0.345 ms\n64 bytes from 192.168.1.1: icmp_seq=2 ttl=64 time=1.5 ms\n";
        let r = parse_ping(t, 2);
        assert_eq!(r.ttl, Some(64));
        assert_eq!(r.rtts_ms, vec![0.345, 1.5]);
    }

    #[test]
    fn no_reply_and_ttl_expired_give_nothing() {
        let t = "Reply from 10.0.0.1: TTL expired in transit.\nRequest timed out.\n";
        let r = parse_ping(t, 2);
        assert!(r.ttl.is_none() && r.latency().is_none());
    }

    #[test]
    fn single_reply_has_zero_jitter() {
        let r = PingResult { sent: 1, ttl: Some(64), rtts_ms: vec![3.0] };
        assert_eq!(r.latency().unwrap().jitter_ms, 0.0);
    }

    #[test]
    fn trace_output_and_double_nat() {
        let t = "Tracing route to 1.1.1.1 over a maximum of 4 hops

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     2 ms     1 ms     2 ms  10.0.0.1
  3     *        *        *     Request timed out.
  4     9 ms     9 ms    10 ms  81.2.3.4

Trace complete.
";
        let hops = parse_trace(t);
        assert_eq!(hops, vec![Some("192.168.1.1".parse().unwrap()), Some("10.0.0.1".parse().unwrap()), None, Some("81.2.3.4".parse().unwrap())]);
        assert_eq!(upstream_router(&hops, "192.168.1.1".parse().unwrap()), Some("10.0.0.1".parse().unwrap()));
    }

    #[test]
    fn no_double_nat_when_the_next_hop_is_public() {
        let hops = vec![Some("192.168.1.1".parse().unwrap()), Some("81.2.3.4".parse().unwrap())];
        assert_eq!(upstream_router(&hops, "192.168.1.1".parse().unwrap()), None);
        assert_eq!(upstream_router(&[], "192.168.1.1".parse().unwrap()), None);
        // Linux : « 1  192.168.1.1  0.4 ms »
        assert_eq!(parse_trace(" 1  192.168.1.1  0.4 ms
 2  * 
"), vec![Some("192.168.1.1".parse().unwrap()), None]);
    }

    #[test]
    fn carrier_grade_nat_counts_as_private() {
        assert!(is_private_or_shared("100.64.1.1".parse().unwrap()));
        assert!(is_private_or_shared("10.1.2.3".parse().unwrap()));
        assert!(!is_private_or_shared("100.128.0.1".parse().unwrap()));
        assert!(!is_private_or_shared("8.8.8.8".parse().unwrap()));
    }

    /// Machine réelle : écho vers soi-même, dans la langue du système. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_ping_on_loopback() {
        let r = ping(Ipv4Addr::LOCALHOST, 3);
        assert!(r.ttl.is_some(), "TTL non lu : sortie de ping non reconnue");
        assert_eq!(r.rtts_ms.len(), 3);
    }

    /// Machine réelle : le suivi de route donne au moins un saut. `cargo test -- --ignored`.
    #[test]
    #[ignore]
    fn real_trace_gives_hops() {
        assert!(!trace().is_empty());
    }
}
