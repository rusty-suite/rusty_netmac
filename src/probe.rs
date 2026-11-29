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
        Some(Latency { mean_ms: mean, jitter_ms: jitter, loss: 1.0 - n / self.sent.max(1) as f32 })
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

/// Lit la sortie de `ping` (Windows ou Linux, dans toutes les langues).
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

/// Envoie `count` échos ICMP à `ip` avec la commande `ping` du système.
pub fn ping(ip: Ipv4Addr, count: u32) -> PingResult {
    let mut cmd = std::process::Command::new("ping");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.args(["-n", &count.to_string(), "-w", &REPLY_TIMEOUT_MS.to_string()]).creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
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
}
