//! Informations réseau annexes : voisins IPv6 (NDP) et serveurs DNS, internes ou non.
//!
//! Lecture seule, au niveau ARP / NDP / DNS : on interroge la table des voisins du système
//! et la configuration de la carte, on n'envoie rien d'agressif. Les analyseurs de sortie
//! et la décision « DNS interne » sont purs et testés.

use crate::mac::Mac;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Voisin IPv6 connu du système (équivalent de l'entrée ARP en IPv4).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Neighbor6 {
    pub ip: Ipv6Addr,
    pub mac: Mac,
    /// État tel que le système l'écrit (Reachable, Stale, REACHABLE…), non traduit.
    pub state: String,
}

/// Lit `netsh interface ipv6 show neighbors` (Windows, toutes langues : seules les colonnes
/// adresse et MAC comptent). Testé sur toutes les plateformes, utilisé seulement sous Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_neighbors6_windows(text: &str) -> Vec<Neighbor6> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let ip: Ipv6Addr = it.next()?.split('%').next()?.parse().ok()?;
            let mac = Mac::parse(it.next()?)?;
            Some(Neighbor6 { ip, mac, state: it.collect::<Vec<_>>().join(" ") })
        })
        .collect()
}

/// Lit `ip -6 neigh` (Linux) : « fe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:ff router REACHABLE ».
/// Testé sur toutes les plateformes, utilisé seulement sous Linux.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_neighbors6_linux(text: &str) -> Vec<Neighbor6> {
    text.lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            let ip: Ipv6Addr = cols.first()?.parse().ok()?;
            let at = cols.iter().position(|c| *c == "lladdr")?;
            let mac = Mac::parse(cols.get(at + 1)?)?;
            Some(Neighbor6 { ip, mac, state: cols.last().filter(|s| Mac::parse(s).is_none()).map(|s| s.to_string()).unwrap_or_default() })
        })
        .collect()
}

/// Voisins IPv6 du système, sans multidiffusion ni entrées incomplètes.
pub fn neighbors6() -> Vec<Neighbor6> {
    #[cfg(windows)]
    let list = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("netsh")
            .args(["interface", "ipv6", "show", "neighbors"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| parse_neighbors6_windows(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    };
    #[cfg(not(windows))]
    let list = std::process::Command::new("ip")
        .args(["-6", "neigh"])
        .output()
        .map(|o| parse_neighbors6_linux(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default();
    list.into_iter().filter(|n| !n.mac.is_multicast() && !n.mac.is_broadcast() && n.mac.0 != [0; 6] && !n.ip.is_multicast()).collect()
}

/// Où se trouve un serveur DNS par rapport à ce réseau.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum DnsKind {
    /// C'est la passerelle (la box relaie les requêtes) : DNS interne.
    Gateway,
    /// C'est cet ordinateur (résolveur local) : DNS interne.
    LocalHost,
    /// Autre adresse privée du réseau (Pi-hole, serveur de l'entreprise…) : interne.
    LocalNetwork,
    /// Adresse publique (opérateur, Google, Cloudflare…) : DNS externe.
    Public,
}

impl DnsKind {
    /// Le DNS reste dans le réseau local (les requêtes n'en sortent pas sans relais).
    pub fn is_internal(self) -> bool {
        self != DnsKind::Public
    }

    pub fn key(self) -> &'static str {
        match self {
            DnsKind::Gateway => "info.dns_gateway",
            DnsKind::LocalHost => "info.dns_local_host",
            DnsKind::LocalNetwork => "info.dns_local_network",
            DnsKind::Public => "info.dns_public",
        }
    }
}

fn is_private_v6(ip: Ipv6Addr) -> bool {
    // Lien local (fe80::/10) ou adresse locale unique (fc00::/7).
    (ip.segments()[0] & 0xffc0) == 0xfe80 || (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Décide si un serveur DNS est interne : la passerelle, cet ordinateur (une de ses
/// adresses ou le bouclage), ou une autre adresse privée.
pub fn classify_dns(server: IpAddr, gateway: Option<Ipv4Addr>, local: &[IpAddr]) -> DnsKind {
    if server.is_loopback() || local.contains(&server) {
        return DnsKind::LocalHost;
    }
    match server {
        IpAddr::V4(v4) if Some(v4) == gateway => DnsKind::Gateway,
        IpAddr::V4(v4) if v4.is_private() || v4.is_link_local() => DnsKind::LocalNetwork,
        IpAddr::V6(v6) if is_private_v6(v6) => DnsKind::LocalNetwork,
        _ => DnsKind::Public,
    }
}

/// Serveur DNS configuré, avec sa position et son nom (DNS inverse).
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct DnsServer {
    pub addr: IpAddr,
    pub kind: DnsKind,
    pub name: Option<String>,
}

/// Bail DHCP de la carte : serveur, dates d'obtention et d'expiration (texte lisible).
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct DhcpInfo {
    pub server: Option<IpAddr>,
    pub obtained: Option<String>,
    pub expires: Option<String>,
}

impl DhcpInfo {
    fn is_empty(&self) -> bool {
        self.server.is_none() && self.obtained.is_none() && self.expires.is_none()
    }
}

/// Lit la sortie du script Windows : une ligne par carte « adresses|serveur|obtenu|expire ».
/// On passe par WMI plutôt que par `ipconfig /all` : les libellés de ce dernier changent
/// avec la langue de Windows, pas les champs WMI. Testé partout, utilisé sous Windows.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_dhcp_lines(text: &str, own: Ipv4Addr) -> Option<DhcpInfo> {
    let own = own.to_string();
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.trim().split('|').collect();
        if f.len() < 4 || !f[0].split(',').any(|a| a.trim() == own) {
            return None;
        }
        let some = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
        let info = DhcpInfo { server: f[1].trim().parse().ok(), obtained: some(f[2]), expires: some(f[3]) };
        (!info.is_empty()).then_some(info)
    })
}

/// Lit `nmcli -t device show <carte>` (Linux) : serveur et expiration du bail DHCPv4.
/// Testé partout, utilisé sous Linux.
#[cfg_attr(windows, allow(dead_code))]
pub fn parse_nmcli_dhcp(text: &str) -> Option<DhcpInfo> {
    let value = |name: &str| text.lines().find_map(|l| l.split_once(&format!("{name} = ")).map(|(_, v)| v.trim().to_string()));
    let expires = value("expiry").and_then(|e| e.parse::<i64>().ok()).and_then(|t| chrono::DateTime::from_timestamp(t, 0)).map(|d| {
        d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()
    });
    let info = DhcpInfo { server: value("dhcp_server_identifier").and_then(|s| s.parse().ok()), obtained: None, expires };
    (!info.is_empty()).then_some(info)
}

/// Bail DHCP de la carte portant `own` (lecture seule ; `None` si adresse fixe ou introuvable).
/// `iface` est l'identifiant système de la carte (utile à nmcli).
pub fn dhcp_lease(own: Ipv4Addr, iface: &str) -> Option<DhcpInfo> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = iface;
        let script = "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | ForEach-Object { \
            $o = if ($_.DHCPLeaseObtained) { $_.DHCPLeaseObtained.ToString('yyyy-MM-dd HH:mm') }; \
            $e = if ($_.DHCPLeaseExpires) { $_.DHCPLeaseExpires.ToString('yyyy-MM-dd HH:mm') }; \
            ($_.IPAddress -join ',') + '|' + $_.DHCPServer + '|' + $o + '|' + $e }";
        let out = std::process::Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", script]).creation_flags(CREATE_NO_WINDOW).output().ok()?;
        parse_dhcp_lines(&String::from_utf8_lossy(&out.stdout), own)
    }
    #[cfg(not(windows))]
    {
        let _ = own;
        let out = std::process::Command::new("nmcli").args(["-t", "device", "show", iface]).output().ok()?;
        parse_nmcli_dhcp(&String::from_utf8_lossy(&out.stdout))
    }
}

/// Verdict global sur les serveurs DNS configurés.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsVerdict {
    /// Tous restent dans le réseau local.
    Internal,
    /// Aucun : les requêtes partent directement vers l'extérieur.
    External,
    /// Certains internes, certains externes (repli vers un résolveur public).
    Mixed,
}

pub fn dns_verdict(servers: &[DnsServer]) -> DnsVerdict {
    let internal = servers.iter().filter(|s| s.kind.is_internal()).count();
    if internal == servers.len() && internal > 0 {
        DnsVerdict::Internal
    } else if internal == 0 {
        DnsVerdict::External
    } else {
        DnsVerdict::Mixed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn dns_equal_to_the_gateway_is_internal() {
        let gw = Some("192.168.1.1".parse().unwrap());
        assert_eq!(classify_dns(ip("192.168.1.1"), gw, &[]), DnsKind::Gateway);
        assert!(DnsKind::Gateway.is_internal());
    }

    #[test]
    fn dns_on_this_computer_is_internal() {
        let local = [ip("192.168.1.20")];
        assert_eq!(classify_dns(ip("192.168.1.20"), None, &local), DnsKind::LocalHost);
        assert_eq!(classify_dns(ip("127.0.0.53"), None, &[]), DnsKind::LocalHost);
        assert_eq!(classify_dns(ip("::1"), None, &[]), DnsKind::LocalHost);
    }

    #[test]
    fn other_private_addresses_are_internal_but_labelled_apart() {
        let gw = Some("192.168.1.1".parse().unwrap());
        assert_eq!(classify_dns(ip("192.168.1.53"), gw, &[]), DnsKind::LocalNetwork);
        assert_eq!(classify_dns(ip("fe80::1"), gw, &[]), DnsKind::LocalNetwork);
        assert_eq!(classify_dns(ip("fd12:3456::1"), gw, &[]), DnsKind::LocalNetwork);
        assert!(DnsKind::LocalNetwork.is_internal());
    }

    #[test]
    fn public_resolvers_are_external() {
        let gw = Some("192.168.1.1".parse().unwrap());
        for s in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "9.9.9.9"] {
            assert_eq!(classify_dns(ip(s), gw, &[]), DnsKind::Public, "{s}");
        }
        assert!(!DnsKind::Public.is_internal());
    }

    #[test]
    fn windows_ndp_output_is_read_in_any_language() {
        let text = "\nInterface 17: Wi-Fi\n\nAdresse Internet                               Adresse physique   Type\n--------------------------------------------  -----------------  -----------\nfe80::1                                       f4-ca-e5-11-22-33  Joignable (Routeur)\nff02::1                                       33-33-00-00-00-01  Permanent\nfe80::2%17                                    00-00-00-00-00-00  Unreachable\n";
        let list = parse_neighbors6_windows(text);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].ip, "fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(list[0].state, "Joignable (Routeur)");
        assert!(list[1].mac.is_multicast()); // filtré plus haut par `neighbors6`
        assert_eq!(list[2].ip, "fe80::2".parse::<Ipv6Addr>().unwrap());
    }

    #[test]
    fn linux_ip_neigh_output() {
        let text = "fe80::1 dev eth0 lladdr f4:ca:e5:11:22:33 router REACHABLE\n2001:db8::5 dev eth0 lladdr 00:11:22:33:44:55 STALE\nfe80::9 dev eth0  FAILED\n";
        let list = parse_neighbors6_linux(text);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].state, "REACHABLE");
        assert_eq!(list[1].state, "STALE");
    }

    #[test]
    fn verdict_over_several_servers() {
        let s = |kind| DnsServer { addr: ip("10.0.0.1"), kind, name: None };
        assert_eq!(dns_verdict(&[s(DnsKind::Gateway), s(DnsKind::LocalHost)]), DnsVerdict::Internal);
        assert_eq!(dns_verdict(&[s(DnsKind::Public)]), DnsVerdict::External);
        assert_eq!(dns_verdict(&[s(DnsKind::Gateway), s(DnsKind::Public)]), DnsVerdict::Mixed);
        assert_eq!(dns_verdict(&[]), DnsVerdict::External);
    }

    #[test]
    fn windows_wmi_dhcp_line_for_our_address() {
        let text = "192.168.1.20,fe80::1|192.168.1.1|2026-11-29 08:00|2026-11-30 08:00\n10.0.0.5||| \n";
        let info = parse_dhcp_lines(text, "192.168.1.20".parse().unwrap()).unwrap();
        assert_eq!(info.server, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(info.obtained.as_deref(), Some("2026-11-29 08:00"));
        assert_eq!(info.expires.as_deref(), Some("2026-11-30 08:00"));
        // Adresse fixe (champs vides) ou autre carte : rien.
        assert_eq!(parse_dhcp_lines(text, "10.0.0.5".parse().unwrap()), None);
        assert_eq!(parse_dhcp_lines(text, "1.2.3.4".parse().unwrap()), None);
    }

    #[test]
    fn nmcli_dhcp_options() {
        let text = "DHCP4.OPTION[1]:dhcp_lease_time = 86400\nDHCP4.OPTION[2]:dhcp_server_identifier = 192.168.1.1\nDHCP4.OPTION[3]:expiry = 1796000000\n";
        let info = parse_nmcli_dhcp(text).unwrap();
        assert_eq!(info.server, Some("192.168.1.1".parse().unwrap()));
        assert!(info.expires.is_some());
        assert_eq!(parse_nmcli_dhcp("GENERAL.DEVICE:eth0\n"), None);
    }
}
