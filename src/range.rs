//! Plage d'adresses IPv4 saisie à la main : analyse, validation et limites de taille.
//!
//! Formats acceptés (logique pure, sans accès réseau) :
//! - CIDR : `192.168.1.0/24` (réseau et diffusion exclus, sauf /31 et /32) ;
//! - début–fin : `192.168.1.10-192.168.1.50` (tiret, demi-cadratin ou cadratin) ;
//! - début–fin abrégé : `192.168.1.10-50` (seul le dernier octet de fin est donné).

use std::net::Ipv4Addr;

/// Au-dessus de ce nombre d'adresses (un /22), on prévient : le balayage devient long.
pub const WARN_HOSTS: u32 = 1024;
/// Au-delà (un /20), la plage est refusée : trop lent et trop bruyant pour un réseau local.
pub const MAX_HOSTS: u32 = 4096;

/// Erreurs de saisie, converties en clés de langue par l'interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RangeError {
    /// Champ vide.
    Empty,
    /// Adresse ou syntaxe invalide.
    Syntax,
    /// Préfixe CIDR hors de 0 à 32.
    Prefix,
    /// La fin précède le début.
    Order,
    /// Plus de `MAX_HOSTS` adresses.
    TooLarge,
}

impl RangeError {
    /// Clé de langue du message d'erreur.
    pub fn key(self) -> &'static str {
        match self {
            RangeError::Empty => "target.err_empty",
            RangeError::Syntax => "target.err_syntax",
            RangeError::Prefix => "target.err_prefix",
            RangeError::Order => "target.err_order",
            RangeError::TooLarge => "target.err_too_large",
        }
    }
}

/// Plage validée, bornes comprises.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpRange {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

impl IpRange {
    /// Nombre d'adresses de la plage.
    pub fn count(&self) -> u32 {
        u32::from(self.last) - u32::from(self.first) + 1
    }

    /// Plus grande que le seuil d'avertissement ?
    pub fn is_large(&self) -> bool {
        self.count() > WARN_HOSTS
    }

    /// Toutes les adresses, dans l'ordre.
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        (u32::from(self.first)..=u32::from(self.last)).map(Ipv4Addr::from).collect()
    }
}

/// Analyse la saisie et vérifie la taille.
pub fn parse(text: &str) -> Result<IpRange, RangeError> {
    let text = text.trim();
    if text.is_empty() {
        return Err(RangeError::Empty);
    }
    let range = if let Some((addr, prefix)) = text.split_once('/') {
        parse_cidr(addr.trim(), prefix.trim())?
    } else {
        parse_span(text)?
    };
    if range.count() > MAX_HOSTS {
        return Err(RangeError::TooLarge);
    }
    Ok(range)
}

fn parse_ip(s: &str) -> Result<Ipv4Addr, RangeError> {
    s.trim().parse().map_err(|_| RangeError::Syntax)
}

fn parse_cidr(addr: &str, prefix: &str) -> Result<IpRange, RangeError> {
    let ip = u32::from(parse_ip(addr)?);
    let prefix: u32 = prefix.parse().map_err(|_| RangeError::Syntax)?;
    if prefix > 32 {
        return Err(RangeError::Prefix);
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    let (net, bcast) = (ip & mask, ip | !mask);
    // Réseau et diffusion ne sont pas des hôtes, sauf pour /31 et /32.
    let (first, last) = if prefix >= 31 { (net, bcast) } else { (net + 1, bcast - 1) };
    Ok(IpRange { first: first.into(), last: last.into() })
}

fn parse_span(text: &str) -> Result<IpRange, RangeError> {
    let (a, b) = text.split_once(['-', '\u{2013}', '\u{2014}']).ok_or(RangeError::Syntax)?;
    let first = parse_ip(a)?;
    let b = b.trim();
    // Forme abrégée : « 192.168.1.10-50 » reprend les trois premiers octets du début.
    let last = if let Ok(octet) = b.parse::<u8>() {
        let o = first.octets();
        Ipv4Addr::new(o[0], o[1], o[2], octet)
    } else {
        parse_ip(b)?
    };
    if last < first {
        return Err(RangeError::Order);
    }
    Ok(IpRange { first, last })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn cidr_excludes_network_and_broadcast() {
        let r = parse("192.168.1.0/24").unwrap();
        assert_eq!((r.first, r.last, r.count()), (ip("192.168.1.1"), ip("192.168.1.254"), 254));
        assert!(!r.is_large());
    }

    #[test]
    fn cidr_uses_the_network_of_a_host_address() {
        assert_eq!(parse("10.0.5.77/24").unwrap().first, ip("10.0.5.1"));
    }

    #[test]
    fn tiny_cidr_keep_every_address() {
        assert_eq!(parse("10.0.0.4/31").unwrap().count(), 2);
        assert_eq!(parse("10.0.0.4/32").unwrap().count(), 1);
    }

    #[test]
    fn span_full_and_short_forms() {
        let r = parse(" 192.168.1.10 - 192.168.1.50 ").unwrap();
        assert_eq!(r.count(), 41);
        assert_eq!(parse("192.168.1.10-50").unwrap(), r);
        assert_eq!(parse("192.168.1.10\u{2013}192.168.1.50").unwrap(), r);
        assert_eq!(r.hosts().len(), 41);
        assert_eq!((r.hosts()[0], *r.hosts().last().unwrap()), (ip("192.168.1.10"), ip("192.168.1.50")));
    }

    #[test]
    fn invalid_inputs_are_reported() {
        assert_eq!(parse(""), Err(RangeError::Empty));
        assert_eq!(parse("   "), Err(RangeError::Empty));
        assert_eq!(parse("hello"), Err(RangeError::Syntax));
        assert_eq!(parse("192.168.1/24"), Err(RangeError::Syntax));
        assert_eq!(parse("192.168.1.0/abc"), Err(RangeError::Syntax));
        assert_eq!(parse("192.168.1.0/33"), Err(RangeError::Prefix));
        assert_eq!(parse("192.168.1.50-192.168.1.10"), Err(RangeError::Order));
        assert_eq!(parse("192.168.1.10-999"), Err(RangeError::Syntax));
    }

    #[test]
    fn size_limits() {
        // /22 = 1022 hôtes : accepté sans avertissement ; /21 : avertissement ; /20 : 4094, accepté.
        assert!(!parse("10.0.0.0/22").unwrap().is_large());
        assert!(parse("10.0.0.0/21").unwrap().is_large());
        assert!(parse("10.0.0.0/20").is_ok());
        assert_eq!(parse("10.0.0.0/19"), Err(RangeError::TooLarge));
        assert_eq!(parse("10.0.0.0/8"), Err(RangeError::TooLarge));
        assert_eq!(parse("10.0.0.1-10.0.255.255"), Err(RangeError::TooLarge));
    }
}
