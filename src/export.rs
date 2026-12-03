//! Exports : schéma SVG (source unique), PNG et PDF rendus depuis ce SVG, et rapport
//! Markdown (tableau des appareils + schéma Mermaid lisible sur GitHub ou GitLab).
//!
//! Les exports utilisent une palette claire, faite pour l'impression ; la police Inter
//! est intégrée pour un rendu identique sur toutes les machines.

use crate::device::Kind;
use crate::icons;
use crate::job::ScanResult;
use crate::links::{LinkInfo, LinkKind};
use crate::topology::{Layout, Role, ICON_SPACE, NODE_H, NODE_W};
use std::sync::Arc;

const FONT_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const FONT_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");

fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Couleur d'accent par type (bord gauche du cadre).
fn accent(kind: Option<Kind>) -> &'static str {
    match kind {
        Some(Kind::Router) => "#F97316",
        Some(Kind::ThisComputer) => "#14B8A6",
        Some(Kind::NetworkGear) | Some(Kind::Switch) | Some(Kind::Repeater) | Some(Kind::Powerline) => "#38BDF8",
        Some(Kind::Phone) | Some(Kind::Iot) => "#A78BFA",
        Some(Kind::Unknown) => "#94A3B8",
        Some(_) => "#22C55E",
        None => "#64748B",
    }
}

/// Coupe un texte trop long pour le cadre (environ 7 px par caractère à 13 px).
fn fit(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max_chars - 1).collect::<String>())
    }
}

/// Couleur d'un lien selon sa nature (mêmes teintes qu'à l'écran).
fn link_color(kind: LinkKind) -> &'static str {
    match kind {
        LinkKind::Cable => "#14B8A6",
        LinkKind::Wifi => "#A78BFA",
        LinkKind::Powerline => "#F97316",
        LinkKind::Unknown => "#94A3B8",
    }
}

/// Textes du schéma exporté (traduits par l'appelant).
pub struct SvgText<'a> {
    pub title: &'a str,
    pub subtitle: &'a str,
    /// Nom d'une nature de lien (légende).
    pub link_label: &'a dyn Fn(LinkKind) -> String,
    /// Texte d'info-bulle d'un lien (nature, confiance, indice) : élément `<title>` du SVG.
    pub tip: &'a dyn Fn(&LinkInfo) -> String,
}

pub fn svg(layout: &Layout, text: &SvgText) -> String {
    let (title, subtitle) = (text.title, text.subtitle);
    let head = 80.0;
    let (w, h) = (layout.width, layout.height + head);
    let mut s = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{w}\" height=\"{h}\" viewBox=\"0 0 {w} {h}\" font-family=\"Inter\">\n\
         <rect width=\"100%\" height=\"100%\" fill=\"#FFFFFF\"/>\n\
         <text x=\"24\" y=\"30\" font-size=\"18\" font-weight=\"600\" fill=\"#0F172A\">{}</text>\n\
         <text x=\"24\" y=\"48\" font-size=\"12\" fill=\"#475569\">{}</text>\n<g transform=\"translate(0 {head})\">\n",
        xml(title),
        xml(subtitle)
    );
    // Légende des liens : un trait d'exemple par nature (dans l'en-tête, au-dessus du schéma décalé de `head`).
    let mut lx = 24.0;
    for kind in LinkKind::ALL {
        let label = (text.link_label)(kind);
        let dash = if kind == LinkKind::Unknown { " stroke-dasharray=\"4 3\"" } else { "" };
        s.push_str(&format!(
            "<line x1=\"{lx}\" y1=\"-14\" x2=\"{}\" y2=\"-14\" stroke=\"{}\" stroke-width=\"2\"{dash}/>\n<text x=\"{}\" y=\"-10\" font-size=\"11\" fill=\"#475569\">{}</text>\n",
            lx + 22.0,
            link_color(kind),
            lx + 28.0,
            xml(&label)
        ));
        lx += 28.0 + label.chars().count() as f32 * 6.5 + 16.0;
    }
    for e in &layout.edges {
        let pts = crate::topology::route(&layout.nodes[e.from], &layout.nodes[e.to], e.route);
        let d: Vec<String> = pts.iter().enumerate().map(|(i, (x, y))| format!("{}{x} {y}", if i == 0 { "M" } else { "L" })).collect();
        let dash = if e.probable { " stroke-dasharray=\"6 5\"" } else { "" };
        s.push_str(&format!(
            "<path d=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"1.5\"{dash}><title>{}</title></path>\n",
            d.join(" "),
            link_color(e.info.kind),
            xml(&(text.tip)(&e.info))
        ));
    }
    for n in &layout.nodes {
        let (fill, stroke) = match n.role {
            Role::Group => ("#F8FAFC", "#CBD5E1"),
            _ => ("#FFFFFF", "#CBD5E1"),
        };
        let dash = if n.role == Role::Group { " stroke-dasharray=\"4 4\"" } else { "" };
        s.push_str(&format!(
            "<rect x=\"{}\" y=\"{}\" width=\"{NODE_W}\" height=\"{NODE_H}\" rx=\"8\" fill=\"{fill}\" stroke=\"{stroke}\"{dash}/>\n",
            n.x, n.y
        ));
        if n.role != Role::Group {
            s.push_str(&format!("<rect x=\"{}\" y=\"{}\" width=\"4\" height=\"{NODE_H}\" rx=\"2\" fill=\"{}\"/>\n", n.x, n.y, accent(n.kind)));
        }
        let glyph = match (n.role, n.kind) {
            (Role::Internet, _) => Some(icons::INTERNET),
            (_, Some(kind)) => Some(icons::for_kind(kind)),
            _ => None,
        };
        let text_x = if let Some(g) = glyph {
            s.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" font-family=\"{}\" font-size=\"22\" fill=\"{}\">{g}</text>\n",
                n.x + 12.0,
                n.y + NODE_H / 2.0 + 8.0,
                icons::SVG_FAMILY,
                accent(n.kind)
            ));
            ICON_SPACE
        } else {
            14.0
        };
        let ty = if n.subtitle.is_empty() { n.y + NODE_H / 2.0 + 5.0 } else { n.y + 22.0 };
        s.push_str(&format!(
            "<text x=\"{}\" y=\"{ty}\" font-size=\"13\" font-weight=\"600\" fill=\"#0F172A\">{}</text>\n",
            n.x + text_x,
            xml(&fit(&n.title, if glyph.is_some() { 21 } else { 26 }))
        ));
        if !n.subtitle.is_empty() {
            s.push_str(&format!(
                "<text x=\"{}\" y=\"{}\" font-size=\"11\" fill=\"#475569\">{}</text>\n",
                n.x + text_x,
                n.y + 40.0,
                xml(&fit(&n.subtitle, if glyph.is_some() { 26 } else { 32 }))
            ));
        }
    }
    s.push_str("</g>\n</svg>\n");
    s
}

// resvg et svg2pdf embarquent chacun leur `usvg` : l'arbre est construit avec celui du
// moteur qui le rend, par la même macro.
macro_rules! parse_svg {
    ($usvg:path, $svg:expr) => {{
        use $usvg as u;
        let mut opt = u::Options::default();
        let db = Arc::make_mut(&mut opt.fontdb);
        db.load_font_data(FONT_REGULAR.to_vec());
        db.load_font_data(FONT_SEMIBOLD.to_vec());
        db.load_font_data(icons::font_bytes().to_vec());
        u::Tree::from_str($svg, &opt).map_err(|e| e.to_string())
    }};
}

fn tree(svg: &str) -> Result<resvg::usvg::Tree, String> {
    parse_svg!(resvg::usvg, svg)
}

/// PNG en double résolution (net à l'écran comme à l'impression).
pub fn png(svg: &str) -> Result<Vec<u8>, String> {
    let tree = tree(svg)?;
    let size = tree.size();
    let scale = 2.0;
    let mut pixmap = resvg::tiny_skia::Pixmap::new((size.width() * scale) as u32, (size.height() * scale) as u32).ok_or("taille")?;
    resvg::render(&tree, resvg::tiny_skia::Transform::from_scale(scale, scale), &mut pixmap.as_mut());
    pixmap.encode_png().map_err(|e| e.to_string())
}

pub fn pdf(svg: &str) -> Result<Vec<u8>, String> {
    let tree: svg2pdf::usvg::Tree = parse_svg!(svg2pdf::usvg, svg)?;
    svg2pdf::to_pdf(&tree, svg2pdf::ConversionOptions::default(), svg2pdf::PageOptions::default()).map_err(|e| format!("{e:?}"))
}

/// Libellés traduits pour le rapport Markdown.
pub struct MdLabels<'a> {
    pub title: &'a str,
    pub summary: String,
    pub cols: [&'a str; 7],
    pub kind: &'a dyn Fn(Kind) -> String,
    /// Nom d'une nature de lien (étiquette des liens du schéma Mermaid).
    pub link: &'a dyn Fn(LinkKind) -> String,
    pub probable: &'a str,
    pub certain: &'a str,
    pub note: &'a str,
    /// Sections « DNS » et « voisins IPv6 » du rapport.
    pub info: MdInfoLabels<'a>,
    /// Analyse croisée (commutateurs, conflits…) : titre et constats déjà traduits.
    pub analysis_title: &'a str,
    pub analysis: &'a [String],
}

/// Libellés des sections d'informations réseau du rapport Markdown.
pub struct MdInfoLabels<'a> {
    pub dns_title: &'a str,
    pub ipv6_title: String,
    pub col_server: &'a str,
    pub col_where: &'a str,
    pub col_ipv6: &'a str,
    pub col_mac: &'a str,
    pub col_state: &'a str,
    pub dns_where: &'a dyn Fn(crate::netinfo::DnsKind) -> String,
}

pub fn markdown(result: &ScanResult, layout: &Layout, l: &MdLabels) -> String {
    let mut md = format!("# {}\n\n{}\n\n", l.title, l.summary);
    md.push_str(&format!("| {} |\n|{}\n", l.cols.join(" | "), "---|".repeat(l.cols.len())));
    for d in &result.devices {
        let ports = d.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} |\n",
            d.ip,
            d.mac,
            cell(d.vendor.as_deref()),
            cell(d.name.as_deref()),
            (l.kind)(d.kind),
            if d.certain { l.certain } else { l.probable },
            ports
        ));
    }
    md.push_str("\n```mermaid\nflowchart TD\n");
    for (i, n) in layout.nodes.iter().enumerate() {
        let label = if n.subtitle.is_empty() { n.title.clone() } else { format!("{}<br/>{}", n.title, n.subtitle) };
        md.push_str(&format!("  n{i}[\"{}\"]\n", label.replace('"', "'")));
    }
    for e in &layout.edges {
        let arrow = if e.probable { "-.->" } else { "-->" };
        // Étiquette de la nature du lien quand elle est connue ou déduite.
        let label = if e.info.kind == LinkKind::Unknown { String::new() } else { format!("|{}|", (l.link)(e.info.kind).replace('|', "/")) };
        md.push_str(&format!("  n{} {arrow}{label} n{}\n", e.from, e.to));
    }
    md.push_str("```\n\n");
    let i = &l.info;
    if !result.dns.is_empty() {
        md.push_str(&format!("## {}\n\n| {} | {} |\n|---|---|\n", i.dns_title, i.col_server, i.col_where));
        for s in &result.dns {
            let name = s.name.as_deref().map(|n| format!(" ({})", cell(Some(n)))).unwrap_or_default();
            md.push_str(&format!("| {}{name} | {} |\n", s.addr, (i.dns_where)(s.kind)));
        }
        md.push('\n');
    }
    if !result.neighbors6.is_empty() {
        md.push_str(&format!("## {}\n\n| {} | {} | {} |\n|---|---|---|\n", i.ipv6_title, i.col_ipv6, i.col_mac, i.col_state));
        for n in &result.neighbors6 {
            md.push_str(&format!("| {} | {} | {} |\n", n.ip, n.mac, cell(Some(&n.state))));
        }
        md.push('\n');
    }
    if !l.analysis.is_empty() {
        md.push_str(&format!("## {}\n\n", l.analysis_title));
        for line in l.analysis {
            md.push_str(&format!("- {}\n", line.replace('|', "/")));
        }
        md.push('\n');
    }
    md.push_str(&format!("> {}\n", l.note));
    md
}

fn cell(v: Option<&str>) -> String {
    v.unwrap_or("").replace('|', "/")
}

/// Liste JSON complète (réseau + appareils), pour un autre outil.
pub fn json(result: &ScanResult) -> String {
    serde_json::to_string_pretty(result).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Device;
    use crate::topology::{layout, ClusterBy, Labels, LayoutKind};

    fn texts<'a>(title: &'a str, subtitle: &'a str) -> SvgText<'a> {
        SvgText { title, subtitle, link_label: &|k| format!("{k:?}"), tip: &|i| format!("{:?} <{:?}>", i.kind, i.clue) }
    }

    fn sample() -> (ScanResult, Layout) {
        use crate::device::classify;
        use crate::mac::Mac;
        let mk = |ip: &str, mac: &str, gw: bool, me: bool| {
            let mac = Mac::parse(mac).unwrap();
            let (kind, certain, link) = classify(&mac, None, &Default::default(), gw, me);
            Device { ip: ip.parse().unwrap(), mac, vendor: Some("Maker <&> Co".into()), name: None, ports: [80u16].into_iter().collect(), kind, certain, link, extra: Default::default(), link_info: Default::default() }
        };
        let devices = vec![mk("192.168.1.1", "00:11:22:33:44:01", true, false), mk("192.168.1.30", "DA:11:22:33:44:03", false, false)];
        let net = crate::scan::LocalNet::example();
        let labels = Labels { internet: "Internet", network_gear: "Gear", wifi: "Wi-Fi", undetermined: "?", upstream: "Up", unknown_vendor: "-", kind: &|k| format!("{k:?}"), unmanaged: "U", powerline_group: "P", extra_hop_group: "E", port: &|_, p| p.to_string() };
        let lay = layout(&devices, &labels, LayoutKind::Tree, ClusterBy::Subnet, None).normalized();
        (ScanResult { net, scope: "192.168.1.20/24".into(), devices, upstream: None, neighbors6: vec![], dns: vec![], dhcp: None, deduced: true, capture: None, switches: vec![], when: "2026-11-28 12:00".into() }, lay)
    }

    #[test]
    fn svg_is_valid_and_escaped() {
        let (_, lay) = sample();
        let s = svg(&lay, &texts("Réseau <test>", "sous-titre"));
        assert!(s.contains("Réseau &lt;test&gt;"));
        assert!(s.contains("stroke-dasharray"));
        assert!(tree(&s).is_ok());
    }

    /// Chaque mode d'affichage s'exporte en SVG valide, rendu en PNG, avec un nœud déplacé à la main.
    #[test]
    fn every_layout_mode_exports() {
        let (r, _) = sample();
        let labels = Labels { internet: "Internet", network_gear: "Gear", wifi: "Wi-Fi", undetermined: "?", upstream: "Up", unknown_vendor: "-", kind: &|k| format!("{k:?}"), unmanaged: "U", powerline_group: "P", extra_hop_group: "E", port: &|_, p| p.to_string() };
        for kind in LayoutKind::ALL {
            let mut off = crate::topology::Offsets::new();
            let base = layout(&r.devices, &labels, kind, ClusterBy::Vendor, None);
            off.insert(base.nodes[1].key.clone(), (-400.0, 90.0));
            let lay = base.with_offsets(&off).normalized();
            let s = svg(&lay, &texts("t", "s"));
            assert!(tree(&s).is_ok(), "{kind:?}");
            assert_eq!(&png(&s).unwrap()[1..4], b"PNG");
        }
    }

    #[test]
    fn png_and_pdf_render() {
        let (_, lay) = sample();
        let s = svg(&lay, &texts("Réseau", ""));
        let p = png(&s).unwrap();
        assert_eq!(&p[1..4], b"PNG");
        let d = pdf(&s).unwrap();
        assert!(d.starts_with(b"%PDF"));
    }

    #[test]
    fn markdown_has_table_and_mermaid() {
        let (r, lay) = sample();
        let l = MdLabels {
            title: "Réseau",
            summary: "2 appareils".into(),
            cols: ["IP", "MAC", "Fabricant", "Nom", "Type", "Certitude", "Ports"],
            kind: &|k| format!("{k:?}"),
            link: &|k| format!("{k:?}"),
            probable: "probable",
            certain: "sûr",
            note: "note",
            info: MdInfoLabels {
                dns_title: "DNS",
                ipv6_title: "IPv6".into(),
                col_server: "Serveur",
                col_where: "Où",
                col_ipv6: "IPv6",
                col_mac: "MAC",
                col_state: "État",
                dns_where: &|k| format!("{k:?}"),
            },
            analysis_title: "Analyse",
            analysis: &["Conflit 192.168.1.30".to_string()],
        };
        let mut r = r;
        r.dns.push(crate::netinfo::DnsServer { addr: "192.168.1.1".parse().unwrap(), kind: crate::netinfo::DnsKind::Gateway, name: Some("box|lan".into()) });
        r.neighbors6.push(crate::netinfo::Neighbor6 { ip: "fe80::1".parse().unwrap(), mac: crate::mac::Mac::parse("00:11:22:33:44:01").unwrap(), state: "Reachable".into() });
        let md = markdown(&r, &lay, &l);
        assert!(md.contains("## Analyse\n\n- Conflit 192.168.1.30\n"));
        assert!(md.contains("| 192.168.1.1 (box/lan) | Gateway |"));
        assert!(md.contains("| fe80::1 | 00:11:22:33:44:01 | Reachable |"));
        assert!(md.contains("| 192.168.1.1 | 00:11:22:33:44:01 |"));
        assert!(md.contains("```mermaid"));
        assert!(md.contains("-.->"));
    }
}
