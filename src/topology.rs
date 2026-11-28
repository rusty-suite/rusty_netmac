//! Disposition du schéma, commune à l'écran et aux exports (SVG, PNG, PDF).
//!
//! Internet → passerelle → colonnes de raccordement :
//!   - cet ordinateur (lien connu) ;
//!   - équipements réseau détectés (point d'accès, switch administrable…) ;
//!   - « Wi-Fi probable » (mobiles, objets connectés) ;
//!   - « raccordement indéterminé » : derrière un switch non administrable ou en Wi-Fi.
//! Un switch non administrable n'a ni adresse IP ni MAC visible : il n'est jamais
//! affirmé, seulement suggéré par des liens en pointillés (« probable »).

use crate::device::{Device, Kind, Link};

pub const NODE_W: f32 = 210.0;
pub const NODE_H: f32 = 54.0;
pub const GAP_X: f32 = 30.0;
pub const GAP_Y: f32 = 26.0;
pub const MARGIN: f32 = 24.0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Internet,
    Device,
    /// En-tête de colonne (« Wi-Fi probable »…), sans appareil réel.
    Group,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    pub x: f32,
    pub y: f32,
    pub title: String,
    pub subtitle: String,
    pub role: Role,
    pub kind: Option<Kind>,
    /// Index dans la liste des appareils (pour la sélection à l'écran).
    pub device: Option<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    /// Lien déduit, non vérifiable : tracé en pointillés.
    pub probable: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub width: f32,
    pub height: f32,
}

/// Textes des en-têtes (traduits par l'appelant).
pub struct Labels<'a> {
    pub internet: &'a str,
    pub network_gear: &'a str,
    pub wifi: &'a str,
    pub undetermined: &'a str,
    pub kind: &'a dyn Fn(Kind) -> String,
}

/// Tracé d'un lien (points successifs). Entre colonnes : coude par le milieu. Dans une
/// même colonne (en-tête vers appareils empilés) : le lien longe la gauche de la colonne
/// et entre par le côté, pour ne jamais traverser les cadres intermédiaires.
pub fn route(a: &Node, b: &Node) -> Vec<(f32, f32)> {
    if (a.x - b.x).abs() < 1.0 && b.y > a.y + NODE_H {
        let rail = a.x - GAP_X / 2.5;
        let start = (a.x + 20.0, a.y + NODE_H);
        let turn = a.y + NODE_H + GAP_Y / 2.0;
        let mid = b.y + NODE_H / 2.0;
        vec![start, (start.0, turn), (rail, turn), (rail, mid), (b.x, mid)]
    } else {
        let (x1, y1) = (a.x + NODE_W / 2.0, a.y + NODE_H);
        let (x2, y2) = (b.x + NODE_W / 2.0, b.y);
        let mid = (y1 + y2) / 2.0;
        vec![(x1, y1), (x1, mid), (x2, mid), (x2, y2)]
    }
}

pub fn layout(devices: &[Device], l: &Labels) -> Layout {
    let mut out = Layout::default();
    let router = devices.iter().position(|d| d.kind == Kind::Router);

    // Colonnes : (en-tête éventuel, appareils).
    let pick = |f: &dyn Fn(&Device) -> bool| -> Vec<usize> {
        devices.iter().enumerate().filter(|(_, d)| f(d)).map(|(i, _)| i).collect()
    };
    let columns: Vec<(Option<&str>, Vec<usize>, bool)> = vec![
        (None, pick(&|d| d.kind == Kind::ThisComputer), false),
        (Some(l.network_gear), pick(&|d| d.kind == Kind::NetworkGear), true),
        (Some(l.wifi), pick(&|d| d.link == Link::WifiProbable && d.kind != Kind::NetworkGear), true),
        (Some(l.undetermined), pick(&|d| d.link == Link::Undetermined && d.kind != Kind::NetworkGear), true),
    ]
    .into_iter()
    .filter(|(_, items, _)| !items.is_empty())
    .collect();

    let ncols = columns.len().max(1) as f32;
    let width = MARGIN * 2.0 + ncols * NODE_W + (ncols - 1.0) * GAP_X;
    let center = width / 2.0 - NODE_W / 2.0;
    let device_node = |i: usize, x: f32, y: f32| {
        let d = &devices[i];
        let mut sub = format!("{} · {}", d.ip, (l.kind)(d.kind));
        if !d.certain {
            sub.push_str(" ?");
        }
        Node { x, y, title: d.title(), subtitle: sub, role: Role::Device, kind: Some(d.kind), device: Some(i) }
    };

    out.nodes.push(Node { x: center, y: MARGIN, title: l.internet.into(), subtitle: String::new(), role: Role::Internet, kind: None, device: None });
    let top = match router {
        Some(r) => {
            out.nodes.push(device_node(r, center, MARGIN + NODE_H + GAP_Y));
            out.edges.push(Edge { from: 0, to: 1, probable: false });
            1
        }
        None => 0,
    };
    let row2 = MARGIN + 2.0 * (NODE_H + GAP_Y);
    let mut bottom = row2;
    for (c, (header, items, probable)) in columns.iter().enumerate() {
        let x = MARGIN + c as f32 * (NODE_W + GAP_X);
        let mut y = row2;
        let parent = match header {
            Some(h) => {
                let idx = out.nodes.len();
                out.nodes.push(Node { x, y, title: (*h).into(), subtitle: String::new(), role: Role::Group, kind: None, device: None });
                out.edges.push(Edge { from: top, to: idx, probable: *probable });
                y += NODE_H + GAP_Y;
                idx
            }
            None => top,
        };
        for &i in items {
            let idx = out.nodes.len();
            out.nodes.push(device_node(i, x, y));
            out.edges.push(Edge { from: parent, to: idx, probable: header.is_some() && devices[i].link != Link::Known });
            y += NODE_H + GAP_Y;
        }
        bottom = bottom.max(y);
    }
    out.width = width;
    out.height = bottom - GAP_Y + MARGIN;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::classify;
    use crate::mac::Mac;

    fn dev(ip: &str, mac: &str, gateway: bool, me: bool) -> Device {
        let mac = Mac::parse(mac).unwrap();
        let (kind, certain, link) = classify(&mac, None, &Default::default(), gateway, me);
        Device { ip: ip.parse().unwrap(), mac, vendor: None, name: None, ports: Default::default(), kind, certain, link }
    }

    fn labels() -> Labels<'static> {
        Labels { internet: "Internet", network_gear: "Gear", wifi: "Wi-Fi", undetermined: "?", kind: &|k| format!("{k:?}") }
    }

    #[test]
    fn router_under_internet_and_groups_below() {
        let devices = vec![
            dev("192.168.1.1", "00:11:22:33:44:01", true, false),
            dev("192.168.1.20", "00:11:22:33:44:02", false, true),
            dev("192.168.1.30", "DA:11:22:33:44:03", false, false),
            dev("192.168.1.40", "00:11:22:33:44:04", false, false),
        ];
        let l = layout(&devices, &labels());
        assert_eq!(l.nodes[0].role, Role::Internet);
        assert_eq!(l.nodes[1].kind, Some(Kind::Router));
        // Internet→routeur, routeur→PC, routeur→Wi-Fi, Wi-Fi→téléphone, routeur→?, ?→inconnu
        assert_eq!(l.edges.len(), 6);
        assert_eq!(l.edges.iter().filter(|e| e.probable).count(), 4);
        assert!(l.nodes.iter().all(|n| n.x >= 0.0 && n.x + NODE_W <= l.width));
        assert!(l.nodes.iter().all(|n| n.y + NODE_H <= l.height));
    }

    #[test]
    fn stacked_children_are_reached_from_the_side() {
        let n = |x: f32, y: f32| Node { x, y, title: String::new(), subtitle: String::new(), role: Role::Device, kind: None, device: None };
        let (head, second) = (n(100.0, 0.0), n(100.0, 2.0 * (NODE_H + GAP_Y)));
        let pts = route(&head, &second);
        // Le rail passe à gauche de la colonne et le lien entre par le bord gauche.
        assert!(pts.iter().any(|p| p.0 < 100.0));
        assert_eq!(*pts.last().unwrap(), (100.0, second.y + NODE_H / 2.0));
    }

    #[test]
    fn empty_network_still_has_internet() {
        let l = layout(&[], &labels());
        assert_eq!(l.nodes.len(), 1);
        assert!(l.width > 0.0 && l.height > 0.0);
    }
}
