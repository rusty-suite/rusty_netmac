//! Disposition du schéma, commune à l'écran et aux exports (SVG, PNG, PDF).
//!
//! Le graphe (Internet → passerelle → groupes → appareils) est construit une fois, puis
//! posé selon le mode d'affichage choisi :
//!   - arbre : passerelle en haut, groupes de raccordement dessous ;
//!   - clusters : appareils regroupés par sous-réseau, fabricant ou type ;
//!   - radial : passerelle au centre, anneaux concentriques ;
//!   - grille : appareils en tableau, sans liens individuels.
//! Un switch non administrable n'a ni adresse IP ni MAC visible : il n'est jamais
//! affirmé, seulement suggéré par des liens en pointillés (« probable »).
//! Tout le calcul est pur (aucun accès à l'écran) pour rester testable.

use crate::device::{Device, Kind, Link};
use crate::links::{Clue, Confidence, GroupHint, LinkInfo, LinkKind};
use std::net::Ipv4Addr;
use std::collections::HashMap;

pub const NODE_W: f32 = 210.0;
pub const NODE_H: f32 = 54.0;
pub const GAP_X: f32 = 30.0;
pub const GAP_Y: f32 = 26.0;
pub const MARGIN: f32 = 24.0;
/// Retrait du texte d'un cadre qui porte une icône (même valeur à l'écran et dans les exports).
pub const ICON_SPACE: f32 = 42.0;
pub const MIN_ZOOM: f32 = 0.08;
pub const MAX_ZOOM: f32 = 3.0;
/// Enfants feuilles empilés par colonne avant d'ouvrir une nouvelle colonne.
const MAX_STACK: usize = 8;
/// Au-delà de ce nombre d'enfants feuilles, on les empile en colonnes plutôt qu'en ligne.
const MAX_ROW_LEAVES: usize = 3;
/// Aplatissement vertical des anneaux du mode radial (les écrans sont plus larges que hauts).
const RADIAL_SQUASH: f32 = 0.62;

/// Mode d'affichage du schéma.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LayoutKind {
    #[default]
    Tree,
    Clusters,
    Radial,
    Grid,
}

impl LayoutKind {
    pub const ALL: [LayoutKind; 4] = [LayoutKind::Tree, LayoutKind::Clusters, LayoutKind::Radial, LayoutKind::Grid];

    /// Clé de langue du libellé.
    pub fn key(self) -> &'static str {
        match self {
            LayoutKind::Tree => "layout.tree",
            LayoutKind::Clusters => "layout.clusters",
            LayoutKind::Radial => "layout.radial",
            LayoutKind::Grid => "layout.grid",
        }
    }
}

/// Critère de regroupement du mode clusters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ClusterBy {
    #[default]
    Subnet,
    Vendor,
    Kind,
}

impl ClusterBy {
    pub const ALL: [ClusterBy; 3] = [ClusterBy::Subnet, ClusterBy::Vendor, ClusterBy::Kind];

    pub fn key(self) -> &'static str {
        match self {
            ClusterBy::Subnet => "layout.by_subnet",
            ClusterBy::Vendor => "layout.by_vendor",
            ClusterBy::Kind => "layout.by_kind",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Internet,
    Device,
    /// En-tête de groupe (« Wi-Fi probable », cluster…), sans appareil réel.
    Group,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// Identifiant stable d'un tracé à l'autre : sert à mémoriser les déplacements manuels.
    pub key: String,
    pub x: f32,
    pub y: f32,
    pub title: String,
    pub subtitle: String,
    pub role: Role,
    pub kind: Option<Kind>,
    /// Index dans la liste des appareils (pour la sélection à l'écran).
    pub device: Option<usize>,
}

/// Forme du tracé d'un lien.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteStyle {
    /// Coude par le milieu, du bas du parent vers le haut de l'enfant.
    Elbow,
    /// Le lien longe la gauche de la colonne d'enfants empilés et entre par le côté,
    /// pour ne jamais traverser les cadres intermédiaires.
    Rail,
    /// Droite entre les bords des deux cadres (radial, ou nœud déplacé à la main).
    Straight,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Edge {
    pub from: usize,
    pub to: usize,
    /// Lien déduit, non vérifiable : tracé en pointillés.
    pub probable: bool,
    /// Nature du lien, confiance et indice (info-bulle, couleur du trait).
    pub info: LinkInfo,
    pub route: RouteStyle,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Layout {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub width: f32,
    pub height: f32,
}

/// Déplacements manuels : clé de nœud → décalage (x, y) en unités du schéma.
pub type Offsets = HashMap<String, (f32, f32)>;

impl Layout {
    /// Copie où les nœuds déplacés à la main sont décalés (affichage et exports).
    pub fn with_offsets(&self, offsets: &Offsets) -> Layout {
        let mut out = self.clone();
        for n in &mut out.nodes {
            if let Some((dx, dy)) = offsets.get(&n.key) {
                n.x += dx;
                n.y += dy;
            }
        }
        out.refresh_size();
        out
    }

    /// Rectangle englobant les nœuds : (min_x, min_y, max_x, max_y).
    pub fn bounds(&self) -> (f32, f32, f32, f32) {
        if self.nodes.is_empty() {
            return (0.0, 0.0, NODE_W, NODE_H);
        }
        self.nodes.iter().fold((f32::MAX, f32::MAX, f32::MIN, f32::MIN), |b, n| {
            (b.0.min(n.x), b.1.min(n.y), b.2.max(n.x + NODE_W), b.3.max(n.y + NODE_H))
        })
    }

    /// Recale tout pour que le coin haut gauche soit à la marge, puis met la taille à jour.
    /// Les exports partent de là : image de la taille exacte du schéma.
    pub fn normalized(mut self) -> Layout {
        let (x0, y0, _, _) = self.bounds();
        for n in &mut self.nodes {
            n.x += MARGIN - x0;
            n.y += MARGIN - y0;
        }
        self.refresh_size();
        self
    }

    fn refresh_size(&mut self) {
        let (_, _, x1, y1) = self.bounds();
        self.width = x1 + MARGIN;
        self.height = y1 + MARGIN;
    }
}

/// Textes des en-têtes (traduits par l'appelant).
pub struct Labels<'a> {
    pub internet: &'a str,
    pub network_gear: &'a str,
    pub wifi: &'a str,
    pub undetermined: &'a str,
    pub upstream: &'a str,
    pub unknown_vendor: &'a str,
    pub kind: &'a dyn Fn(Kind) -> String,
    /// En-tête d'un port de commutateur partagé (« Switch non administrable probable »).
    pub unmanaged: &'a str,
    /// En-tête d'un groupe derrière un CPL sans adresse IP.
    pub powerline_group: &'a str,
    /// En-tête d'un groupe derrière un même équipement (latence).
    pub extra_hop_group: &'a str,
    /// Libellé d'un port : (adresse du commutateur, numéro de port de pont).
    pub port: &'a dyn Fn(Ipv4Addr, u16) -> String,
}

impl Labels<'_> {
    /// Titre et sous-titre de l'en-tête d'un équipement invisible.
    fn group_title(&self, hint: GroupHint, parent: Option<Ipv4Addr>) -> (String, String) {
        match (hint, parent) {
            (GroupHint::SwitchPort(p), Some(ip)) => (self.unmanaged.into(), (self.port)(ip, p)),
            (GroupHint::SwitchPort(p), None) => (self.unmanaged.into(), p.to_string()),
            (GroupHint::Powerline, _) => (self.powerline_group.into(), String::new()),
            (GroupHint::ExtraHop, _) => (self.extra_hop_group.into(), String::new()),
        }
    }
}

/// Lien de l'en-tête d'un équipement invisible vers ce qui le porte.
fn hint_link(hint: GroupHint) -> LinkInfo {
    match hint {
        GroupHint::SwitchPort(_) => LinkInfo::new(LinkKind::Cable, Confidence::Medium, Clue::SnmpSharedPort),
        GroupHint::Powerline => LinkInfo::new(LinkKind::Powerline, Confidence::Low, Clue::LatencyGroup),
        GroupHint::ExtraHop => LinkInfo::new(LinkKind::Unknown, Confidence::Low, Clue::LatencyGroup),
    }
}

/// Point du bord du cadre `n` dans la direction de `(tx, ty)` (centre à centre).
fn border_point(n: &Node, tx: f32, ty: f32) -> (f32, f32) {
    let (cx, cy) = (n.x + NODE_W / 2.0, n.y + NODE_H / 2.0);
    let (dx, dy) = (tx - cx, ty - cy);
    if dx == 0.0 && dy == 0.0 {
        return (cx, cy);
    }
    let t = ((NODE_W / 2.0) / dx.abs().max(f32::EPSILON)).min((NODE_H / 2.0) / dy.abs().max(f32::EPSILON));
    (cx + dx * t, cy + dy * t)
}

/// Tracé d'un lien (points successifs) selon sa forme. Un lien en coude ou en rail dont
/// l'enfant est remonté au-dessus du parent (déplacement manuel) devient une droite.
pub fn route(a: &Node, b: &Node, style: RouteStyle) -> Vec<(f32, f32)> {
    let below = b.y > a.y + NODE_H;
    match style {
        RouteStyle::Rail if below => {
            let rail = b.x - GAP_X / 2.5;
            let start = (a.x + NODE_W / 2.0, a.y + NODE_H);
            let turn = a.y + NODE_H + GAP_Y / 2.0;
            let mid = b.y + NODE_H / 2.0;
            vec![start, (start.0, turn), (rail, turn), (rail, mid), (b.x, mid)]
        }
        RouteStyle::Elbow if below => {
            let (x1, y1) = (a.x + NODE_W / 2.0, a.y + NODE_H);
            let (x2, y2) = (b.x + NODE_W / 2.0, b.y);
            let mid = (y1 + y2) / 2.0;
            vec![(x1, y1), (x1, mid), (x2, mid), (x2, y2)]
        }
        _ => {
            let (bc, ac) = ((b.x + NODE_W / 2.0, b.y + NODE_H / 2.0), (a.x + NODE_W / 2.0, a.y + NODE_H / 2.0));
            vec![border_point(a, bc.0, bc.1), border_point(b, ac.0, ac.1)]
        }
    }
}

/// Distance d'un point à une ligne brisée (survol d'un lien à la souris).
pub fn distance_to_polyline(pts: &[(f32, f32)], p: (f32, f32)) -> f32 {
    pts.windows(2)
        .map(|w| {
            let ((x1, y1), (x2, y2)) = (w[0], w[1]);
            let (dx, dy) = (x2 - x1, y2 - y1);
            let len2 = dx * dx + dy * dy;
            let t = if len2 == 0.0 { 0.0 } else { (((p.0 - x1) * dx + (p.1 - y1) * dy) / len2).clamp(0.0, 1.0) };
            ((p.0 - (x1 + t * dx)).powi(2) + (p.1 - (y1 + t * dy)).powi(2)).sqrt()
        })
        .fold(f32::MAX, f32::min)
}

/// Zoom et décalage qui font tenir tout le schéma dans la zone disponible, centré.
/// Le zoom est borné pour ne pas agrandir un petit schéma à l'excès.
pub fn fit_view(bounds: (f32, f32, f32, f32), avail_w: f32, avail_h: f32, max_zoom: f32) -> (f32, (f32, f32)) {
    let (w, h) = ((bounds.2 - bounds.0 + 2.0 * MARGIN).max(1.0), (bounds.3 - bounds.1 + 2.0 * MARGIN).max(1.0));
    let zoom = (avail_w / w).min(avail_h / h).clamp(MIN_ZOOM, max_zoom);
    let pan_x = (avail_w - (bounds.2 - bounds.0) * zoom) / 2.0 - bounds.0 * zoom;
    let pan_y = (avail_h - (bounds.3 - bounds.1) * zoom) / 2.0 - bounds.1 * zoom;
    (zoom, (pan_x, pan_y))
}

// ── Construction du graphe ────────────────────────────────────────────────────

/// Graphe non positionné : nœuds (positions à 0) et liens (parent, enfant, probable).
struct Graph {
    nodes: Vec<Node>,
    links: Vec<(usize, usize, LinkInfo)>,
}

impl Graph {
    fn push(&mut self, node: Node) -> usize {
        self.nodes.push(node);
        self.nodes.len() - 1
    }
}

fn blank(key: String, title: String, role: Role) -> Node {
    Node { key, x: 0.0, y: 0.0, title, subtitle: String::new(), role, kind: None, device: None }
}

fn device_node(devices: &[Device], i: usize, l: &Labels) -> Node {
    let d = &devices[i];
    let mut sub = format!("{} · {}", d.ip, (l.kind)(d.kind));
    if !d.certain {
        sub.push_str(" ?");
    }
    Node { subtitle: sub, kind: Some(d.kind), device: Some(i), ..blank(format!("dev:{}@{}", d.mac, d.ip), d.title(), Role::Device) }
}

/// Étiquette de cluster d'un appareil selon le critère choisi.
pub fn cluster_label(d: &Device, by: ClusterBy, l: &Labels) -> String {
    match by {
        ClusterBy::Subnet => {
            let o = d.ip.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        ClusterBy::Vendor => d.vendor.clone().unwrap_or_else(|| l.unknown_vendor.to_string()),
        ClusterBy::Kind => (l.kind)(d.kind),
    }
}

/// Lien certain de la passerelle vers Internet (route par défaut du système).
fn gateway_link() -> LinkInfo {
    LinkInfo::new(LinkKind::Cable, Confidence::Certain, Clue::Gateway)
}

/// Lien d'un en-tête de groupe : un regroupement, pas un lien mesuré.
fn group_link(kind: LinkKind) -> LinkInfo {
    let clue = if kind == LinkKind::Wifi { Clue::TypicalWifi } else { Clue::NoClue };
    LinkInfo::new(kind, Confidence::Low, clue)
}

fn build(devices: &[Device], l: &Labels, kind: LayoutKind, by: ClusterBy, upstream: Option<Ipv4Addr>) -> Graph {
    let mut g = Graph { nodes: vec![], links: vec![] };
    g.push(blank("internet".into(), l.internet.into(), Role::Internet));
    // Double NAT : un routeur privé entre Internet et la passerelle.
    let entry = match upstream {
        Some(ip) => {
            let idx = g.push(Node { subtitle: ip.to_string(), kind: Some(Kind::Router), ..blank("upstream".into(), l.upstream.into(), Role::Device) });
            g.links.push((0, idx, LinkInfo::new(LinkKind::Unknown, Confidence::Medium, Clue::DoubleNat)));
            idx
        }
        None => 0,
    };
    let router = devices.iter().position(|d| d.kind == Kind::Router);
    let top = match router {
        Some(r) => {
            let idx = g.push(device_node(devices, r, l));
            g.links.push((entry, idx, if upstream.is_some() { LinkInfo::new(LinkKind::Cable, Confidence::Medium, Clue::DoubleNat) } else { gateway_link() }));
            idx
        }
        None => entry,
    };
    let others: Vec<usize> = (0..devices.len()).filter(|i| Some(*i) != router).collect();
    match kind {
        LayoutKind::Grid => {
            // Un tableau sans liens individuels : ils n'apporteraient que du bruit.
            for i in others {
                g.push(device_node(devices, i, l));
            }
        }
        LayoutKind::Clusters => {
            // Groupes triés par libellé ; chacun est un en-tête rattaché à la passerelle.
            let mut groups: Vec<(String, Vec<usize>)> = vec![];
            for i in others {
                let label = cluster_label(&devices[i], by, l);
                match groups.iter_mut().find(|(k, _)| *k == label) {
                    Some((_, v)) => v.push(i),
                    None => groups.push((label, vec![i])),
                }
            }
            groups.sort_by(|a, b| a.0.cmp(&b.0));
            for (label, items) in groups {
                let head = g.push(blank(format!("grp:{label}"), format!("{label} ({})", items.len()), Role::Group));
                g.links.push((top, head, LinkInfo::default()));
                for i in items {
                    let idx = g.push(device_node(devices, i, l));
                    g.links.push((head, idx, devices[i].link_info));
                }
            }
        }
        LayoutKind::Tree | LayoutKind::Radial => {
            // Raccordement : cet ordinateur (connu), équipements réseau, Wi-Fi probable,
            // indéterminé. Chaque colonne non vide a son en-tête.
            // Appareils déduits « derrière » un CPL ou un répéteur présent : rattachés à lui,
            // pas à une colonne.
            let has_ip = |ip: Ipv4Addr| devices.iter().any(|d| d.ip == ip);
            let behind = |d: &Device| d.link_info.behind.filter(|ip| has_ip(*ip));
            // Groupe sans point de passage visible (CPL sans IP, latence) : sous son en-tête.
            let floating = |d: &Device| behind(d).is_none() && d.link_info.group.is_some();
            let pick = |f: &dyn Fn(&Device) -> bool| -> Vec<usize> {
                others.iter().copied().filter(|i| behind(&devices[*i]).is_none() && !floating(&devices[*i]) && f(&devices[*i])).collect()
            };
            let is_gear = |d: &Device| matches!(d.kind, Kind::NetworkGear | Kind::Switch);
            let columns: Vec<(Option<&str>, LinkKind, Vec<usize>)> = vec![
                (None, LinkKind::Unknown, pick(&|d| d.kind == Kind::ThisComputer)),
                (Some(l.network_gear), LinkKind::Unknown, pick(&|d| is_gear(d))),
                (Some(l.wifi), LinkKind::Wifi, pick(&|d| d.link == Link::WifiProbable && !is_gear(d))),
                (Some(l.undetermined), LinkKind::Unknown, pick(&|d| d.link == Link::Undetermined && !is_gear(d))),
            ];
            let mut index_of = std::collections::HashMap::new();
            if let Some(r) = router {
                index_of.insert(devices[r].ip, top);
            }
            for (header, group_kind, items) in columns.into_iter().filter(|(_, _, v)| !v.is_empty()) {
                let parent = match header {
                    Some(h) => {
                        let idx = g.push(blank(format!("grp:{h}"), h.into(), Role::Group));
                        g.links.push((top, idx, group_link(group_kind)));
                        idx
                    }
                    None => top,
                };
                for i in items {
                    let idx = g.push(device_node(devices, i, l));
                    index_of.insert(devices[i].ip, idx);
                    g.links.push((parent, idx, devices[i].link_info));
                }
            }
            // Groupes flottants : un en-tête par sorte, rattaché à la passerelle.
            let mut floating_heads: HashMap<GroupHint, usize> = HashMap::new();
            for &i in others.iter().filter(|i| floating(&devices[**i])) {
                let Some(hint) = devices[i].link_info.group else { continue };
                let head = *floating_heads.entry(hint).or_insert_with(|| {
                    let (title, subtitle) = l.group_title(hint, None);
                    let idx = g.push(Node { subtitle, ..blank(format!("grp:float:{hint:?}"), title, Role::Group) });
                    g.links.push((top, idx, hint_link(hint)));
                    idx
                });
                let idx = g.push(device_node(devices, i, l));
                index_of.insert(devices[i].ip, idx);
                g.links.push((head, idx, devices[i].link_info));
            }
            // Appareils « derrière » un autre : placés quand leur parent l'est déjà (un
            // commutateur peut être derrière un autre), en plusieurs passes ; un parent jamais
            // placé (boucle) laisse l'appareil sous la passerelle.
            let mut members: HashMap<(Ipv4Addr, GroupHint), usize> = HashMap::new();
            for &i in &others {
                if let (Some(p), Some(h)) = (behind(&devices[i]), devices[i].link_info.group) {
                    *members.entry((p, h)).or_default() += 1;
                }
            }
            let mut heads: HashMap<(Ipv4Addr, GroupHint), usize> = HashMap::new();
            let mut pending: Vec<usize> = others.iter().copied().filter(|i| behind(&devices[*i]).is_some()).collect();
            loop {
                let before = pending.len();
                let mut rest = vec![];
                for i in pending {
                    let parent_ip = behind(&devices[i]).unwrap_or(Ipv4Addr::UNSPECIFIED);
                    match index_of.get(&parent_ip).copied() {
                        Some(parent) => {
                            let mut attach = parent;
                            // Plusieurs appareils sur le même équipement invisible : un en-tête.
                            if let Some(hint) = devices[i].link_info.group.filter(|h| members.get(&(parent_ip, *h)).copied().unwrap_or(0) >= 2) {
                                attach = *heads.entry((parent_ip, hint)).or_insert_with(|| {
                                    let (title, subtitle) = l.group_title(hint, Some(parent_ip));
                                    let idx = g.push(Node { subtitle, ..blank(format!("grp:{parent_ip}:{hint:?}"), title, Role::Group) });
                                    g.links.push((parent, idx, hint_link(hint)));
                                    idx
                                });
                            }
                            let idx = g.push(device_node(devices, i, l));
                            index_of.insert(devices[i].ip, idx);
                            g.links.push((attach, idx, devices[i].link_info));
                        }
                        None => rest.push(i),
                    }
                }
                pending = rest;
                if pending.is_empty() || pending.len() == before {
                    break;
                }
            }
            for i in pending {
                let idx = g.push(device_node(devices, i, l));
                g.links.push((top, idx, devices[i].link_info));
            }
        }
    }
    g
}

// ── Placement ────────────────────────────────────────────────────────────────

fn children_of(g: &Graph) -> Vec<Vec<usize>> {
    let mut kids = vec![vec![]; g.nodes.len()];
    for (p, c, _) in &g.links {
        kids[*p].push(*c);
    }
    kids
}

/// Racines du graphe : nœuds sans parent (Internet, ou appareils isolés de la grille).
fn roots(g: &Graph) -> Vec<usize> {
    let mut has_parent = vec![false; g.nodes.len()];
    for (_, c, _) in &g.links {
        has_parent[*c] = true;
    }
    (0..g.nodes.len()).filter(|i| !has_parent[*i]).collect()
}

/// Les enfants forment-ils un bloc de feuilles à empiler en colonnes ?
fn is_leaf_block(kids: &[Vec<usize>], n: usize) -> bool {
    kids[n].len() > MAX_ROW_LEAVES && kids[n].iter().all(|c| kids[*c].is_empty())
}

fn block_width(count: usize) -> f32 {
    count.div_ceil(MAX_STACK) as f32 * (NODE_W + GAP_X) - GAP_X
}

/// Largeur occupée par le sous-arbre de `n`.
fn subtree_width(kids: &[Vec<usize>], n: usize) -> f32 {
    if kids[n].is_empty() {
        return NODE_W;
    }
    let inner = if is_leaf_block(kids, n) {
        block_width(kids[n].len())
    } else {
        kids[n].iter().map(|c| subtree_width(kids, *c)).sum::<f32>() + (kids[n].len() - 1) as f32 * GAP_X
    };
    inner.max(NODE_W)
}

/// Pose le sous-arbre de `n` dans l'intervalle commençant à `left`, à la hauteur `y`.
/// Renvoie le bas du sous-arbre.
fn place_tree(g: &mut Graph, kids: &[Vec<usize>], rail: &mut [bool], n: usize, left: f32, y: f32) -> f32 {
    let w = subtree_width(kids, n);
    g.nodes[n].x = left + (w - NODE_W) / 2.0;
    g.nodes[n].y = y;
    let mut bottom = y + NODE_H;
    let child_y = y + NODE_H + GAP_Y;
    if is_leaf_block(kids, n) {
        let start = left + (w - block_width(kids[n].len())) / 2.0;
        for (i, &c) in kids[n].iter().enumerate() {
            g.nodes[c].x = start + (i / MAX_STACK) as f32 * (NODE_W + GAP_X);
            g.nodes[c].y = child_y + (i % MAX_STACK) as f32 * (NODE_H + GAP_Y);
            rail[c] = true;
            bottom = bottom.max(g.nodes[c].y + NODE_H);
        }
    } else if !kids[n].is_empty() {
        let total = kids[n].iter().map(|c| subtree_width(kids, *c)).sum::<f32>() + (kids[n].len() - 1) as f32 * GAP_X;
        let mut x = left + (w - total) / 2.0;
        for &c in &kids[n] {
            bottom = bottom.max(place_tree(g, kids, rail, c, x, child_y));
            x += subtree_width(kids, c) + GAP_X;
        }
    }
    bottom
}

fn tree_positions(g: &mut Graph, kids: &[Vec<usize>]) -> Vec<bool> {
    let mut rail = vec![false; g.nodes.len()];
    let mut x = 0.0;
    for r in roots(g) {
        place_tree(g, kids, &mut rail, r, x, 0.0);
        x += subtree_width(kids, r) + GAP_X;
    }
    rail
}

/// Nombre de feuilles sous `n` (au moins 1) : détermine la part d'angle du nœud.
fn leaves(kids: &[Vec<usize>], n: usize) -> usize {
    if kids[n].is_empty() {
        1
    } else {
        kids[n].iter().map(|c| leaves(kids, *c)).sum()
    }
}

/// Anneaux concentriques : chaque profondeur a sa demi-largeur, assez grande pour que les
/// cadres de l'anneau ne se chevauchent pas ; chaque sous-arbre reçoit un secteur d'angle
/// proportionnel à son nombre de feuilles.
fn place_radial(g: &mut Graph, kids: &[Vec<usize>]) {
    let mut depth = vec![0usize; g.nodes.len()];
    let mut order = roots(g);
    let mut i = 0;
    while i < order.len() {
        let n = order[i];
        for &c in &kids[n] {
            depth[c] = depth[n] + 1;
            order.push(c);
        }
        i += 1;
    }
    let max_depth = depth.iter().copied().max().unwrap_or(0);
    let mut radius = vec![0.0f32; max_depth + 1];
    for d in 1..=max_depth {
        let count = depth.iter().filter(|x| **x == d).count() as f32;
        let needed = count * (NODE_W + 14.0) / (std::f32::consts::TAU * 0.82);
        radius[d] = needed.max(radius[d - 1] + NODE_W + 50.0);
    }
    fn walk(g: &mut Graph, kids: &[Vec<usize>], depth: &[usize], radius: &[f32], n: usize, a0: f32, a1: f32) {
        let mid = (a0 + a1) / 2.0;
        let r = radius[depth[n]];
        g.nodes[n].x = r * mid.cos() - NODE_W / 2.0;
        g.nodes[n].y = r * RADIAL_SQUASH * mid.sin() - NODE_H / 2.0;
        let total: usize = kids[n].iter().map(|c| leaves(kids, *c)).sum();
        let mut a = a0;
        for &c in &kids[n] {
            let span = (a1 - a0) * leaves(kids, c) as f32 / total.max(1) as f32;
            walk(g, kids, depth, radius, c, a, a + span);
            a += span;
        }
    }
    // Départ à -90° : le premier secteur commence en haut.
    let start = -std::f32::consts::FRAC_PI_2;
    for r in roots(g) {
        walk(g, kids, &depth, &radius, r, start, start + std::f32::consts::TAU);
    }
}

/// Tableau : Internet et passerelle en haut, appareils dessous en lignes régulières
/// (proportions proches d'un écran 16:9).
fn place_grid(g: &mut Graph) {
    let rest: Vec<usize> = roots(g).into_iter().filter(|i| g.nodes[*i].role == Role::Device).collect();
    let cols = ((rest.len() as f32 * (NODE_H + GAP_Y) / (NODE_W + GAP_X) * 16.0 / 9.0).sqrt().round() as usize).clamp(1, rest.len().max(1));
    let row_w = cols as f32 * (NODE_W + GAP_X) - GAP_X;
    let mut y = 0.0;
    // Internet puis passerelle, centrés au-dessus du tableau.
    for i in 0..g.nodes.len() {
        if g.nodes[i].role == Role::Internet || g.links.iter().any(|(_, c, _)| *c == i) {
            g.nodes[i].x = (row_w - NODE_W) / 2.0;
            g.nodes[i].y = y;
            y += NODE_H + GAP_Y;
        }
    }
    for (k, &i) in rest.iter().enumerate() {
        g.nodes[i].x = (k % cols) as f32 * (NODE_W + GAP_X);
        g.nodes[i].y = y + (k / cols) as f32 * (NODE_H + GAP_Y);
    }
}

/// Schéma complet pour le mode demandé, positions normalisées (coin à la marge).
pub fn layout(devices: &[Device], l: &Labels, kind: LayoutKind, by: ClusterBy, upstream: Option<Ipv4Addr>) -> Layout {
    let mut g = build(devices, l, kind, by, upstream);
    let kids = children_of(&g);
    let rail = match kind {
        LayoutKind::Tree | LayoutKind::Clusters => tree_positions(&mut g, &kids),
        LayoutKind::Radial => {
            place_radial(&mut g, &kids);
            vec![false; g.nodes.len()]
        }
        LayoutKind::Grid => {
            place_grid(&mut g);
            vec![false; g.nodes.len()]
        }
    };
    let edges = g
        .links
        .iter()
        .map(|&(from, to, info)| {
            let route = match kind {
                LayoutKind::Radial => RouteStyle::Straight,
                _ if rail[to] => RouteStyle::Rail,
                _ => RouteStyle::Elbow,
            };
            Edge { from, to, probable: info.is_probable(), info, route }
        })
        .collect();
    Layout { nodes: g.nodes, edges, width: 0.0, height: 0.0 }.normalized()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::classify;
    use crate::mac::Mac;

    fn dev(ip: &str, mac: &str, gateway: bool, me: bool) -> Device {
        let mac = Mac::parse(mac).unwrap();
        let (kind, certain, link) = classify(&mac, None, &Default::default(), gateway, me);
        let mut d = Device { ip: ip.parse().unwrap(), mac, vendor: None, name: None, ports: Default::default(), kind, certain, link, extra: Default::default(), link_info: Default::default() };
        d.link_info = crate::links::base_link(&d, crate::scan::AdapterKind::Ethernet);
        d
    }

    fn labels() -> Labels<'static> {
        Labels {
            internet: "Internet",
            network_gear: "Gear",
            wifi: "Wi-Fi",
            undetermined: "?",
            upstream: "Up",
            unknown_vendor: "-",
            kind: &|k| format!("{k:?}"),
            unmanaged: "Unmanaged",
            powerline_group: "Behind powerline",
            extra_hop_group: "Behind box",
            port: &|ip, p| format!("{ip} port {p}"),
        }
    }

    fn sample() -> Vec<Device> {
        vec![
            dev("192.168.1.1", "00:11:22:33:44:01", true, false),
            dev("192.168.1.20", "00:11:22:33:44:02", false, true),
            dev("192.168.1.30", "DA:11:22:33:44:03", false, false),
            dev("192.168.1.40", "00:11:22:33:44:04", false, false),
        ]
    }

    fn many(n: usize) -> Vec<Device> {
        let mut v = vec![dev("192.168.1.1", "00:11:22:33:44:01", true, false)];
        for i in 0..n {
            v.push(dev(&format!("192.168.1.{}", 10 + i), &format!("00:11:22:33:55:{i:02x}"), false, false));
        }
        v
    }

    fn overlap(a: &Node, b: &Node) -> bool {
        a.x < b.x + NODE_W && b.x < a.x + NODE_W && a.y < b.y + NODE_H && b.y < a.y + NODE_H
    }

    fn no_overlap_and_inside(l: &Layout) {
        for (i, a) in l.nodes.iter().enumerate() {
            assert!(a.x >= 0.0 && a.y >= 0.0 && a.x + NODE_W <= l.width && a.y + NODE_H <= l.height, "{} hors du cadre", a.title);
            for b in &l.nodes[i + 1..] {
                assert!(!overlap(a, b), "{} chevauche {}", a.title, b.title);
            }
        }
    }

    #[test]
    fn tree_has_router_under_internet_and_groups_below() {
        let l = layout(&sample(), &labels(), LayoutKind::Tree, ClusterBy::Subnet, None);
        assert_eq!(l.nodes[0].role, Role::Internet);
        assert_eq!(l.nodes[1].kind, Some(Kind::Router));
        // Internet→routeur, routeur→PC, routeur→Wi-Fi, Wi-Fi→téléphone, routeur→?, ?→inconnu
        assert_eq!(l.edges.len(), 6);
        assert_eq!(l.edges.iter().filter(|e| e.probable).count(), 4);
        no_overlap_and_inside(&l);
    }

    #[test]
    fn every_mode_is_clean_for_small_and_large_networks() {
        for kind in LayoutKind::ALL {
            for n in [0, 1, 5, 12, 40] {
                let l = layout(&many(n), &labels(), kind, ClusterBy::Kind, None);
                assert_eq!(l.nodes.iter().filter(|x| x.role == Role::Device).count(), n + 1, "{kind:?} {n}");
                no_overlap_and_inside(&l);
                assert!(l.edges.iter().all(|e| e.from < l.nodes.len() && e.to < l.nodes.len()));
            }
        }
    }

    #[test]
    fn many_leaves_are_stacked_in_columns() {
        let l = layout(&many(40), &labels(), LayoutKind::Tree, ClusterBy::Subnet, None);
        // 40 appareils indéterminés : 5 colonnes de 8, pas une ligne de 40.
        assert!(l.width < 8.0 * (NODE_W + GAP_X));
        assert!(l.edges.iter().any(|e| e.route == RouteStyle::Rail));
    }

    #[test]
    fn clusters_group_by_the_chosen_criterion() {
        let mut devices = many(4);
        devices[3].ip = "10.0.0.7".parse().unwrap();
        let l = layout(&devices, &labels(), LayoutKind::Clusters, ClusterBy::Subnet, None);
        let heads: Vec<&str> = l.nodes.iter().filter(|n| n.role == Role::Group).map(|n| n.title.as_str()).collect();
        assert_eq!(heads, ["10.0.0.0/24 (1)", "192.168.1.0/24 (3)"]);
        let by_kind = layout(&devices, &labels(), LayoutKind::Clusters, ClusterBy::Kind, None);
        assert_eq!(by_kind.nodes.iter().filter(|n| n.role == Role::Group).count(), 1);
    }

    #[test]
    fn radial_links_are_straight() {
        let l = layout(&many(8), &labels(), LayoutKind::Radial, ClusterBy::Subnet, None);
        assert!(l.edges.iter().all(|e| e.route == RouteStyle::Straight));
    }

    #[test]
    fn grid_has_no_individual_links() {
        let l = layout(&many(10), &labels(), LayoutKind::Grid, ClusterBy::Subnet, None);
        assert_eq!(l.edges.len(), 1); // Internet → passerelle
        let xs: std::collections::BTreeSet<i32> = l.nodes.iter().map(|n| n.x as i32).collect();
        assert!(xs.len() > 1);
    }

    #[test]
    fn rail_route_reaches_a_stacked_child_from_the_side() {
        let n = |x: f32, y: f32| Node { x, y, ..blank("k".into(), String::new(), Role::Device) };
        let (head, second) = (n(100.0, 0.0), n(100.0, 2.0 * (NODE_H + GAP_Y)));
        let pts = route(&head, &second, RouteStyle::Rail);
        assert!(pts.iter().any(|p| p.0 < 100.0));
        assert_eq!(*pts.last().unwrap(), (100.0, second.y + NODE_H / 2.0));
    }

    #[test]
    fn a_child_moved_above_its_parent_gets_a_straight_link() {
        let n = |x: f32, y: f32| Node { x, y, ..blank("k".into(), String::new(), Role::Device) };
        let pts = route(&n(0.0, 300.0), &n(0.0, 0.0), RouteStyle::Elbow);
        assert_eq!(pts.len(), 2);
        assert!(pts[0].1 < 300.0 + NODE_H && pts[1].1 > 0.0); // sur les bords des cadres
    }

    #[test]
    fn offsets_move_nodes_and_grow_the_bounds() {
        let l = layout(&sample(), &labels(), LayoutKind::Tree, ClusterBy::Subnet, None);
        let mut off = Offsets::new();
        off.insert(l.nodes[1].key.clone(), (500.0, 40.0));
        let moved = l.with_offsets(&off);
        assert_eq!(moved.nodes[1].x, l.nodes[1].x + 500.0);
        assert!(moved.width > l.width);
        // Les exports recalent le schéma sur la marge.
        let n = moved.normalized();
        assert!(n.bounds().0 >= MARGIN - 0.01 && n.bounds().1 >= MARGIN - 0.01);
    }

    #[test]
    fn fit_view_centers_and_bounds_the_zoom() {
        let b = (0.0, 0.0, 1000.0, 500.0);
        let (z, (px, py)) = fit_view(b, 1000.0, 1000.0, 1.5);
        assert!(z < 1.0 && px >= 0.0 && py > 0.0);
        // Schéma minuscule : jamais agrandi au-delà du maximum.
        assert_eq!(fit_view((0.0, 0.0, 10.0, 10.0), 2000.0, 2000.0, 1.5).0, 1.5);
        // Schéma énorme : zoom plancher.
        assert_eq!(fit_view((0.0, 0.0, 1e6, 1e6), 100.0, 100.0, 1.5).0, MIN_ZOOM);
    }

    #[test]
    fn polyline_distance() {
        let line = [(0.0, 0.0), (10.0, 0.0), (10.0, 10.0)];
        assert_eq!(distance_to_polyline(&line, (5.0, 3.0)), 3.0);
        assert_eq!(distance_to_polyline(&line, (13.0, 5.0)), 3.0);
        assert_eq!(distance_to_polyline(&line, (-4.0, 3.0)), 5.0); // au-delà du début : distance au point
    }

    #[test]
    fn devices_behind_a_powerline_hang_under_it_and_double_nat_adds_a_node() {
        use crate::links::LinkInfo;
        let mut devices = many(2);
        devices[1].kind = Kind::Powerline;
        devices[1].link = Link::Undetermined;
        let behind_ip = devices[1].ip;
        devices[2].link_info = LinkInfo { behind: Some(behind_ip), ..LinkInfo::default() };
        let l = layout(&devices, &labels(), LayoutKind::Tree, ClusterBy::Subnet, Some("10.0.0.1".parse().unwrap()));
        let parent_of = |title_ip: &str| {
            let idx = l.nodes.iter().position(|n| n.subtitle.starts_with(title_ip)).unwrap();
            l.edges.iter().find(|e| e.to == idx).map(|e| l.nodes[e.from].subtitle.clone()).unwrap()
        };
        assert!(parent_of(&devices[2].ip.to_string()).starts_with(&behind_ip.to_string()));
        // Internet → routeur amont (10.0.0.1) → passerelle.
        assert_eq!(l.nodes[1].subtitle, "10.0.0.1");
        assert!(parent_of("192.168.1.1").starts_with("10.0.0.1"));
        no_overlap_and_inside(&l);
    }

    #[test]
    fn empty_network_still_has_internet() {
        let l = layout(&[], &labels(), LayoutKind::Tree, ClusterBy::Subnet, None);
        assert_eq!(l.nodes.len(), 1);
        assert!(l.width > 0.0 && l.height > 0.0);
    }

    #[test]
    fn switch_ports_and_floating_groups_get_probable_headers() {
        use crate::links::LinkInfo;
        let mut devices = many(6);
        let (sw, p1) = (devices[1].ip, devices[2].ip);
        devices[1].kind = Kind::Switch;
        // Commutateur 2 derrière le commutateur 1 (placé avant lui dans la liste : passes).
        devices[3].kind = Kind::Switch;
        let sw2 = devices[3].ip;
        devices[3].link_info = LinkInfo { behind: Some(sw), ..LinkInfo::default() };
        // Deux appareils sur le port 7 du commutateur 2 : en-tête « non administrable ».
        for d in &mut devices[4..6] {
            d.link_info = LinkInfo { behind: Some(sw2), group: Some(GroupHint::SwitchPort(7)), ..LinkInfo::default() };
        }
        // Un seul appareil sur un port : pas d'en-tête.
        devices[2].link_info = LinkInfo { behind: Some(sw), group: Some(GroupHint::SwitchPort(3)), ..LinkInfo::default() };
        // Groupe flottant derrière un CPL sans adresse.
        devices[6].link_info = LinkInfo { group: Some(GroupHint::Powerline), ..LinkInfo::default() };
        let l = layout(&devices, &labels(), LayoutKind::Tree, ClusterBy::Subnet, None);
        let parent_title = |ip: Ipv4Addr| {
            let idx = l.nodes.iter().position(|n| n.subtitle.starts_with(&format!("{ip} "))).unwrap();
            let e = l.edges.iter().find(|e| e.to == idx).unwrap();
            (l.nodes[e.from].title.clone(), l.nodes[e.from].subtitle.clone())
        };
        assert_eq!(parent_title(devices[4].ip), ("Unmanaged".to_string(), format!("{sw2} port 7")));
        assert_eq!(parent_title(devices[5].ip).0, "Unmanaged");
        assert!(parent_title(p1).1.starts_with(&sw.to_string()));
        assert!(parent_title(sw2).1.starts_with(&sw.to_string()));
        assert_eq!(parent_title(devices[6].ip).0, "Behind powerline");
        assert_eq!(l.nodes.iter().filter(|n| n.title == "Unmanaged").count(), 1);
        no_overlap_and_inside(&l);
    }
}
