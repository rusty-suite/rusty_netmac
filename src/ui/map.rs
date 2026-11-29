//! Carte du réseau : même disposition que les exports, dessinée avec les couleurs de
//! la charte ; liens en pointillés = déduits (« probable »).
//!
//! Le schéma occupe toute la place disponible et s'ajuste tout seul au redimensionnement
//! tant que l'utilisateur n'a pas pris la main. Ensuite : glisser le fond = déplacer la
//! vue, molette = zoom (centré sur le curseur), glisser un cadre = le déplacer.

use super::state_banners;
use crate::app::App;
use crate::device::Kind;
use crate::icons;
use crate::links::LinkKind;
use crate::topology::{self, ClusterBy, LayoutKind, Offsets, Role, ICON_SPACE, MAX_ZOOM, MIN_ZOOM, NODE_H, NODE_W};
use egui::{pos2, vec2, Rect, Stroke, Vec2};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text};

/// Zoom maximal de l'ajustement automatique : un petit réseau n'est pas gonflé à l'excès.
const FIT_MAX_ZOOM: f32 = 1.25;
/// Sensibilité de la molette (zoom exponentiel : régulier à toutes les échelles).
const WHEEL_ZOOM: f32 = 0.0015;
/// En dessous de ces zooms, on masque d'abord le sous-titre, puis tout le texte.
const HIDE_SUBTITLE_BELOW: f32 = 0.5;
const HIDE_TEXT_BELOW: f32 = 0.3;
const HIDE_ICON_BELOW: f32 = 0.2;

/// État de la vue, conservé d'une image à l'autre (pas enregistré : propre à la session).
pub struct MapState {
    pub zoom: f32,
    pub pan: Vec2,
    /// Ajustement automatique actif tant que l'utilisateur n'a ni déplacé ni zoomé.
    pub auto_fit: bool,
    /// Cadres déplacés à la main.
    pub offsets: Offsets,
    /// Ce qui a produit le schéma affiché : un changement remet la vue à zéro.
    signature: Option<(LayoutKind, ClusterBy, String)>,
}

impl Default for MapState {
    fn default() -> Self {
        Self { zoom: 1.0, pan: Vec2::ZERO, auto_fit: true, offsets: Offsets::new(), signature: None }
    }
}

fn accent(kind: Option<Kind>) -> egui::Color32 {
    match kind {
        Some(Kind::Router) => tk::ACCENT_RUST,
        Some(Kind::ThisComputer) => tk::ACCENT_TEAL,
        Some(Kind::NetworkGear) | Some(Kind::Switch) | Some(Kind::Repeater) | Some(Kind::Powerline) => tk::PROGRESS,
        Some(Kind::Phone) | Some(Kind::Iot) => tk::ZONE_STATUS,
        Some(Kind::Unknown) => tk::TEXT_MUTED,
        Some(_) => tk::SUCCESS,
        None => tk::BORDER_STRONG,
    }
}

/// Couleur d'un lien selon sa nature (charte : teintes déjà utilisées pour les types).
pub fn link_color(kind: LinkKind) -> egui::Color32 {
    match kind {
        LinkKind::Cable => tk::ACCENT_TEAL,
        LinkKind::Wifi => tk::ZONE_STATUS,
        LinkKind::Powerline => tk::ACCENT_RUST,
        LinkKind::Unknown => tk::BORDER_STRONG,
    }
}

/// Légende des liens : un échantillon de trait par nature.
fn legend(app: &App, ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        for kind in LinkKind::ALL {
            let (rect, _) = ui.allocate_exact_size(vec2(22.0, 12.0), egui::Sense::hover());
            let stroke = Stroke::new(2.0, link_color(kind));
            let (a, b) = (rect.left_center(), rect.right_center());
            if kind == LinkKind::Unknown {
                ui.painter().extend(egui::Shape::dashed_line(&[a, b], stroke, 4.0, 3.0));
            } else {
                ui.painter().line_segment([a, b], stroke);
            }
            ui.label(Text::Caption.rich(app.lang.t(kind.key())).color(tk::TEXT_SECONDARY));
            ui.add_space(tk::SPACE_2);
        }
    });
}

/// Police de la charte à l'échelle de la vue (taille bornée pour rester lisible).
fn scaled(font: egui::FontId, zoom: f32) -> egui::FontId {
    egui::FontId::new(font.size * zoom.clamp(0.5, 1.6), font.family)
}

/// Sélecteurs de mode, ajustement et remise en place.
fn toolbar(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.label(Text::Label.rich(lang.t("layout.title")).color(tk::TEXT_SECONDARY)).on_hover_text(lang.t("layout.hint"));
        let labels: Vec<String> = LayoutKind::ALL.iter().map(|k| lang.t(k.key())).collect();
        let mut idx = LayoutKind::ALL.iter().position(|k| *k == app.settings.layout).unwrap_or(0);
        if ui_kit::select(ui, "layout_kind", &mut idx, &labels) {
            app.settings.layout = LayoutKind::ALL[idx];
            changed = true;
        }
        if app.settings.layout == LayoutKind::Clusters {
            let labels: Vec<String> = ClusterBy::ALL.iter().map(|k| lang.t(k.key())).collect();
            let mut idx = ClusterBy::ALL.iter().position(|k| *k == app.settings.cluster_by).unwrap_or(0);
            if ui_kit::select(ui, "cluster_by", &mut idx, &labels) {
                app.settings.cluster_by = ClusterBy::ALL[idx];
                changed = true;
            }
        }
        if ui_kit::button(ui, &lang.t("layout.fit"), ButtonKind::Secondary).clicked() {
            app.map.auto_fit = true;
        }
        if ui_kit::button(ui, &lang.t("layout.reset"), ButtonKind::Secondary).clicked() {
            app.map.offsets.clear();
            app.map.auto_fit = true;
        }
        if !app.settings.placements.is_empty()
            && ui_kit::button(ui, &lang.tf("map.place_reset_all", &[("count", &app.settings.placements.len().to_string())]), ButtonKind::Secondary).clicked()
        {
            app.clear_placements();
        }
    });
    if changed {
        app.save_settings();
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    super::target::show(app, ui);
    if state_banners(app, ui) {
        return;
    }
    let Some(result) = &app.result else { return };
    ui.label(Text::Caption.rich(app.lang.tf(
        "map.summary",
        &[
            ("count", &result.devices.len().to_string()),
            ("network", &result.scope),
            ("interface", &result.net.interface),
            ("when", &result.when),
        ],
    )).color(tk::TEXT_SECONDARY));
    ui.label(Text::Caption.rich(app.lang.t("map.legend")).color(tk::TEXT_MUTED));
    legend(app, ui);
    toolbar(app, ui);

    // Nouveau balayage ou autre mode : on repart d'une vue ajustée, sans anciens déplacements.
    let signature = (app.settings.layout, app.settings.cluster_by, app.result.as_ref().map(|r| r.when.clone()).unwrap_or_default());
    if app.map.signature.as_ref() != Some(&signature) {
        app.map.signature = Some(signature);
        app.map.offsets.clear();
        app.map.auto_fit = true;
    }

    let base = app.layout();
    let layout = base.with_offsets(&app.map.offsets);
    let Some(result) = &app.result else { return };

    // Toute la place restante est au schéma.
    let rect = ui.available_rect_before_wrap();
    let canvas = ui.allocate_rect(rect, egui::Sense::click_and_drag());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 8.0, tk::BG_WINDOW);

    let state = &mut app.map;
    if state.auto_fit {
        let (zoom, (px, py)) = topology::fit_view(layout.bounds(), rect.width(), rect.height(), FIT_MAX_ZOOM);
        state.zoom = zoom;
        state.pan = vec2(px, py);
    }
    // Molette : zoom centré sur le curseur (le point sous la souris reste en place).
    if let Some(cursor) = canvas.hover_pos() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y) + ui.input(|i| (i.zoom_delta() - 1.0) * 400.0);
        if scroll != 0.0 {
            let new_zoom = (state.zoom * (scroll * WHEEL_ZOOM).exp()).clamp(MIN_ZOOM, MAX_ZOOM);
            let rel = cursor - rect.min;
            state.pan = rel - (rel - state.pan) * (new_zoom / state.zoom);
            state.zoom = new_zoom;
            state.auto_fit = false;
        }
    }
    // Glisser le fond : déplacer la vue.
    if canvas.dragged() {
        state.pan += canvas.drag_delta();
        state.auto_fit = false;
    }
    if canvas.hovered() {
        ui.ctx().set_cursor_icon(if canvas.dragged() { egui::CursorIcon::Grabbing } else { egui::CursorIcon::Grab });
    }
    let (zoom, pan) = (state.zoom, state.pan);
    let to_screen = |x: f32, y: f32| rect.min + pan + vec2(x, y) * zoom;

    let width = (1.5 * zoom).clamp(0.8, 2.5);
    let mut hovered_edge: Option<(f32, String)> = None;
    for e in &layout.edges {
        let pts: Vec<egui::Pos2> =
            topology::route(&layout.nodes[e.from], &layout.nodes[e.to], e.route).into_iter().map(|(x, y)| to_screen(x, y)).collect();
        let stroke = Stroke::new(width, link_color(e.info.kind));
        // Info-bulle du lien le plus proche du curseur (à 6 px près).
        if let Some(cursor) = canvas.hover_pos() {
            let screen: Vec<(f32, f32)> = pts.iter().map(|p| (p.x, p.y)).collect();
            let d = topology::distance_to_polyline(&screen, (cursor.x, cursor.y));
            if d <= 6.0 && hovered_edge.as_ref().map(|(best, _)| d < *best).unwrap_or(true) {
                hovered_edge = Some((d, app.link_tip(&e.info)));
            }
        }
        for w in pts.windows(2) {
            if e.probable {
                painter.extend(egui::Shape::dashed_line(w, stroke, 6.0 * zoom.max(0.5), 5.0 * zoom.max(0.5)));
            } else {
                painter.line_segment([w[0], w[1]], stroke);
            }
        }
    }

    if let Some((_, tip)) = hovered_edge {
        canvas.clone().on_hover_text_at_pointer(tip);
    }
    let mut dragged: Option<(String, Vec2)> = None;
    // Placement demandé (menu ou dépôt) : (MAC de l'appareil, MAC du parent ou `None` pour annuler).
    let mut place: Option<(String, Option<String>)> = None;
    let mut node_rects: Vec<(Rect, Option<usize>)> = vec![];
    let mut dropped: Option<(String, usize)> = None;
    for n in &layout.nodes {
        let r = Rect::from_min_size(to_screen(n.x, n.y), vec2(NODE_W, NODE_H) * zoom);
        if !r.intersects(rect) {
            continue;
        }
        let fill = if n.role == Role::Group { tk::BG_WINDOW } else { tk::BG_RAISED };
        let radius = 8.0 * zoom.clamp(0.4, 1.0);
        painter.rect_filled(r, radius, fill);
        painter.rect_stroke(r, radius, Stroke::new(1.0, tk::BORDER), egui::StrokeKind::Inside);
        if n.role != Role::Group {
            painter.rect_filled(Rect::from_min_size(r.min, vec2(4.0 * zoom, r.height())), 2.0, accent(n.kind));
        }
        // Icône du type d'appareil (Internet a la sienne ; les en-têtes de groupe n'en ont pas).
        let glyph = match (n.role, n.kind) {
            (Role::Internet, _) => Some(icons::INTERNET),
            (_, Some(kind)) => Some(icons::for_kind(kind)),
            _ => None,
        };
        let text_x = if glyph.is_some() { ICON_SPACE } else { 14.0 };
        if let Some(g) = glyph {
            if zoom >= HIDE_ICON_BELOW {
                painter.text(
                    pos2(r.min.x + 12.0 * zoom, r.center().y),
                    egui::Align2::LEFT_CENTER,
                    g,
                    rusty_ui::icons::font(22.0 * zoom.clamp(0.5, 1.6)),
                    accent(n.kind),
                );
            }
        }
        if zoom >= HIDE_TEXT_BELOW {
            let show_sub = !n.subtitle.is_empty() && zoom >= HIDE_SUBTITLE_BELOW;
            let title_y = if show_sub { r.min.y + 19.0 * zoom } else { r.center().y };
            // Une ligne par texte, coupée avec « … » : le cadre garde sa taille.
            let title = rusty_ui::elided(ui, &n.title, scaled(Text::LabelStrong.font(), zoom), (NODE_W - text_x - 10.0) * zoom);
            let pos = pos2(r.min.x + text_x * zoom, title_y - title.size().y / 2.0);
            painter.galley_with_override_text_color(pos, title, tk::TEXT_PRIMARY);
            if show_sub {
                let sub = rusty_ui::elided(ui, &n.subtitle, scaled(Text::Caption.font(), zoom), (NODE_W - text_x - 10.0) * zoom);
                painter.galley_with_override_text_color(pos2(r.min.x + text_x * zoom, r.min.y + 30.0 * zoom), sub, tk::TEXT_SECONDARY);
            }
        }
        node_rects.push((r, n.device));
        // Déplacer un cadre ; détails complets au survol (MAC, fabricant, ports).
        let resp = ui.interact(r.intersect(rect), ui.id().with(("node", &n.key)), egui::Sense::click_and_drag());
        if resp.dragged() {
            dragged = Some((n.key.clone(), resp.drag_delta() / zoom));
            ui.ctx().set_cursor_icon(egui::CursorIcon::Grabbing);
        }
        if let Some(d) = n.device.and_then(|i| result.devices.get(i)).filter(|d| d.kind != Kind::Router) {
            // Clic droit : « Placer derrière… » (liste des autres appareils) et annulation.
            let mac = d.mac.to_string();
            resp.context_menu(|ui| {
                ui.menu_button(app.lang.t("map.place_behind"), |ui| {
                    egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                        for other in result.devices.iter().filter(|o| o.mac != d.mac) {
                            if ui.button(format!("{} ({})", other.title(), other.ip)).clicked() {
                                place = Some((mac.clone(), Some(other.mac.to_string())));
                                ui.close_menu();
                            }
                        }
                    });
                });
                if app.settings.placements.contains_key(&mac) && ui.button(app.lang.t("map.place_reset")).clicked() {
                    place = Some((mac.clone(), None));
                    ui.close_menu();
                }
            });
            // Maj + déposer sur un autre cadre : placer derrière lui (sans Maj, c'est un simple déplacement).
            if resp.drag_stopped() && ui.input(|i| i.modifiers.shift) {
                if let Some(i) = n.device {
                    dropped = Some((n.key.clone(), i));
                }
            }
        }
        if let Some(d) = n.device.and_then(|i| result.devices.get(i)) {
            let ports = d.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
            // Système deviné, latence mesurée, nature du lien et indice utilisé.
            let mut extra = d.extra.os.map(|o| format!("\n{}", app.lang.t(o.key()))).unwrap_or_default();
            if let Some(l) = d.extra.latency {
                let (mean, jitter) = (format!("{:.1}", l.mean_ms), format!("{:.1}", l.jitter_ms));
                extra.push_str(&format!("\n{}", app.lang.tf("link.latency", &[("mean", &mean), ("jitter", &jitter)])));
            }
            extra.push_str(&format!("\n{}", app.link_tip(&d.link_info)));
            resp.on_hover_text(format!(
                "{}\n{}\nMAC {}\n{}\n{}{extra}",
                d.title(),
                d.ip,
                d.mac,
                d.vendor.clone().unwrap_or_else(|| app.lang.t("devices.no_vendor")),
                if ports.is_empty() { app.lang.t("devices.no_ports") } else { app.lang.tf("devices.ports", &[("list", &ports)]) }
            ));
        }
    }
    if let Some((key, from)) = dropped {
        let pointer = ui.input(|i| i.pointer.interact_pos());
        let target = pointer.and_then(|p| node_rects.iter().find(|(r, dev)| r.contains(p) && dev.is_some() && *dev != Some(from)).and_then(|(_, dev)| *dev));
        if let (Some(t), Some(child)) = (target, result.devices.get(from)) {
            if let Some(parent) = result.devices.get(t) {
                place = Some((child.mac.to_string(), Some(parent.mac.to_string())));
                app.map.offsets.remove(&key);
            }
        }
    }
    if let Some((child, parent)) = place {
        app.set_placement(child, parent);
    }
    if let Some((key, delta)) = dragged {
        let o = app.map.offsets.entry(key).or_insert((0.0, 0.0));
        o.0 += delta.x;
        o.1 += delta.y;
        app.map.auto_fit = false;
    }
}
