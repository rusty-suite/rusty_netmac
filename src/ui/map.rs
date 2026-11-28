//! Carte du réseau : même disposition que les exports, dessinée avec les couleurs de
//! la charte ; liens en pointillés = déduits (« probable »).

use super::state_banners;
use crate::app::App;
use crate::device::Kind;
use crate::topology::{Role, NODE_H, NODE_W};
use egui::{pos2, vec2, Rect, Stroke};
use rusty_ui::{tokens as tk, Text};

fn accent(kind: Option<Kind>) -> egui::Color32 {
    match kind {
        Some(Kind::Router) => tk::ACCENT_RUST,
        Some(Kind::ThisComputer) => tk::ACCENT_TEAL,
        Some(Kind::NetworkGear) => tk::PROGRESS,
        Some(Kind::Phone) | Some(Kind::Iot) => tk::ZONE_STATUS,
        Some(Kind::Unknown) => tk::TEXT_MUTED,
        Some(_) => tk::SUCCESS,
        None => tk::BORDER_STRONG,
    }
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if state_banners(app, ui) {
        return;
    }
    let Some(result) = &app.result else { return };
    ui.label(Text::Caption.rich(app.lang.tf(
        "map.summary",
        &[
            ("count", &result.devices.len().to_string()),
            ("network", &format!("{}/{}", result.net.address, result.net.prefix)),
            ("interface", &result.net.interface),
            ("when", &result.when),
        ],
    )).color(tk::TEXT_SECONDARY));
    ui.label(Text::Caption.rich(app.lang.t("map.legend")).color(tk::TEXT_MUTED));

    let layout = app.layout();
    egui::ScrollArea::both().id_salt("map").show(ui, |ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(layout.width, layout.height), egui::Sense::hover());
        let origin = rect.min.to_vec2();
        let painter = ui.painter_at(rect);
        for e in &layout.edges {
            let pts: Vec<egui::Pos2> = crate::topology::route(&layout.nodes[e.from], &layout.nodes[e.to])
                .into_iter()
                .map(|(x, y)| pos2(x, y) + origin)
                .collect();
            let stroke = Stroke::new(1.5, tk::BORDER_STRONG);
            for w in pts.windows(2) {
                if e.probable {
                    painter.extend(egui::Shape::dashed_line(w, stroke, 6.0, 5.0));
                } else {
                    painter.line_segment([w[0], w[1]], stroke);
                }
            }
        }
        for n in &layout.nodes {
            let r = Rect::from_min_size(pos2(n.x, n.y) + origin, vec2(NODE_W, NODE_H));
            let fill = if n.role == Role::Group { tk::BG_WINDOW } else { tk::BG_RAISED };
            painter.rect_filled(r, 8.0, fill);
            painter.rect_stroke(r, 8.0, Stroke::new(1.0, tk::BORDER), egui::StrokeKind::Inside);
            if n.role != Role::Group {
                painter.rect_filled(Rect::from_min_size(r.min, vec2(4.0, NODE_H)), 2.0, accent(n.kind));
            }
            let title_y = if n.subtitle.is_empty() { r.center().y } else { r.min.y + 19.0 };
            // Une ligne par texte, coupée avec « … » : le cadre garde sa taille.
            let title = rusty_ui::elided(ui, &n.title, Text::LabelStrong.font(), NODE_W - 24.0);
            let pos = pos2(r.min.x + 14.0, title_y - title.size().y / 2.0);
            painter.galley_with_override_text_color(pos, title, tk::TEXT_PRIMARY);
            if !n.subtitle.is_empty() {
                let sub = rusty_ui::elided(ui, &n.subtitle, Text::Caption.font(), NODE_W - 24.0);
                painter.galley_with_override_text_color(pos2(r.min.x + 14.0, r.min.y + 30.0), sub, tk::TEXT_SECONDARY);
            }
            // Détails complets au survol (MAC, fabricant, ports).
            if let Some(d) = n.device.and_then(|i| result.devices.get(i)) {
                let resp = ui.interact(r, ui.id().with(("node", d.ip)), egui::Sense::hover());
                let ports = d.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                resp.on_hover_text(format!(
                    "{}\n{}\nMAC {}\n{}\n{}",
                    d.title(),
                    d.ip,
                    d.mac,
                    d.vendor.clone().unwrap_or_else(|| app.lang.t("devices.no_vendor")),
                    if ports.is_empty() { app.lang.t("devices.no_ports") } else { app.lang.tf("devices.ports", &[("list", &ports)]) }
                ));
            }
        }
    });
}
