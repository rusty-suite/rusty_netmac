//! Liste des appareils : adresse, MAC, fabricant, nom, type (certain ou probable), ports.

use super::state_banners;
use crate::app::App;
use rusty_ui::{self as ui_kit, tokens as tk, Text};

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if state_banners(app, ui) {
        return;
    }
    let Some(result) = &app.result else { return };
    let lang = &app.lang;
    ui.label(Text::Caption.rich(lang.t("devices.intro")).color(tk::TEXT_SECONDARY));
    ui_kit::card(ui, |ui| {
        egui::ScrollArea::horizontal().show(ui, |ui| {
            // Colonne « Système » seulement si la détection facultative a donné quelque chose.
            let show_os = result.devices.iter().any(|d| d.extra.os.is_some());
            egui::Grid::new("devices").num_columns(if show_os { 7 } else { 6 }).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                for h in ["devices.col_ip", "devices.col_mac", "devices.col_vendor", "devices.col_name", "devices.col_type", "devices.col_ports"] {
                    ui.label(Text::Label.rich(lang.t(h)).color(tk::TEXT_SECONDARY));
                }
                if show_os {
                    ui.label(Text::Label.rich(lang.t("devices.col_os")).color(tk::TEXT_SECONDARY));
                }
                ui.end_row();
                for d in &result.devices {
                    ui.label(Text::Mono.rich(d.ip.to_string()).color(tk::TEXT_PRIMARY));
                    let mut mac = d.mac.to_string();
                    if d.mac.is_local() {
                        mac.push_str(&format!(" ({})", lang.t("devices.random_mac")));
                    }
                    ui.label(Text::Mono.rich(mac).color(tk::TEXT_PRIMARY));
                    ui.label(Text::Body.rich(d.vendor.clone().unwrap_or_else(|| lang.t("devices.no_vendor"))).color(tk::TEXT_PRIMARY));
                    ui.label(Text::Body.rich(d.name.clone().or_else(|| d.extra.mdns.clone()).or_else(|| d.extra.netbios.clone()).unwrap_or_default()).color(tk::TEXT_PRIMARY));
                    let kind = lang.t(d.kind.key());
                    let kind = if d.certain { kind } else { lang.tf("devices.probable", &[("kind", &kind)]) };
                    ui.label(Text::Body.rich(kind).color(if d.certain { tk::TEXT_PRIMARY } else { tk::TEXT_SECONDARY }));
                    let ports = d.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                    ui.label(Text::Mono.rich(ports).color(tk::TEXT_SECONDARY));
                    if show_os {
                        let os = d.extra.os.map(|o| lang.t(o.key())).unwrap_or_default();
                        ui.label(Text::Body.rich(os).color(tk::TEXT_SECONDARY));
                    }
                    ui.end_row();
                }
            });
        });
    });
    ui.label(Text::Caption.rich(lang.t("devices.limits")).color(tk::TEXT_MUTED));
}
