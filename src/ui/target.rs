//! Choix du réseau à analyser : interface principale, carte au choix ou plage manuelle.
//! Le choix est enregistré dans les réglages et appliqué au prochain balayage.

use crate::app::App;
use crate::range;
use crate::scan::{self, LocalNet};
use crate::target::{self, TargetMode};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, TextField, Tone};

/// Modes proposés, dans l'ordre de la liste, avec leur clé de langue.
const MODES: [(TargetMode, &str); 3] = [
    (TargetMode::Auto, "target.mode_auto"),
    (TargetMode::Interface, "target.mode_interface"),
    (TargetMode::Manual, "target.mode_manual"),
];

/// Libellé d'une carte : nom, adresse/préfixe, nature, mention « principale ».
fn adapter_label(app: &App, n: &LocalNet) -> String {
    let main = if n.is_default { format!(", {}", app.lang.t("target.main")) } else { String::new() };
    format!("{} \u{2013} {}/{} ({}{})", n.interface, n.address, n.prefix, app.lang.t(n.kind.key()), main)
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    let lang = app.lang.clone();
    let scanning = app.scanning();
    let mut changed = false;
    ui_kit::card(ui, |ui| {
        ui.add_enabled_ui(!scanning, |ui| {
            let mut mode_idx = MODES.iter().position(|(m, _)| *m == app.settings.target.mode).unwrap_or(0);
            let labels: Vec<String> = MODES.iter().map(|(_, k)| lang.t(k)).collect();
            ui_kit::setting_row(ui, &lang.t("target.title"), Some(&lang.t("target.help")), |ui| {
                if ui_kit::select(ui, "target_mode", &mut mode_idx, &labels) {
                    app.settings.target.mode = MODES[mode_idx].0;
                    changed = true;
                }
            });
            match app.settings.target.mode {
                TargetMode::Auto => {
                    let text = match target::default_net(&app.nets) {
                        Some(n) => lang.tf("target.auto_using", &[("adapter", &adapter_label(app, n))]),
                        None => lang.t("error.no_network"),
                    };
                    ui.label(Text::Caption.rich(text).color(tk::TEXT_SECONDARY));
                }
                TargetMode::Interface => {
                    let labels: Vec<String> = app.nets.iter().map(|n| adapter_label(app, n)).collect();
                    // Carte enregistrée absente de la liste : la première (la principale) est utilisée.
                    let mut idx = app.nets.iter().position(|n| n.key() == app.settings.target.interface).unwrap_or(0);
                    ui.horizontal(|ui| {
                        if ui_kit::select(ui, "target_iface", &mut idx, &labels) {
                            if let Some(n) = app.nets.get(idx) {
                                app.settings.target.interface = n.key();
                                changed = true;
                            }
                        }
                        if ui_kit::button_icon(ui, ui_kit::icons::REFRESH, &lang.t("target.refresh"), ButtonKind::Secondary).clicked() {
                            app.nets = scan::local_nets();
                        }
                    });
                    if app.nets.is_empty() {
                        ui.label(Text::Caption.rich(lang.t("error.no_network")).color(tk::TEXT_SECONDARY));
                    }
                }
                TargetMode::Manual => {
                    let parsed = range::parse(&app.settings.target.range);
                    // Champ vide : pas d'erreur affichée tant que rien n'est saisi.
                    let error = match &parsed {
                        Err(range::RangeError::Empty) | Ok(_) => None,
                        Err(e) => Some(lang.t(e.key())),
                    };
                    let resp = TextField {
                        label: Some(&lang.t("target.range_label")),
                        help: Some(&lang.t("target.range_help")),
                        error: error.as_deref(),
                        hint: Some("192.168.1.0/24"),
                        mono: true,
                        width: Some(360.0),
                    }
                    .show(ui, &mut app.settings.target.range);
                    if resp.lost_focus() {
                        changed = true;
                    }
                    if let Ok(r) = &parsed {
                        ui.label(
                            Text::Caption
                                .rich(lang.tf("target.range_count", &[("count", &r.count().to_string())]))
                                .color(tk::TEXT_SECONDARY),
                        );
                        if r.is_large() {
                            ui_kit::banner(ui, Tone::Warning, &lang.t("target.warn_large"), Some(&lang.t("target.warn_large_text")));
                        }
                        if let Ok(res) = target::resolve(&app.settings.target, &app.nets) {
                            if res.off_link {
                                ui_kit::banner(ui, Tone::Info, &lang.t("target.off_link"), Some(&lang.t("target.off_link_text")));
                            }
                        }
                    }
                }
            }
        });
    });
    if changed {
        app.save_settings();
    }
}
