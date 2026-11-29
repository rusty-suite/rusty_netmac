//! Écrans de Rusty NetMac et éléments partagés.

pub mod devices;
pub mod export_page;
pub mod info;
pub mod map;
pub mod target;

use crate::app::App;
use crate::scan::Progress;
use rusty_ui::{self as ui_kit, Tone};

/// Messages communs : balayage en cours, erreur, rien encore. Renvoie `true` si l'écran
/// n'a rien d'autre à montrer.
pub fn state_banners(app: &App, ui: &mut egui::Ui) -> bool {
    if let Some(p) = &app.progress {
        let (fraction, label) = match p {
            Progress::Probed { done, total } => (
                *done as f32 / (*total).max(1) as f32,
                app.lang.tf("scan.probing", &[("done", &done.to_string()), ("total", &total.to_string())]),
            ),
            Progress::Naming => (1.0, app.lang.t("scan.naming")),
            Progress::Identifying => (1.0, app.lang.t("scan.identifying")),
        };
        ui_kit::progress_bar(ui, "scan_progress", fraction, &label, &format!("{:.0} %", fraction * 100.0), &[]);
    } else if app.scanning() {
        ui_kit::banner(ui, Tone::Info, &app.lang.t("scan.starting"), None);
    }
    if let Some(key) = app.error {
        // Le conseil « branchez-vous » ne vaut que pour l'absence de réseau, pas pour une saisie invalide.
        let help = (key == "error.no_network").then(|| app.lang.t("error.no_network_text"));
        ui_kit::banner(ui, Tone::Error, &app.lang.t(key), help.as_deref());
        return true;
    }
    if app.result.is_none() {
        if !app.scanning() {
            ui_kit::banner(ui, Tone::Info, &app.lang.t("scan.not_yet"), Some(&app.lang.t("scan.not_yet_text")));
        }
        return true;
    }
    false
}
