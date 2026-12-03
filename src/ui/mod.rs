//! Écrans de Rusty NetMac et éléments partagés.

pub mod devices;
pub mod export_page;
pub mod info;
pub mod map;
pub mod target;

use crate::app::App;
use crate::scan::{self, Progress};
use rusty_ui::{self as ui_kit, Tone};

/// Messages communs : balayage en cours, erreur, rien encore. Renvoie `true` si l'écran
/// n'a rien d'autre à montrer.
pub fn state_banners(app: &mut App, ui: &mut egui::Ui) -> bool {
    if let Some(p) = &app.progress {
        let stages = scan::stages(app.settings.os_detect, app.settings.deduce_topology, app.settings.capture, app.settings.snmp);
        let rank = p.rank();
        // Fraction : étapes terminées + avancement de l'étape ARP (la seule mesurable).
        let within = match p {
            Progress::Probed { done, total } => *done as f32 / (*total).max(1) as f32,
            _ => 0.0,
        };
        let finished = *p == Progress::Finished;
        let current = stages.iter().position(|(s, _)| s.rank() == rank).unwrap_or(0);
        let fraction = if finished { 1.0 } else { (current as f32 + within) / stages.len() as f32 };
        let label = match p {
            Progress::Probed { done, total } => app.lang.tf("scan.probing", &[("done", &done.to_string()), ("total", &total.to_string())]),
            Progress::Finished => app.lang.t("scan.finished"),
            other => app.lang.t(stages.iter().find(|(s, _)| s.rank() == other.rank()).map(|(_, k)| *k).unwrap_or("scan.starting")),
        };
        let steps: Vec<ui_kit::Step> = stages
            .iter()
            .enumerate()
            .map(|(i, (_, key))| ui_kit::Step {
                label: app.lang.t(key),
                time: None,
                state: if finished || i < current {
                    ui_kit::StepState::Done
                } else if i == current {
                    ui_kit::StepState::Current
                } else {
                    ui_kit::StepState::Pending
                },
            })
            .collect();
        ui_kit::progress_bar(ui, "scan_progress", fraction, &label, &format!("{:.0} %", fraction * 100.0), &steps);
    } else if app.scanning() {
        // Avancement encore inconnu : grand logo animé (animation G) sur l'écran vide,
        // puis la barre d'attente du kit (charte 04, BusyBar). Le pourcentage prend le
        // relais dès qu'il est connu.
        let label = app.lang.t("scan.starting");
        ui.vertical_centered(|ui| {
            ui.add_space(24.0);
            ui_kit::rusty_logo::ui::logo(ui, &mut app.logo, 96.0);
            ui.add_space(8.0);
            ui.label(ui_kit::Text::Label.rich(label));
        });
        ui_kit::busy_bar(ui);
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
