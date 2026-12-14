#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

// =============================================================================
// Rusty NetMac : point d'entrée
//
// Carte du réseau local par adresses MAC : fabricants, types d'appareils déduits,
// raccordements probables, exports PNG, PDF, SVG, Markdown. Avant l'interface :
// dossier de données portable, journal, réglages, mise à jour, instance unique.
// =============================================================================

mod app;
mod correlate;
mod device;
mod icons;
mod export;
mod frames;
mod job;
mod lang;
mod links;
mod mac;
mod names;
mod netinfo;
mod passive;
mod pcap;
mod privilege;
mod probe;
mod range;
mod scan;
mod snmp;
mod target;
mod topology;
mod ui;
#[cfg(windows)]
mod win_net;

use rusty_core::{instance, journal, settings, update};

/// PNG de l'icône de la fenêtre et de la barre des tâches (charte : `logo-app-256.png`).
const WINDOW_ICON_PNG: &[u8] = include_bytes!("../assets/img/logo-app-256.png");

/// Icône de la fenêtre. Un PNG illisible donnait avant une icône vide sans aucun
/// message ; on journalise maintenant l'erreur pour que l'absence soit diagnostiquable.
fn window_icon() -> egui::IconData {
    eframe::icon_data::from_png_bytes(WINDOW_ICON_PNG).unwrap_or_else(|e| {
        log::warn!("icône de fenêtre illisible : {e}");
        egui::IconData::default()
    })
}

fn main() -> eframe::Result<()> {
    let work_dir = rusty_core::paths::data_dir(app::APP_ID);
    journal::init(app::APP_ID, app::VERSION, &work_dir);
    rusty_core::lang::install_local(lang::PACKS, &work_dir, app::VERSION);

    let settings: app::Settings = settings::load(&work_dir);
    let rolled_back = match update::startup(&work_dir, app::VERSION) {
        update::Startup::Relaunched => return Ok(()),
        update::Startup::RolledBack(v) => Some(v),
        update::Startup::Normal => None,
    };
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Relance avec droits élevés : l'instance précédente se ferme juste après avoir lancé
    // celle-ci ; on attend qu'elle libère sa place (10 s au plus) au lieu de se prendre
    // pour un second lancement.
    let mut attempts = if args.iter().any(|a| a == privilege::ELEVATED_ARG) { 100 } else { 1 };
    let args_rx = loop {
        match instance::start(app::APP_ID, &args) {
            instance::Instance::Primary(rx) => break rx,
            instance::Instance::Secondary if attempts > 1 => {
                attempts -= 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            instance::Instance::Secondary => return Ok(()),
        }
    };
    update::mark_healthy_later(work_dir.clone());

    let lang = lang::load(&work_dir, &settings.common.language);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            // Linux (Wayland) : identifiant = nom du lanceur du paquet (.desktop), pour que le dock et la barre des tâches affichent le logo du programme.
            .with_app_id("rusty_netmac")
            .with_inner_size([1100.0, 560.0])
            .with_min_inner_size([720.0, 440.0])
            .with_title(app::APP_NAME)
            .with_icon(window_icon()),
        // Centrée, 560 pt de haut : la fenêtre reste au-dessus de la barre des tâches
        // sur un écran 1080p à 150 % (le centrage ignore la barre des tâches).
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        app::APP_NAME,
        options,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, lang, work_dir, settings, args_rx, rolled_back)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l_icone_de_fenetre_est_un_png_valide() {
        let icon = eframe::icon_data::from_png_bytes(WINDOW_ICON_PNG).expect("PNG valide");
        assert_eq!((icon.width, icon.height), (256, 256));
    }
}
