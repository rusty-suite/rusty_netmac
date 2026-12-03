//! État de Rusty NetMac, balayage en arrière-plan et châssis de la charte.

use crate::job::{self, Event, ScanResult};
use crate::lang::{self, Lang};
use crate::scan::{self, LocalNet, Progress};
use crate::passive;
use crate::privilege;
use crate::target::{self, TargetChoice};
use crate::topology::{self, ClusterBy, Labels, Layout, LayoutKind};
use crate::ui::map::MapState;
use rusty_core::settings::CommonSettings;
use rusty_core::update::{self, Release};
use rusty_ui::rusty_logo::{Logo, LogoAnim};
use rusty_ui::{self as ui_kit, Tone};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_ID: &str = "rusty_netmac";
pub const APP_NAME: &str = "Rusty NetMac";
pub const LICENSE: &str = env!("CARGO_PKG_LICENSE");
pub const REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");
pub const AUTHORS: &str = env!("CARGO_PKG_AUTHORS");

pub fn user_agent() -> String {
    format!("{APP_ID}/{VERSION}")
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub common: CommonSettings,
    /// Réseau à analyser : carte principale, carte au choix ou plage manuelle.
    #[serde(default)]
    pub target: TargetChoice,
    /// Mode d'affichage du schéma (arbre, clusters, radial, grille).
    #[serde(default)]
    pub layout: LayoutKind,
    /// Critère de regroupement du mode clusters.
    #[serde(default)]
    pub cluster_by: ClusterBy,
    /// Lecture du système (TTL) et des noms mDNS / NetBIOS : désactivée par défaut.
    #[serde(default)]
    pub os_detect: bool,
    /// Déduction de topologie (échos répétés, suivi de route) : activée par défaut, ICMP seulement.
    #[serde(default = "default_true")]
    pub deduce_topology: bool,
    /// Écoute passive de trames (LLDP, CDP, CPL, DHCP, mDNS, SSDP) : désactivée par défaut,
    /// demande Npcap (Windows) ou libpcap et des droits (Linux). Rien n'est émis ni enregistré.
    #[serde(default)]
    pub capture: bool,
    /// Durée de l'écoute (secondes).
    #[serde(default = "default_capture_seconds")]
    pub capture_seconds: u32,
    /// Mode promiscuité (voir les trames d'autres appareils) : désactivé par défaut.
    #[serde(default)]
    pub capture_promisc: bool,
    /// Corrections « placé derrière… » (MAC de l'appareil → MAC du parent), rejouées à chaque balayage.
    #[serde(default)]
    pub placements: crate::links::Placements,
    /// Lecture SNMP des commutateurs (tables de transfert) : désactivée par défaut, car elle
    /// envoie la communauté en clair à chaque appareil du réseau.
    #[serde(default)]
    pub snmp: bool,
    /// Communauté SNMP v2c (lecture seule).
    #[serde(default = "default_community")]
    pub snmp_community: String,
}

fn default_community() -> String {
    crate::snmp::DEFAULT_COMMUNITY.to_owned()
}

fn default_true() -> bool {
    true
}

fn default_capture_seconds() -> u32 {
    passive::DEFAULT_SECONDS
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            common: Default::default(),
            target: Default::default(),
            layout: Default::default(),
            cluster_by: Default::default(),
            os_detect: false,
            deduce_topology: true,
            capture: false,
            capture_seconds: default_capture_seconds(),
            capture_promisc: false,
            placements: Default::default(),
            snmp: false,
            snmp_community: default_community(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Map,
    Devices,
    Info,
    Export,
}

pub const SECTIONS: [(Section, &str, &str); 4] = [
    (Section::Map, "nav.map", ui_kit::icons::TOPOLOGY),
    (Section::Devices, "nav.devices", ui_kit::icons::NETWORK),
    (Section::Info, "nav.info", ui_kit::icons::DNS),
    (Section::Export, "nav.export", ui_kit::icons::DOWNLOAD),
];

pub struct App {
    pub lang: Lang,
    pub work_dir: PathBuf,
    pub settings: Settings,
    pub logo: Logo,
    pub toasts: ui_kit::Toasts,
    pub zones: ui_kit::Zones,
    pub show_language: bool,
    pub show_about: bool,
    pub show_settings: bool,
    pub show_update: bool,
    pub online: Option<bool>,
    net_rx: Option<Receiver<bool>>,
    lang_rx: Option<Receiver<Result<usize, String>>>,
    pub update: Option<Release>,
    update_rx: Option<Receiver<update::UpdateStatus>>,
    /// Vérification manuelle en cours (bouton « Vérifier maintenant »).
    manual_check: bool,
    pub install_rx: Option<Receiver<Result<(), String>>>,
    args_rx: Receiver<Vec<String>>,

    pub section: Section,
    /// Cartes réseau disponibles (relues au démarrage, au rafraîchissement et à chaque balayage).
    pub nets: Vec<LocalNet>,
    /// Vue du schéma (zoom, décalage, cadres déplacés).
    pub map: MapState,
    pub result: Option<ScanResult>,
    pub error: Option<&'static str>,
    pub progress: Option<Progress>,
    scan_rx: Option<Receiver<Event>>,
    /// État de la capture passive, relu à chaque ouverture des Paramètres (Npcap peut être
    /// installé entre-temps) : bibliothèque présente, droits élevés.
    capture_env: Option<CaptureEnv>,
}

/// Ce que la fenêtre Paramètres sait de l'environnement de capture.
#[derive(Clone, Copy)]
struct CaptureEnv {
    library: bool,
    elevated: bool,
}

impl App {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        lang: Lang,
        work_dir: PathBuf,
        settings: Settings,
        args_rx: Receiver<Vec<String>>,
        rolled_back: Option<String>,
    ) -> Self {
        ui_kit::install(&cc.egui_ctx);
        let tr = lang.clone();
        ui_kit::set_texts(&cc.egui_ctx, ui_kit::KitTexts::from_lookup(|k| tr.t(k)));
        let mut logo = Logo::new(LogoAnim::Scan);
        logo.play_launch(0.0);
        let mut app = Self {
            lang,
            work_dir,
            settings,
            logo,
            toasts: ui_kit::Toasts::default(),
            zones: ui_kit::Zones::default(),
            show_language: false,
            show_about: false,
            show_settings: false,
            show_update: false,
            online: None,
            net_rx: Some(rusty_core::net::check_in_background(user_agent())),
            lang_rx: None,
            update: None,
            update_rx: None,
            manual_check: false,
            install_rx: None,
            args_rx,
            section: Section::Map,
            nets: scan::local_nets(),
            map: MapState::default(),
            result: None,
            error: None,
            progress: None,
            scan_rx: None,
            capture_env: None,
        };
        if let Some(v) = rolled_back {
            let text = app.lang.tf("kit.update_restored_text", &[("version", &v)]);
            app.toasts.push(Tone::Warning, app.lang.t("kit.update_restored"), text);
        }
        app
    }

    pub fn scanning(&self) -> bool {
        self.scan_rx.is_some()
    }

    pub fn start_scan(&mut self, now: f64) {
        if self.scanning() {
            return;
        }
        self.nets = scan::local_nets();
        let resolved = match target::resolve(&self.settings.target, &self.nets) {
            Ok(r) => r,
            Err(e) => {
                self.error = Some(e.key());
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        let capture = self.settings.capture.then_some(passive::Options { seconds: self.settings.capture_seconds, promiscuous: self.settings.capture_promisc });
        // Communauté laissée vide : la valeur par défaut plutôt qu'une chaîne vide.
        let community = self.settings.snmp_community.trim();
        let snmp = self.settings.snmp.then(|| if community.is_empty() { default_community() } else { community.to_owned() });
        let options = job::Options { os_detect: self.settings.os_detect, deduce: self.settings.deduce_topology, placements: self.settings.placements.clone(), capture, snmp };
        std::thread::spawn(move || job::run(tx, resolved, options));
        self.scan_rx = Some(rx);
        self.error = None;
        self.progress = None;
        // Animation G (charte 04 : scan réseau, l'œil suit le point) : le logo jouait encore
        // l'animation d'ouverture (B), lancée au démarrage, et seul le point changeait.
        self.logo.set_anim(LogoAnim::Scan, now);
        self.logo.start(now);
    }

    /// Schéma tel qu'exporté : mode choisi, cadres déplacés à la main, recalé sur la marge.
    pub fn export_layout(&self) -> Layout {
        self.layout().with_offsets(&self.map.offsets).normalized()
    }

    /// Schéma du dernier balayage dans le mode choisi, libellés dans la langue active.
    pub fn layout(&self) -> Layout {
        let devices = self.result.as_ref().map(|r| r.devices.as_slice()).unwrap_or(&[]);
        let lang = &self.lang;
        let kind = |k: crate::device::Kind| lang.t(k.key());
        // Nom du port lu en SNMP (« Gi1/0/7 »), sinon son numéro.
        let switches = self.result.as_ref().map(|r| r.switches.as_slice()).unwrap_or(&[]);
        let port = |ip: std::net::Ipv4Addr, p: u16| {
            let name = switches.iter().find(|t| t.ip == ip).map(|t| t.port_name(p)).unwrap_or_else(|| p.to_string());
            lang.tf("map.port", &[("ip", &ip.to_string()), ("port", &name)])
        };
        topology::layout(
            devices,
            &Labels {
                internet: &lang.t("map.internet"),
                network_gear: &lang.t("map.network_gear"),
                wifi: &lang.t("map.wifi"),
                undetermined: &lang.t("map.undetermined"),
                upstream: &lang.t("map.upstream"),
                unknown_vendor: &lang.t("devices.no_vendor"),
                kind: &kind,
                unmanaged: &lang.t("map.unmanaged_switch"),
                powerline_group: &lang.t("map.powerline_group"),
                extra_hop_group: &lang.t("map.extra_hop_group"),
                port: &port,
            },
            self.settings.layout,
            self.settings.cluster_by,
            self.result.as_ref().and_then(|r| r.upstream),
        )
    }

    /// Info-bulle d'un lien : nature, confiance et indice utilisé.
    pub fn link_tip(&self, info: &crate::links::LinkInfo) -> String {
        let l = &self.lang;
        let mut tip = l.tf("link.tip", &[("kind", &l.t(info.kind.key())), ("confidence", &l.t(info.confidence.key())), ("clue", &l.t(info.clue.key()))]);
        if let Some(ip) = info.behind {
            tip.push('\n');
            tip.push_str(&l.tf("link.behind", &[("ip", &ip.to_string())]));
        }
        tip
    }

    /// Place `child` derrière `parent` (adresses MAC), ou retire le placement si `parent` est `None`.
    /// Le résultat affiché est recalculé tout de suite, sans nouveau balayage.
    pub fn set_placement(&mut self, child: String, parent: Option<String>) {
        match parent {
            Some(p) => self.settings.placements.insert(child.clone(), p),
            None => self.settings.placements.remove(&child),
        };
        self.reapply_placements();
    }

    /// Efface toutes les corrections manuelles.
    pub fn clear_placements(&mut self) {
        self.settings.placements.clear();
        self.reapply_placements();
    }

    fn reapply_placements(&mut self) {
        self.save_settings();
        if let Some(r) = &mut self.result {
            let powerline_seen = r.powerline_seen();
            let hints = crate::links::Hints { powerline_seen, switches: &r.switches };
            crate::links::recompute(&mut r.devices, r.net.kind, r.deduced, &self.settings.placements, hints);
        }
    }

    /// Relance avec droits élevés, sur clic de l'utilisateur seulement.
    pub fn relaunch_elevated(&mut self, ctx: &egui::Context) {
        match privilege::relaunch_elevated() {
            Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
            Err(_) => {
                self.toasts.push(Tone::Warning, self.lang.t("capture.admin_refused"), String::new());
            }
        }
    }

    pub fn save_settings(&self) {
        if let Err(e) = rusty_core::settings::save(&self.work_dir, &self.settings) {
            log::warn!("Réglages non enregistrés : {e}");
        }
    }

    pub fn reload_language(&mut self, ctx: &egui::Context) {
        self.lang = lang::load(&self.work_dir, &self.settings.common.language);
        let tr = self.lang.clone();
        ui_kit::set_texts(ctx, ui_kit::KitTexts::from_lookup(|k| tr.t(k)));
    }

    fn poll_scan(&mut self, now: f64) {
        let events: Vec<Event> = self.scan_rx.as_ref().map(|rx| rx.try_iter().collect()).unwrap_or_default();
        for ev in events {
            match ev {
                Event::Progress(p) => self.progress = Some(p),
                Event::Done(r) => {
                    self.scan_rx = None;
                    // Le « terminé » reste affiché (voir `update`), puis disparaît.
                    self.progress = if r.is_ok() { Some(Progress::Finished) } else { None };
                    match r {
                        Ok(result) => {
                            self.logo.finish(true, now);
                            self.result = Some(result);
                        }
                        Err(key) => {
                            self.logo.finish(false, now);
                            self.error = Some(key);
                        }
                    }
                }
            }
        }
    }

    fn poll_kit(&mut self, ctx: &egui::Context) {
        if let Some(online) = self.net_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.net_rx = None;
            self.online = Some(online);
            if online {
                let (dir, ua) = (self.work_dir.clone(), user_agent());
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    let _ = tx.send(rusty_core::lang::refresh_remote(APP_ID, lang::PACKS, &dir, &ua));
                });
                self.lang_rx = Some(rx);
                if self.settings.common.check_updates {
                    let (tx, rx) = mpsc::channel();
                    let dir = self.work_dir.clone();
                    std::thread::spawn(move || {
                        let _ = tx.send(update::check_throttled(&dir, APP_ID, APP_ID, VERSION, &user_agent()));
                    });
                    self.update_rx = Some(rx);
                }
            }
        }
        if let Some(Ok(n)) = self.lang_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.lang_rx = None;
            if n > 0 {
                self.reload_language(ctx);
            }
        }
        if let Some(result) = self.update_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.update_rx = None;
            let manual = std::mem::take(&mut self.manual_check);
            match result {
                update::UpdateStatus::Available(release) => {
                    self.update = Some(release);
                    if manual {
                        self.show_update = true;
                    }
                }
                update::UpdateStatus::UpToDate if manual => {
                    self.toasts.push(Tone::Success, self.lang.t("kit.update_check_now"), self.lang.t("kit.update_up_to_date"));
                }
                update::UpdateStatus::RateLimited => {
                    self.toasts.push(Tone::Warning, self.lang.t("kit.check_updates"), self.lang.t("kit.update_rate_limited"));
                }
                update::UpdateStatus::Failed(e) => log::warn!("Vérification des mises à jour impossible : {e}"),
                update::UpdateStatus::UpToDate => {}
            }
        }
        if let Some(result) = self.install_rx.as_ref().and_then(|rx| rx.try_recv().ok()) {
            self.install_rx = None;
            match result {
                Ok(()) => {
                    if let Ok(exe) = std::env::current_exe() {
                        let _ = std::process::Command::new(exe).spawn();
                    }
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                Err(e) => {
                    self.show_update = false;
                    self.toasts.push(Tone::Error, self.lang.t("kit.update_failed"), e);
                }
            }
        }
        if self.args_rx.try_iter().count() > 0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
    }

    /// Bouton « Vérifier maintenant » : ignore le délai de 24 h, en tâche de fond.
    fn start_manual_check(&mut self) {
        if self.update_rx.is_some() {
            return;
        }
        let (dir, ua) = (self.work_dir.clone(), user_agent());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(update::check_now(&dir, APP_ID, APP_ID, VERSION, &ua));
        });
        self.update_rx = Some(rx);
        self.manual_check = true;
    }

    fn start_install(&mut self) {
        let Some(release) = self.update.clone() else { return };
        let (dir, ua) = (self.work_dir.clone(), user_agent());
        let checksum_text = self.lang.t("kit.update_checksum");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let r = update::install(&release, VERSION, &dir, &ua).map_err(|e| match e {
                update::UpdateError::Checksum => checksum_text,
                other => other.to_string(),
            });
            let _ = tx.send(r);
        });
        self.install_rx = Some(rx);
    }

    fn app_info(&self) -> ui_kit::AppInfo {
        ui_kit::AppInfo { name: APP_NAME.into(), description: self.lang.t("app.description"), version: VERSION.into() }
    }

    fn kit_windows(&mut self, ctx: &egui::Context) {
        let lang = self.lang.clone();
        let tr = |k: &str| lang.t(k);
        let langs: Vec<(String, String)> = rusty_core::lang::STEMS
            .iter()
            .map(|s| (s.to_string(), rusty_core::lang::language_name(lang::PACKS, s)))
            .collect();
        let folder = self.work_dir.join("lang").display().to_string();
        if let Some(stem) = ui_kit::language_window(ctx, &mut self.show_language, &tr, &lang.stem, &langs, &folder) {
            self.settings.common.language = stem;
            self.save_settings();
            self.reload_language(ctx);
        }
        let info = self.app_info();
        ui_kit::about_window(ctx, &mut self.show_about, &tr, &info, LICENSE, REPOSITORY, AUTHORS);
        // Fenêtre Paramètres (rouage) : réglage « Rechercher les mises à jour », enregistré
        // avec les autres paramètres et lu au démarrage (voir `check_updates`).
        let mut show_settings = self.show_settings;
        let mut check_updates = self.settings.common.check_updates;
        let mut os_detect = self.settings.os_detect;
        let mut deduce = self.settings.deduce_topology;
        let mut check_now = false;
        let (mut capture, mut capture_secs, mut promisc) = (self.settings.capture, self.settings.capture_seconds, self.settings.capture_promisc);
        let (mut snmp, mut community) = (self.settings.snmp, self.settings.snmp_community.clone());
        let mut relaunch = false;
        // Lecture de l'environnement seulement fenêtre ouverte (lancer `net session` coûte).
        if !show_settings {
            self.capture_env = None;
        } else if self.capture_env.is_none() {
            self.capture_env = Some(CaptureEnv { library: passive::available(), elevated: privilege::is_elevated() });
        }
        let env = self.capture_env;
        let checking = self.manual_check;
        ui_kit::dialog(
            ctx,
            "settings",
            ui_kit::icons::GEAR,
            &lang.t("kit.settings"),
            &mut show_settings,
            |ui| {
                ui_kit::update_toggle_row(
                    ui,
                    &mut check_updates,
                    &lang.t("kit.check_updates"),
                    &lang.t("kit.check_updates_help"),
                    &lang.t("kit.update_on"),
                    &lang.t("kit.update_off"),
                );
                if ui_kit::button_enabled(ui, !checking, &lang.t("kit.update_check_now"), ui_kit::ButtonKind::Secondary).clicked() {
                    check_now = true;
                }
                ui_kit::row_separator(ui);
                ui_kit::update_toggle_row(
                    ui,
                    &mut os_detect,
                    &lang.t("settings.os_detect"),
                    &lang.t("settings.os_detect_help"),
                    &lang.t("settings.on"),
                    &lang.t("settings.off"),
                );
                ui_kit::row_separator(ui);
                ui_kit::update_toggle_row(
                    ui,
                    &mut deduce,
                    &lang.t("settings.deduce"),
                    &lang.t("settings.deduce_help"),
                    &lang.t("settings.on"),
                    &lang.t("settings.off"),
                );
                ui_kit::row_separator(ui);
                ui_kit::update_toggle_row(
                    ui,
                    &mut capture,
                    &lang.t("settings.capture"),
                    &lang.t("settings.capture_help"),
                    &lang.t("settings.on"),
                    &lang.t("settings.off"),
                );
                if capture {
                    capture_settings(ui, &lang, env, &mut capture_secs, &mut promisc, &mut relaunch);
                }
                ui_kit::row_separator(ui);
                ui_kit::update_toggle_row(
                    ui,
                    &mut snmp,
                    &lang.t("settings.snmp"),
                    &lang.t("settings.snmp_help"),
                    &lang.t("settings.on"),
                    &lang.t("settings.off"),
                );
                if snmp {
                    ui_kit::row_separator(ui);
                    ui_kit::setting_row(ui, &lang.t("settings.snmp_community"), Some(&lang.t("settings.snmp_community_help")), |ui| {
                        ui.add(egui::TextEdit::singleline(&mut community).desired_width(160.0));
                    });
                }
            },
            |_| {},
        );
        self.show_settings = show_settings;
        if relaunch {
            self.relaunch_elevated(ctx);
        }
        if check_now {
            self.start_manual_check();
        }
        let capture_secs = capture_secs.clamp(passive::MIN_SECONDS, passive::MAX_SECONDS);
        if os_detect != self.settings.os_detect
            || deduce != self.settings.deduce_topology
            || capture != self.settings.capture
            || capture_secs != self.settings.capture_seconds
            || promisc != self.settings.capture_promisc
            || snmp != self.settings.snmp
            || community != self.settings.snmp_community
        {
            self.settings.snmp = snmp;
            self.settings.snmp_community = community.clone();
            self.settings.os_detect = os_detect;
            self.settings.deduce_topology = deduce;
            self.settings.capture = capture;
            self.settings.capture_seconds = capture_secs;
            self.settings.capture_promisc = promisc;
            self.save_settings();
        }
        if check_updates != self.settings.common.check_updates {
            self.settings.common.check_updates = check_updates;
            self.save_settings();
        }
        if let Some(v) = self.update.as_ref().map(|r| r.version.clone()) {
            let installing = self.install_rx.is_some();
            if ui_kit::update_window(ctx, &mut self.show_update, &tr, &v, installing) == ui_kit::UpdateChoice::Install && !installing {
                self.start_install();
            }
        }
    }
}

/// Réglages détaillés de l'écoute passive : état de la bibliothèque, durée, promiscuité et,
/// sur clic seulement, relance avec droits élevés.
fn capture_settings(ui: &mut egui::Ui, lang: &Lang, env: Option<CaptureEnv>, secs: &mut u32, promisc: &mut bool, relaunch: &mut bool) {
    let Some(env) = env else { return };
    ui_kit::row_separator(ui);
    ui_kit::setting_row(ui, &lang.t("settings.capture_status"), None, |ui| {
        if env.library {
            ui.label(lang.t("capture.ready"));
        } else {
            ui.label(lang.t(if cfg!(windows) { "capture.err_not_installed_win" } else { "capture.err_not_installed_linux" }));
        }
    });
    if !env.library && cfg!(windows) {
        // Lien seulement : le programme ne télécharge rien.
        ui.hyperlink_to(lang.t("capture.get_npcap"), passive::NPCAP_URL);
    }
    ui_kit::row_separator(ui);
    ui_kit::setting_row(ui, &lang.t("settings.capture_seconds"), Some(&lang.t("settings.capture_seconds_help")), |ui| {
        ui.add(egui::DragValue::new(secs).range(passive::MIN_SECONDS..=passive::MAX_SECONDS).suffix(" s"));
    });
    ui_kit::row_separator(ui);
    ui_kit::update_toggle_row(ui, promisc, &lang.t("settings.capture_promisc"), &lang.t("settings.capture_promisc_help"), &lang.t("settings.on"), &lang.t("settings.off"));
    if env.library && !env.elevated {
        ui_kit::row_separator(ui);
        ui_kit::setting_row(ui, &lang.t("settings.capture_admin"), Some(&lang.t("settings.capture_admin_help")), |ui| {
            if ui_kit::button(ui, &lang.t("settings.capture_admin_button"), ui_kit::ButtonKind::Secondary).clicked() {
                *relaunch = true;
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = ctx.input(|i| i.time);
        self.zones.begin_frame(ctx);
        self.poll_kit(ctx);
        self.poll_scan(now);
        // Fin de traitement : l'état final reste visible `FINAL_HOLD_SECS`, comme le logo.
        if self.progress == Some(Progress::Finished) && !self.scanning() && !self.logo.showing(now) {
            self.progress = None;
        }

        let languages = self.lang.tf("kit.languages_count", &[("count", &rusty_core::lang::STEMS.len().to_string())]);
        let update_version = self.update.as_ref().map(|r| r.version.clone());
        let mut action = ui_kit::status_bar(
            ctx,
            &ui_kit::StatusInfo { online: self.online, languages: &languages, update: update_version.as_deref(), version: VERSION },
        );
        let info = self.app_info();
        let labels: Vec<String> = SECTIONS.iter().map(|(_, key, _)| self.lang.t(key)).collect();
        let items: Vec<ui_kit::SidebarItem> =
            SECTIONS.iter().zip(&labels).map(|((_, _, icon), label)| ui_kit::SidebarItem { icon, label }).collect();
        let mut selected = SECTIONS.iter().position(|(s, _, _)| *s == self.section).unwrap_or(0);
        let collapsed_before = self.settings.common.sidebar_collapsed;
        let a = ui_kit::sidebar(ctx, &mut self.logo, &info, &items, &mut selected, &mut self.settings.common.sidebar_collapsed);
        if a != ui_kit::ChromeAction::None {
            action = a;
        }
        self.section = SECTIONS[selected.min(SECTIONS.len() - 1)].0;
        if self.settings.common.sidebar_collapsed != collapsed_before {
            self.save_settings();
        }
        let title = labels[selected.min(labels.len() - 1)].clone();
        let scan_label = if self.result.is_some() { self.lang.t("toolbar.rescan") } else { self.lang.t("toolbar.scan") };
        let scanning = self.scanning();
        let mut scan = false;
        let a = ui_kit::toolbar(ctx, &title, |ui| {
            if ui_kit::button_icon(ui, ui_kit::icons::REFRESH, &scan_label, ui_kit::ButtonKind::Primary).clicked() && !scanning {
                scan = true;
            }
        });
        if a != ui_kit::ChromeAction::None {
            action = a;
        }
        if scan || (ctx.input(|i| i.key_pressed(egui::Key::F5)) && !scanning) {
            self.start_scan(now);
        }
        match action {
            ui_kit::ChromeAction::Settings => self.show_settings = true,
            ui_kit::ChromeAction::About => self.show_about = true,
            ui_kit::ChromeAction::Language => self.show_language = true,
            ui_kit::ChromeAction::Update => self.show_update = true,
            ui_kit::ChromeAction::None => {}
        }

        ui_kit::content(ctx, false, |ui| match self.section {
            Section::Map => crate::ui::map::show(self, ui),
            Section::Devices => crate::ui::devices::show(self, ui),
            Section::Info => crate::ui::info::show(self, ui),
            Section::Export => crate::ui::export_page::show(self, ui),
        });

        self.kit_windows(ctx);
        self.toasts.show(ctx);
        self.zones.end_frame(ctx);
        if self.scanning() || self.progress.is_some() || self.logo.showing(now) {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}
