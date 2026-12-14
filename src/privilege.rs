//! Droits administrateur : la capture passive de trames (Npcap) demande parfois
//! l'administrateur (Windows) ou root / CAP_NET_RAW (Linux).
//!
//! Le programme démarre sans droits élevés et ne se relance avec que sur clic de
//! l'utilisateur (charte : pas de privilèges inutiles). Test et relance passent par le
//! kit (`rusty_core::elevate`) : jeton du processus et fenêtre UAC native, sans lancer
//! `net` ni PowerShell.

/// Argument ajouté à la relance avec droits élevés (voir `main`).
pub const ELEVATED_ARG: &str = "--elevated";

/// `true` si le programme a déjà les droits nécessaires.
pub fn is_elevated() -> bool {
    rusty_core::elevate::is_elevated()
}

/// Relance le programme avec les droits élevés. `Ok` signifie que la demande a été
/// acceptée : l'instance actuelle peut se fermer.
pub fn relaunch_elevated() -> Result<(), String> {
    rusty_core::elevate::relaunch_elevated(&[ELEVATED_ARG.to_string()])
}
