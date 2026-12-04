//! Informations réseau annexes : passerelle, serveurs DNS (internes ou non), table ARP
//! avec noms (DNS inverse, mDNS, NetBIOS), voisins IPv6, écoute passive et analyse croisée
//! (commutateurs, conflits d'adresses, machines à plusieurs cartes…).

use super::state_banners;
use crate::app::App;
use crate::correlate;
use crate::job::ScanResult;
use crate::netinfo::{self, DnsVerdict};
use crate::passive;
use rusty_ui::{self as ui_kit, tokens as tk, Text};

fn title(ui: &mut egui::Ui, text: String) {
    ui.add_space(tk::SPACE_2);
    ui.label(Text::LabelStrong.rich(text).color(tk::TEXT_PRIMARY));
}

fn cell(ui: &mut egui::Ui, text: impl Into<String>, mono: bool) {
    let text = text.into();
    let rich = if mono { Text::Mono.rich(text) } else { Text::Body.rich(text) };
    ui.label(rich.color(tk::TEXT_PRIMARY));
}

fn header(ui: &mut egui::Ui, app: &App, keys: &[&str]) {
    for k in keys {
        ui.label(Text::Label.rich(app.lang.t(k)).color(tk::TEXT_SECONDARY));
    }
    ui.end_row();
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if state_banners(app, ui) {
        return;
    }
    let Some(result) = &app.result else { return };
    let lang = &app.lang;
    egui::ScrollArea::vertical().id_salt("info").show(ui, |ui| {
        ui.label(Text::Caption.rich(lang.t("info.intro")).color(tk::TEXT_SECONDARY));

        // Passerelle
        title(ui, lang.t("info.gateway"));
        ui_kit::card(ui, |ui| match result.net.gateway {
            Some(gw) => {
                let device = result.devices.iter().find(|d| d.ip == gw);
                egui::Grid::new("info_gateway").num_columns(2).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                    ui.label(Text::Label.rich(lang.t("devices.col_ip")).color(tk::TEXT_SECONDARY));
                    cell(ui, gw.to_string(), true);
                    ui.end_row();
                    let mac = result.net.gateway_mac.or(device.map(|d| d.mac));
                    ui.label(Text::Label.rich(lang.t("devices.col_mac")).color(tk::TEXT_SECONDARY));
                    cell(ui, mac.map(|m| m.to_string()).unwrap_or_default(), true);
                    ui.end_row();
                    ui.label(Text::Label.rich(lang.t("devices.col_vendor")).color(tk::TEXT_SECONDARY));
                    cell(ui, device.and_then(|d| d.vendor.clone()).unwrap_or_else(|| lang.t("devices.no_vendor")), false);
                    ui.end_row();
                    ui.label(Text::Label.rich(lang.t("devices.col_name")).color(tk::TEXT_SECONDARY));
                    cell(ui, device.and_then(|d| d.name.clone()).unwrap_or_default(), false);
                    ui.end_row();
                });
            }
            None => {
                ui.label(Text::Body.rich(lang.t("info.no_gateway")).color(tk::TEXT_SECONDARY));
            }
        });

        // DNS
        title(ui, lang.t("info.dns"));
        ui_kit::card(ui, |ui| {
            if result.dns.is_empty() {
                ui.label(Text::Body.rich(lang.t("info.no_dns")).color(tk::TEXT_SECONDARY));
                return;
            }
            let verdict = match netinfo::dns_verdict(&result.dns) {
                DnsVerdict::Internal => "info.verdict_internal",
                DnsVerdict::External => "info.verdict_external",
                DnsVerdict::Mixed => "info.verdict_mixed",
            };
            ui.label(Text::Body.rich(lang.t(verdict)).color(tk::TEXT_PRIMARY));
            egui::Grid::new("info_dns").num_columns(3).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                header(ui, app, &["info.col_server", "devices.col_name", "info.col_where"]);
                for s in &result.dns {
                    cell(ui, s.addr.to_string(), true);
                    cell(ui, s.name.clone().unwrap_or_default(), false);
                    cell(ui, lang.t(s.kind.key()), false);
                    ui.end_row();
                }
            });
        });

        // DHCP
        title(ui, lang.t("info.dhcp"));
        ui_kit::card(ui, |ui| match &result.dhcp {
            Some(d) => {
                egui::Grid::new("info_dhcp").num_columns(2).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                    for (key, value) in [
                        ("info.dhcp_server", d.server.map(|s| s.to_string())),
                        ("info.dhcp_obtained", d.obtained.clone()),
                        ("info.dhcp_expires", d.expires.clone()),
                    ] {
                        ui.label(Text::Label.rich(lang.t(key)).color(tk::TEXT_SECONDARY));
                        cell(ui, value.unwrap_or_default(), true);
                        ui.end_row();
                    }
                });
            }
            None => {
                ui.label(Text::Body.rich(lang.t("info.no_dhcp")).color(tk::TEXT_SECONDARY));
            }
        });

        // Table ARP avec noms
        title(ui, lang.tf("info.arp", &[("count", &result.devices.len().to_string())]));
        ui_kit::card(ui, |ui| {
            egui::ScrollArea::horizontal().id_salt("info_arp").show(ui, |ui| {
                egui::Grid::new("info_arp_grid").num_columns(6).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                    header(ui, app, &["devices.col_ip", "devices.col_mac", "devices.col_vendor", "info.col_ptr", "info.col_mdns", "info.col_netbios"]);
                    for d in &result.devices {
                        cell(ui, d.ip.to_string(), true);
                        cell(ui, d.mac.to_string(), true);
                        cell(ui, d.vendor.clone().unwrap_or_default(), false);
                        cell(ui, d.name.clone().unwrap_or_default(), false);
                        cell(ui, d.extra.mdns.clone().unwrap_or_default(), false);
                        cell(ui, d.extra.netbios.clone().unwrap_or_default(), false);
                        ui.end_row();
                    }
                });
            });
            if !app.settings.os_detect {
                ui.label(Text::Caption.rich(lang.t("info.names_hint")).color(tk::TEXT_MUTED));
            }
        });

        // Voisins IPv6
        title(ui, lang.tf("info.ipv6", &[("count", &result.neighbors6.len().to_string())]));
        ui_kit::card(ui, |ui| {
            if result.neighbors6.is_empty() {
                ui.label(Text::Body.rich(lang.t("info.no_ipv6")).color(tk::TEXT_SECONDARY));
                return;
            }
            egui::ScrollArea::horizontal().id_salt("info_ndp").show(ui, |ui| {
                egui::Grid::new("info_ndp_grid").num_columns(4).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                    header(ui, app, &["info.col_ipv6", "devices.col_mac", "info.col_state", "info.col_same_device"]);
                    for n in &result.neighbors6 {
                        cell(ui, n.ip.to_string(), true);
                        cell(ui, n.mac.to_string(), true);
                        cell(ui, n.state.clone(), false);
                        // Même carte réseau vue en IPv4 : on rapproche par adresse MAC.
                        let same = result.devices.iter().find(|d| d.mac == n.mac).map(|d| format!("{} ({})", d.ip, d.title())).unwrap_or_default();
                        cell(ui, same, false);
                        ui.end_row();
                    }
                });
            });
        });

        if let Some(outcome) = &result.capture {
            capture_section(ui, app, outcome);
        }
        analysis_section(ui, app, result);
    });
}

/// Commutateurs et analyse croisée : ce que les indices rapprochés disent du réseau.
fn analysis_section(ui: &mut egui::Ui, app: &App, result: &ScanResult) {
    let lang = &app.lang;
    let findings = correlate::findings(result);
    title(ui, lang.t("info.analysis"));
    ui_kit::card(ui, |ui| {
        let tf = |k: &str, v: &[(&str, &str)]| lang.tf(k, v);
        let lines = findings.describe(&tf);
        if lines.is_empty() {
            ui.label(Text::Body.rich(lang.t("info.analysis_none")).color(tk::TEXT_SECONDARY));
        }
        for line in lines {
            ui.label(Text::Body.rich(format!("• {line}")).color(tk::TEXT_PRIMARY));
        }
        // Ce qui manquerait pour en savoir plus.
        if !app.settings.snmp {
            ui.label(Text::Caption.rich(lang.t("info.snmp_hint")).color(tk::TEXT_MUTED));
        }
        if !app.settings.capture {
            ui.label(Text::Caption.rich(lang.t("info.capture_hint")).color(tk::TEXT_MUTED));
        }
    });
}

/// Écoute passive : voisins LLDP / CDP, adaptateurs CPL, ou raison de l'absence de résultat.
fn capture_section(ui: &mut egui::Ui, app: &App, outcome: &passive::Outcome) {
    let lang = &app.lang;
    title(ui, lang.t("info.capture"));
    ui_kit::card(ui, |ui| {
        let capture = match outcome {
            passive::Outcome::Failed(why) => {
                ui.label(Text::Body.rich(lang.t(why.key())).color(tk::TEXT_SECONDARY));
                return;
            }
            passive::Outcome::Done(c) => c,
        };
        ui.label(Text::Caption.rich(lang.tf("info.capture_summary", &[("seconds", &capture.seconds.to_string()), ("frames", &capture.frames.to_string())])).color(tk::TEXT_MUTED));
        if capture.neighbors.is_empty() && capture.powerline.is_empty() {
            ui.label(Text::Body.rich(lang.t("info.capture_none")).color(tk::TEXT_SECONDARY));
        }
        if !capture.neighbors.is_empty() {
            egui::Grid::new("info_capture_neighbors").num_columns(5).striped(true).spacing([tk::SPACE_4, tk::SPACE_2]).show(ui, |ui| {
                header(ui, app, &["info.col_protocol", "devices.col_mac", "info.col_name", "info.col_port", "info.col_platform"]);
                for n in &capture.neighbors {
                    cell(ui, n.protocol.label(), false);
                    cell(ui, n.mac.to_string(), true);
                    cell(ui, n.label(), false);
                    cell(ui, n.port.clone().unwrap_or_default(), false);
                    cell(ui, n.platform.clone().unwrap_or_default(), false);
                    ui.end_row();
                }
            });
        }
        if !capture.powerline.is_empty() {
            ui.label(Text::LabelStrong.rich(lang.tf("info.capture_powerline", &[("count", &capture.powerline.len().to_string())])).color(tk::TEXT_PRIMARY));
            for m in &capture.powerline {
                cell(ui, m.to_string(), true);
            }
        }
    });
}
