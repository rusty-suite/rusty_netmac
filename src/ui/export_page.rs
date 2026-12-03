//! Export du schéma (PNG, PDF, SVG) et du rapport (Markdown, JSON).

use super::state_banners;
use crate::app::App;
use crate::export::{self, MdLabels};
use rusty_ui::{self as ui_kit, tokens as tk, ButtonKind, Text, Tone};

#[derive(Clone, Copy)]
enum Kind {
    Png,
    Pdf,
    Svg,
    Markdown,
    Json,
}

pub fn show(app: &mut App, ui: &mut egui::Ui) {
    if state_banners(app, ui) {
        return;
    }
    let lang = app.lang.clone();
    ui.label(Text::Caption.rich(lang.t("export.intro")).color(tk::TEXT_SECONDARY));
    let mut choice = None;
    ui_kit::card(ui, |ui| {
        for (kind, key, help) in [
            (Kind::Png, "export.png", "export.png_help"),
            (Kind::Pdf, "export.pdf", "export.pdf_help"),
            (Kind::Svg, "export.svg", "export.svg_help"),
            (Kind::Markdown, "export.markdown", "export.markdown_help"),
            (Kind::Json, "export.json", "export.json_help"),
        ] {
            ui_kit::setting_row(ui, &lang.t(key), Some(&lang.t(help)), |ui| {
                if ui_kit::button(ui, &lang.t("export.save"), ButtonKind::Secondary).clicked() {
                    choice = Some(kind);
                }
            });
        }
    });
    if let Some(kind) = choice {
        save(app, kind, ui.ctx().input(|i| i.time));
    }
}

/// Exporte, puis montre l'état final sur le logo (point vert ou rouge, 1 s) en plus du message.
fn save(app: &mut App, kind: Kind, now: f64) {
    app.logo.start(now);
    let ok = write_export(app, kind);
    app.logo.finish(ok, now);
}

/// `true` si le fichier est écrit ; annuler la boîte de dialogue n'est pas une erreur.
fn write_export(app: &mut App, kind: Kind) -> bool {
    let Some(result) = app.result.clone() else { return true };
    let lang = app.lang.clone();
    let layout = app.export_layout();
    let title = lang.t("export.title");
    let subtitle = lang.tf(
        "map.summary",
        &[
            ("count", &result.devices.len().to_string()),
            ("network", &result.scope),
            ("interface", &result.net.interface),
            ("when", &result.when),
        ],
    );
    let link_label = |k: crate::links::LinkKind| lang.t(k.key());
    let tip = |i: &crate::links::LinkInfo| app.link_tip(i);
    let svg = export::svg(&layout, &export::SvgText { title: &title, subtitle: &subtitle, link_label: &link_label, tip: &tip });
    let kind_label = |k: crate::device::Kind| lang.t(k.key());
    let tf = |k: &str, v: &[(&str, &str)]| lang.tf(k, v);
    let analysis = crate::correlate::findings(&result).describe(&tf);
    let analysis_title = lang.t("info.analysis");
    let (ext, data): (&str, Result<Vec<u8>, String>) = match kind {
        Kind::Png => ("png", export::png(&svg)),
        Kind::Pdf => ("pdf", export::pdf(&svg)),
        Kind::Svg => ("svg", Ok(svg.into_bytes())),
        Kind::Json => ("json", Ok(export::json(&result).into_bytes())),
        Kind::Markdown => {
            let labels = MdLabels {
                title: &title,
                summary: subtitle.clone(),
                cols: [
                    &lang.t("devices.col_ip"),
                    &lang.t("devices.col_mac"),
                    &lang.t("devices.col_vendor"),
                    &lang.t("devices.col_name"),
                    &lang.t("devices.col_type"),
                    &lang.t("export.col_certainty"),
                    &lang.t("devices.col_ports"),
                ],
                kind: &kind_label,
                link: &link_label,
                info: export::MdInfoLabels {
                    dns_title: &lang.t("info.dns"),
                    ipv6_title: lang.tf("info.ipv6", &[("count", &result.neighbors6.len().to_string())]),
                    col_server: &lang.t("info.col_server"),
                    col_where: &lang.t("info.col_where"),
                    col_ipv6: &lang.t("info.col_ipv6"),
                    col_mac: &lang.t("devices.col_mac"),
                    col_state: &lang.t("info.col_state"),
                    dns_where: &|k| lang.t(k.key()),
                },
                probable: &lang.t("export.probable"),
                certain: &lang.t("export.certain"),
                note: &lang.t("devices.limits"),
                analysis_title: &analysis_title,
                analysis: &analysis,
            };
            ("md", Ok(export::markdown(&result, &layout, &labels).into_bytes()))
        }
    };
    let data = match data {
        Ok(d) => d,
        Err(e) => {
            app.toasts.push(Tone::Error, lang.t("export.failed"), e);
            return false;
        }
    };
    let name = format!("rusty_netmac-{}.{ext}", result.when.replace([' ', ':'], "-"));
    let Some(path) = rfd::FileDialog::new().set_file_name(&name).add_filter(ext.to_uppercase(), &[ext]).save_file() else { return true };
    match std::fs::write(&path, data) {
        Ok(()) => {
            app.toasts.push(Tone::Success, lang.t("export.saved"), path.display().to_string());
            true
        }
        Err(e) => {
            app.toasts.push(Tone::Error, lang.t("export.failed"), e.to_string());
            false
        }
    }
}
