//! Fluent Design tokens translated onto egui's style model.
//!
//! The values are the Windows system palette (Fluent 2, dark and light), so the panel reads as
//! a Windows app rather than a generic immediate-mode UI. Win10 has no Mica, so the window base
//! is the flat fallback colour Fluent itself uses there.

use std::sync::Once;

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Margin, Shadow, Stroke, Style,
    TextStyle, Theme, Visuals,
};

use crate::score::Action;

/// Backgrounds.
const BG_APP_D: Color32 = Color32::from_rgb(0x20, 0x20, 0x20);
const BG_CARD_D: Color32 = Color32::from_rgb(0x2B, 0x2B, 0x2B);
const BG_CARD_HOVER_D: Color32 = Color32::from_rgb(0x33, 0x33, 0x33);
const BG_INPUT_D: Color32 = Color32::from_rgb(0x1B, 0x1B, 0x1B);
const BG_RAIL_D: Color32 = Color32::from_rgb(0x27, 0x27, 0x27);
// Fluent's ControlStrongFill: the only thing dark enough to read as a track on a dark card.
const TRACK_D: Color32 = Color32::from_rgb(0x5A, 0x5A, 0x5A);

const BG_APP_L: Color32 = Color32::from_rgb(0xF3, 0xF3, 0xF3);
const BG_CARD_L: Color32 = Color32::from_rgb(0xFB, 0xFB, 0xFB);
const BG_CARD_HOVER_L: Color32 = Color32::from_rgb(0xF0, 0xF0, 0xF0);
const BG_INPUT_L: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
const BG_RAIL_L: Color32 = Color32::from_rgb(0xEC, 0xEC, 0xEC);
const TRACK_L: Color32 = Color32::from_rgb(0xA0, 0xA0, 0xA0);

/// Text, per Fluent's rgba ramp.
const TEXT_D: Color32 = Color32::from_rgb(0xFF, 0xFF, 0xFF);
const TEXT_S_D: Color32 = Color32::from_rgb(0xCB, 0xCB, 0xCB);
const TEXT_T_D: Color32 = Color32::from_rgb(0x8D, 0x8D, 0x8D);
const TEXT_L: Color32 = Color32::from_rgb(0x1A, 0x1A, 0x1A);
const TEXT_S_L: Color32 = Color32::from_rgb(0x5F, 0x5F, 0x5F);
const TEXT_T_L: Color32 = Color32::from_rgb(0x8A, 0x8A, 0x8A);

const STROKE_D: Color32 = Color32::from_rgb(0x3A, 0x3A, 0x3A);
const STROKE_L: Color32 = Color32::from_rgb(0xDD, 0xDD, 0xDD);

/// Accent + status. Fluent's Critical/Caution text colours differ per theme, so both ramps are
/// kept: the dark-theme ramp is unreadable on a light card, and vice versa.
pub const ACCENT_D: Color32 = Color32::from_rgb(0x4C, 0xC2, 0xFF);
pub const ACCENT_L: Color32 = Color32::from_rgb(0x00, 0x78, 0xD4);
pub const SUCCESS_D: Color32 = Color32::from_rgb(0x6C, 0xCB, 0x5F);
pub const SUCCESS_L: Color32 = Color32::from_rgb(0x0F, 0x7B, 0x0F);
// Fluent's Caution (#FCE100) is a fill, not text; this is the legible text variant of it.
pub const CAUTION_D: Color32 = Color32::from_rgb(0xFD, 0xCF, 0x6D);
pub const CAUTION_L: Color32 = Color32::from_rgb(0x9D, 0x5D, 0x00);
pub const CRITICAL_D: Color32 = Color32::from_rgb(0xFF, 0x99, 0xA4);
pub const CRITICAL_L: Color32 = Color32::from_rgb(0xC4, 0x2B, 0x1C);
/// The rung between caution and critical: a datagram cut is harsher than a throttle but leaves
/// the process alive, so it needs its own hue or the table reads "two kinds of red".
pub const CUT_D: Color32 = Color32::from_rgb(0xFF, 0x9E, 0x4D);
pub const CUT_L: Color32 = Color32::from_rgb(0xB5, 0x4A, 0x0A);

pub struct Palette {
    pub app: Color32,
    pub card: Color32,
    pub card_hover: Color32,
    pub input: Color32,
    pub track: Color32,
    pub rail: Color32,
    pub text: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub stroke: Color32,
    pub accent: Color32,
    pub success: Color32,
    pub caution: Color32,
    pub cut: Color32,
    pub critical: Color32,
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            app: BG_APP_D,
            card: BG_CARD_D,
            card_hover: BG_CARD_HOVER_D,
            input: BG_INPUT_D,
            track: TRACK_D,
            rail: BG_RAIL_D,
            text: TEXT_D,
            text_secondary: TEXT_S_D,
            text_muted: TEXT_T_D,
            stroke: STROKE_D,
            accent: ACCENT_D,
            success: SUCCESS_D,
            caution: CAUTION_D,
            cut: CUT_D,
            critical: CRITICAL_D,
        }
    } else {
        Palette {
            app: BG_APP_L,
            card: BG_CARD_L,
            card_hover: BG_CARD_HOVER_L,
            input: BG_INPUT_L,
            track: TRACK_L,
            rail: BG_RAIL_L,
            text: TEXT_L,
            text_secondary: TEXT_S_L,
            text_muted: TEXT_T_L,
            stroke: STROKE_L,
            accent: ACCENT_L,
            success: SUCCESS_L,
            caution: CAUTION_L,
            cut: CUT_L,
            critical: CRITICAL_L,
        }
    }
}

/// Fluent control radius: 4px on controls, 8px on windows and flyouts.
pub const R_CONTROL: CornerRadius = CornerRadius::same(4);
pub const R_WINDOW: CornerRadius = CornerRadius::same(8);

/// A translucent version of a colour, for the tinted fills in Fluent's fill ramp.
pub fn tint(c: Color32, alpha: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (alpha.clamp(0.0, 1.0) * 255.0) as u8)
}

fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

static FONTS: Once = Once::new();

/// Append every name that is not already in the chain, keeping the order of `add`. A family list
/// that mentions one font twice makes epaint build two faces of it, so the merge has to dedupe.
fn append_new(chain: &mut Vec<String>, add: &[String]) {
    for name in add {
        if !chain.contains(name) {
            chain.push(name.clone());
        }
    }
}

/// Where the system faces live. Every Windows install has this directory, but not every install
/// is on `C:` — a Chinese OEM image very often ships on `D:\Windows` — so the path comes from
/// the environment and the literal is only the last guess.
fn font_dir() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new("C:\\Windows").to_path_buf())
        .join("Fonts")
}

/// Faces in fallback order, so a stripped or non-Chinese install still gets a chain that ends
/// somewhere readable instead of falling off into boxes.
const CJK_FACES: &[(&str, u32)] = &[
    // Microsoft YaHei: the UI face of every zh-CN Windows, and the one Segoe UI defers to.
    ("msyh.ttc", 0),
    ("msyh.ttf", 0),
    ("Microsoft YaHei UI.ttf", 0),
    // Older and OEM installs that trimmed the UI collection.
    ("simhei.ttf", 0),
    ("msjh.ttf", 0),
    ("Deng.ttf", 0),
];

/// Segoe UI Variable is Win11-only; Segoe UI is the documented fallback and is what a Win10
/// install actually has. Every face is read from the font directory, so a missing one just
/// leaves egui's bundled font in place — this can never fail a launch.
pub fn install_fonts(ctx: &egui::Context) {
    FONTS.call_once(|| {
        let dir = font_dir();
        let mut fonts = FontDefinitions::default();
        let mut add = |name: &str, file: &str, index: u32| -> Option<()> {
            let bytes = std::fs::read(dir.join(file)).ok()?;
            let mut data = FontData::from_owned(bytes);
            data.index = index;
            fonts
                .font_data
                .insert(name.to_owned(), std::sync::Arc::new(data));
            Some(())
        };

        // The regular face of the YaHei collection, so Chinese process names, adapter aliases
        // ("以太网") and paths under C:\用户 stay readable instead of falling through to boxes.
        // The first one the machine has wins; a stripped SKU may only carry SimHei.
        for (file, index) in CJK_FACES {
            if add("yahei", file, *index).is_some() {
                break;
            }
        }
        add("mdl2", "segmdl2.ttf", 0);
        add("segoe", "segoeui.ttf", 0);
        add("segoe-bold", "segoeuib.ttf", 0);
        add("consolas", "consola.ttf", 0);

        // egui 0.38 has no bold family — `RichText::strong()` only changes the colour — so one
        // chain carries both weights, and the Han face has to be in it or every strong label
        // (KPI values, the selected row, the header) loses its glyphs. Asking for a name that is
        // not in `font_data` panics at layout time, so every entry is checked against it first.
        let present = |names: &[&str]| -> Vec<String> {
            names
                .iter()
                .copied()
                .filter(|n| fonts.font_data.contains_key(*n))
                .map(|n| n.to_owned())
                .collect()
        };
        let shipped = |family: FontFamily| -> Vec<String> {
            fonts.families.get(&family).cloned().unwrap_or_default()
        };
        let native = present(&["segoe", "segoe-bold", "yahei", "mdl2"]);
        let mut proportional = native.clone();
        // Tail with whatever the platform build shipped (egui-icons, the emoji faces), so a
        // glyph none of the system fonts carries still finds a fallback rather than a box.
        append_new(&mut proportional, &shipped(FontFamily::Proportional));
        let mut mono = present(&["consolas", "yahei"]);
        append_new(&mut mono, &native);
        append_new(&mut mono, &shipped(FontFamily::Monospace));
        fonts
            .families
            .insert(FontFamily::Proportional, proportional);
        fonts.families.insert(FontFamily::Monospace, mono);

        ctx.set_fonts(fonts);
    });
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    // Pin the theme before styling it: on "auto", egui follows the OS and the widgets keep the
    // stock style while everything painted by hand stays ours.
    ctx.set_theme(if dark { Theme::Dark } else { Theme::Light });
    let mut style = Style {
        visuals: if dark {
            Visuals::dark()
        } else {
            Visuals::light()
        },
        ..Default::default()
    };
    let p = palette(dark);
    let v = &mut style.visuals;

    v.window_fill = p.app;
    v.panel_fill = p.app;
    v.faint_bg_color = p.card;
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.caution;
    v.error_fg_color = p.critical;
    v.override_text_color = Some(p.text);
    v.weak_text_color = Some(p.text_secondary);
    v.window_corner_radius = R_WINDOW;
    v.menu_corner_radius = R_WINDOW;
    v.window_stroke = Stroke::new(1.0, p.stroke);
    // Fluent 2 separates layers with strokes, not shadows; keep the elevation barely there.
    v.popup_shadow = Shadow {
        offset: [0, 4],
        blur: 10,
        spread: 0,
        color: Color32::from_black_alpha(40),
    };
    v.window_shadow = v.popup_shadow;

    set_widgets(v, &p);

    // Fluent control geometry: 32px tall, 11/6 padding on buttons, 4px radius throughout.
    style.spacing.interact_size = [32.0, 30.0].into();
    // Nine pixels separates Latin letterforms; it fuses CJK strokes into a grey box, and the plot
    // legend, menus and every `RichText::small()` read this entry. The family stays Proportional,
    // which `install_fonts` has already extended with YaHei.
    style.text_styles.insert(
        TextStyle::Small,
        egui::FontId::new(11.5, FontFamily::Proportional),
    );
    style.spacing.button_padding = [11.0, 6.0].into();
    style.spacing.item_spacing = [8.0, 8.0].into();
    style.spacing.window_margin = Margin::same(16);
    style.spacing.slider_width = 180.0;
    style.spacing.indent = 16.0;
    style.animation_time = 0.12;

    ctx.set_style_of(if dark { Theme::Dark } else { Theme::Light }, style);
}

fn set_widgets(v: &mut Visuals, p: &Palette) {
    let w = &mut v.widgets;
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.stroke);
    w.noninteractive.bg_fill = Color32::TRANSPARENT;
    w.noninteractive.weak_bg_fill = Color32::TRANSPARENT;
    w.noninteractive.corner_radius = R_CONTROL;

    for slot in [&mut w.inactive, &mut w.open] {
        slot.fg_stroke = Stroke::new(1.0, p.text);
        slot.bg_stroke = Stroke::new(1.0, p.stroke);
        slot.bg_fill = p.card;
        slot.weak_bg_fill = p.card;
        slot.corner_radius = R_CONTROL;
    }
    for slot in [&mut w.hovered, &mut w.active] {
        slot.fg_stroke = Stroke::new(1.0, p.text);
        slot.bg_stroke = Stroke::new(1.0, p.stroke);
        slot.bg_fill = p.card_hover;
        slot.weak_bg_fill = p.card_hover;
        slot.corner_radius = R_CONTROL;
    }

    v.selection.bg_fill = alpha(p.accent, 0x3D);
    v.selection.stroke = Stroke::new(1.0, alpha(p.accent, 0x99));
}

/// The level ramp a table cell uses: quiet green through to critical red.
pub fn level_color(level: &str, p: &Palette) -> Color32 {
    match level {
        "clean" => p.success,
        "watch" => p.text_secondary,
        "suspect" => p.caution,
        "likely" | "act" => p.critical,
        _ => p.text_secondary,
    }
}

pub fn action_color(a: Action, p: &Palette) -> Color32 {
    match a {
        Action::None => p.text_muted,
        Action::Throttle => p.caution,
        Action::CutUdp => p.cut,
        Action::Block => p.critical,
    }
}

/// Segoe MDL2 Assets code points, so the rail has real Windows glyphs and nothing to ship.
pub mod glyph {
    pub const DASHBOARD: &str = "\u{E80F}";
    pub const PROCESS: &str = "\u{E9D2}";
    pub const NETWORK: &str = "\u{E968}";
    pub const LOG: &str = "\u{E7C3}";
    pub const SETTINGS: &str = "\u{E713}";
    pub const UNDO: &str = "\u{E7A7}";
    pub const SEARCH: &str = "\u{E721}";
}
