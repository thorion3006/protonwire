//! Terminal colour: capability detection (`NO_COLOR`, `TERM`, `COLORTERM`),
//! nearest-colour mapping to the 256- and 16-colour ANSI palettes, and SGR
//! escape codes.
//!
//! Everything here is a pure function of its arguments except
//! [`no_color`] and [`detect_color_depth`], which read the process
//! environment; tests use the `*_from` variants so they never have to
//! mutate the environment.

use std::ffi::OsStr;

use crate::color::Rgb;
use crate::palette::StatusTone;
use crate::theme::Theme;

/// The SGR sequence that resets every attribute.
pub const RESET: &str = "\x1b[0m";

/// How much colour a terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ColorDepth {
    /// No colour at all: `NO_COLOR`, not a TTY, or `TERM=dumb`.
    None,
    /// The 16 basic ANSI colours (themed by the user).
    Ansi16,
    /// The xterm 256-colour palette.
    Ansi256,
    /// 24-bit RGB.
    TrueColor,
}

/// Whether a `NO_COLOR` value disables colour: set and not empty, whatever
/// the value (<https://no-color.org>).
pub fn no_color_from(value: Option<&OsStr>) -> bool {
    value.is_some_and(|v| !v.is_empty())
}

/// Whether `NO_COLOR` is set (and not empty) in this process's environment.
pub fn no_color() -> bool {
    no_color_from(std::env::var_os("NO_COLOR").as_deref())
}

/// `TERM` values for terminals that show only the 16 basic colours,
/// whatever `COLORTERM` claims.
const SIXTEEN_COLOR_TERMS: &[&str] = &["linux"];

/// The colour depth for an output stream, from the already-read inputs:
/// the [`no_color_from`] verdict, `TERM`, `COLORTERM`, and whether the
/// stream is a TTY. In order: no colour for `NO_COLOR`, a non-TTY or
/// `TERM=dumb`; 16 colours for `TERM=linux`; true colour for a `*-direct`
/// `TERM` or `COLORTERM=truecolor|24bit`; 256 colours for a `256color`
/// `TERM`; otherwise 16.
pub fn color_depth_from(
    no_color: bool,
    term: Option<&OsStr>,
    colorterm: Option<&OsStr>,
    is_tty: bool,
) -> ColorDepth {
    if no_color || !is_tty {
        return ColorDepth::None;
    }
    let term = term.map(OsStr::to_string_lossy);
    match term.as_deref() {
        Some("dumb") => return ColorDepth::None,
        // The Linux virtual console has 16 colours and misrenders
        // `38;2`/`38;5` sequences; a `COLORTERM` inherited through `sudo -E`
        // or an ssh/env passthrough must not override that.
        Some(t) if SIXTEEN_COLOR_TERMS.contains(&t) => return ColorDepth::Ansi16,
        // Direct-colour terminfo entries (`xterm-direct`, `foot-direct`):
        // ssh does not forward `COLORTERM`, so `TERM` is the only signal.
        Some(t) if t.ends_with("-direct") => return ColorDepth::TrueColor,
        _ => {}
    }
    let colorterm = colorterm.map(OsStr::to_string_lossy);
    if matches!(colorterm.as_deref(), Some("truecolor" | "24bit")) {
        return ColorDepth::TrueColor;
    }
    if term.as_deref().is_some_and(|t| t.contains("256color")) {
        return ColorDepth::Ansi256;
    }
    ColorDepth::Ansi16
}

/// The colour depth for an output stream, reading `NO_COLOR`, `TERM` and
/// `COLORTERM` from the environment. The caller says whether the stream
/// is a TTY (for example `std::io::stdout().is_terminal()`).
pub fn detect_color_depth(is_tty: bool) -> ColorDepth {
    color_depth_from(
        no_color(),
        std::env::var_os("TERM").as_deref(),
        std::env::var_os("COLORTERM").as_deref(),
        is_tty,
    )
}

/// The 16 basic ANSI colours, in index order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ansi16 {
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
}

/// xterm's default RGB values for the 16 ANSI colours, by index. Real
/// terminals theme these, so they are only a reference for matching.
pub const XTERM_RGB: [Rgb; 16] = [
    Rgb::from_hex(0x000000),
    Rgb::from_hex(0xCD0000),
    Rgb::from_hex(0x00CD00),
    Rgb::from_hex(0xCDCD00),
    Rgb::from_hex(0x0000EE),
    Rgb::from_hex(0xCD00CD),
    Rgb::from_hex(0x00CDCD),
    Rgb::from_hex(0xE5E5E5),
    Rgb::from_hex(0x7F7F7F),
    Rgb::from_hex(0xFF0000),
    Rgb::from_hex(0x00FF00),
    Rgb::from_hex(0xFFFF00),
    Rgb::from_hex(0x5C5CFF),
    Rgb::from_hex(0xFF00FF),
    Rgb::from_hex(0x00FFFF),
    Rgb::from_hex(0xFFFFFF),
];

impl Ansi16 {
    pub const ALL: [Ansi16; 16] = [
        Ansi16::Black,
        Ansi16::Red,
        Ansi16::Green,
        Ansi16::Yellow,
        Ansi16::Blue,
        Ansi16::Magenta,
        Ansi16::Cyan,
        Ansi16::White,
        Ansi16::BrightBlack,
        Ansi16::BrightRed,
        Ansi16::BrightGreen,
        Ansi16::BrightYellow,
        Ansi16::BrightBlue,
        Ansi16::BrightMagenta,
        Ansi16::BrightCyan,
        Ansi16::BrightWhite,
    ];

    /// The palette index, 0-15.
    pub const fn index(self) -> u8 {
        self as u8
    }

    /// The foreground SGR parameter: 30-37, or 90-97 for bright colours.
    pub const fn fg_code(self) -> u8 {
        let i = self.index();
        if i < 8 { 30 + i } else { 90 + (i - 8) }
    }

    /// The background SGR parameter: 40-47, or 100-107 for bright colours.
    pub const fn bg_code(self) -> u8 {
        self.fg_code() + 10
    }

    /// xterm's default value for this colour.
    pub const fn reference_rgb(self) -> Rgb {
        XTERM_RGB[self.index() as usize]
    }
}

/// The six channel levels of the xterm 6×6×6 colour cube (indices 16-231).
const CUBE_LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];

/// The RGB value of an xterm 256-colour index: the xterm defaults for
/// 0-15, the colour cube for 16-231, and the grey ramp for 232-255.
pub const fn ansi256_rgb(index: u8) -> Rgb {
    match index {
        0..=15 => XTERM_RGB[index as usize],
        16..=231 => {
            let i = index - 16;
            Rgb::new(
                CUBE_LEVELS[(i / 36) as usize],
                CUBE_LEVELS[((i / 6) % 6) as usize],
                CUBE_LEVELS[(i % 6) as usize],
            )
        }
        232..=255 => {
            let level = 8 + 10 * (index - 232);
            Rgb::new(level, level, level)
        }
    }
}

/// The nearest xterm 256-colour index. Only the fixed part of the palette
/// (16-255) is searched: indices 0-15 are themed by the user, so matching
/// them would make the output unpredictable.
pub fn nearest_ansi256(color: Rgb) -> u8 {
    let mut best = 16u8;
    let mut best_distance = f64::INFINITY;
    for index in 16..=255u8 {
        let distance = color.distance(ansi256_rgb(index));
        if distance < best_distance {
            best = index;
            best_distance = distance;
        }
    }
    best
}

/// The nearest of the 16 ANSI colours, against xterm's default values.
/// For the status hero prefer [`status_ansi16`], which does not depend on
/// how a terminal theme happens to render the nearest match.
pub fn nearest_ansi16(color: Rgb) -> Ansi16 {
    let mut best = Ansi16::Black;
    let mut best_distance = f64::INFINITY;
    for candidate in Ansi16::ALL {
        let distance = color.distance(candidate.reference_rgb());
        if distance < best_distance {
            best = candidate;
            best_distance = distance;
        }
    }
    best
}

/// A colour a terminal can show.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TermColor {
    /// 24-bit colour.
    Rgb(Rgb),
    /// An xterm 256-colour index.
    Indexed(u8),
    /// One of the 16 basic colours.
    Ansi(Ansi16),
}

impl TermColor {
    /// The foreground SGR parameters (without `ESC [` and `m`).
    pub fn fg_sgr(self) -> String {
        match self {
            TermColor::Rgb(c) => format!("38;2;{};{};{}", c.r, c.g, c.b),
            TermColor::Indexed(i) => format!("38;5;{i}"),
            TermColor::Ansi(a) => a.fg_code().to_string(),
        }
    }

    /// The background SGR parameters (without `ESC [` and `m`).
    pub fn bg_sgr(self) -> String {
        match self {
            TermColor::Rgb(c) => format!("48;2;{};{};{}", c.r, c.g, c.b),
            TermColor::Indexed(i) => format!("48;5;{i}"),
            TermColor::Ansi(a) => a.bg_code().to_string(),
        }
    }

    /// The full foreground escape sequence, `ESC [ … m`.
    pub fn fg_escape(self) -> String {
        format!("\x1b[{}m", self.fg_sgr())
    }

    /// The full background escape sequence, `ESC [ … m`.
    pub fn bg_escape(self) -> String {
        format!("\x1b[{}m", self.bg_sgr())
    }
}

/// A token colour at the given depth; `None` when the terminal gets no
/// colour.
pub fn to_term(color: Rgb, depth: ColorDepth) -> Option<TermColor> {
    match depth {
        ColorDepth::None => None,
        ColorDepth::Ansi16 => Some(TermColor::Ansi(nearest_ansi16(color))),
        ColorDepth::Ansi256 => Some(TermColor::Indexed(nearest_ansi256(color))),
        ColorDepth::TrueColor => Some(TermColor::Rgb(color)),
    }
}

/// `text` with every control character except `\n` and `\t` removed,
/// along with the invisible formatting characters that change how a line
/// reads: the bidi marks, embeddings, overrides and isolates (U+061C,
/// U+200E/F, U+202A–U+202E, U+2066–U+2069), the zero-width characters
/// (U+200B–U+200D, U+2060) and the byte-order mark (U+FEFF). The line
/// and paragraph separators U+2028/U+2029 become `\n`.
///
/// Server, city and logical names and daemon messages are untrusted; an
/// embedded `ESC`/CSI/OSC sequence could clear or spoof the screen, set the
/// window title, or end a status colour early, and a right-to-left
/// override or a zero-width character could reverse the rest of a line or
/// make one server's name pass for another's.
pub fn strip_controls(text: &str) -> String {
    text.chars()
        .filter_map(|c| match c {
            '\n' | '\t' => Some(c),
            '\u{2028}' | '\u{2029}' => Some('\n'),
            c if c.is_control() || is_invisible_format(c) => None,
            c => Some(c),
        })
        .collect()
}

/// The invisible formatting characters [`strip_controls`] drops.
const fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// `text` in the foreground colour, followed by a reset. Control
/// characters other than `\n` and `\t` are removed first
/// ([`strip_controls`]), with or without colour, so the only escape
/// sequences in the result are the ones this function adds; callers may
/// pass server- or daemon-sourced text.
pub fn paint_fg(text: &str, color: Option<TermColor>) -> String {
    let text = strip_controls(text);
    match color {
        Some(color) => format!("{}{text}{RESET}", color.fg_escape()),
        None => text,
    }
}

/// The fixed 16-colour mapping of the status tones for a terminal theme.
///
/// Nearest-colour matching would turn "connecting" into bright black,
/// which dark terminal themes render close to the background, so dark
/// uses green, cyan, red and yellow. On a light background yellow and
/// cyan are close to invisible (xterm's defaults are about 1.5:1 and
/// 1.7:1 on white), so light uses green, bright black (a neutral grey),
/// red and magenta. Green stays the protected colour in both, although
/// xterm's default green is only about 2.2:1 on white: the state is never
/// shown by colour alone (FR-127L), and the state word is always printed.
pub const fn status_ansi16(tone: StatusTone, theme: Theme) -> Ansi16 {
    match (theme, tone) {
        (_, StatusTone::Protected) => Ansi16::Green,
        (_, StatusTone::Unprotected) => Ansi16::Red,
        (Theme::Dark, StatusTone::Connecting) => Ansi16::Cyan,
        (Theme::Dark, StatusTone::Warning) => Ansi16::Yellow,
        (Theme::Light, StatusTone::Connecting) => Ansi16::BrightBlack,
        (Theme::Light, StatusTone::Warning) => Ansi16::Magenta,
    }
}

/// A status tone's terminal colour for a theme at the given depth: the
/// theme's status colour for 256 colours and true colour, the
/// [`status_ansi16`] table for 16 colours.
pub fn status_term_color(theme: Theme, tone: StatusTone, depth: ColorDepth) -> Option<TermColor> {
    match depth {
        ColorDepth::Ansi16 => Some(TermColor::Ansi(status_ansi16(tone, theme))),
        _ => to_term(theme.palette().status(tone), depth),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(value: &str) -> Option<&OsStr> {
        Some(OsStr::new(value))
    }

    #[test]
    fn no_color_means_set_and_not_empty() {
        assert!(!no_color_from(None));
        assert!(!no_color_from(os("")));
        assert!(no_color_from(os("1")));
        assert!(no_color_from(os("0")));
        assert!(no_color_from(os("false")));
    }

    #[test]
    fn color_depth_cases() {
        let tc = os("truecolor");
        // NO_COLOR wins over everything.
        assert_eq!(
            color_depth_from(true, os("xterm-256color"), tc, true),
            ColorDepth::None
        );
        // Not a TTY (piped, redirected).
        assert_eq!(
            color_depth_from(false, os("xterm-256color"), tc, false),
            ColorDepth::None
        );
        assert_eq!(
            color_depth_from(false, os("dumb"), tc, true),
            ColorDepth::None
        );
        assert_eq!(
            color_depth_from(false, os("xterm"), tc, true),
            ColorDepth::TrueColor
        );
        assert_eq!(
            color_depth_from(false, os("xterm"), os("24bit"), true),
            ColorDepth::TrueColor
        );
        // Direct-colour terminfo without COLORTERM (ssh does not forward it).
        for term in ["xterm-direct", "foot-direct", "kitty-direct"] {
            assert_eq!(
                color_depth_from(false, os(term), None, true),
                ColorDepth::TrueColor,
                "{term}"
            );
        }
        // The Linux console stays at 16 colours even with an inherited
        // COLORTERM or a misleading value.
        assert_eq!(
            color_depth_from(false, os("linux"), tc, true),
            ColorDepth::Ansi16
        );
        assert_eq!(
            color_depth_from(false, os("linux"), None, true),
            ColorDepth::Ansi16
        );
        assert_eq!(
            color_depth_from(true, os("linux"), tc, true),
            ColorDepth::None
        );
        assert_eq!(
            color_depth_from(false, os("xterm-256color"), None, true),
            ColorDepth::Ansi256
        );
        assert_eq!(
            color_depth_from(false, os("screen-256color"), os("yes"), true),
            ColorDepth::Ansi256
        );
        assert_eq!(
            color_depth_from(false, os("xterm"), None, true),
            ColorDepth::Ansi16
        );
        assert_eq!(
            color_depth_from(false, None, None, true),
            ColorDepth::Ansi16
        );
        assert!(ColorDepth::None < ColorDepth::Ansi16);
        assert!(ColorDepth::Ansi256 < ColorDepth::TrueColor);
    }

    #[test]
    fn ansi256_palette_values() {
        assert_eq!(ansi256_rgb(16), Rgb::BLACK);
        assert_eq!(ansi256_rgb(231), Rgb::WHITE);
        assert_eq!(ansi256_rgb(196), Rgb::new(255, 0, 0));
        assert_eq!(ansi256_rgb(232), Rgb::new(8, 8, 8));
        assert_eq!(ansi256_rgb(255), Rgb::new(238, 238, 238));
        assert_eq!(ansi256_rgb(1), XTERM_RGB[1]);
    }

    #[test]
    fn nearest_ansi256_known_mappings() {
        assert_eq!(nearest_ansi256(Rgb::BLACK), 16);
        assert_eq!(nearest_ansi256(Rgb::WHITE), 231);
        assert_eq!(nearest_ansi256(Rgb::new(255, 0, 0)), 196);
        let grey = nearest_ansi256(Rgb::from_hex(0x808080));
        assert!((232..=255).contains(&grey), "{grey}");
        assert_eq!(grey, 244);
        // Every cube and grey entry maps to itself.
        for index in 16..=255u8 {
            let rgb = ansi256_rgb(index);
            assert_eq!(ansi256_rgb(nearest_ansi256(rgb)), rgb, "index {index}");
        }
        // The user-themed 0-15 are never chosen.
        for colour in XTERM_RGB {
            assert!(nearest_ansi256(colour) >= 16);
        }
    }

    #[test]
    fn nearest_ansi16_known_mappings() {
        for colour in Ansi16::ALL {
            assert_eq!(nearest_ansi16(colour.reference_rgb()), colour);
        }
        assert_eq!(nearest_ansi16(Rgb::from_hex(0x6D4AFF)), Ansi16::BrightBlue);
        assert_eq!(nearest_ansi16(Rgb::from_hex(0x16141C)), Ansi16::Black);
        assert_eq!(nearest_ansi16(Rgb::from_hex(0xFFFFFF)), Ansi16::BrightWhite);
    }

    #[test]
    fn ansi16_codes() {
        for (i, colour) in Ansi16::ALL.iter().enumerate() {
            assert_eq!(usize::from(colour.index()), i);
        }
        assert_eq!(Ansi16::Black.fg_code(), 30);
        assert_eq!(Ansi16::White.fg_code(), 37);
        assert_eq!(Ansi16::BrightBlack.fg_code(), 90);
        assert_eq!(Ansi16::BrightWhite.fg_code(), 97);
        assert_eq!(Ansi16::Red.bg_code(), 41);
        assert_eq!(Ansi16::BrightRed.bg_code(), 101);
        assert_eq!(Ansi16::BrightWhite.bg_code(), 107);
    }

    #[test]
    fn sgr_strings() {
        let rgb = TermColor::Rgb(Rgb::from_hex(0x2CFFCC));
        assert_eq!(rgb.fg_sgr(), "38;2;44;255;204");
        assert_eq!(rgb.bg_sgr(), "48;2;44;255;204");
        assert_eq!(rgb.fg_escape(), "\x1b[38;2;44;255;204m");
        let indexed = TermColor::Indexed(196);
        assert_eq!(indexed.fg_sgr(), "38;5;196");
        assert_eq!(indexed.bg_escape(), "\x1b[48;5;196m");
        let ansi = TermColor::Ansi(Ansi16::BrightGreen);
        assert_eq!(ansi.fg_sgr(), "92");
        assert_eq!(ansi.bg_sgr(), "102");
        assert_eq!(ansi.fg_escape(), "\x1b[92m");
    }

    #[test]
    fn to_term_per_depth() {
        let c = Rgb::from_hex(0xF7607B);
        assert_eq!(to_term(c, ColorDepth::None), None);
        assert_eq!(to_term(c, ColorDepth::TrueColor), Some(TermColor::Rgb(c)));
        assert_eq!(
            to_term(c, ColorDepth::Ansi256),
            Some(TermColor::Indexed(nearest_ansi256(c)))
        );
        assert_eq!(
            to_term(c, ColorDepth::Ansi16),
            Some(TermColor::Ansi(nearest_ansi16(c)))
        );
    }

    #[test]
    fn paint_fg_wraps_or_passes_through() {
        assert_eq!(paint_fg("up", None), "up");
        assert_eq!(
            paint_fg("up", Some(TermColor::Ansi(Ansi16::Green))),
            "\x1b[32mup\x1b[0m"
        );
    }

    #[test]
    fn status_colours_stay_distinct_at_every_depth() {
        for theme in Theme::ALL {
            for depth in [
                ColorDepth::Ansi16,
                ColorDepth::Ansi256,
                ColorDepth::TrueColor,
            ] {
                let colours: Vec<TermColor> = StatusTone::ALL
                    .iter()
                    .map(|t| status_term_color(theme, *t, depth).unwrap())
                    .collect();
                for (i, a) in colours.iter().enumerate() {
                    for b in &colours[i + 1..] {
                        assert_ne!(a, b, "{theme:?} at {depth:?}");
                    }
                }
            }
            for tone in StatusTone::ALL {
                assert_eq!(status_term_color(theme, tone, ColorDepth::None), None);
                assert_eq!(
                    status_term_color(theme, tone, ColorDepth::TrueColor),
                    Some(TermColor::Rgb(theme.palette().status(tone)))
                );
            }
        }
    }

    #[test]
    fn status_ansi16_mapping_is_per_theme() {
        let table = |theme| StatusTone::ALL.map(|t| status_ansi16(t, theme));
        assert_eq!(
            table(Theme::Dark),
            [Ansi16::Green, Ansi16::Cyan, Ansi16::Red, Ansi16::Yellow]
        );
        assert_eq!(
            table(Theme::Light),
            [
                Ansi16::Green,
                Ansi16::BrightBlack,
                Ansi16::Red,
                Ansi16::Magenta
            ]
        );
        for theme in Theme::ALL {
            assert_eq!(
                status_term_color(theme, StatusTone::Warning, ColorDepth::Ansi16),
                Some(TermColor::Ansi(status_ansi16(StatusTone::Warning, theme)))
            );
        }
        // Against xterm's defaults on a white background, every light tone
        // but protected green (documented) reaches the 3:1 non-text line;
        // yellow and cyan, the dark choices, would not.
        for tone in StatusTone::ALL {
            if tone == StatusTone::Protected {
                continue;
            }
            let ratio = status_ansi16(tone, Theme::Light)
                .reference_rgb()
                .contrast_ratio(Rgb::WHITE);
            assert!(ratio >= 3.0, "{tone:?} on white is {ratio:.2}:1");
        }
        for dark_only in [Ansi16::Yellow, Ansi16::Cyan] {
            assert!(dark_only.reference_rgb().contrast_ratio(Rgb::WHITE) < 3.0);
        }
    }

    #[test]
    fn paint_fg_strips_control_characters() {
        let green = Some(TermColor::Ansi(Ansi16::Green));
        let painted = paint_fg("a\x1b[2Jb", green);
        assert_eq!(painted, "\x1b[32ma[2Jb\x1b[0m");
        // Only the two escapes the helper adds itself.
        assert_eq!(painted.matches('\x1b').count(), 2);
        // OSC title change, BEL, an early reset, and an 8-bit CSI.
        let hostile = "x\x1b]0;pwned\x07y\x1b[0mz\u{9b}31mw";
        let painted = paint_fg(hostile, green);
        assert_eq!(painted.matches('\x1b').count(), 2);
        assert!(!painted.contains('\x07'));
        assert!(!painted.contains('\u{9b}'));
        // Without colour the text is still cleaned.
        let plain = paint_fg(hostile, None);
        assert!(!plain.chars().any(|c| c.is_control()));
        // Newlines and tabs survive.
        assert_eq!(paint_fg("a\tb\nc\r", None), "a\tb\nc");
        assert_eq!(strip_controls("Zürich\u{7f}#1"), "Zürich#1");
    }

    /// Bidi overrides and isolates, zero-width characters and the BOM are
    /// dropped (a name cannot reverse or hide the rest of its line);
    /// U+2028/U+2029 become `\n`, so a caller that flattens lines
    /// flattens them too. Ordinary non-ASCII text is untouched.
    #[test]
    fn strip_controls_drops_invisible_formatting() {
        let hostile =
            "CH#1\u{202e}%05 daol\u{202c} UK\u{200b}#2\u{2066}x\u{2069}\u{feff}\u{61c}\u{200e}";
        assert_eq!(strip_controls(hostile), "CH#1%05 daol UK#2x");
        assert_eq!(strip_controls("a\u{2028}b\u{2029}c"), "a\nb\nc");
        for c in [
            '\u{202a}', '\u{202d}', '\u{2067}', '\u{2068}', '\u{200c}', '\u{200d}', '\u{200f}',
            '\u{2060}',
        ] {
            assert_eq!(
                strip_controls(&format!("a{c}b")),
                "ab",
                "U+{:04X}",
                c as u32
            );
        }
        assert_eq!(strip_controls("São Paulo · Zürich"), "São Paulo · Zürich");
        assert_eq!(paint_fg("x\u{202e}y", None), "xy");
    }
}
