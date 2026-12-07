//! Terminal colour and text hygiene for the text output (PRD FR-127O,
//! FR-127L), built on the shared `veilport-design-tokens` terminal
//! helpers.
//!
//! Colour: only when the stream is a TTY, never when `NO_COLOR` is set to
//! a non-empty value (no-color.org) or `TERM=dumb`; 16-colour terminals
//! get the fixed per-theme status table, 256-colour and true-colour
//! terminals the palette's status colours. The theme is dark: the theme
//! is a client-side display setting and no CLI surface names one.
//!
//! Hygiene: server- and daemon-supplied text (server names, cities,
//! addresses, daemon messages) goes through [`clean`] before it reaches a
//! terminal in text mode, coloured or not.

use veilport_design_tokens::{
    ColorDepth, StatusTone, Theme, detect_color_depth, paint_fg, status_term_color, strip_controls,
};

/// How one output stream is styled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TermStyle {
    depth: ColorDepth,
    theme: Theme,
}

impl TermStyle {
    /// The style for a stream, from whether it is a TTY and the process
    /// environment (`NO_COLOR`, `TERM`, `COLORTERM`).
    pub(crate) fn detect(is_tty: bool) -> Self {
        Self::with_depth(detect_color_depth(is_tty))
    }

    /// No colour.
    pub(crate) const fn plain() -> Self {
        Self::with_depth(ColorDepth::None)
    }

    /// The dark theme at `depth`.
    pub(crate) const fn with_depth(depth: ColorDepth) -> Self {
        Self {
            depth,
            theme: Theme::Dark,
        }
    }

    /// `text`, cleaned, in the colour of `tone` (or plain without colour).
    pub(crate) fn tone(&self, text: &str, tone: StatusTone) -> String {
        paint_fg(
            &clean(text),
            status_term_color(self.theme, tone, self.depth),
        )
    }

    /// The `warning:` prefix of a required warning.
    pub(crate) fn warning_prefix(&self) -> String {
        self.tone("warning:", StatusTone::Warning)
    }

    /// The `veilport:` prefix of a text error line.
    pub(crate) fn error_prefix(&self) -> String {
        self.tone("veilport:", StatusTone::Unprotected)
    }
}

/// `text` safe for one line of terminal output: every control character
/// and invisible bidi or zero-width formatting character is removed
/// ([`strip_controls`]), and the line breaks and tabs it keeps (U+2028 and
/// U+2029 arrive as `\n`) become spaces, so a server name can neither
/// carry an escape sequence, reverse or hide the rest of its line, nor
/// start a line that looks like the CLI's own output.
pub(crate) fn clean(text: &str) -> String {
    strip_controls(text).replace(['\n', '\t'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use veilport_design_tokens::color_depth_from;

    fn depth(no_color: Option<&str>, term: Option<&str>, tty: bool) -> ColorDepth {
        color_depth_from(
            veilport_design_tokens::no_color_from(no_color.map(OsStr::new)),
            term.map(OsStr::new),
            None,
            tty,
        )
    }

    /// No escapes off a TTY, with a non-empty `NO_COLOR`, or on a dumb
    /// terminal; an empty `NO_COLOR` counts as unset.
    #[test]
    fn colour_needs_a_tty_no_no_color_and_a_capable_terminal() {
        for (no_color, term, tty, coloured) in [
            (None, Some("xterm"), true, true),
            (Some(""), Some("xterm"), true, true),
            (Some("1"), Some("xterm"), true, false),
            (None, Some("xterm"), false, false),
            (Some(""), Some("xterm-256color"), false, false),
            (None, Some("dumb"), true, false),
        ] {
            let style = TermStyle::with_depth(depth(no_color, term, tty));
            let painted = style.tone("Protected", StatusTone::Protected);
            assert_eq!(
                painted.contains('\x1b'),
                coloured,
                "NO_COLOR={no_color:?} TERM={term:?} tty={tty}: {painted:?}"
            );
            assert!(painted.contains("Protected"));
        }
    }

    /// The 16-colour dark table: protected green, connecting cyan,
    /// unprotected red, warning yellow.
    #[test]
    fn sixteen_colour_status_codes_follow_the_dark_table() {
        let style = TermStyle::with_depth(ColorDepth::Ansi16);
        assert_eq!(
            style.tone("Protected", StatusTone::Protected),
            "\x1b[32mProtected\x1b[0m"
        );
        assert_eq!(
            style.tone("Connecting", StatusTone::Connecting),
            "\x1b[36mConnecting\x1b[0m"
        );
        assert_eq!(style.error_prefix(), "\x1b[31mveilport:\x1b[0m");
        assert_eq!(style.warning_prefix(), "\x1b[33mwarning:\x1b[0m");
        let deep = TermStyle::with_depth(ColorDepth::TrueColor);
        assert!(
            deep.tone("x", StatusTone::Protected)
                .starts_with("\x1b[38;2;"),
            "true colour uses the palette"
        );
        assert_eq!(TermStyle::plain().error_prefix(), "veilport:");
    }

    #[test]
    fn clean_strips_escapes_and_line_breaks() {
        let hostile = "UK#1\x1b[2J\x1b]0;pwned\x07\nveilport: fake\tline\u{9b}31m";
        let cleaned = clean(hostile);
        assert!(!cleaned.chars().any(char::is_control), "{cleaned:?}");
        assert_eq!(cleaned, "UK#1[2J]0;pwned veilport: fake line31m");
        for depth in [ColorDepth::None, ColorDepth::Ansi16] {
            let painted = TermStyle::with_depth(depth).tone(hostile, StatusTone::Warning);
            let escapes = painted.matches('\x1b').count();
            assert_eq!(escapes, if depth == ColorDepth::None { 0 } else { 2 });
            assert!(!painted.contains('\n'));
        }
    }

    /// Review finding: a right-to-left override, a zero-width space or a
    /// line separator in a server name could reverse the rest of its line
    /// (load, badges, lock marker), make one name pass for another, or
    /// break the line on some terminals.
    #[test]
    fn clean_strips_bidi_zero_width_and_separators() {
        let hostile = "CH#1\u{202e} locked\u{202c} UK\u{200b}#2\u{2028}Fastest: UK#9\u{2029}x";
        let cleaned = clean(hostile);
        assert_eq!(cleaned, "CH#1 locked UK#2 Fastest: UK#9 x");
        assert!(!cleaned.contains(['\u{202e}', '\u{200b}', '\u{2028}', '\u{2029}', '\n']));
    }
}
