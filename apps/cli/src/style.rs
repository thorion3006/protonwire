//! Terminal colour for the text output (PRD FR-127O): colour only when
//! the stream is a TTY, and never when `NO_COLOR` is set to a non-empty
//! value (no-color.org). A few ANSI codes are all the CLI needs, so this
//! takes no dependency.

use std::ffi::OsStr;

/// The styles the text renderers use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    /// A healthy state.
    Green,
    /// A transitional state or a warning.
    Yellow,
    /// A failed or down state, or an error prefix.
    Red,
}

impl Style {
    fn code(self) -> &'static str {
        match self {
            Style::Green => "\x1b[32m",
            Style::Yellow => "\x1b[33m",
            Style::Red => "\x1b[31m",
        }
    }
}

/// Whether to colour a stream: it must be a TTY, and `NO_COLOR` must be
/// unset or empty.
pub(crate) fn color_enabled(is_tty: bool, no_color: Option<&OsStr>) -> bool {
    is_tty && no_color.is_none_or(OsStr::is_empty)
}

/// `text` wrapped in `style` when `enabled`, otherwise unchanged.
pub(crate) fn paint(text: &str, style: Style, enabled: bool) -> String {
    if enabled {
        format!("{}{text}\x1b[0m", style.code())
    } else {
        text.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colour_needs_a_tty_and_no_no_color() {
        let set = OsStr::new("1");
        let empty = OsStr::new("");
        assert!(color_enabled(true, None));
        assert!(
            color_enabled(true, Some(empty)),
            "an empty NO_COLOR is unset"
        );
        assert!(!color_enabled(true, Some(set)));
        assert!(!color_enabled(false, None));
        assert!(!color_enabled(false, Some(empty)));
        assert!(!color_enabled(false, Some(set)));
    }

    #[test]
    fn paint_is_a_no_op_when_disabled() {
        assert_eq!(paint("connected", Style::Green, false), "connected");
        assert_eq!(
            paint("connected", Style::Green, true),
            "\x1b[32mconnected\x1b[0m"
        );
        assert_eq!(paint("x", Style::Red, true), "\x1b[31mx\x1b[0m");
        assert_eq!(paint("x", Style::Yellow, true), "\x1b[33mx\x1b[0m");
    }
}
