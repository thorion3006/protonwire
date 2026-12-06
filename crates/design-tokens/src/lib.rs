//! Veilport's design tokens: the one source of colours, spacing, radii,
//! type sizes, shadows and the focus ring for the TUI and GUI, plus the
//! terminal colour helpers (`NO_COLOR`, 256- and 16-colour fallback) the
//! CLI and TUI share.
//!
//! The crate is plain data and pure functions with no dependencies and no
//! toolkit types: the iced conversion lives in `apps/gui`, the terminal
//! rendering in the TUI and CLI. `cargo xtask dep-graph` lets only the
//! frontend applications depend on it (PRD §6.1, NFR-39).
//!
//! Colour, spacing, radius and type-scale values derive from Proton's
//! design system (`@proton/styles`, ISC; the Proton client palettes,
//! GPL-3.0). Attribution is recorded in the repository's `NOTICE`. The
//! logo's palette is in [`brand`], kept apart from the UI palette.

pub mod brand;
pub mod color;
pub mod palette;
pub mod scale;
pub mod shadow;
pub mod term;
pub mod theme;

pub use color::{Rgb, Rgba};
pub use palette::{CARBON, Palette, ROLE_COUNT, SNOW, StatusTone};
pub use scale::{
    FONT_FAMILY, FONT_WEIGHT_BOLD, FONT_WEIGHT_MEDIUM, FONT_WEIGHT_REGULAR, FONT_WEIGHT_SEMIBOLD,
    Radius, SPACING_PX, TextStyle, TypeScale,
};
pub use shadow::{FOCUS_RING, FocusRing, Shadow, Shadows};
pub use term::{
    Ansi16, ColorDepth, TermColor, color_depth_from, detect_color_depth, nearest_ansi16,
    nearest_ansi256, no_color, no_color_from, paint_fg, status_ansi16, status_term_color,
    strip_controls, to_term,
};
pub use theme::Theme;
