//! The two themes.

use crate::palette::{CARBON, Palette, SNOW};

/// A UI theme. Dark is the default; the GUI follows the desktop's
/// preference through the Settings portal (FR-127Y).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

impl Theme {
    pub const ALL: [Theme; 2] = [Theme::Dark, Theme::Light];

    /// The theme's palette: [`CARBON`] for dark, [`SNOW`] for light.
    pub const fn palette(self) -> &'static Palette {
        match self {
            Theme::Dark => &CARBON,
            Theme::Light => &SNOW,
        }
    }

    /// A stable lower-case name: `dark` or `light`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_is_the_default_and_all_themes_are_listed() {
        assert_eq!(Theme::default(), Theme::Dark);
        for theme in Theme::ALL {
            match theme {
                Theme::Dark | Theme::Light => {}
            }
        }
        assert_eq!(Theme::ALL.len(), 2);
        assert_eq!(Theme::Dark.palette(), &CARBON);
        assert_eq!(Theme::Light.palette(), &SNOW);
        assert_eq!(Theme::Dark.as_str(), "dark");
        assert_eq!(Theme::Light.as_str(), "light");
    }

    #[test]
    fn themes_differ_in_luminance_direction() {
        let dark = Theme::Dark.palette();
        let light = Theme::Light.palette();
        assert!(dark.background_norm.relative_luminance() < dark.text_norm.relative_luminance());
        assert!(light.background_norm.relative_luminance() > light.text_norm.relative_luminance());
    }
}
