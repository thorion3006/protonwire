//! Spacing, corner radii and the type ramp, in logical pixels.
//!
//! The values follow `@proton/styles` (ISC, Proton AG; see `NOTICE`).
//! Converting pixels to terminal cells is the TUI's job.

/// The spacing scale: a 4 px grid with 1 px and 2 px hairline steps and a
/// 6 px half step.
pub const SPACING_PX: [u16; 18] = [
    0, 1, 2, 4, 6, 8, 12, 16, 20, 24, 28, 32, 40, 44, 48, 56, 64, 80,
];

/// Corner radii.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Radius {
    Sm,
    Md,
    Lg,
    Xl,
    Xxl,
    /// A pill or circle: larger than any element, so the renderer clamps it
    /// to half the element's shorter side.
    Full,
}

impl Radius {
    pub const ALL: [Radius; 6] = [
        Radius::Sm,
        Radius::Md,
        Radius::Lg,
        Radius::Xl,
        Radius::Xxl,
        Radius::Full,
    ];

    /// The radius in logical pixels; [`Radius::Full`] is 9999.
    pub const fn px(self) -> u16 {
        match self {
            Radius::Sm => 4,
            Radius::Md => 8,
            Radius::Lg => 12,
            Radius::Xl => 16,
            Radius::Xxl => 24,
            Radius::Full => 9999,
        }
    }
}

/// Font size and line height of one step of the type ramp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextStyle {
    pub size_px: u16,
    pub line_height_px: u16,
}

/// The type ramp, smallest to largest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TypeScale {
    Caption,
    Body,
    BodyMedium,
    BodyLarge,
    Subtitle,
    Title,
    TitleLarge,
}

impl TypeScale {
    pub const ALL: [TypeScale; 7] = [
        TypeScale::Caption,
        TypeScale::Body,
        TypeScale::BodyMedium,
        TypeScale::BodyLarge,
        TypeScale::Subtitle,
        TypeScale::Title,
        TypeScale::TitleLarge,
    ];

    pub const fn style(self) -> TextStyle {
        let (size_px, line_height_px) = match self {
            TypeScale::Caption => (12, 16),
            TypeScale::Body => (14, 20),
            TypeScale::BodyMedium => (16, 20),
            TypeScale::BodyLarge => (18, 24),
            TypeScale::Subtitle => (20, 28),
            TypeScale::Title => (28, 36),
            TypeScale::TitleLarge => (40, 52),
        };
        TextStyle {
            size_px,
            line_height_px,
        }
    }
}

/// The UI font family, by name only: this crate embeds no font data
/// (bundling a font is a GUI decision under the PRD §16 font rule).
pub const FONT_FAMILY: &str = "Inter";

pub const FONT_WEIGHT_REGULAR: u16 = 400;
pub const FONT_WEIGHT_MEDIUM: u16 = 500;
pub const FONT_WEIGHT_SEMIBOLD: u16 = 600;
pub const FONT_WEIGHT_BOLD: u16 = 700;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spacing_table_is_exact_increasing_and_on_the_grid() {
        assert_eq!(
            SPACING_PX,
            [
                0, 1, 2, 4, 6, 8, 12, 16, 20, 24, 28, 32, 40, 44, 48, 56, 64, 80
            ]
        );
        assert!(SPACING_PX.windows(2).all(|w| w[0] < w[1]));
        // From 8 px up every step sits on the 4 px grid; below it only the
        // hairlines (1, 2) and the half step (6) are allowed.
        for value in SPACING_PX {
            assert!(
                value % 4 == 0 || [1, 2, 6].contains(&value),
                "{value} is off the 4 px grid"
            );
        }
    }

    #[test]
    fn radius_table_is_exact_and_increasing() {
        let px: Vec<u16> = Radius::ALL.iter().map(|r| r.px()).collect();
        assert_eq!(px, [4, 8, 12, 16, 24, 9999]);
        assert!(px.windows(2).all(|w| w[0] < w[1]));
        for radius in Radius::ALL {
            // Exhaustive: a new variant must be added to ALL.
            match radius {
                Radius::Sm | Radius::Md | Radius::Lg | Radius::Xl | Radius::Xxl | Radius::Full => {}
            }
        }
    }

    #[test]
    fn type_ramp_is_exact_and_increasing() {
        let ramp: Vec<(u16, u16)> = TypeScale::ALL
            .iter()
            .map(|t| (t.style().size_px, t.style().line_height_px))
            .collect();
        assert_eq!(
            ramp,
            [
                (12, 16),
                (14, 20),
                (16, 20),
                (18, 24),
                (20, 28),
                (28, 36),
                (40, 52)
            ]
        );
        assert!(ramp.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(ramp.iter().all(|(size, line)| line >= size));
        for step in TypeScale::ALL {
            match step {
                TypeScale::Caption
                | TypeScale::Body
                | TypeScale::BodyMedium
                | TypeScale::BodyLarge
                | TypeScale::Subtitle
                | TypeScale::Title
                | TypeScale::TitleLarge => {}
            }
        }
    }

    #[test]
    fn font_constants() {
        assert_eq!(FONT_FAMILY, "Inter");
        let weights = [
            FONT_WEIGHT_REGULAR,
            FONT_WEIGHT_MEDIUM,
            FONT_WEIGHT_SEMIBOLD,
            FONT_WEIGHT_BOLD,
        ];
        assert_eq!(weights, [400, 500, 600, 700]);
    }
}
