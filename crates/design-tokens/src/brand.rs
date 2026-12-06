//! The logo's *dusk* palette (`docs/brand/README.md`).
//!
//! This is NOT a UI palette: it exists for the mark, the lockups and any
//! splash or About artwork. It deliberately stays away from the Proton-like
//! UI tokens: every hue is more than 25° from the interaction purple
//! `#6D4AFF`, so the logo is never read as Proton trade dress.

use crate::color::Rgb;

/// The ink-navy tile, top to bottom.
pub const TILE: [Rgb; 2] = [Rgb::from_hex(0x0F1626), Rgb::from_hex(0x1E2A46)];

/// The veil blades, light to deep.
pub const BLADES: [Rgb; 3] = [
    Rgb::from_hex(0xD8EFFF),
    Rgb::from_hex(0x8AD0FF),
    Rgb::from_hex(0x2F7FD9),
];

/// The warm point of light, centre to edge.
pub const LIGHT: [Rgb; 3] = [
    Rgb::from_hex(0xFFE2B8),
    Rgb::from_hex(0xFFBC70),
    Rgb::from_hex(0xFF9F43),
];

/// Every dusk colour.
pub const DUSK: [Rgb; 8] = [
    TILE[0], TILE[1], BLADES[0], BLADES[1], BLADES[2], LIGHT[0], LIGHT[1], LIGHT[2],
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;

    fn hue_gap(a: f64, b: f64) -> f64 {
        let d = (a - b).abs() % 360.0;
        d.min(360.0 - d)
    }

    #[test]
    fn dusk_hues_stay_away_from_the_ui_purple() {
        let purple = Rgb::from_hex(0x6D4AFF).hue_degrees().unwrap();
        for colour in DUSK {
            let hue = colour.hue_degrees().expect("no dusk colour is grey");
            let gap = hue_gap(hue, purple);
            assert!(gap > 25.0, "{colour} is only {gap:.1}° from #6D4AFF");
        }
    }

    #[test]
    fn dusk_shares_no_colour_with_the_ui_palettes() {
        for theme in Theme::ALL {
            for (name, value) in theme.palette().entries() {
                assert!(
                    !DUSK.contains(&value.rgb),
                    "{theme:?}.{name} reuses a logo colour"
                );
            }
        }
    }

    #[test]
    fn dusk_matches_the_brand_readme() {
        let hexes: Vec<String> = DUSK.iter().map(|c| c.hex()).collect();
        assert_eq!(
            hexes,
            [
                "#0F1626", "#1E2A46", "#D8EFFF", "#8AD0FF", "#2F7FD9", "#FFE2B8", "#FFBC70",
                "#FF9F43"
            ]
        );
    }

    #[test]
    fn hue_gap_wraps_around() {
        assert!((hue_gap(350.0, 10.0) - 20.0).abs() < 1e-9);
        assert!((hue_gap(10.0, 350.0) - 20.0).abs() < 1e-9);
        assert!((hue_gap(0.0, 180.0) - 180.0).abs() < 1e-9);
    }
}
