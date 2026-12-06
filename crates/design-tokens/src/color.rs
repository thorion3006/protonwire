//! Colour values and the colour maths the tests and terminal mapping use:
//! WCAG 2.x relative luminance and contrast ratio, hue, and a perceptual
//! ("redmean") distance.

use std::fmt;

/// An opaque sRGB colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const BLACK: Rgb = Rgb::new(0, 0, 0);
    pub const WHITE: Rgb = Rgb::new(255, 255, 255);

    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// `0xRRGGBB`; bits above the low 24 are ignored.
    pub const fn from_hex(hex: u32) -> Self {
        Self {
            r: ((hex >> 16) & 0xFF) as u8,
            g: ((hex >> 8) & 0xFF) as u8,
            b: (hex & 0xFF) as u8,
        }
    }

    /// The colour as `0xRRGGBB`.
    pub const fn to_u32(self) -> u32 {
        ((self.r as u32) << 16) | ((self.g as u32) << 8) | self.b as u32
    }

    /// The colour as `#RRGGBB` (upper case).
    pub fn hex(self) -> String {
        self.to_string()
    }

    /// The same colour with an alpha channel.
    pub const fn with_alpha(self, alpha: u8) -> Rgba {
        Rgba { rgb: self, alpha }
    }

    /// WCAG 2.x relative luminance, 0.0 (black) to 1.0 (white).
    pub fn relative_luminance(self) -> f64 {
        fn linear(channel: u8) -> f64 {
            let c = f64::from(channel) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }

    /// WCAG 2.x contrast ratio between two colours, 1.0 to 21.0; symmetric.
    pub fn contrast_ratio(self, other: Rgb) -> f64 {
        let a = self.relative_luminance();
        let b = other.relative_luminance();
        let (light, dark) = if a >= b { (a, b) } else { (b, a) };
        (light + 0.05) / (dark + 0.05)
    }

    /// HSL/HSV hue in degrees `[0, 360)`; `None` for greys (no hue).
    pub fn hue_degrees(self) -> Option<f64> {
        let r = f64::from(self.r);
        let g = f64::from(self.g);
        let b = f64::from(self.b);
        let max = r.max(g).max(b);
        let min = r.min(g).min(b);
        let delta = max - min;
        if delta == 0.0 {
            return None;
        }
        let sector = if max == r {
            ((g - b) / delta).rem_euclid(6.0)
        } else if max == g {
            (b - r) / delta + 2.0
        } else {
            (r - g) / delta + 4.0
        };
        Some(sector * 60.0)
    }

    /// Perceptual distance between two colours: the "redmean" weighted
    /// Euclidean approximation, cheap and good enough for picking the
    /// nearest terminal colour. 0.0 for identical colours.
    pub fn distance(self, other: Rgb) -> f64 {
        let rmean = (f64::from(self.r) + f64::from(other.r)) / 2.0;
        let dr = f64::from(self.r) - f64::from(other.r);
        let dg = f64::from(self.g) - f64::from(other.g);
        let db = f64::from(self.b) - f64::from(other.b);
        ((2.0 + rmean / 256.0) * dr * dr
            + 4.0 * dg * dg
            + (2.0 + (255.0 - rmean) / 256.0) * db * db)
            .sqrt()
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

/// An sRGB colour with straight (non-premultiplied) alpha, 0 = transparent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgba {
    pub rgb: Rgb,
    pub alpha: u8,
}

impl Rgba {
    pub const fn opaque(rgb: Rgb) -> Self {
        Self { rgb, alpha: 255 }
    }

    /// Alpha as a fraction, 0.0 to 1.0.
    pub fn alpha_f32(self) -> f32 {
        f32::from(self.alpha) / 255.0
    }

    pub const fn is_opaque(self) -> bool {
        self.alpha == 255
    }
}

impl From<Rgb> for Rgba {
    fn from(rgb: Rgb) -> Self {
        Self::opaque(rgb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 1e-3
    }

    #[test]
    fn hex_round_trips() {
        let c = Rgb::from_hex(0x6D4AFF);
        assert_eq!(c, Rgb::new(0x6D, 0x4A, 0xFF));
        assert_eq!(c.to_u32(), 0x6D4AFF);
        assert_eq!(c.hex(), "#6D4AFF");
        assert_eq!(Rgb::from_hex(0x00_0A_0B).hex(), "#000A0B");
        assert_eq!(Rgb::from_hex(0xFF_12_34_56), Rgb::new(0x12, 0x34, 0x56));
        for value in [0u32, 0xFFFFFF, 0x16141C, 0x2CFFCC, 0x0F1626] {
            assert_eq!(Rgb::from_hex(value).to_u32(), value);
        }
    }

    #[test]
    fn luminance_and_contrast_known_values() {
        assert!(close(Rgb::BLACK.relative_luminance(), 0.0));
        assert!(close(Rgb::WHITE.relative_luminance(), 1.0));
        assert!(close(Rgb::BLACK.contrast_ratio(Rgb::WHITE), 21.0));
        assert!(close(Rgb::WHITE.contrast_ratio(Rgb::BLACK), 21.0));
        assert!(close(
            Rgb::from_hex(0x777777).contrast_ratio(Rgb::from_hex(0x777777)),
            1.0
        ));
        // #767676 on white is the classic "just passes AA" grey (4.54:1).
        let grey = Rgb::from_hex(0x767676).contrast_ratio(Rgb::WHITE);
        assert!((4.5..4.6).contains(&grey), "{grey}");
        // Pure green carries the luminance weight 0.7152.
        assert!(close(Rgb::new(0, 255, 0).relative_luminance(), 0.7152));
    }

    #[test]
    fn hue_known_values() {
        assert_eq!(Rgb::from_hex(0x808080).hue_degrees(), None);
        assert!(close(Rgb::new(255, 0, 0).hue_degrees().unwrap(), 0.0));
        assert!(close(Rgb::new(0, 255, 0).hue_degrees().unwrap(), 120.0));
        assert!(close(Rgb::new(0, 0, 255).hue_degrees().unwrap(), 240.0));
        assert!(close(Rgb::new(255, 0, 255).hue_degrees().unwrap(), 300.0));
        let purple = Rgb::from_hex(0x6D4AFF).hue_degrees().unwrap();
        assert!((251.0..252.0).contains(&purple), "{purple}");
    }

    #[test]
    fn distance_is_zero_for_equal_and_symmetric() {
        let a = Rgb::from_hex(0x2CFFCC);
        let b = Rgb::from_hex(0xF7607B);
        assert!(close(a.distance(a), 0.0));
        assert!(close(a.distance(b), b.distance(a)));
        assert!(Rgb::BLACK.distance(Rgb::WHITE) > a.distance(b) / 2.0);
    }

    #[test]
    fn rgba_helpers() {
        let c = Rgb::from_hex(0x6D4AFF);
        assert_eq!(Rgba::from(c), Rgba::opaque(c));
        assert!(Rgba::opaque(c).is_opaque());
        let ring = c.with_alpha(77);
        assert!(!ring.is_opaque());
        assert!((ring.alpha_f32() - 0.302).abs() < 1e-3);
    }
}
