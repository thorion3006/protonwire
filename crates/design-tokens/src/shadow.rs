//! Elevation shadows and the keyboard focus ring.
//!
//! The shadow opacities are Proton's per-theme values (`--shadow-*-opacity`
//! in WebClients `packages/colors`); the offsets and blur radii are a
//! Veilport approximation of the same three elevation steps.

use crate::color::{Rgb, Rgba};

/// One drop shadow: a vertical offset and blur, in logical pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadow {
    pub offset_y_px: u16,
    pub blur_px: u16,
    pub color: Rgba,
}

/// The three elevation steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadows {
    /// Cards and resting surfaces.
    pub norm: Shadow,
    /// Hovered or raised surfaces (menus, popovers).
    pub raised: Shadow,
    /// Dialogs and other surfaces lifted above the page.
    pub lifted: Shadow,
}

impl Shadows {
    /// Black shadows at the given alphas (0-255) over the fixed geometry.
    pub(crate) const fn black(norm: u8, raised: u8, lifted: u8) -> Self {
        Self {
            norm: Shadow {
                offset_y_px: 1,
                blur_px: 4,
                color: Rgb::BLACK.with_alpha(norm),
            },
            raised: Shadow {
                offset_y_px: 2,
                blur_px: 8,
                color: Rgb::BLACK.with_alpha(raised),
            },
            lifted: Shadow {
                offset_y_px: 8,
                blur_px: 24,
                color: Rgb::BLACK.with_alpha(lifted),
            },
        }
    }
}

/// The keyboard focus indicator: a solid outline (`focus_outline`) inside a
/// translucent ring (`focus_ring`), both colours from the palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FocusRing {
    pub outline_width_px: u16,
    pub ring_width_px: u16,
}

/// The focus ring geometry, the same in both themes.
pub const FOCUS_RING: FocusRing = FocusRing {
    outline_width_px: 2,
    ring_width_px: 3,
};
