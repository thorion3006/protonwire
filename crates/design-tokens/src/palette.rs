//! The UI palettes: semantic colour roles for the dark (Carbon) and light
//! (Snow) themes.
//!
//! Every value except the light-theme VPN status colours is taken verbatim
//! from Proton's GPL-3.0 theme sources: WebClients
//! `packages/colors/themes/dist/{carbon,snow}.theme.css` (fetched
//! 2026-12-06), with the dark status colours as used by the Proton VPN
//! clients. Attribution is recorded in `NOTICE`.

use crate::color::{Rgb, Rgba};
use crate::shadow::Shadows;

/// The number of colour roles [`Palette::entries`] lists.
pub const ROLE_COUNT: usize = 37;

/// The semantic colour roles of one theme. Field names follow Proton's
/// CSS custom properties (`--background-norm` is `background_norm`;
/// `-major-1`/`-major-2` are `_hover`/`_active`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// The page/window background.
    pub background_norm: Rgb,
    /// Secondary surfaces: sidebars, cards on the page.
    pub background_weak: Rgb,
    /// Tertiary surfaces and selected rows.
    pub background_strong: Rgb,
    /// Tooltips and other inverted surfaces.
    pub background_invert: Rgb,

    /// Primary text.
    pub text_norm: Rgb,
    /// Secondary text (captions, metadata).
    pub text_weak: Rgb,
    /// Placeholder and hint text; decorative, not for content.
    pub text_hint: Rgb,
    pub text_disabled: Rgb,
    /// Text on `background_invert`.
    pub text_invert: Rgb,

    /// The primary action colour (buttons, links, the selected item).
    pub interaction_norm: Rgb,
    pub interaction_norm_hover: Rgb,
    pub interaction_norm_active: Rgb,
    /// Text and icons on `interaction_norm`.
    pub interaction_norm_contrast: Rgb,
    /// Secondary buttons; their text is `text_norm`.
    pub interaction_weak: Rgb,
    pub interaction_weak_hover: Rgb,
    pub interaction_weak_active: Rgb,
    /// Overlay for hovered ghost/default controls.
    pub interaction_default_hover: Rgba,
    /// Overlay for pressed ghost/default controls.
    pub interaction_default_active: Rgba,

    /// Input field borders.
    pub field_norm: Rgb,
    pub field_hover: Rgb,
    pub field_disabled: Rgb,

    pub border_norm: Rgb,
    pub border_weak: Rgb,

    pub signal_danger: Rgb,
    pub signal_danger_contrast: Rgb,
    pub signal_warning: Rgb,
    pub signal_warning_contrast: Rgb,
    pub signal_success: Rgb,
    pub signal_success_contrast: Rgb,
    pub signal_info: Rgb,
    pub signal_info_contrast: Rgb,

    // The four status colours are text colours: the status hero may draw
    // its state word in them, so each reaches WCAG AA text contrast
    // (4.5:1) on `background_norm` and `background_weak` in both themes.
    /// VPN status: the tunnel is up and traffic is protected.
    pub status_protected: Rgb,
    /// VPN status: connecting, reconnecting or disconnecting (neutral).
    pub status_connecting: Rgb,
    /// VPN status: not connected, traffic unprotected.
    pub status_unprotected: Rgb,
    /// VPN status: degraded (no internet, account hold, kill switch
    /// blocking).
    pub status_warning: Rgb,

    /// The solid keyboard focus outline.
    pub focus_outline: Rgb,
    /// The translucent ring around the focus outline.
    pub focus_ring: Rgba,

    /// Elevation shadows (not listed by [`Palette::entries`]).
    pub shadows: Shadows,
}

/// The tone of the status hero; the client maps each connection state to
/// one (for example "no internet" is [`StatusTone::Warning`]). The state
/// word itself always comes from the client, never from colour alone
/// (FR-127L).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StatusTone {
    Protected,
    Connecting,
    Unprotected,
    Warning,
}

impl StatusTone {
    pub const ALL: [StatusTone; 4] = [
        StatusTone::Protected,
        StatusTone::Connecting,
        StatusTone::Unprotected,
        StatusTone::Warning,
    ];
}

impl Palette {
    /// The colour of a status tone.
    pub const fn status(&self, tone: StatusTone) -> Rgb {
        match tone {
            StatusTone::Protected => self.status_protected,
            StatusTone::Connecting => self.status_connecting,
            StatusTone::Unprotected => self.status_unprotected,
            StatusTone::Warning => self.status_warning,
        }
    }

    /// Every colour role as `(name, value)`, in declaration order; opaque
    /// roles carry alpha 255. For tests, debugging and theme previews.
    ///
    /// The exhaustive destructure (no `..`) makes a new `Palette` field a
    /// compile error here until it is listed.
    pub fn entries(&self) -> [(&'static str, Rgba); ROLE_COUNT] {
        let Palette {
            background_norm,
            background_weak,
            background_strong,
            background_invert,
            text_norm,
            text_weak,
            text_hint,
            text_disabled,
            text_invert,
            interaction_norm,
            interaction_norm_hover,
            interaction_norm_active,
            interaction_norm_contrast,
            interaction_weak,
            interaction_weak_hover,
            interaction_weak_active,
            interaction_default_hover,
            interaction_default_active,
            field_norm,
            field_hover,
            field_disabled,
            border_norm,
            border_weak,
            signal_danger,
            signal_danger_contrast,
            signal_warning,
            signal_warning_contrast,
            signal_success,
            signal_success_contrast,
            signal_info,
            signal_info_contrast,
            status_protected,
            status_connecting,
            status_unprotected,
            status_warning,
            focus_outline,
            focus_ring,
            shadows: _,
        } = *self;
        let o = Rgba::opaque;
        [
            ("background_norm", o(background_norm)),
            ("background_weak", o(background_weak)),
            ("background_strong", o(background_strong)),
            ("background_invert", o(background_invert)),
            ("text_norm", o(text_norm)),
            ("text_weak", o(text_weak)),
            ("text_hint", o(text_hint)),
            ("text_disabled", o(text_disabled)),
            ("text_invert", o(text_invert)),
            ("interaction_norm", o(interaction_norm)),
            ("interaction_norm_hover", o(interaction_norm_hover)),
            ("interaction_norm_active", o(interaction_norm_active)),
            ("interaction_norm_contrast", o(interaction_norm_contrast)),
            ("interaction_weak", o(interaction_weak)),
            ("interaction_weak_hover", o(interaction_weak_hover)),
            ("interaction_weak_active", o(interaction_weak_active)),
            ("interaction_default_hover", interaction_default_hover),
            ("interaction_default_active", interaction_default_active),
            ("field_norm", o(field_norm)),
            ("field_hover", o(field_hover)),
            ("field_disabled", o(field_disabled)),
            ("border_norm", o(border_norm)),
            ("border_weak", o(border_weak)),
            ("signal_danger", o(signal_danger)),
            ("signal_danger_contrast", o(signal_danger_contrast)),
            ("signal_warning", o(signal_warning)),
            ("signal_warning_contrast", o(signal_warning_contrast)),
            ("signal_success", o(signal_success)),
            ("signal_success_contrast", o(signal_success_contrast)),
            ("signal_info", o(signal_info)),
            ("signal_info_contrast", o(signal_info_contrast)),
            ("status_protected", o(status_protected)),
            ("status_connecting", o(status_connecting)),
            ("status_unprotected", o(status_unprotected)),
            ("status_warning", o(status_warning)),
            ("focus_outline", o(focus_outline)),
            ("focus_ring", focus_ring),
        ]
    }
}

const fn hex(value: u32) -> Rgb {
    Rgb::from_hex(value)
}

/// The dark theme (Proton "Carbon"). Veilport's default theme.
pub const CARBON: Palette = Palette {
    background_norm: hex(0x16141C),
    background_weak: hex(0x292733),
    background_strong: hex(0x3F3B4C),
    background_invert: hex(0xFFFFFF),
    text_norm: hex(0xFFFFFF),
    text_weak: hex(0xA7A4B5),
    text_hint: hex(0x6D697D),
    text_disabled: hex(0x5B576B),
    text_invert: hex(0x1C1B24),
    interaction_norm: hex(0x6D4AFF),
    interaction_norm_hover: hex(0x7C5CFF),
    interaction_norm_active: hex(0x8A6EFF),
    interaction_norm_contrast: hex(0xFFFFFF),
    interaction_weak: hex(0x4A4658),
    interaction_weak_hover: hex(0x5C5969),
    interaction_weak_active: hex(0x6E6B79),
    // rgb(91 87 107 / 0.2) and / 0.4.
    interaction_default_hover: hex(0x5B576B).with_alpha(51),
    interaction_default_active: hex(0x5B576B).with_alpha(102),
    field_norm: hex(0x5B576B),
    field_hover: hex(0x6D697D),
    field_disabled: hex(0x3F3B4C),
    border_norm: hex(0x4A4658),
    border_weak: hex(0x343140),
    signal_danger: hex(0xF5385A),
    signal_danger_contrast: hex(0xFFFFFF),
    signal_warning: hex(0xFF9900),
    signal_warning_contrast: hex(0x000000),
    signal_success: hex(0x1EA885),
    signal_success_contrast: hex(0xFFFFFF),
    signal_info: hex(0x239ECE),
    signal_info_contrast: hex(0xFFFFFF),
    // The Proton VPN protected green.
    status_protected: hex(0x2CFFCC),
    // text_weak: neutral, never a second "good" or "bad" colour.
    status_connecting: hex(0xA7A4B5),
    // signal-danger-major-2.
    status_unprotected: hex(0xF7607B),
    // signal-warning-major-2.
    status_warning: hex(0xFFAD33),
    focus_outline: hex(0x6D4AFF),
    // rgb(109 74 255 / 0.3).
    focus_ring: hex(0x6D4AFF).with_alpha(77),
    // --shadow-{norm,raised,lifted}-opacity: 0.5, 0.44, 0.75.
    shadows: Shadows::black(128, 112, 191),
};

/// The light theme (Proton "Snow").
pub const SNOW: Palette = Palette {
    background_norm: hex(0xFFFFFF),
    background_weak: hex(0xF5F4F2),
    background_strong: hex(0xE5E4E1),
    background_invert: hex(0x0C0C14),
    text_norm: hex(0x0C0C14),
    text_weak: hex(0x5C5958),
    text_hint: hex(0x8F8D8A),
    text_disabled: hex(0xC2BFBC),
    text_invert: hex(0xFFFFFF),
    interaction_norm: hex(0x6D4AFF),
    interaction_norm_hover: hex(0x6243E6),
    interaction_norm_active: hex(0x573BCC),
    interaction_norm_contrast: hex(0xFFFFFF),
    interaction_weak: hex(0xEAE7E4),
    interaction_weak_hover: hex(0xDEDBD9),
    interaction_weak_active: hex(0xD3D0CD),
    // rgb(194 193 192 / 0.2) and rgb(194 192 190 / 0.35).
    interaction_default_hover: hex(0xC2C1C0).with_alpha(51),
    interaction_default_active: hex(0xC2C0BE).with_alpha(89),
    field_norm: hex(0xADABA8),
    field_hover: hex(0x8F8D8A),
    field_disabled: hex(0xD1CFCD),
    border_norm: hex(0xD1CFCD),
    border_weak: hex(0xEAE7E4),
    signal_danger: hex(0xDC3251),
    signal_danger_contrast: hex(0xFFFFFF),
    signal_warning: hex(0xFF9900),
    signal_warning_contrast: hex(0x000000),
    signal_success: hex(0x1EA885),
    signal_success_contrast: hex(0xFFFFFF),
    signal_info: hex(0x239ECE),
    signal_info_contrast: hex(0xFFFFFF),
    // Veilport choice: the state word is drawn in the status colour
    // (FR-127L), so every tone must reach 4.5:1 text contrast on both
    // background_norm and background_weak (§9.10). The dark-theme colours
    // fail that on white, and so do Snow's own shades (signal-success-
    // major-2 #18866A and signal-danger #DC3251 pass only on white,
    // signal-warning-major-2 #E66300 on neither), so the light theme
    // darkens the same hues until they pass. Connecting is text_weak.
    status_protected: hex(0x157A61),
    status_connecting: hex(0x5C5958),
    status_unprotected: hex(0xC42B47),
    status_warning: hex(0xB34F00),
    focus_outline: hex(0x6D4AFF),
    // rgb(109 74 255 / 0.2).
    focus_ring: hex(0x6D4AFF).with_alpha(51),
    // --shadow-{norm,raised,lifted}-opacity: 0.1, 0.1, 0.16.
    shadows: Shadows::black(26, 26, 41),
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;

    const AA_TEXT: f64 = 4.5;
    const AA_NON_TEXT: f64 = 3.0;

    #[test]
    fn every_role_resolves_in_both_themes_with_unique_names() {
        for theme in Theme::ALL {
            let entries = theme.palette().entries();
            let mut names: Vec<&str> = entries.iter().map(|(name, _)| *name).collect();
            names.sort_unstable();
            names.dedup();
            assert_eq!(names.len(), ROLE_COUNT, "{theme:?}: duplicate role name");
            for (name, value) in entries {
                assert!(value.alpha > 0, "{theme:?}.{name} is fully transparent");
            }
        }
        // Same role list, in the same order, for both themes.
        let dark: Vec<&str> = CARBON.entries().iter().map(|(n, _)| *n).collect();
        let light: Vec<&str> = SNOW.entries().iter().map(|(n, _)| *n).collect();
        assert_eq!(dark, light);
    }

    #[test]
    fn text_meets_wcag_aa_on_both_backgrounds() {
        for theme in Theme::ALL {
            let p = theme.palette();
            for (bg_name, bg) in [
                ("background_norm", p.background_norm),
                ("background_weak", p.background_weak),
            ] {
                for (fg_name, fg) in [("text_norm", p.text_norm), ("text_weak", p.text_weak)] {
                    let ratio = fg.contrast_ratio(bg);
                    assert!(
                        ratio >= AA_TEXT,
                        "{theme:?}: {fg_name} on {bg_name} is {ratio:.2}:1"
                    );
                }
            }
            let ratio = p
                .interaction_norm_contrast
                .contrast_ratio(p.interaction_norm);
            assert!(ratio >= AA_TEXT, "{theme:?}: button text {ratio:.2}:1");
            let ratio = p.text_invert.contrast_ratio(p.background_invert);
            assert!(ratio >= AA_TEXT, "{theme:?}: inverted text {ratio:.2}:1");
        }
    }

    #[test]
    fn status_colours_are_visible_and_distinct() {
        for theme in Theme::ALL {
            let p = theme.palette();
            for tone in StatusTone::ALL {
                let ratio = p.status(tone).contrast_ratio(p.background_norm);
                assert!(
                    ratio >= AA_NON_TEXT,
                    "{theme:?}: {tone:?} on background_norm is {ratio:.2}:1"
                );
            }
            // The state word may be drawn in the status colour (FR-127L),
            // on the page or on a card, so it is held to the text threshold.
            for (bg_name, bg) in [
                ("background_norm", p.background_norm),
                ("background_weak", p.background_weak),
            ] {
                for tone in StatusTone::ALL {
                    let ratio = p.status(tone).contrast_ratio(bg);
                    assert!(
                        ratio >= AA_TEXT,
                        "{theme:?}: {tone:?} text on {bg_name} is {ratio:.2}:1"
                    );
                }
            }
            for (i, a) in StatusTone::ALL.iter().enumerate() {
                for b in &StatusTone::ALL[i + 1..] {
                    let distance = p.status(*a).distance(p.status(*b));
                    assert!(
                        distance > 100.0,
                        "{theme:?}: {a:?} and {b:?} are too close ({distance:.0})"
                    );
                }
            }
        }
    }

    #[test]
    fn status_tone_lookup_is_exhaustive() {
        for tone in StatusTone::ALL {
            let field = match tone {
                StatusTone::Protected => CARBON.status_protected,
                StatusTone::Connecting => CARBON.status_connecting,
                StatusTone::Unprotected => CARBON.status_unprotected,
                StatusTone::Warning => CARBON.status_warning,
            };
            assert_eq!(CARBON.status(tone), field);
        }
    }

    #[test]
    fn dark_status_colours_match_the_spec() {
        assert_eq!(CARBON.status_protected, Rgb::from_hex(0x2CFFCC));
        assert_eq!(CARBON.status_unprotected, Rgb::from_hex(0xF7607B));
        assert_eq!(CARBON.status_warning, Rgb::from_hex(0xFFAD33));
        // Connecting is neutral: the weak text colour, not a signal hue.
        assert_eq!(CARBON.status_connecting, CARBON.text_weak);
        assert_eq!(SNOW.status_connecting, SNOW.text_weak);
    }

    #[test]
    fn proton_anchor_values() {
        assert_eq!(CARBON.background_norm, Rgb::from_hex(0x16141C));
        assert_eq!(CARBON.text_norm, Rgb::WHITE);
        assert_eq!(CARBON.text_weak, Rgb::from_hex(0xA7A4B5));
        assert_eq!(SNOW.background_norm, Rgb::WHITE);
        assert_eq!(SNOW.text_norm, Rgb::from_hex(0x0C0C14));
        assert_eq!(SNOW.text_weak, Rgb::from_hex(0x5C5958));
        for p in [&CARBON, &SNOW] {
            assert_eq!(p.interaction_norm, Rgb::from_hex(0x6D4AFF));
            assert_eq!(p.focus_outline, p.interaction_norm);
            assert_eq!(p.focus_ring.rgb, p.interaction_norm);
        }
    }

    #[test]
    fn shadow_and_overlay_alphas_follow_proton() {
        // round(opacity * 255).
        let dark = CARBON.shadows;
        assert_eq!(
            [dark.norm, dark.raised, dark.lifted].map(|s| s.color.alpha),
            [128, 112, 191]
        );
        let light = SNOW.shadows;
        assert_eq!(
            [light.norm, light.raised, light.lifted].map(|s| s.color.alpha),
            [26, 26, 41]
        );
        for (d, l) in [
            (dark.norm, light.norm),
            (dark.raised, light.raised),
            (dark.lifted, light.lifted),
        ] {
            assert!(l.color.alpha < d.color.alpha);
            assert_eq!((d.offset_y_px, d.blur_px), (l.offset_y_px, l.blur_px));
            assert_eq!(d.color.rgb, Rgb::BLACK);
        }
        assert!(dark.norm.blur_px < dark.raised.blur_px);
        assert!(dark.raised.blur_px < dark.lifted.blur_px);
        assert_eq!(CARBON.focus_ring.alpha, 77);
        assert_eq!(SNOW.focus_ring.alpha, 51);
        assert_eq!(CARBON.interaction_default_hover.alpha, 51);
        assert_eq!(CARBON.interaction_default_active.alpha, 102);
        assert_eq!(SNOW.interaction_default_active.alpha, 89);
    }
}
