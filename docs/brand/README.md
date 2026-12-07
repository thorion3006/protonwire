# Veilport brand

![Veilport mark, lockups and tray icons](preview.png)

Veilport is an **unofficial** client for Proton VPN. It is not affiliated with or endorsed by Proton AG. The same sentence goes in the README, the About screen, the `.desktop` `Comment=` line and any store listing.

## The mark

The mark is an aperture: a round port closed by veil blades that swirl clockwise. The two upper gaps between the blades form a loose V, for Veilport, and they open onto a warm point of light, which stands for safe passage through the port. The lower-left blade laps over the lower-right one, so the third boundary reads as an overlap, not a third gap.

| File | Use |
|---|---|
| `mark.svg` | The full-colour app icon, 256 units |
| `lockup.svg`, `lockup-dark.svg` | The mark plus the wordmark (Inter Display SemiBold, outlined to paths), for light and dark backgrounds |
| `symbolic.svg`, `symbolic-22.svg` | Tray icon, connected |
| `symbolic-connecting.svg`, `symbolic-connecting-22.svg` | Tray icon, connecting |
| `symbolic-disconnected.svg`, `symbolic-disconnected-22.svg` | Tray icon, disconnected |
| `icons/hicolor/` | The install tree: PNGs from 16 to 512 px, `scalable/apps`, and `symbolic/apps`, which holds the three tray states |
| `tools/mark.py` | Regenerates the mark and lockups. Needs fonttools, uharfbuzz and Inter; set `INTER_FONT` to point at `Inter.ttc` |
| `tools/tray.py` | Regenerates the tray icons from the mark's geometry. Needs shapely |

The icon name and app ID is `io.github.thorion3006.Veilport`. The rename slice may revisit it before packaging.

### Tray icons

The tray icons are cut from the mark's own geometry: the disc, the two swept gaps, and the light. All six are single-colour (`currentColor`), so the desktop theme tints them. Each state can be told apart by shape alone, without colour:

- **Connected:** the light is open, a round opening where the gaps meet.
- **Connecting:** the light is closed and the rim is broken between 4 and 6 o'clock.
- **Disconnected:** the light is closed and a slash with knockouts crosses the disc.

To regenerate, run from `docs/brand`:

```bash
nix-shell -p 'python3.withPackages(p:[p.shapely])' --run 'python3 tools/tray.py' < /dev/null
```

## Colour

The logo uses its own *dusk* palette:
- ink-navy tile, `#0F1626` to `#1E2A46`;
- veil blades, `#D8EFFF` to `#8AD0FF` to `#2F7FD9`;
- light, `#FFE2B8` to `#FFBC70` to `#FF9F43`.

The app's interface uses Proton-like tokens: purple `#6D4AFF`/`#8A6EFF`, green `#2CFFCC` for the protected state, and dark `#16141C` surfaces. The logo deliberately stays away from them. Reviewers judged a logo in Proton's exact purple and mint to be Proton trade dress, which would suggest an official product. Every logo hue stays more than 25° from `#6D4AFF`.

## What we may and may not use

Every asset, with its origin and licence, is listed in [ASSETS.md](ASSETS.md). The UI tokens live in `crates/design-tokens`.

**Allowed, with attribution recorded in [`NOTICE`](../../NOTICE):**
- Proton's colour values. `@proton/colors` and the client palettes are GPL-3.0.
- Proton's spacing, radius and type scales. `@proton/styles` is ISC.
- Generic UI icons from `@proton/icons`, which are GPL-3.0.
- Inter, which is OFL-1.1.

Information-architecture patterns are not copyrightable, so we can follow them, but the strings must be our own.

**Not allowed:**
- The Proton or Proton VPN name, used as ours or in our icon.
- The "P" sign or the VPN triangle/portal mark.
- The ABC Arizona typeface.
- Proton illustrations.
- Anything that implies endorsement.
- The WireGuard dragon or the WireGuard name in our name or icon.

## Open items

- Have a human designer polish the mark and tray icons before a public release. Automated review rated the mark about 6/10 for craft. The tray icons read as a V within a disc and carry less of the mark's swirl.
- No trademark or design-registration search has been done for the name or the mark. That is the owner's call.
