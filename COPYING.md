# Veilport licensing

Unless a file or bundled dependency says otherwise, Veilport is free software:
you may redistribute it and/or modify it under the terms of the GNU General
Public License as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version.

See [LICENSE](LICENSE) for the full GNU General Public License version 3 text.

Veilport is an independent project and is not affiliated with or endorsed by
Proton AG. Proton, Proton VPN, ProTUN, and other names may be trademarks of their
respective owners.

ProTUN and other third-party dependencies retain their own copyright notices and
license terms.

**License clearance 2026-10-08 (OQ-2 RESOLVED):** protun (first verified
at v3.0.1, re-verified at v3.0.5 and at the current v4.0.1 pin, where the
file is byte-identical) bundles a GPLv3 `LICENSE` file, and the
Proton-registry dependency train (muon 3.0.0, pvpnclient 6.0.0) is cleared
with it — owner decision, extended to the protun v4.0.1 train on 2026-12-05;
evidence and scope recorded in
[docs/LICENSE-CLEARANCE.md](docs/LICENSE-CLEARANCE.md). Those registry
crates still publish no `license` manifest field or bundled license text,
so `cargo xtask license-scan` keeps all 19 names on the unlicensed drift
baseline. The distribution blocker is cleared; the pre-release SBOM
and per-crate license scan (PRD NFR-37) remain before the first shipped
release.

**Design and brand attribution:** the design tokens (`crates/design-tokens`)
use Proton's spacing, radius and type-scale values (`@proton/styles`, ISC)
and colour values (the Proton client palettes, GPL-3.0); the logo lockups
contain glyph outlines from Inter (OFL-1.1). The notices are in
[NOTICE](NOTICE), and every brand and design asset with its origin and
licence is listed in [docs/brand/ASSETS.md](docs/brand/ASSETS.md).
