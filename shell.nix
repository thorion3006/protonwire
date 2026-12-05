# ProtonWire development shell — the repo-scoped source of every build
# tool (standing rule: no system-wide or ad-hoc tool installs).
#
#   nix-shell                    # rust toolchain + linker + audit + fmt/clippy
#   nix-shell --arg gui true     # + webkit2gtk stack, for protonwire-gui
#
# Classic nix-shell, deliberately: the repository uses git's reftable
# refstorage, which Nix's libgit2 (flake git+file fetching) cannot read
# yet — see docs/review-log.md. A flake replaces this when nixpkgs/nix
# catch up (tracked with the M8 packaging work).
{ gui ? false }:
let
  # nixos-unstable pinned 2026-12-01 (c5553051): rustc 1.99.1. The repo
  # pin and CI moved to 1.100.1 (rust-toolchain.toml, 2026-12-05), which
  # nixpkgs has not packaged yet; this snapshot's 1.99.1 is above the
  # 1.97.1 workspace floor (rust-version, the CI msrv job) and builds
  # the whole tree. Inside this shell the rustup shims are bypassed and
  # rust-toolchain.toml is inert either way.
  nixpkgs = builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/c555305170f8bdcc9d420912c04cdf3d6d61d08c.tar.gz";
    sha256 = "0ansxaygwmb5mbqp52ljnzpb82sg54jl8z5vvjfa9ba62l50yqrz";
  };
  pkgs = import nixpkgs { };

  core = with pkgs; [
    rustc
    cargo
    rustfmt
    clippy
    rust-analyzer # editor / Serena LSP backend (run through this shell)
    gcc # linker for the engine chain's C code
    cargo-audit
    git
    iproute2 # `ip` — the netns-it gate shim brings `lo` up inside the namespace
    libclang # rustables' build-time bindgen (the nftables kill switch)
    linuxHeaders # rustables' bindgen reads linux/netlink.h & friends
  ];

  # The Tauri GUI's system libraries; CI installs the deb equivalents in
  # its dedicated job, this shell makes `cargo check -p protonwire-gui`
  # work locally.
  gui-libs = with pkgs; [
    webkitgtk_4_1
    gtk3
    librsvg
    libayatana-appindicator
    pkg-config
  ];
in
pkgs.mkShell {
  name = "protonwire" + pkgs.lib.optionalString gui "-gui";
  packages = core ++ pkgs.lib.optionals gui gui-libs;
  # rustables' bindgen looks this up itself; nixpkgs does not
  # propagate the library path into the shell environment.
  LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
  # rust-analyzer finds std's sources here; nixpkgs' rustc has no rust-src.
  RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
  # Same for the kernel headers bindgen reads through clang.
  BINDGEN_EXTRA_CLANG_ARGS = "-I${pkgs.linuxHeaders}/include";
  shellHook = ''
    echo "protonwire devshell: $(rustc --version | cut -d' ' -f2)${
      pkgs.lib.optionalString gui " + webkit2gtk (protonwire-gui compiles here)"
    }"
    echo "gates: cargo fmt --all --check; cargo clippy --all-targets -- -D warnings; cargo test; cargo xtask all"
  '';
}
