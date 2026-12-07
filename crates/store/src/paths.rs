//! Canonical filesystem locations (PRD section 10).

use std::path::{Path, PathBuf};

/// Every path the daemon and clients use, overridable for tests and
/// development.
#[derive(Debug, Clone)]
pub struct ConfigPaths {
    /// Root-owned system configuration.
    pub system_config: PathBuf,
    /// Daemon runtime state (`state.json`).
    pub state_file: PathBuf,
    /// Cache directory (server catalog, latency results).
    pub cache_dir: PathBuf,
    /// IPC socket directory.
    pub socket_dir: PathBuf,
    /// IPC socket name.
    pub socket_name: String,
}

impl ConfigPaths {
    /// The production locations.
    pub fn system() -> Self {
        Self {
            system_config: PathBuf::from("/etc/veilport/config.yaml"),
            state_file: PathBuf::from("/var/lib/veilport/state.json"),
            cache_dir: PathBuf::from("/var/cache/veilport"),
            socket_dir: PathBuf::from("/run/veilport"),
            socket_name: "veilport.sock".into(),
        }
    }

    /// Locations rooted under a single directory (tests, development).
    pub fn rooted(root: &Path) -> Self {
        Self {
            system_config: root.join("etc/veilport/config.yaml"),
            state_file: root.join("var/lib/veilport/state.json"),
            cache_dir: root.join("var/cache/veilport"),
            socket_dir: root.join("run/veilport"),
            socket_name: "veilport.sock".into(),
        }
    }

    /// Full socket path.
    pub fn socket_path(&self) -> PathBuf {
        self.socket_dir.join(&self.socket_name)
    }

    /// The daemon state directory (the parent of `state_file`).
    pub fn state_dir(&self) -> PathBuf {
        self.state_file
            .parent()
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }

    /// The per-UID overlay base (`<state_dir>/overlays`; in production
    /// this is [`crate::config::PRODUCTION_OVERLAY_BASE`]).
    pub fn overlay_base(&self) -> PathBuf {
        self.state_dir().join("overlays")
    }

    /// The daemon-owned directory of one UID's data
    /// (`<state_dir>/users/<uid>`). Built from the raw integer, so the
    /// inserted component is decimal digits only and can never traverse.
    pub fn user_dir(&self, uid: u32) -> PathBuf {
        self.state_dir().join("users").join(uid.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_paths_match_prd() {
        let paths = ConfigPaths::system();
        assert_eq!(paths.system_config, Path::new("/etc/veilport/config.yaml"));
        assert_eq!(paths.state_file, Path::new("/var/lib/veilport/state.json"));
        assert_eq!(paths.cache_dir, Path::new("/var/cache/veilport"));
        assert_eq!(
            paths.socket_path(),
            Path::new("/run/veilport/veilport.sock")
        );
    }

    #[test]
    fn the_overlay_base_matches_production_and_user_dirs_are_digits_only() {
        let paths = ConfigPaths::system();
        assert_eq!(paths.state_dir(), Path::new("/var/lib/veilport"));
        assert_eq!(
            paths.overlay_base(),
            Path::new(crate::config::PRODUCTION_OVERLAY_BASE)
        );
        assert_eq!(
            paths.user_dir(1000),
            Path::new("/var/lib/veilport/users/1000")
        );
        let dir = paths.user_dir(u32::MAX);
        let leaf = dir.file_name().unwrap().to_str().unwrap();
        assert!(leaf.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(dir.parent().unwrap(), paths.state_dir().join("users"));
    }
}
