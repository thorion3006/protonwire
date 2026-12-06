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
}
