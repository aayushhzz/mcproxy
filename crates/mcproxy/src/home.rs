//! Default paths for zero-config `protect` / `init` (`~/.mcproxy` or `MCPROXY_HOME`).

use std::path::{Path, PathBuf};

/// Environment variable overriding the mcproxy data directory (tests and CI).
pub const MCPROXY_HOME_ENV: &str = "MCPROXY_HOME";

/// Resolve the mcproxy home directory (`$MCPROXY_HOME` or `~/.mcproxy`).
pub fn mcproxy_home() -> PathBuf {
    if let Ok(override_dir) = std::env::var(MCPROXY_HOME_ENV) {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    default_user_home().join(".mcproxy")
}

/// Path to the generated main config file.
pub fn config_path() -> PathBuf {
    mcproxy_home().join("config.toml")
}

/// Path to the lockfile used by `protect` and `stdio`.
pub fn lockfile_path() -> PathBuf {
    mcproxy_home().join("mcproxy.lock")
}

/// Per-backend protect configs materialized by `init`.
pub fn profiles_dir() -> PathBuf {
    mcproxy_home().join("profiles")
}

/// Ensure `home` exists on disk.
pub fn ensure_home(home: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(home)
}

fn default_user_home() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home);
    }
    PathBuf::from("/tmp")
}
