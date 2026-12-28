//! Dependency caches on macOS.
//!
//! Linux binds the jail-owned store over each tool's own cache directory
//! ([`super::toolchain_maps`]). Seatbelt cannot give a path a different
//! destination (#148), so on macOS each tool is pointed at the same store
//! with the variable it reads for its cache location.

use super::{canonicalize_existing_prefix, home_dir, toolchain_cache_root};
use crate::config::{self, Config};
use crate::config_store::trusted_store_root;
use crate::output;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Each tool's variable, its directory in the store, what it uses under
/// `$HOME` without the variable, and where the downloads sit below that.
///
/// All of them are set, whether or not the host has the tool's directory: on
/// Linux a tool without a cache map can still write to the private home, on
/// macOS it has nowhere else.
///
/// Maven and Gradle are left out: the JVM ignores the proxy variables that
/// filtered egress relies on, and Gradle also needs loopback sockets.
const CACHE_REDIRECTS: &[(&str, &str, &str, &str)] = &[
    ("CARGO_HOME", CARGO_STORE, ".cargo", "registry"),
    // GOPATH rather than GOMODCACHE: `go` keeps its checksum database next
    // to the module cache, and fails when it cannot write there.
    ("GOPATH", "go", "go", "pkg"),
    ("GOCACHE", "go-build", "Library/Caches/go-build", ""),
    ("npm_config_cache", "npm", ".npm", ""),
    // pnpm 10 and 11 read different variables for the store itself.
    ("PNPM_HOME", "pnpm", "Library/pnpm", "store"),
    // Yarn 2+. YARN_CACHE_FOLDER would override a cache that a project
    // commits to its repository.
    ("YARN_GLOBAL_FOLDER", "yarn", ".yarn/berry", ""),
    ("BUN_INSTALL_CACHE_DIR", "bun", ".bun/install/cache", ""),
    ("PIP_CACHE_DIR", "pip", "Library/Caches/pip", ""),
    ("UV_CACHE_DIR", "uv", ".cache/uv", ""),
    ("DENO_DIR", "deno", "Library/Caches/deno", ""),
];

const CARGO_STORE: &str = "cargo";

/// Point the package managers at the jail-owned store and make the store
/// writable. A dry run reports the same policy without creating the store.
pub(crate) fn apply(config: &mut Config, dry_run: bool) {
    let root = toolchain_cache_root();
    let entries = redirect_entries(config, &home_dir(), &root, |var| {
        std::env::var_os(var)
    });
    if entries.is_empty() {
        return;
    }
    // The profile can keep Cargo's directory in place only once it exists.
    if !dry_run && let Err(e) = std::fs::create_dir_all(root.join(CARGO_STORE))
    {
        output::warn(&format!(
            "Cannot create the dependency cache {}: {e}; package managers \
             may fail in the sandbox",
            root.display()
        ));
        return;
    }
    if !config.rw_maps.contains(&root) {
        config.rw_maps.push(root);
    }
    config.env_pass.extend(entries);
}

/// The `NAME=VALUE` entries to add for `config`. A tool keeps its own
/// setting when the user already passes the variable, or maps the place the
/// tool keeps its downloads.
fn redirect_entries(
    config: &Config,
    home: &Path,
    root: &Path,
    host_env: impl Fn(&str) -> Option<OsString>,
) -> Vec<String> {
    let resolved = |maps: &[PathBuf]| -> Vec<PathBuf> {
        maps.iter()
            .map(|map| canonicalize_existing_prefix(&config::map_source(map)))
            .collect()
    };
    let mut read_only = resolved(&config.ro_maps);
    read_only.extend(resolved(&config.overlay_maps));
    let writable = resolved(&config.rw_maps);

    // GOPATH must be absolute, and neither it nor a map can hold a ':'. A
    // read-only map over the store wins against the write grant, and nothing
    // in the trusted config directory may be shared.
    let store = canonicalize_existing_prefix(root);
    let Some(root) = root
        .to_str()
        .filter(|root| root.starts_with('/') && !root.contains(':'))
    else {
        return Vec::new();
    };
    read_only.extend(
        trusted_store_root().map(|dir| canonicalize_existing_prefix(&dir)),
    );
    if read_only.iter().any(|map| store.starts_with(map)) {
        return Vec::new();
    }

    CACHE_REDIRECTS
        .iter()
        .filter(|(var, _, default, downloads)| {
            let passed = config.env_pass.iter().any(|entry| {
                // npm reads its variables in any case.
                config::parse_env_entry(entry)
                    .is_ok_and(|(name, _)| name.eq_ignore_ascii_case(var))
            });
            // The child sees the host's value only with --inherit-env.
            let current = config
                .inherit_env_enabled()
                .then(|| host_env(var))
                .flatten()
                .map_or_else(|| home.join(default), PathBuf::from);
            let downloads =
                canonicalize_existing_prefix(&current.join(downloads));
            let mapped = read_only.iter().chain(&writable).any(|map| {
                downloads.starts_with(map) || map.starts_with(&downloads)
            });
            !passed && !mapped
        })
        .map(|(var, dir, ..)| format!("{var}={root}/{dir}"))
        .collect()
}

/// Whether `entry` is one that [`apply`] adds: it names the jail-owned
/// store and carries nothing from the host environment.
pub(crate) fn is_redirect_env(entry: &str) -> bool {
    entry.split_once('=').is_some_and(|(name, value)| {
        CACHE_REDIRECTS.iter().any(|(var, dir, ..)| {
            *var == name && Path::new(value) == toolchain_cache_root().join(dir)
        })
    })
}

/// The host's Cargo `bin`, when this launch moves Cargo's home. mise looks for
/// Rust in `CARGO_HOME/bin`, which is empty in the store.
#[cfg(target_os = "macos")]
pub(crate) fn host_cargo_bin(config: &Config) -> Option<PathBuf> {
    let moved = config.env_pass().iter().any(|entry| {
        entry.starts_with("CARGO_HOME=") && is_redirect_env(entry)
    });
    let home = std::env::var_os("CARGO_HOME")
        .map_or_else(|| home_dir().join(".cargo"), PathBuf::from);
    Some(home.join("bin"))
        .filter(|bin| moved && bin.is_absolute() && bin.is_dir())
}

/// The Cargo home in the store, when this launch can write to the store.
#[cfg(any(target_os = "macos", test))]
pub(crate) fn cargo_store(config: &Config) -> Option<PathBuf> {
    let uses_store = config.env_pass().iter().any(|e| is_redirect_env(e));
    uses_store.then(|| toolchain_cache_root().join(CARGO_STORE))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/nonexistent/u";
    const ROOT: &str = "/nonexistent/u/.local/share/ai-jail/cache";

    fn entries(config: &Config) -> Vec<String> {
        redirect_entries(config, Path::new(HOME), Path::new(ROOT), |_| None)
    }

    fn names(config: &Config) -> Vec<String> {
        entries(config)
            .iter()
            .map(|entry| entry.split_once('=').unwrap().0.to_string())
            .collect()
    }

    fn all_but(skipped: &[&str]) -> Vec<String> {
        CACHE_REDIRECTS
            .iter()
            .map(|(var, ..)| var.to_string())
            .filter(|var| !skipped.contains(&var.as_str()))
            .collect()
    }

    fn maps(paths: &[&str]) -> Vec<PathBuf> {
        paths.iter().map(|p| Path::new(HOME).join(p)).collect()
    }

    #[test]
    fn every_tool_gets_its_own_directory_in_the_store() {
        let entries = entries(&Config::default());
        assert_eq!(entries.len(), CACHE_REDIRECTS.len());
        assert!(entries.contains(&format!("CARGO_HOME={ROOT}/cargo")));
        assert!(entries.contains(&format!("npm_config_cache={ROOT}/npm")));
        let values: std::collections::HashSet<_> = entries
            .iter()
            .map(|entry| entry.split_once('=').unwrap().1)
            .collect();
        assert_eq!(values.len(), entries.len());
    }

    #[test]
    fn an_explicit_variable_wins() {
        let config = Config {
            env_pass: vec![
                "GOCACHE=/tmp/go".into(),
                "UV_CACHE_DIR".into(),
                // npm accepts either case.
                "NPM_CONFIG_CACHE=/tmp/npm".into(),
            ],
            ..Config::default()
        };
        assert_eq!(
            names(&config),
            all_but(&["GOCACHE", "UV_CACHE_DIR", "npm_config_cache"])
        );
    }

    #[test]
    fn a_map_of_the_host_cache_wins() {
        // Above, exactly at, and below the downloads.
        let config = Config {
            ro_maps: maps(&[".cargo"]),
            rw_maps: maps(&[".npm", "go/pkg/mod"]),
            ..Config::default()
        };
        assert_eq!(
            names(&config),
            all_but(&["CARGO_HOME", "npm_config_cache", "GOPATH"])
        );
        let config = Config {
            rw_maps: maps(&["Library/Caches"]),
            ..Config::default()
        };
        assert_eq!(
            names(&config),
            all_but(&["GOCACHE", "PIP_CACHE_DIR", "DENO_DIR"])
        );
    }

    #[test]
    fn a_map_of_the_tool_itself_keeps_the_redirect() {
        // These are the maps `rust_toolchain_dirs` adds, and a common way to
        // reach installed Go tools. None of them holds a cache.
        let config = Config {
            ro_maps: maps(&[".cargo/bin", ".rustup", "go/bin"]),
            ..Config::default()
        };
        assert_eq!(names(&config), all_but(&[]));
    }

    #[test]
    fn an_inherited_host_location_counts_only_with_inherit_env() {
        let host = |var: &str| {
            (var == "GOPATH").then(|| OsString::from("/nonexistent/go"))
        };
        let redirected = |inherit_env| {
            let config = Config {
                inherit_env: Some(inherit_env),
                rw_maps: vec!["/nonexistent/go".into()],
                ..Config::default()
            };
            redirect_entries(&config, Path::new(HOME), Path::new(ROOT), host)
                .iter()
                .any(|entry| entry.starts_with("GOPATH="))
        };
        assert!(!redirected(true));
        assert!(redirected(false));
    }

    #[test]
    fn an_unusable_store_adds_nothing() {
        let read_only_store = Config {
            ro_maps: maps(&[".local/share"]),
            ..Config::default()
        };
        assert!(entries(&read_only_store).is_empty());
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let _config = crate::test_utils::EnvVarGuard::set(
            "XDG_CONFIG_HOME",
            "/nonexistent/x",
        );
        for root in [
            "/nonexistent/a:b",
            "ai-jail/cache",
            "/nonexistent/x/ai-jail/cache",
        ] {
            let config = Config::default();
            let entries = redirect_entries(
                &config,
                Path::new(HOME),
                Path::new(root),
                |_| None,
            );
            assert!(entries.is_empty(), "{root}");
        }
    }

    #[test]
    fn only_store_locations_count_as_redirects() {
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let _data = crate::test_utils::EnvVarGuard::set(
            "XDG_DATA_HOME",
            "/nonexistent/data",
        );
        let cargo = "/nonexistent/data/ai-jail/cache/cargo";
        assert!(is_redirect_env(&format!("CARGO_HOME={cargo}")));
        for other in [
            "CARGO_HOME".to_string(),
            "CARGO_HOME=/elsewhere".to_string(),
            format!("GOPATH={cargo}"),
            format!("API_TOKEN={cargo}"),
        ] {
            assert!(!is_redirect_env(&other), "{other}");
        }
        let config = |entry: String| Config {
            env_pass: vec![entry],
            ..Config::default()
        };
        // Any tool in the store can write to Cargo's part of it.
        let npm = "npm_config_cache=/nonexistent/data/ai-jail/cache/npm";
        assert_eq!(cargo_store(&config(npm.into())), Some(cargo.into()));
        assert_eq!(cargo_store(&config("CARGO_HOME=/elsewhere".into())), None);
    }
}
