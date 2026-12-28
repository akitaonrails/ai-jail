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
/// `$HOME` without the variable, where the downloads sit below that, and what
/// it may write in the store, where a trailing `*` stands for any ending.
/// Nothing else there is writable: Cargo's settings or a `bin`, for example,
/// would carry over to every later jail.
///
/// All of them are set, whether or not the host has the tool's directory: on
/// Linux a tool without a cache map can still write to the private home, on
/// macOS it has nowhere else.
///
/// Maven and Gradle are left out: the JVM ignores the proxy variables that
/// filtered egress relies on, and Gradle also needs loopback sockets.
const CACHE_REDIRECTS: &[(&str, &str, &str, &str, &[&str])] = &[
    ("CARGO_HOME", "cargo", ".cargo", "registry", CARGO_WRITES),
    // GOPATH rather than GOMODCACHE: `go` keeps its checksum database next
    // to the module cache, and fails when it cannot write there.
    ("GOPATH", "go", "go", "pkg", &["pkg"]),
    ("GOCACHE", "go-build", "Library/Caches/go-build", "", ALL),
    ("npm_config_cache", "npm", ".npm", "", ALL),
    // pnpm 10 and 11 read different variables for the store itself. Both test
    // for hard links in a `_tmp_` directory at the top of their home, and keep
    // a store in the project when they cannot create it.
    ("PNPM_HOME", "pnpm", "Library/pnpm", "store", PNPM_WRITES),
    // Yarn 2+. YARN_CACHE_FOLDER would override a cache that a project
    // commits to its repository.
    ("YARN_GLOBAL_FOLDER", "yarn", ".yarn/berry", "", ALL),
    (
        "BUN_INSTALL_CACHE_DIR",
        "bun",
        ".bun/install/cache",
        "",
        ALL,
    ),
    ("PIP_CACHE_DIR", "pip", "Library/Caches/pip", "", ALL),
    ("UV_CACHE_DIR", "uv", ".cache/uv", "", ALL),
    ("DENO_DIR", "deno", "Library/Caches/deno", "", ALL),
];

/// The tool's directory holds nothing but its cache.
const ALL: &[&str] = &[""];

/// The downloads, and the files Cargo locks them with.
const CARGO_WRITES: &[&str] =
    &["registry", "git", ".package-cache", ".package-cache-mutate"];

/// pnpm 10 keeps the version that a project pins in `.tools`; pnpm 11 keeps
/// it in the store.
const PNPM_WRITES: &[&str] = &["store", ".tools", "_tmp_*"];

/// Point the package managers at the jail-owned store. [`writable_paths`]
/// lists what they may write there. A dry run reports the same policy
/// without creating the store.
pub(crate) fn apply(config: &mut Config, dry_run: bool) {
    let store = store_root();
    let mut entries = redirect_entries(config, &home_dir(), &store, |var| {
        std::env::var_os(var)
    });
    let usable = |dir: &Path| {
        let ready = prepare(dir, dry_run);
        if let Err(e) = &ready {
            output::warn(&format!(
                "The dependency cache {} is not used: {e}",
                dir.display()
            ));
        }
        ready.is_ok()
    };
    // The store and the `ai-jail` directory around it hold every tool's cache.
    if entries.is_empty()
        || !store.parent().is_some_and(&usable)
        || !usable(&store)
    {
        return;
    }
    entries.retain(|entry| {
        entry
            .split_once('=')
            .is_some_and(|(_, dir)| usable(Path::new(dir)))
    });
    config.env_pass.extend(entries);
}

/// Create a directory of the store. A jail can leave a link in its place,
/// which must not decide where the next one writes.
fn prepare(dir: &Path, dry_run: bool) -> Result<(), String> {
    match dir.symlink_metadata() {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => Err("it is a link or a file, not a directory".into()),
        Err(_) if dry_run => Ok(()),
        Err(_) => std::fs::create_dir_all(dir).map_err(|e| e.to_string()),
    }
}

/// The store, with the links above `ai-jail` resolved: the profile matches
/// resolved paths, and a tool given one does not have to read the links. A
/// relative XDG_DATA_HOME stays relative, so that it is refused.
fn store_root() -> PathBuf {
    let root = toolchain_cache_root();
    match root.ancestors().nth(2) {
        Some(data) if data.is_absolute() => {
            canonicalize_existing_prefix(data).join("ai-jail/cache")
        }
        _ => root,
    }
}

/// What this launch may write in the store, for each tool that was pointed
/// at it. A link in the store is not resolved, so one that another jail left
/// there cannot move the grant.
pub(crate) fn writable_paths(config: &Config) -> Vec<PathBuf> {
    if !cfg!(target_os = "macos") || !super::toolchains_apply(config) {
        return Vec::new();
    }
    let root = store_root();
    CACHE_REDIRECTS
        .iter()
        .map(|(var, dir, .., writes)| (var, root.join(dir), writes))
        .filter(|(var, dir, _)| {
            let entry = format!("{var}={}", dir.display());
            config.env_pass().contains(&entry)
        })
        .flat_map(|(_, dir, writes)| {
            // `components` drops the slash that joining "" leaves.
            writes
                .iter()
                .map(move |name| dir.join(name).components().collect())
        })
        .collect()
}

/// The `NAME=VALUE` entries to add for `config`. A tool keeps its own
/// setting when the user already passes the variable, or maps the place the
/// tool keeps its downloads.
fn redirect_entries(
    config: &Config,
    home: &Path,
    store: &Path,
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

    // GOPATH must be absolute and cannot hold a ':'.
    let Some(root) = store
        .to_str()
        .filter(|root| root.starts_with('/') && !root.contains(':'))
    else {
        return Vec::new();
    };
    // A read-only map over the store wins against the write grant, and the
    // trusted config directory must stay out of reach.
    let trusted =
        trusted_store_root().map(|dir| canonicalize_existing_prefix(&dir));
    if trusted.as_ref().is_some_and(|dir| dir.starts_with(store))
        || read_only
            .iter()
            .chain(&trusted)
            .any(|dir| store.starts_with(dir))
    {
        return Vec::new();
    }

    CACHE_REDIRECTS
        .iter()
        .filter(|(var, _, default, downloads, _)| {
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
            *var == name && Path::new(value) == store_root().join(dir)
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
            "/nonexistent/x",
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
    }
}
