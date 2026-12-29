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
/// it may write in the store, where `*` stands for any part of a name.
/// Nothing else there is writable: Cargo's settings or a `bin`, for example,
/// would carry over to every later jail. [`PROGRAMS`] narrows this further.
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

/// The packages, and where pnpm tests for hard links.
const PNPM_WRITES: &[&str] = &["store", "_tmp_*"];

/// Programs that a tool downloads and later runs by itself: packages for
/// `npx`, the Go toolchain a `go.mod` asks for, the version a project pins
/// (`.tools` in pnpm 10, `links` in 11, `package-manager-store` in 12) and the
/// formatter of `uv format`. A later jail would run whatever an earlier one
/// left there, so not even a map of the store makes them writable.
///
/// Not every program can be told apart: uv keeps the environments of
/// `uv run --with`, and Go what `go run` builds, among their other files.
const PROGRAMS: &[(&str, &str)] = &[
    ("GOPATH", "pkg/mod/golang.org/toolchain@*"),
    ("npm_config_cache", "_npx"),
    ("PNPM_HOME", ".tools"),
    ("PNPM_HOME", "package-manager-store"),
    ("PNPM_HOME", "store/v*/links/@/pnpm"),
    ("PNPM_HOME", "store/v*/links/@pnpm/exe"),
    ("UV_CACHE_DIR", "binaries-v*"),
];

/// What else to set for a tool that uses its cache in the store. pnpm 11 and
/// later would download the version a project pins, and pnpm 11 can hang when
/// it cannot: let it warn and use the installed one.
const SETTINGS: &[(&str, &str, &str)] =
    &[("PNPM_HOME", "pnpm_config_pm_on_fail", "warn")];

/// The caches that this launch uses: every tool's that [`plan`] checked and
/// found usable, and no other. The child's environment, the Seatbelt grants
/// and the access review are all read from here, so none of them has to
/// recognise a cache by its path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CachePlan {
    caches: Vec<Cache>,
    settings: Vec<(&'static str, &'static str)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cache {
    var: &'static str,
    dir: PathBuf,
    writes: &'static [&'static str],
}

impl CachePlan {
    /// The variables that point a tool at its cache.
    pub(crate) fn names(&self) -> impl Iterator<Item = &'static str> {
        self.caches.iter().map(|cache| cache.var)
    }

    /// The other variables this launch sets, with their values.
    pub(crate) fn settings(&self) -> &[(&'static str, &'static str)] {
        &self.settings
    }

    /// All of these variables, as `--env` entries.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn env(&self) -> Vec<String> {
        let caches = self
            .caches
            .iter()
            .map(|cache| format!("{}={}", cache.var, cache.dir.display()));
        let settings = self.settings.iter().map(|(k, v)| format!("{k}={v}"));
        caches.chain(settings).collect()
    }

    /// What the tools may write. A link in the store is not resolved, so one
    /// that another jail leaves there cannot move the grant.
    pub(crate) fn writable_paths(&self) -> Vec<PathBuf> {
        self.caches.iter().flat_map(Cache::writable_paths).collect()
    }

    /// What stays read-only, also within [`Self::writable_paths`].
    pub(crate) fn program_paths(&self) -> Vec<PathBuf> {
        self.caches
            .iter()
            .flat_map(|cache| {
                PROGRAMS
                    .iter()
                    .filter(|(var, _)| *var == cache.var)
                    .map(|(_, path)| cache.dir.join(path))
            })
            .collect()
    }
}

impl Cache {
    fn writable_paths(&self) -> impl Iterator<Item = PathBuf> {
        // `components` drops the slash that joining "" leaves.
        self.writes
            .iter()
            .map(|name| self.dir.join(name).components().collect())
    }

    /// Create the directory, and refuse a link where the tool would write:
    /// the grant does not follow it.
    fn prepare(&self, dry_run: bool) -> Result<(), String> {
        prepare(&self.dir, dry_run)?;
        match self.writable_paths().find(|path| path.is_symlink()) {
            Some(link) => Err(format!("{} is a link", link.display())),
            None => Ok(()),
        }
    }
}

/// Decide which package managers use the jail-owned store in this launch, and
/// create their directories there. A dry run reports the same plan without
/// creating them.
pub(crate) fn plan(
    config: &Config,
    project: &Path,
    dry_run: bool,
) -> CachePlan {
    if !cfg!(target_os = "macos") || !super::toolchains_apply(config) {
        return CachePlan::default();
    }
    // npm reads its variable in any case, and upper case is the usual one.
    let host_env = |var: &str| {
        std::env::var_os(var)
            .or_else(|| std::env::var_os(var.to_ascii_uppercase()))
    };
    plan_in(
        config,
        project,
        &home_dir(),
        &store_root(),
        dry_run,
        host_env,
    )
}

/// [`plan`] for a given home and store, on any platform.
pub(crate) fn plan_in(
    config: &Config,
    project: &Path,
    home: &Path,
    store: &Path,
    dry_run: bool,
    host_env: impl Fn(&str) -> Option<OsString>,
) -> CachePlan {
    let mut caches = requested(config, home, store, host_env);
    let usable = |dir: &Path, ready: Result<(), String>| {
        if let Err(e) = &ready {
            output::warn(&format!(
                "The dependency cache {} is not used: {e}",
                dir.display()
            ));
        }
        ready.is_ok()
    };
    // The store and the `ai-jail` directory around it hold every tool's cache.
    let shared = |dir: &Path| usable(dir, prepare(dir, dry_run));
    if caches.is_empty()
        || !store.parent().is_some_and(shared)
        || !shared(store)
    {
        return CachePlan::default();
    }
    caches.retain(|cache| usable(&cache.dir, cache.prepare(dry_run)));
    // After creating them, because a glob matches only what exists.
    let closed = closed_paths(config, project, home, store);
    caches.retain(|cache| {
        !cache
            .writable_paths()
            .any(|path| closed.iter().any(|dir| path.starts_with(dir)))
    });
    let settings = SETTINGS
        .iter()
        .filter(|(var, name, _)| {
            caches.iter().any(|cache| cache.var == *var)
                && !is_passed(config, name)
        })
        .map(|&(_, name, value)| (name, value))
        .collect();
    CachePlan { caches, settings }
}

/// What the user makes read-only or denies, as the profile will: with globs
/// and exceptions applied. A glob that cannot match in the store is skipped:
/// expanding it would search the whole project once more.
fn closed_paths(
    config: &Config,
    project: &Path,
    home: &Path,
    store: &Path,
) -> Vec<PathBuf> {
    let expand = |paths: &[PathBuf], exceptions: &[PathBuf]| {
        let paths: Vec<_> = paths
            .iter()
            .filter(|path| {
                if !super::has_glob_meta(path) {
                    return true;
                }
                let (base, _) = super::glob_base_and_pattern(path, project);
                let base = canonicalize_existing_prefix(&base);
                store.starts_with(&base) || base.starts_with(store)
            })
            .cloned()
            .collect();
        super::expand_mask_patterns(&paths, exceptions, project)
    };
    let maps = config.ro_maps.iter().chain(&config.overlay_maps);
    let hidden = config
        .hide_dotdirs
        .iter()
        .map(|name| home.join(format!(".{}", name.trim_start_matches('.'))));
    maps.map(|map| config::map_source(map))
        .chain(hidden)
        .chain(expand(&config.mask, &config.mask_exceptions))
        .chain(expand(&config.deny_paths, &config.deny_path_exceptions))
        .map(|path| canonicalize_existing_prefix(&path))
        .collect()
}

/// Whether the user passes the variable. npm reads its own in any case.
fn is_passed(config: &Config, var: &str) -> bool {
    config.env_pass.iter().any(|entry| {
        config::parse_env_entry(entry)
            .is_ok_and(|(name, _)| name.eq_ignore_ascii_case(var))
    })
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

/// The caches to use for `config`, before looking at what is in the store. A
/// tool keeps its own setting when the user already passes the variable, or
/// maps the place the tool keeps its downloads.
fn requested(
    config: &Config,
    home: &Path,
    store: &Path,
    host_env: impl Fn(&str) -> Option<OsString>,
) -> Vec<Cache> {
    let resolved = |maps: &[PathBuf]| -> Vec<PathBuf> {
        maps.iter()
            .map(|map| canonicalize_existing_prefix(&config::map_source(map)))
            .collect()
    };
    let mut mapped = resolved(&config.ro_maps);
    mapped.extend(resolved(&config.overlay_maps));
    mapped.extend(resolved(&config.rw_maps));

    // GOPATH must be absolute and cannot hold a ':'. A '*' would widen the
    // grants.
    if !store
        .to_str()
        .is_some_and(|root| root.starts_with('/') && !root.contains([':', '*']))
    {
        return Vec::new();
    }
    // The trusted config directory must stay out of reach.
    let trusted =
        trusted_store_root().map(|dir| canonicalize_existing_prefix(&dir));
    if trusted
        .is_some_and(|dir| dir.starts_with(store) || store.starts_with(&dir))
    {
        return Vec::new();
    }
    CACHE_REDIRECTS
        .iter()
        .filter(|(var, _, default, downloads, _)| {
            // The child sees the host's value only with --inherit-env.
            let current = config
                .inherit_env_enabled()
                .then(|| host_env(var))
                .flatten()
                .map_or_else(|| home.join(default), PathBuf::from);
            let downloads =
                canonicalize_existing_prefix(&current.join(downloads));
            !is_passed(config, var)
                && !mapped.iter().any(|map| {
                    downloads.starts_with(map) || map.starts_with(&downloads)
                })
        })
        .map(|&(var, dir, .., writes)| Cache {
            var,
            dir: store.join(dir),
            writes,
        })
        .collect()
}

/// The host's Cargo `bin`, when this launch moves Cargo's home. mise looks for
/// Rust in `CARGO_HOME/bin`, which is empty in the store.
#[cfg(target_os = "macos")]
pub(crate) fn host_cargo_bin(config: &Config) -> Option<PathBuf> {
    let moved = config
        .dependency_caches
        .names()
        .any(|var| var == "CARGO_HOME");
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

    /// A dry run, so nothing is created.
    fn planned_at(config: &Config, store: &str) -> CachePlan {
        let project = Path::new("/nonexistent/project");
        let (home, store) = (Path::new(HOME), Path::new(store));
        plan_in(config, project, home, store, true, |_| None)
    }

    fn planned(config: &Config) -> CachePlan {
        planned_at(config, ROOT)
    }

    fn names(config: &Config) -> Vec<&'static str> {
        planned(config).names().collect()
    }

    fn all_but(skipped: &[&str]) -> Vec<&'static str> {
        CACHE_REDIRECTS
            .iter()
            .map(|(var, ..)| *var)
            .filter(|var| !skipped.contains(var))
            .collect()
    }

    fn maps(paths: &[&str]) -> Vec<PathBuf> {
        paths.iter().map(|p| Path::new(HOME).join(p)).collect()
    }

    #[test]
    fn every_tool_gets_its_own_directory_in_the_store() {
        let entries = planned(&Config::default()).env();
        assert_eq!(entries.len(), CACHE_REDIRECTS.len() + SETTINGS.len());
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
                // Naming the store does not make it a cache of this launch.
                format!("DENO_DIR={ROOT}/deno"),
            ],
            ..Config::default()
        };
        let plan = planned(&config);
        assert_eq!(
            plan.names().collect::<Vec<_>>(),
            all_but(&[
                "GOCACHE",
                "UV_CACHE_DIR",
                "npm_config_cache",
                "DENO_DIR"
            ])
        );
        for paths in [plan.writable_paths(), plan.program_paths()] {
            for own in ["go-build", "uv", "npm", "deno"] {
                let own = Path::new(ROOT).join(own);
                assert!(!paths.iter().any(|path| path.starts_with(&own)));
            }
        }
    }

    #[test]
    fn a_cache_that_fails_preflight_is_left_out() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-cache-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = root.join("ai-jail/cache");
        let other = root.join("other");
        for dir in [&store.join("cargo"), &store.join("pnpm"), &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // The directory itself, or a place below it that the tool writes to.
        for link in ["npm", "cargo/registry", "pnpm/store"] {
            std::os::unix::fs::symlink(&other, store.join(link)).unwrap();
        }
        std::fs::write(store.join("uv"), "").unwrap();
        let skipped = ["npm_config_cache", "CARGO_HOME", "PNPM_HOME"];
        let skipped = [&skipped[..], &["UV_CACHE_DIR"]].concat();

        let run = |dry_run| {
            let config = Config::default();
            plan_in(&config, &root, &root, &store, dry_run, |_| None)
        };
        let dry = run(true);
        assert!(!store.join("go").exists());
        let plan = run(false);
        assert!(store.join("go").is_dir());
        assert_eq!(dry, plan);
        assert_eq!(plan.names().collect::<Vec<_>>(), all_but(&skipped));
        for paths in [plan.writable_paths(), plan.program_paths()] {
            for dir in ["npm", "cargo", "pnpm", "uv"] {
                let dir = store.join(dir);
                assert!(!paths.iter().any(|path| path.starts_with(&dir)));
            }
        }

        // A link in place of the whole store leaves nothing.
        std::fs::remove_dir_all(&store).unwrap();
        std::os::unix::fs::symlink(&other, &store).unwrap();
        assert_eq!(run(false), CachePlan::default());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_denied_cache_is_left_out() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-cache-deny-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = root.join("ai-jail/cache");
        let names = |config: Config| {
            // The globs match on the first launch as well.
            let _ = std::fs::remove_dir_all(&store);
            plan_in(&config, &root, &root, &store, false, |_| None)
                .names()
                .collect::<Vec<_>>()
        };
        let deny = |path: &str, except: &str| Config {
            deny_paths: vec![store.join(path)],
            deny_path_exceptions: vec![store.join(except)],
            ..Config::default()
        };
        assert_eq!(names(deny("n*", "none")), all_but(&["npm_config_cache"]));
        assert_eq!(
            names(deny("*o", "go")),
            all_but(&["CARGO_HOME", "DENO_DIR"])
        );
        assert_eq!(names(deny("npm", "npm")), all_but(&[]));
        let mask = Config {
            // The second one is relative to the project.
            mask: vec![store.join("u?"), "ai-jail/cache/p[i]p".into()],
            ..Config::default()
        };
        assert_eq!(names(mask), all_but(&["UV_CACHE_DIR", "PIP_CACHE_DIR"]));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn pnpm_is_told_to_use_the_installed_version() {
        let warn = ("pnpm_config_pm_on_fail", "warn");
        assert_eq!(planned(&Config::default()).settings(), [warn]);
        // Not when the user decides, or when pnpm has no cache here.
        for own in ["pnpm_config_pm_on_fail=error", "PNPM_HOME=/elsewhere"] {
            let config = Config {
                env_pass: vec![own.into()],
                ..Config::default()
            };
            assert!(planned(&config).settings().is_empty(), "{own}");
        }
    }

    #[test]
    fn programs_are_not_dependency_data() {
        let plan = planned(&Config::default());
        assert_eq!(plan.program_paths().len(), PROGRAMS.len());
        let writable = plan.writable_paths();
        for never in ["pnpm/.tools", "pnpm/package-manager-store", "go/bin"] {
            let never = Path::new(ROOT).join(never);
            assert!(!writable.iter().any(|dir| never.starts_with(dir)));
        }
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
            let (home, store) = (Path::new(HOME), Path::new(ROOT));
            plan_in(&config, home, home, store, true, host)
                .names()
                .any(|var| var == "GOPATH")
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
        assert_eq!(planned(&read_only_store), CachePlan::default());
        let hidden_store = Config {
            hide_dotdirs: vec!["local".into()],
            ..Config::default()
        };
        assert_eq!(planned(&hidden_store), CachePlan::default());
        let store = Path::new(ROOT);
        let some = Config {
            ro_maps: vec![store.join("uv")],
            deny_paths: vec![store.join("npm")],
            mask: vec![store.join("go/pkg")],
            ..Config::default()
        };
        assert_eq!(
            names(&some),
            all_but(&["UV_CACHE_DIR", "npm_config_cache", "GOPATH"])
        );
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let _config = crate::test_utils::EnvVarGuard::set(
            "XDG_CONFIG_HOME",
            "/nonexistent/x",
        );
        for root in [
            "/nonexistent/a:b",
            "/nonexistent/a*b",
            "ai-jail/cache",
            "/nonexistent/x/ai-jail/cache",
            "/nonexistent/x",
        ] {
            let plan = planned_at(&Config::default(), root);
            assert_eq!(plan, CachePlan::default(), "{root}");
        }
    }
}
