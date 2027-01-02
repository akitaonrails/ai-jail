//! Dependency caches on macOS.
//!
//! Linux binds the jail-owned store over each tool's own cache directory
//! ([`super::toolchain_maps`]). Seatbelt cannot give a path a different
//! destination (#148), so on macOS each tool is pointed at the same store
//! with the variable it reads for its cache location. Only dependencies are
//! kept there; programs and build results last for one launch.

use super::{canonicalize_existing_prefix, home_dir, toolchain_cache_root};
use crate::config::{self, Config};
use crate::config_store::trusted_store_root;
use crate::output;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Each tool's variable, the name of its cache, what it uses under `$HOME`
/// without the variable, where the downloads sit below that, and where the
/// cache goes.
///
/// All of them are set, whether or not the host has the tool's directory: on
/// Linux a tool without a cache map can still write to the private home, on
/// macOS it has nowhere else.
///
/// pnpm, Bun and pip are left out, because they work here without a cache.
/// pnpm's home also holds the pnpm versions that projects pin. Maven and
/// Gradle are left out too: the JVM ignores the proxy variables that filtered
/// egress relies on, and Gradle also needs loopback sockets.
const CACHE_REDIRECTS: &[(&str, &str, &str, &str, Place)] = &[
    // The downloads, and the files Cargo locks them with.
    (
        "CARGO_HOME",
        "cargo",
        ".cargo",
        "registry",
        Store(&["registry", "git", ".package-cache", ".package-cache-mutate"]),
    ),
    // GOPATH rather than GOMODCACHE: `go` keeps its checksum database next
    // to the module cache, and fails when it cannot write there.
    (
        "GOPATH",
        "go",
        "go",
        "pkg",
        Store(&["pkg/mod", "pkg/sumdb"]),
    ),
    // Yarn 2+. YARN_CACHE_FOLDER would override a cache that a project
    // commits to its repository. Every install creates `index`.
    (
        "YARN_GLOBAL_FOLDER",
        "yarn",
        ".yarn/berry",
        "",
        Store(&["cache", "metadata", "index"]),
    ),
    // Next to its downloads npm keeps `npx` packages, and packages that it
    // installs keep prebuilt programs there.
    (
        "npm_config_cache",
        "npm",
        ".npm",
        "",
        Session(&["_cacache"]),
    ),
    // These mix their downloads with what they built from them.
    (
        "GOCACHE",
        "go-build",
        "Library/Caches/go-build",
        "",
        Session(&[]),
    ),
    ("UV_CACHE_DIR", "uv", ".cache/uv", "", Session(&[])),
    ("DENO_DIR", "deno", "Library/Caches/deno", "", Session(&[])),
];

/// Where a tool's cache is. Either way, a later jail would run whatever this
/// one leaves behind, so only the named downloads outlive the launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the store, where the tool can write to these names only. The path
    /// stays the same between launches: Cargo and Yarn write it to projects.
    Store(&'static [&'static str]),
    /// In the launch's temporary directory, which [`SessionCaches`] clears.
    /// These names are links to the store.
    Session(&'static [&'static str]),
}
use Place::{Session, Store};

/// What a tool cannot write within the kept paths, not even with a map of the
/// store.
const BLOCKED: &[(&str, &str)] = &[
    // The Go toolchains that a `go.mod` asks for, which a later jail would
    // run. `go` keeps them among the modules.
    ("GOPATH", "pkg/mod/golang.org/toolchain@*"),
    ("GOPATH", "pkg/mod/cache/download/golang.org/toolchain"),
    // Files that Yarn hard-links into every project that uses its `pnpm`
    // linker: a jail could change those of another project. The other linkers
    // only need the directories.
    ("YARN_GLOBAL_FOLDER", "index/*/*"),
];

/// The caches that this launch uses: every tool's that [`plan`] checked and
/// found usable, and no other. The child's environment, the Seatbelt grants
/// and the access review are all read from here, so none of them has to
/// recognise a cache by its path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CachePlan {
    caches: Vec<Cache>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cache {
    var: &'static str,
    /// The value of the variable.
    dir: PathBuf,
    place: Place,
    /// What outlives the launch, in the store.
    kept: Vec<PathBuf>,
}

impl CachePlan {
    /// The variables that point into the store.
    pub(crate) fn store_names(&self) -> Vec<&'static str> {
        self.names(|cache| !cache.in_session())
    }

    /// The variables that point into the launch's temporary directory.
    pub(crate) fn session_names(&self) -> Vec<&'static str> {
        self.names(Cache::in_session)
    }

    fn names(&self, which: impl Fn(&Cache) -> bool) -> Vec<&'static str> {
        let caches = self.caches.iter().filter(|cache| which(cache));
        caches.map(|cache| cache.var).collect()
    }

    /// All of these variables, as `--env` entries. They only say where a cache
    /// is: how a tool behaves is up to the project and the user.
    #[cfg(any(target_os = "macos", test))]
    pub(crate) fn env(&self) -> Vec<String> {
        self.caches
            .iter()
            .map(|cache| format!("{}={}", cache.var, cache.dir.display()))
            .collect()
    }

    /// What the tools may write in the store. A link there is not resolved, so
    /// one that another jail leaves cannot move the grant.
    pub(crate) fn writable_paths(&self) -> Vec<PathBuf> {
        let kept = self.caches.iter().flat_map(|cache| &cache.kept);
        kept.cloned().collect()
    }

    /// What stays read-only, also within [`Self::writable_paths`].
    pub(crate) fn blocked_paths(&self) -> Vec<PathBuf> {
        self.caches
            .iter()
            .flat_map(|cache| {
                BLOCKED
                    .iter()
                    .filter(|(var, _)| *var == cache.var)
                    .map(|(_, path)| cache.dir.join(path))
            })
            .collect()
    }
}

impl Cache {
    fn in_session(&self) -> bool {
        matches!(self.place, Session(_))
    }

    /// Create the directory and what the tool cannot create itself, and refuse
    /// a link where it would write: the grant does not follow it.
    fn prepare(&self, dry_run: bool) -> Result<(), String> {
        prepare(&self.dir, dry_run)?;
        for path in &self.kept {
            // From the top, so that nothing is created through a link. The
            // tool can create `pkg/mod`, but not the `pkg` around it.
            if let Some(dir) = path.parent() {
                prepare(dir, dry_run)?;
            }
            if path.is_symlink() {
                return Err(format!("{} is a link", path.display()));
            }
            if self.in_session()
                && let Some(name) = path.file_name()
            {
                prepare(path, dry_run)?;
                if !dry_run {
                    std::os::unix::fs::symlink(path, self.dir.join(name))
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }
}

/// Owns the caches that are for one launch only, and removes them when the
/// launch ends or is given up before that. [`plan`] makes it before the first
/// of them, and it goes wherever the prepared launch goes. It cannot be cloned.
#[derive(Debug, Default)]
pub(crate) struct SessionCaches(Option<PathBuf>);

impl Drop for SessionCaches {
    fn drop(&mut self) {
        let Some(dir) = &self.0 else { return };
        if let Err(e) = clear(dir) {
            output::warn(&format!("Cannot remove {}: {e}", dir.display()));
        }
        // The temporary directory around them, unless something else is in it.
        if let Some(tmpdir) = dir.parent() {
            let _ = std::fs::remove_dir(tmpdir);
        }
    }
}

fn clear(dir: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e.to_string())
        }
        _ => Ok(()),
    }
}

/// Decide which package managers get a cache in this launch, in the jail-owned
/// store or for the session, and create its directory. A dry run reports the
/// same plan without creating anything, so a glob that would match only a new
/// directory does not count there.
pub(crate) fn plan(
    config: &Config,
    project: &Path,
    dry_run: bool,
) -> (CachePlan, SessionCaches) {
    if !cfg!(target_os = "macos") || !super::toolchains_apply(config) {
        return Default::default();
    }
    // npm reads its variable in any case, and upper case is the usual one.
    let host_env = |var: &str| {
        std::env::var_os(var)
            .or_else(|| std::env::var_os(var.to_ascii_uppercase()))
    };
    #[cfg(target_os = "macos")]
    let session = if dry_run {
        super::seatbelt::macos_session_tmpdir_path()
    } else {
        super::seatbelt::macos_session_tmpdir()
    };
    #[cfg(not(target_os = "macos"))]
    let session: Option<PathBuf> = None;
    let places = Places {
        home: home_dir(),
        store: store_root(),
        session: session.map(|dir| dir.join("ai-jail-cache")),
    };
    plan_in(config, project, &places, dry_run, host_env)
}

/// Where a plan looks for the host's caches and puts those of the jail.
pub(crate) struct Places {
    pub(crate) home: PathBuf,
    pub(crate) store: PathBuf,
    /// `None` if this launch has no temporary directory.
    pub(crate) session: Option<PathBuf>,
}

/// [`plan`] for given places, on any platform.
pub(crate) fn plan_in(
    config: &Config,
    project: &Path,
    places: &Places,
    dry_run: bool,
    host_env: impl Fn(&str) -> Option<OsString>,
) -> (CachePlan, SessionCaches) {
    let Places { store, session, .. } = places;
    let mut caches = requested(config, places, host_env);
    let usable = |dir: &Path, ready: Result<(), String>| {
        if let Err(e) = &ready {
            output::warn(&format!(
                "The dependency cache {} is not used: {e}",
                dir.display()
            ));
        }
        ready.is_ok()
    };
    // The store and the `ai-jail` directory around it hold all that is kept.
    let shared = |dir: &Path| usable(dir, prepare(dir, dry_run));
    if caches.iter().all(|cache| cache.kept.is_empty())
        || !store.parent().is_some_and(shared)
        || !shared(store)
    {
        caches.retain(|cache| cache.kept.is_empty());
    }
    // The temporary directory is named after the process, so an earlier launch
    // that did not end cleanly can have left its caches there.
    let mut session_caches = SessionCaches::default();
    if let Some(dir) = session
        && !dry_run
    {
        if usable(dir, clear(dir)) {
            session_caches = SessionCaches(Some(dir.clone()));
        } else {
            caches.retain(|cache| !cache.in_session());
        }
    }
    caches.retain(|cache| usable(&cache.dir, cache.prepare(dry_run)));
    // After creating them, because a glob matches only what exists.
    let closed = closed_paths(config, project, places);
    let is_closed =
        |path: &PathBuf| closed.iter().any(|dir| path.starts_with(dir));
    // The directory too: in the session it is apart from what is kept, and
    // some tools keep nothing.
    caches.retain(|cache| {
        !is_closed(&cache.dir) && !cache.kept.iter().any(is_closed)
    });
    (CachePlan { caches }, session_caches)
}

/// What the user makes read-only or denies, as the profile will: with globs
/// and exceptions applied. A glob that cannot match where the caches are is
/// skipped: expanding it would search the whole project once more.
fn closed_paths(
    config: &Config,
    project: &Path,
    places: &Places,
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
                let mut dirs = places.session.iter().chain([&places.store]);
                dirs.any(|dir| dir.starts_with(&base) || base.starts_with(dir))
            })
            .cloned()
            .collect();
        super::expand_mask_patterns(&paths, exceptions, project)
    };
    let maps = config.ro_maps.iter().chain(&config.overlay_maps);
    let hidden = config
        .hide_dotdirs
        .iter()
        .map(|name| format!(".{}", name.trim_start_matches('.')))
        .map(|name| places.home.join(name));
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

/// Create a cache directory. A jail can leave a link in its place, which must
/// not decide where the next one writes.
fn prepare(dir: &Path, dry_run: bool) -> Result<(), String> {
    match dir.symlink_metadata() {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "{} is a link or a file, not a directory",
            dir.display()
        )),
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
    places: &Places,
    host_env: impl Fn(&str) -> Option<OsString>,
) -> Vec<Cache> {
    let Places {
        home,
        store,
        session,
    } = places;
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
    let valid = store.to_str().is_some_and(|root| {
        root.starts_with('/') && !root.contains([':', '*'])
    });
    // The trusted config directory must stay out of reach.
    let trusted =
        trusted_store_root().map(|dir| canonicalize_existing_prefix(&dir));
    let reaches_trusted = trusted
        .is_some_and(|dir| dir.starts_with(store) || store.starts_with(&dir));
    let store = (valid && !reaches_trusted).then_some(store);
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
        .filter_map(|&(var, name, .., place)| {
            let (root, keeps) = match place {
                Store(keeps) => (store, keeps),
                Session(keeps) => (session.as_ref(), keeps),
            };
            let kept = keeps
                .iter()
                .map(|kept| Some(store?.join(name).join(kept)))
                .collect::<Option<_>>()?;
            let dir = root?.join(name);
            Some(Cache {
                var,
                dir,
                place,
                kept,
            })
        })
        .collect()
}

/// The host's Cargo `bin`, when this launch moves Cargo's home. mise looks for
/// Rust in `CARGO_HOME/bin`, which is empty in the store.
#[cfg(target_os = "macos")]
pub(crate) fn host_cargo_bin(config: &Config) -> Option<PathBuf> {
    let moved = config
        .dependency_caches
        .store_names()
        .contains(&"CARGO_HOME");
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
    const SESSION_ROOT: &str = "/nonexistent/tmp/ai-jail-1/ai-jail-cache";

    fn places(home: &Path, store: &Path, session: &Path) -> Places {
        Places {
            home: home.into(),
            store: store.into(),
            session: Some(session.into()),
        }
    }

    /// A dry run, so nothing is created.
    fn planned_at(config: &Config, store: &str) -> CachePlan {
        let project = Path::new("/nonexistent/project");
        let places =
            places(HOME.as_ref(), store.as_ref(), SESSION_ROOT.as_ref());
        plan_in(config, project, &places, true, |_| None).0
    }

    fn planned(config: &Config) -> CachePlan {
        planned_at(config, ROOT)
    }

    fn all_names(plan: &CachePlan) -> Vec<&'static str> {
        [plan.store_names(), plan.session_names()].concat()
    }

    fn names(config: &Config) -> Vec<&'static str> {
        all_names(&planned(config))
    }

    /// Those that keep nothing, so that they need no store.
    const NOT_KEPT: [&str; 3] = ["GOCACHE", "UV_CACHE_DIR", "DENO_DIR"];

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
    fn every_tool_gets_its_own_directory() {
        let entries = planned(&Config::default()).env();
        assert_eq!(entries.len(), CACHE_REDIRECTS.len());
        assert!(entries.contains(&format!("CARGO_HOME={ROOT}/cargo")));
        assert!(entries.contains(&format!("GOCACHE={SESSION_ROOT}/go-build")));
        // Only its downloads are in the store.
        let npm = format!("npm_config_cache={SESSION_ROOT}/npm");
        assert!(entries.contains(&npm));
        let kept = planned(&Config::default()).writable_paths();
        assert!(kept.contains(&Path::new(ROOT).join("npm/_cacache")));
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
                format!("GOPATH={ROOT}/go"),
            ],
            ..Config::default()
        };
        let plan = planned(&config);
        assert_eq!(
            all_names(&plan),
            all_but(&["GOCACHE", "UV_CACHE_DIR", "npm_config_cache", "GOPATH"])
        );
        for paths in [plan.writable_paths(), plan.blocked_paths()] {
            for own in ["npm", "go"] {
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
        for dir in [&store.join("cargo"), &store.join("go"), &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        // The directory itself, a place below it that the tool writes to, or
        // one in between.
        for link in ["npm", "cargo/registry", "go/pkg"] {
            std::os::unix::fs::symlink(&other, store.join(link)).unwrap();
        }
        let skipped = ["npm_config_cache", "CARGO_HOME", "GOPATH"];

        let places = places(&root, &store, &root.join("session"));
        let run = |dry_run| {
            plan_in(&Config::default(), &root, &places, dry_run, |_| None).0
        };
        let dry = run(true);
        assert!(!store.join("yarn").exists());
        assert!(!root.join("session").exists());
        let plan = run(false);
        assert!(store.join("yarn").is_dir());
        assert_eq!(dry, plan);
        assert_eq!(all_names(&plan), all_but(&skipped));
        // Nor is anything created through a link.
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
        for paths in [plan.writable_paths(), plan.blocked_paths()] {
            for dir in ["npm", "cargo", "go"] {
                let dir = store.join(dir);
                assert!(!paths.iter().any(|path| path.starts_with(&dir)));
            }
        }

        // A file in place of one that is kept, then a link in place of the
        // whole store, which leaves only the caches that need no store.
        std::fs::remove_dir_all(store.join("yarn")).unwrap();
        std::fs::write(store.join("yarn"), "").unwrap();
        assert_eq!(all_names(&run(false)), NOT_KEPT);
        std::fs::remove_dir_all(&store).unwrap();
        std::os::unix::fs::symlink(&other, &store).unwrap();
        let plan = run(false);
        assert_eq!(all_names(&plan), NOT_KEPT);
        assert!(plan.writable_paths().is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// What a tool built in one launch must not reach another one, also when
    /// the process id, and with it the directory, comes round again.
    #[test]
    fn session_caches_start_empty_and_are_removed() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-cache-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let session = root.join("session");
        let built = session.join("go-build/built");
        std::fs::create_dir_all(built.parent().unwrap()).unwrap();
        std::fs::write(&built, "").unwrap();

        let places = places(&root, &root.join("ai-jail/cache"), &session);
        let run = |config: &Config, dry_run| {
            plan_in(config, &root, &places, dry_run, |_| None)
        };
        run(&Config::default(), true);
        assert!(built.exists());
        let (_, owner) = run(&Config::default(), false);
        assert!(!built.exists());
        for file in ["go-build/built", "npm/_npx", "npm/_cacache/item"] {
            std::fs::write(session.join(file), "").unwrap();
        }
        drop(owner);
        assert!(!session.exists());
        // The link was removed, not what it leads to.
        let npm = root.join("ai-jail/cache/npm");
        assert!(npm.join("_cacache/item").is_file());
        assert!(!npm.join("_npx").exists());

        // A link there is removed, not followed.
        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("item"), "").unwrap();
        std::os::unix::fs::symlink(&other, &session).unwrap();
        let (_, owner) = run(&Config::default(), false);
        assert!(session.is_dir() && !session.is_symlink());
        drop(owner);
        assert!(other.join("item").exists());

        // Nothing is created when no tool uses it, and no tool uses it when
        // what an earlier launch left cannot be removed.
        let config = Config {
            env_pass: [&NOT_KEPT[..], &["npm_config_cache"]]
                .concat()
                .iter()
                .map(|var| format!("{var}=/x"))
                .collect(),
            ..Config::default()
        };
        let (_, owner) = run(&config, false);
        assert!(!session.exists());
        drop(owner);
        std::fs::write(&session, "").unwrap();
        let (plan, owner) = run(&Config::default(), false);
        assert_eq!(all_names(&plan), plan.store_names());
        assert_eq!(
            plan.store_names(),
            ["CARGO_HOME", "GOPATH", "YARN_GLOBAL_FOLDER"]
        );
        drop(owner);
        assert!(session.is_file());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_empty_temporary_directory_goes_with_the_caches() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-cache-tmpdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let tmpdir = root.join("tmp");
        let session = tmpdir.join("caches");
        let places = places(&root, &root.join("ai-jail/cache"), &session);
        for used in [false, true] {
            let config = Config::default();
            let (_, owner) = plan_in(&config, &root, &places, false, |_| None);
            assert!(session.join("go-build").is_dir());
            if used {
                std::fs::write(tmpdir.join("item"), "").unwrap();
            }
            drop(owner);
            assert!(!session.exists());
            assert_eq!(tmpdir.exists(), used);
        }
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
            let places = places(&root, &store, &root.join("session"));
            all_names(&plan_in(&config, &root, &places, false, |_| None).0)
        };
        let deny = |path: &str, except: &str| Config {
            deny_paths: vec![store.join(path)],
            deny_path_exceptions: vec![store.join(except)],
            ..Config::default()
        };
        assert_eq!(names(deny("n*", "none")), all_but(&["npm_config_cache"]));
        assert_eq!(names(deny("*o", "go")), all_but(&["CARGO_HOME"]));
        assert_eq!(names(deny("npm", "npm")), all_but(&[]));
        let mask = Config {
            // The second one is relative to the project.
            mask: vec![store.join("g?"), "ai-jail/cache/y[a]rn".into()],
            ..Config::default()
        };
        assert_eq!(names(mask), all_but(&["GOPATH", "YARN_GLOBAL_FOLDER"]));

        // The directory for this launch: all of it, what is around it, and
        // one cache by a glob.
        let in_store = ["CARGO_HOME", "GOPATH", "YARN_GLOBAL_FOLDER"];
        let session = root.join("session");
        let paths = vec![session.clone()];
        for config in [
            Config {
                deny_paths: paths.clone(),
                ..Config::default()
            },
            Config {
                mask: paths.clone(),
                ..Config::default()
            },
            Config {
                ro_maps: paths.clone(),
                ..Config::default()
            },
            Config {
                overlay_maps: paths,
                ..Config::default()
            },
        ] {
            assert_eq!(names(config), in_store);
        }
        let config = Config {
            deny_paths: vec![root.join("s*")],
            ..Config::default()
        };
        assert_eq!(names(config), in_store);
        let config = Config {
            mask: vec![session.join("u?")],
            ..Config::default()
        };
        assert_eq!(names(config), all_but(&["UV_CACHE_DIR"]));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// ai-jail says where a cache is, never how a package manager behaves.
    #[test]
    fn only_the_locations_of_caches_are_set() {
        for entry in planned(&Config::default()).env() {
            let (var, value) = entry.split_once('=').unwrap();
            assert!(
                [ROOT, SESSION_ROOT]
                    .iter()
                    .any(|root| Path::new(value).starts_with(root)),
                "{entry}"
            );
            assert!(!var.to_ascii_lowercase().contains("pnpm"), "{entry}");
        }
    }

    #[test]
    fn programs_are_not_dependency_data() {
        let plan = planned(&Config::default());
        assert_eq!(plan.blocked_paths().len(), BLOCKED.len());
        let writable = plan.writable_paths();
        for never in [
            "cargo/bin",
            "go/bin",
            "go/pkg/darwin_arm64",
            "npm/_npx",
            "npm/_prebuilds",
            "yarn/store",
            "go-build",
            "uv",
            "deno",
        ] {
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
        assert_eq!(names(&config), all_but(&["GOCACHE", "DENO_DIR"]));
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
            let home = Path::new(HOME);
            let places = places(home, ROOT.as_ref(), SESSION_ROOT.as_ref());
            plan_in(&config, home, &places, true, host)
                .0
                .store_names()
                .contains(&"GOPATH")
        };
        assert!(!redirected(true));
        assert!(redirected(false));
    }

    #[test]
    fn an_unusable_store_is_not_used() {
        let read_only_store = Config {
            ro_maps: maps(&[".local/share"]),
            ..Config::default()
        };
        assert_eq!(names(&read_only_store), NOT_KEPT);
        let hidden_store = Config {
            hide_dotdirs: vec!["local".into()],
            ..Config::default()
        };
        assert_eq!(names(&hidden_store), NOT_KEPT);
        let store = Path::new(ROOT);
        let some = Config {
            ro_maps: vec![store.join("yarn")],
            deny_paths: vec![store.join("npm")],
            mask: vec![store.join("go/pkg")],
            ..Config::default()
        };
        assert_eq!(
            names(&some),
            all_but(&["YARN_GLOBAL_FOLDER", "npm_config_cache", "GOPATH"])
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
            assert_eq!(all_names(&plan), NOT_KEPT, "{root}");
        }
    }
}
