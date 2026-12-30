// End-to-end tests for dependency caches on macOS: package managers are
// pointed at the jail-owned store, their downloads outlive a launch, nothing
// else in the store is writable, and the network stays as it was.
//
// macOS-only (requires sandbox-exec); tests skip gracefully when a
// profile cannot be applied.
#![cfg(target_os = "macos")]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;

use common::{SANDBOX_RUN_LOCK, ai_jail, assert_ok};

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ai-jail-toolchain-caches-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "xdg", "project"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn store(&self) -> PathBuf {
        self.home().join(".local/share/ai-jail/cache")
    }

    fn global_config(&self, content: &str) {
        let config = self.root.join("xdg/ai-jail/config.toml");
        write(&config, content, 0o600);
        let dir = config.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    fn run(&self, flags: &[&str], script: &str) -> Output {
        let _lock = SANDBOX_RUN_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut command = Command::new(ai_jail());
        command
            .args(["--no-status-bar", "--no-save-config", "--no-mise"])
            .arg("--exec")
            .args(flags)
            .args(["/bin/bash", "-c", script])
            .current_dir(self.root.join("project"))
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.root.join("xdg"));
        for var in [
            "XDG_DATA_HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "http_proxy",
            "HTTP_PROXY",
        ] {
            command.env_remove(var);
        }
        command.output().expect("failed to spawn ai-jail")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn write(path: &Path, content: &str, mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap();
}

/// Every place a package manager writes to, as the jail and the host see it.
const DOWNLOADS: &[(&str, &str)] = &[
    ("$CARGO_HOME/registry", "cargo/registry"),
    ("$CARGO_HOME/git", "cargo/git"),
    ("$GOPATH/pkg/mod", "go/pkg/mod"),
    ("$GOCACHE", "go-build"),
    ("$npm_config_cache", "npm"),
    ("$YARN_GLOBAL_FOLDER", "yarn"),
    ("$BUN_INSTALL_CACHE_DIR", "bun"),
    ("$PIP_CACHE_DIR", "pip"),
    ("$UV_CACHE_DIR", "uv"),
    ("$DENO_DIR", "deno"),
];

#[test]
fn downloads_persist_in_the_jail_owned_store() {
    require_any_sandbox!();
    let tree = Tree::new("persist");
    // Reached through a link, as when `~/.local` is on another disk.
    let local = tree.root.join("local");
    std::fs::create_dir(&local).unwrap();
    std::os::unix::fs::symlink(&local, tree.home().join(".local")).unwrap();

    let each = |action: &str| -> String {
        DOWNLOADS
            .iter()
            .map(|(dir, _)| format!("dir=\"{dir}\"; {action} || exit 1; "))
            .collect()
    };
    let write = each("mkdir -p \"$dir\" && echo cached > \"$dir/item\"");
    assert_ok(&tree.run(&[], &write));
    for (_, dir) in DOWNLOADS {
        assert!(tree.store().join(dir).join("item").is_file(), "{dir}");
    }
    for host in [".cargo", "go", ".npm", "Library", ".cache"] {
        assert!(!tree.home().join(host).exists(), "{host}");
    }
    let read = tree.run(&[], &each("cat \"$dir/item\""));
    assert_eq!(assert_ok(&read), "cached\n".repeat(DOWNLOADS.len()));
}

#[test]
fn nothing_else_in_the_store_is_writable() {
    require_any_sandbox!();
    let tree = Tree::new("scope");
    let output = tree.run(
        &[],
        "store=$(dirname \"$CARGO_HOME\"); \
         for file in \"$CARGO_HOME/config.toml\" \
           \"$CARGO_HOME/credentials.toml\" \"$GOPATH/item\" \"$store/item\"; \
         do (echo x > \"$file\") 2>/dev/null && echo \"$file\"; done; \
         for dir in \"$CARGO_HOME/bin\" \"$GOPATH/bin\" \"$store/other\"; \
         do mkdir \"$dir\" 2>/dev/null && echo \"$dir\"; done; \
         mv \"$CARGO_HOME\" \"$store/npm/cargo\" 2>/dev/null && echo moved; \
         : > \"$CARGO_HOME/.package-cache\" && echo locked",
    );
    assert_eq!(assert_ok(&output).trim(), "locked");
}

/// A later jail would run what an earlier one left in these places.
#[test]
fn the_store_keeps_dependencies_but_no_programs() {
    require_any_sandbox!();
    let tree = Tree::new("programs");
    let kept = [
        ("$GOPATH/pkg/mod/golang.org/x", "go/pkg/mod/golang.org/x"),
        ("$npm_config_cache/_cacache", "npm/_cacache"),
        ("$UV_CACHE_DIR/archive-v0", "uv/archive-v0"),
        ("$DENO_DIR/npm", "deno/npm"),
    ];
    let refused = [
        (
            "$GOPATH/pkg/mod/golang.org/toolchain@v0.0.1-go1.99.0",
            "go/pkg/mod/golang.org/toolchain@v0.0.1-go1.99.0",
        ),
        ("$npm_config_cache/_npx", "npm/_npx"),
        ("$UV_CACHE_DIR/binaries-v0", "uv/binaries-v0"),
    ];
    let make = |dirs: &[(&str, &str)]| -> String {
        dirs.iter()
            .map(|(dir, _)| format!("mkdir -p \"{dir}\" 2>/dev/null; "))
            .collect()
    };
    // For one session, a tool can still be sent elsewhere.
    let script = format!(
        "{}{}npm_config_cache=\"$TMPDIR/npm\"; \
         mkdir -p \"$npm_config_cache/_npx\" && echo ok",
        make(&kept),
        make(&refused)
    );
    assert_eq!(assert_ok(&tree.run(&[], &script)).trim(), "ok");
    let store = tree.store();
    for (_, dir) in kept {
        assert!(store.join(dir).is_dir(), "{dir}");
    }

    // Making the store writable for another reason does not let them in.
    let script = format!("{} mkdir \"$CARGO_HOME/new\"", make(&refused));
    let map = ["--rw-map", store.to_str().unwrap()];
    assert_ok(&tree.run(&map, &script));
    for (_, dir) in refused {
        assert!(!store.join(dir).exists(), "{dir}");
    }
}

/// A jail can replace a directory it may write to, and one that can write to
/// `~/.local` can replace the whole store. Neither may decide what a later
/// launch can reach: the tool concerned gets no cache there.
#[test]
fn a_link_in_the_store_does_not_move_the_grant() {
    require_any_sandbox!();
    for (link, target, kept) in [
        ("npm", "private", "[go cargo]"),
        ("cargo/registry", "private", "[go npm]"),
        // Nothing there may stop the launch either.
        ("npm", "../xdg/ai-jail", "[go cargo]"),
        ("cargo/registry", "../xdg/ai-jail", "[go npm]"),
        ("npm", "missing", "[go cargo]"),
        ("", "private", "[]"),
    ] {
        let label = format!("{link} -> {target}");
        let tree = Tree::new("link");
        tree.global_config("");
        // The directories a link to the whole store would lead to.
        let private = tree.home().join("private");
        write(&private.join("item"), "secret\n", 0o600);
        write(&private.join("npm/item"), "secret\n", 0o600);
        let link = tree.store().join(link).components().collect::<PathBuf>();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(tree.home().join(target), &link).unwrap();
        let output = tree.run(
            &[],
            "echo \"[${GOPATH:+go}${npm_config_cache:+ npm}\
             ${CARGO_HOME:+ cargo}]\"; \
             for dir in \"${npm_config_cache-}\" \"${CARGO_HOME-}/registry\" \
               \"$HOME/private\" \"$HOME/private/npm\"; do \
               cat \"$dir/item\" 2>/dev/null; \
               (echo x > \"$dir/new\") 2>/dev/null; \
             done; true",
        );
        assert_eq!(assert_ok(&output).trim(), kept, "{label}");
        assert!(!private.join("new").exists(), "{label}");
        assert!(!private.join("npm/new").exists(), "{label}");
        assert!(!tree.root.join("xdg/ai-jail/new").exists(), "{label}");
    }
}

#[test]
fn an_explicit_location_wins() {
    require_any_sandbox!();
    let tree = Tree::new("override");
    let file = tree.root.join("vars");
    write(&file, "GOPATH=/tmp/go\n", 0o600);
    let file = file.to_str().unwrap();
    for flags in [["--env", "GOPATH=/tmp/go"], ["--env-from-file", file]] {
        let output = tree.run(
            &flags,
            "echo \"$GOPATH\"; \
             mkdir \"$(dirname \"$CARGO_HOME\")/go/pkg\" 2>/dev/null \
               && echo \"store is writable\"; true",
        );
        assert_eq!(assert_ok(&output).trim(), "/tmp/go", "{flags:?}");
    }

    // Even at the path ai-jail would have used, the tool has the access that
    // the user gave it, not that of the cache.
    let npm = tree.store().join("npm");
    std::fs::create_dir_all(&npm).unwrap();
    let variable = format!("npm_config_cache={}", npm.display());
    let script = "echo \"$npm_config_cache\"; \
                  touch \"$npm_config_cache/new\" 2>/dev/null; true";
    let map = npm.to_str().unwrap();
    for (flags, writable) in [
        (vec!["--env", &variable], false),
        (vec!["--env", &variable, "--rw-map", map], true),
    ] {
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), map, "{flags:?}");
        assert_eq!(npm.join("new").exists(), writable, "{flags:?}");
    }

    // The tool goes back to its own directory, with the access of the map.
    let npm = tree.home().join(".npm");
    write(&npm.join("item"), "host\n", 0o644);
    let script = "echo \"[${npm_config_cache-}]\"; cat \"$HOME/.npm/item\"; \
                  touch \"$HOME/.npm/new\" 2>/dev/null; true";
    for (flag, writable) in [("--map", false), ("--rw-map", true)] {
        let output = tree.run(&[flag, npm.to_str().unwrap()], script);
        assert_eq!(assert_ok(&output).trim(), "[]\nhost", "{flag}");
        assert_eq!(npm.join("new").exists(), writable, "{flag}");
    }
}

/// ai-jail says where a cache is. Which package manager runs, at which
/// version, and what happens when it does not match stay with the project.
#[test]
fn package_managers_keep_their_own_settings() {
    require_any_sandbox!();
    let tree = Tree::new("policy");
    let names = |flags: &[&str]| -> Vec<String> {
        let output = tree.run(flags, "env | cut -d= -f1 | sort");
        let names = assert_ok(&output);
        names.lines().map(String::from).collect()
    };
    let without = names(&["--no-toolchains"]);
    let mut added = names(&[]);
    added.retain(|name| !without.contains(name));
    assert_eq!(
        added,
        [
            "BUN_INSTALL_CACHE_DIR",
            "CARGO_HOME",
            "DENO_DIR",
            "GOCACHE",
            "GOPATH",
            "PIP_CACHE_DIR",
            "UV_CACHE_DIR",
            "YARN_GLOBAL_FOLDER",
            "npm_config_cache",
        ]
    );

    let script = "echo \"[${PNPM_HOME-}] [${pnpm_config_pm_on_fail-}]\"";
    assert_eq!(assert_ok(&tree.run(&[], script)).trim(), "[] []");
    let own = ["--env", "pnpm_config_pm_on_fail=error"];
    assert_eq!(assert_ok(&tree.run(&own, script)).trim(), "[] [error]");
}

#[test]
fn host_rust_binaries_run_but_stay_read_only() {
    require_any_sandbox!();
    let tree = Tree::new("rust");
    let tool = tree.home().join(".cargo/bin/tool");
    write(&tool, "#!/bin/sh\necho ran\n", 0o755);
    let token = tree.home().join(".cargo/credentials.toml");
    write(&token, "secret\n", 0o600);
    let output = tree.run(
        &[],
        // By name: mise looks for Rust in CARGO_HOME/bin, which is empty.
        "tool; \
         (echo x > \"$HOME/.cargo/bin/tool\") 2>/dev/null && echo WRITTEN; \
         cat \"$HOME/.cargo/credentials.toml\" 2>/dev/null; true",
    );
    assert_eq!(assert_ok(&output).trim(), "ran");
}

#[test]
fn a_writable_map_keeps_the_rust_binaries_writable() {
    require_any_sandbox!();
    let tree = Tree::new("rust-rw");
    let cargo = tree.home().join(".cargo");
    std::fs::create_dir_all(cargo.join("bin")).unwrap();
    let output = tree.run(
        &["--rw-map", cargo.to_str().unwrap()],
        "echo \"[${CARGO_HOME-}]\"; touch \"$HOME/.cargo/bin/new\"",
    );
    assert_eq!(assert_ok(&output).trim(), "[]");
}

#[test]
fn opting_out_leaves_the_environment_and_store_alone() {
    require_any_sandbox!();
    let script = "echo \"[${CARGO_HOME-}${GOPATH-}${npm_config_cache-}]\"; \
                  mkdir -p \"$HOME/.local/share/ai-jail/cache/npm/item\" \
                    2>/dev/null && echo written; true";
    let off = "no_toolchains = true\n";
    for (name, flags, global, project) in [
        ("flag", vec!["--no-toolchains"], "", ""),
        ("lockdown", vec!["--lockdown"], "", ""),
        ("global", vec![], off, ""),
        // A repository cannot turn the caches on, but it can turn them off.
        ("project", vec![], "", off),
    ] {
        let tree = Tree::new(&format!("opt-out-{name}"));
        tree.global_config(global);
        std::fs::write(tree.root.join("project/.ai-jail"), project).unwrap();
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), "[]", "{name}");
        assert!(!tree.store().exists(), "{name}");
        // Nor is a store from an earlier launch writable.
        std::fs::create_dir_all(tree.store().join("npm")).unwrap();
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), "[]", "{name}");
    }

    // The host's own caches are in reach here.
    let tree = Tree::new("opt-out-home");
    let output = tree.run(&["--no-private-home"], "echo \"[${GOPATH-}]\"");
    assert_eq!(assert_ok(&output).trim(), "[]");
    assert!(!tree.store().exists());
}

#[test]
fn a_dry_run_names_the_caches_without_creating_them() {
    let tree = Tree::new("dry-run");
    let output = tree.run(&["--dry-run"], "true");
    let stdout = assert_ok(&output);
    for dir in ["cargo/registry", "go/pkg", "npm"] {
        let rule = format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            tree.store().join(dir).display()
        );
        assert!(stdout.contains(&rule), "{rule}\n{stdout}");
    }
    assert!(!tree.store().exists());

    // A cache that is skipped gets no rule.
    std::fs::create_dir_all(tree.store()).unwrap();
    std::os::unix::fs::symlink(tree.home(), tree.store().join("npm")).unwrap();
    let output = tree.run(&["--dry-run"], "true");
    let stdout = assert_ok(&output);
    let store = tree.store().display().to_string();
    assert!(stdout.contains(&format!("{store}/go/pkg\"")), "{stdout}");
    assert!(!stdout.contains(&format!("{store}/npm")), "{stdout}");
}

/// `no_toolchains = false` in a config from before macOS had caches was never
/// a choice about the network.
#[test]
fn choosing_toolchains_does_not_open_the_network() {
    require_any_sandbox!();
    let tree = Tree::new("offline");
    // Filtered egress is on exactly when the child is given the proxy.
    let run = |flags: &[&str]| {
        let output =
            tree.run(flags, "echo \"${GOPATH:+cache} ${http_proxy:+proxy}\"");
        assert_ok(&output).trim().to_string()
    };
    assert_eq!(run(&["--allow-host", "example.com"]), "cache proxy");
    assert_eq!(run(&[]), "cache");
    assert_eq!(run(&["--toolchains"]), "cache");
    tree.global_config("no_toolchains = false\n");
    assert_eq!(run(&[]), "cache");

    // The same choice in a saved profile, as a constraint and as a grant.
    tree.global_config("");
    assert_eq!(run(&["--save-config", "--toolchains"]), "cache");
    let mut profiles =
        std::fs::read_dir(tree.root.join("xdg/ai-jail/projects")).unwrap();
    let profile = profiles.next().unwrap().unwrap().path();
    let saved = std::fs::read_to_string(&profile).unwrap();
    assert!(saved.contains("no_toolchains = false"), "{saved}");
    assert_eq!(run(&[]), "cache");
    let approved = saved
        .replace("no_toolchains = false\n", "")
        .replace("[grants]", "[grants]\nno_toolchains = false")
        .replace("onboarding_complete = false", "onboarding_complete = true");
    assert!(approved.contains("[grants]\nno_toolchains"), "{approved}");
    write(&profile, &approved, 0o600);
    assert_eq!(run(&[]), "cache");
}
