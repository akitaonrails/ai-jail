// End-to-end tests for `--toolchains` on macOS: package managers are pointed
// at the jail-owned store, and the store outlives a launch.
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

#[test]
fn downloads_persist_in_the_jail_owned_store() {
    require_any_sandbox!();
    let tree = Tree::new("persist");
    let written = tree.run(
        &[],
        "for dir in \"$CARGO_HOME/registry\" \"$GOPATH/pkg/mod\" \
         \"$npm_config_cache\"; do \
           mkdir -p \"$dir\" && echo cached > \"$dir/item\" || exit 1; \
         done",
    );
    assert_ok(&written);
    for item in ["cargo/registry/item", "go/pkg/mod/item", "npm/item"] {
        assert!(tree.store().join(item).is_file(), "{item}");
    }
    for host in [".cargo", "go", ".npm"] {
        assert!(!tree.home().join(host).exists(), "{host}");
    }
    let read = tree.run(&[], "cat \"$npm_config_cache/item\"");
    assert_eq!(assert_ok(&read).trim(), "cached");
}

#[test]
fn cargo_settings_and_binaries_do_not_persist() {
    require_any_sandbox!();
    let tree = Tree::new("cargo-home");
    let output = tree.run(
        &[],
        "mkdir -p \"$CARGO_HOME/registry\" || exit 1; \
         for name in config config.toml credentials credentials.toml; do \
           (echo x > \"$CARGO_HOME/$name\") 2>/dev/null && echo \"$name\"; \
         done; \
         mkdir \"$CARGO_HOME/bin\" 2>/dev/null && echo bin; \
         mv \"$CARGO_HOME\" \"$CARGO_HOME.old\" 2>/dev/null && echo moved; \
         echo done",
    );
    assert_eq!(assert_ok(&output).trim(), "done");
}

#[test]
fn a_location_from_an_env_file_is_kept() {
    require_any_sandbox!();
    let tree = Tree::new("env-file");
    let file = tree.root.join("vars");
    write(&file, "GOPATH=/tmp/go\n", 0o600);
    let output = tree.run(
        &["--env-from-file", file.to_str().unwrap()],
        "echo \"$GOPATH\"",
    );
    assert_eq!(assert_ok(&output).trim(), "/tmp/go");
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
fn opting_out_leaves_the_environment_and_home_alone() {
    require_any_sandbox!();
    let tree = Tree::new("opt-out");
    for flag in ["--no-toolchains", "--lockdown", "--no-private-home"] {
        let output = tree.run(
            &[flag],
            "echo \"[${CARGO_HOME-}${GOPATH-}${npm_config_cache-}]\"",
        );
        assert_eq!(assert_ok(&output).trim(), "[]", "{flag}");
        assert!(!tree.store().exists(), "{flag}");
    }
}

#[test]
fn a_dry_run_names_the_store_without_creating_it() {
    let tree = Tree::new("dry-run");
    let output = tree.run(&["--dry-run"], "true");
    let stdout = assert_ok(&output);
    let store = tree.store();
    for access in ["file-read*", "file-write*"] {
        let rule =
            format!("(allow {access} (subpath \"{}\"))", store.display());
        assert!(stdout.contains(&rule), "{rule}\n{stdout}");
    }
    assert!(!store.exists());
}
