//! A dry run renders the planned launch without creating persistent state.

#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::path::PathBuf;
use std::process::{Command, Output};

struct TestTree {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
}

impl TestTree {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("dry-run-{name}-{}", std::process::id()));
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        Self {
            root,
            home,
            project,
        }
    }

    fn run(&self, args: &[&str]) -> (Output, u32) {
        let child = Command::new(env!("CARGO_BIN_EXE_ai-jail"))
            .args([
                "--dry-run",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
            ])
            .args(args)
            .env("HOME", &self.home)
            .env_remove("AI_JAIL_QUIET")
            .current_dir(&self.project)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        (output, pid)
    }
}

impl Drop for TestTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn audit_dry_run_does_not_create_history() {
    let tree = TestTree::new("audit");
    let _ = tree.run(&["--audit-log", "/usr/bin/true"]);
    assert!(
        !tree.home.join(".local").exists(),
        "a dry run must not create audit storage"
    );
    assert!(!tree.project.join(".ai-jail").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_dry_run_does_not_create_profile_directories() {
    for (name, args) in [
        ("ordinary", vec!["/usr/bin/true"]),
        ("browser-soft", vec!["--browser=soft", "chromium"]),
        ("browser-hard", vec!["--browser=hard", "chromium"]),
    ] {
        let tree = TestTree::new(name);
        let (output, pid) = tree.run(&args);
        let stdout = String::from_utf8(output.stdout).unwrap();
        // The profile must still name the planned session directory even
        // though no launch has created it. Darwin's temp path has no quotes.
        let suffix = format!("/ai-jail-{pid}\"");
        let session_rule = stdout
            .lines()
            .find(|line| line.contains(&suffix))
            .expect("the dry-run profile must include its session temp path");
        let session = PathBuf::from(session_rule.split('"').nth(1).unwrap());
        let created = session.exists();
        // Clean up the regression's empty directory before reporting it.
        let _ = std::fs::remove_dir(&session);
        assert!(!created, "{name}: dry run created {}", session.display());
        assert!(
            !tree.home.join(".local").exists(),
            "a browser dry run must not create persistent profile storage"
        );
        if name == "browser-soft" {
            assert!(stdout.contains("/browsers/chromium"));
            assert!(stdout.contains("--user-data-dir="));
        } else if name == "browser-hard" {
            let state_suffix =
                format!("ai-jail-{pid}/ai-jail-browser-chromium/data");
            assert!(
                stdout.contains("--user-data-dir=")
                    && stdout.contains(&state_suffix),
                "hard browser state is outside its session directory: {stdout}"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_hard_browser_uses_and_cleans_session_storage() {
    use std::os::unix::fs::PermissionsExt;

    let tree = TestTree::new("browser-hard-launch");
    let browser = tree.project.join("chromium");
    std::fs::write(
        &browser,
        "#!/bin/sh\nset -eu\nfor arg; do\n  case \"$arg\" in\n    --user-data-dir=*) data=${arg#*=} ;;\n  esac\ndone\nmkdir -p \"$data\"\nprintf '%s\\n' \"$data\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755))
        .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ai-jail"))
        .args([
            "--no-mise",
            "--no-toolchains",
            "--no-agent-state",
            "--no-network",
            "--no-save-config",
            "--browser=hard",
            "./chromium",
        ])
        .env("HOME", &tree.home)
        .env_remove("AI_JAIL_QUIET")
        .current_dir(&tree.project)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let state = PathBuf::from(String::from_utf8(output.stdout).unwrap().trim());
    assert!(
        state
            .to_string_lossy()
            .contains("/ai-jail-browser-chromium/data"),
        "unexpected hard-profile path: {}",
        state.display()
    );
    assert!(
        !state.exists(),
        "hard-profile state must be removed after the browser exits"
    );
}

#[test]
fn refuses_root_home_ancestor_and_system_roots_as_project_dir() {
    let tree = TestTree::new("refuse-broad-cwd");
    let external_xdg = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("dry-run-ext-xdg-{}", std::process::id()));
    std::fs::create_dir_all(&external_xdg).unwrap();

    for bad_cwd in [
        PathBuf::from("/"),
        tree.home.clone(),
        tree.root.clone(),
        PathBuf::from("/tmp"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_ai-jail"))
            .args([
                "--dry-run",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "/bin/true",
            ])
            .env("HOME", &tree.home)
            .env("XDG_CONFIG_HOME", &external_xdg)
            .env_remove("AI_JAIL_QUIET")
            .current_dir(&bad_cwd)
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "expected refusal for cwd {}, got: {output:?}",
            bad_cwd.display()
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("Refusing project directory"),
            "unexpected stderr for cwd {}: {stderr}",
            bad_cwd.display()
        );
    }

    // Even when HOME and XDG_CONFIG_HOME are unset (store unavailable),
    // `/` must still be refused before building the sandbox command.
    let no_home = Command::new(env!("CARGO_BIN_EXE_ai-jail"))
        .args([
            "--dry-run",
            "--no-mise",
            "--no-toolchains",
            "--no-agent-state",
            "--no-network",
            "/bin/true",
        ])
        .env_remove("HOME")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("AI_JAIL_QUIET")
        .current_dir("/")
        .output()
        .unwrap();
    assert!(!no_home.status.success(), "{no_home:?}");
    assert!(
        String::from_utf8_lossy(&no_home.stderr)
            .contains("Refusing project directory /"),
        "{no_home:?}"
    );

    let _ = std::fs::remove_dir_all(&external_xdg);
}
