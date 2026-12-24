//! Launches that overlap in one project. In a project with a stored policy
//! and no `.ai-jail`, each masks that name over an empty placeholder, which
//! they share: no launch may fail on it, lose its mask, or leave it behind.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::PoisonError;
use std::time::{Duration, Instant};

mod common;

use common::{SANDBOX_RUN_LOCK, ai_jail, assert_ok};

struct Project {
    root: PathBuf,
    dir: PathBuf,
}

impl Project {
    /// With a stored policy, which is when a launch makes a placeholder.
    fn approved(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("concurrent-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("project");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        let project = Self { root, dir };
        assert_ok(&project.ai_jail(&["--init", "true"]).output().unwrap());
        assert!(!project.mask().exists());
        project
    }

    fn ai_jail(&self, args: &[&str]) -> Command {
        let mut command = Command::new(ai_jail());
        command
            .args([
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-status-bar",
            ])
            .args(args)
            .current_dir(&self.dir)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("home/.config"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn launch(&self, script: &str) -> Command {
        self.ai_jail(&["--no-save-config", "--exec", "/bin/sh", "-c", script])
    }

    fn mask(&self) -> PathBuf {
        self.dir.join(".ai-jail")
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn wait_for(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        assert!(Instant::now() < deadline, "no {}", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn launches_at_the_same_moment_all_start() {
    require_bwrap!();
    let _lock = SANDBOX_RUN_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let project = Project::approved("start");
    for _ in 0..10 {
        let running: Vec<_> = (0..8)
            .map(|_| project.launch("true").spawn().unwrap())
            .collect();
        for launch in running {
            assert_ok(&launch.wait_with_output().unwrap());
        }
        assert!(!project.mask().exists(), "a placeholder was left behind");
    }
}

#[test]
fn a_running_sandbox_keeps_its_mask_when_another_starts_and_ends() {
    require_bwrap!();
    let _lock = SANDBOX_RUN_LOCK
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    let project = Project::approved("mask");
    let first = project
        .launch(
            "touch up; while [ ! -e go ]; do sleep 0.05; done; \
             if (echo x > .ai-jail) 2>/dev/null; then exit 7; fi",
        )
        .spawn()
        .unwrap();
    wait_for(&project.dir.join("up"));
    let second = project.launch("true").output().unwrap();
    std::fs::write(project.dir.join("go"), "").unwrap();
    let first = first.wait_with_output().unwrap();
    assert_ok(&second);
    assert_ok(&first);
    assert!(!project.mask().exists(), "a placeholder was left behind");
}
