//! Real Linux bind mounts must preserve explicitly restored host content
//! beneath an alternate-source map. All files and HOME are synthetic.
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;

use common::{SANDBOX_RUN_LOCK, ai_jail, assert_ok};

struct MapFixture {
    root: PathBuf,
    home: PathBuf,
    project: PathBuf,
    base: PathBuf,
    nested: PathBuf,
    replacement: PathBuf,
    leaf: PathBuf,
}

impl MapFixture {
    fn new(name: &str) -> Self {
        let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("map-precedence-{name}-{}", std::process::id()));
        let home = root.join("home");
        let project = root.join("project");
        // Keep the maps outside the project so its own bind cannot restore
        // the original contents and accidentally hide the regression.
        let base = root.join("base");
        let nested = base.join("nested");
        let replacement = root.join("replacement");
        let leaf = nested.join("settings");
        for path in [&home, &project, &nested, &replacement] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(&leaf, "ORIGINAL\n").unwrap();
        std::fs::write(replacement.join("settings"), "REPLACEMENT\n").unwrap();
        Self {
            root,
            home,
            project,
            base,
            nested,
            replacement,
            leaf,
        }
    }

    fn read_with_restore(&self, restore: &Path) -> Output {
        let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
        Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
            ])
            .arg("--map")
            .arg(&self.base)
            .arg("--map")
            .arg(format!(
                "{}:{}",
                self.replacement.display(),
                self.nested.display()
            ))
            .arg("--map")
            .arg(restore)
            .arg("/bin/cat")
            .arg(&self.leaf)
            .current_dir(&self.project)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .output()
            .expect("failed to run ai-jail with synthetic read-only maps")
    }
}

impl Drop for MapFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn cat_available() -> bool {
    if Path::new("/bin/cat").is_file() {
        return true;
    }
    eprintln!("SKIPPED: /bin/cat unavailable on this non-FHS system");
    false
}

#[test]
fn protect_git_metadata_blocks_hook_config_and_gitmodules_writes_while_allowing_git_object_writes()
 {
    require_bwrap!();
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("protect-git-meta-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let xdg = root.join("xdg");
    let project = root.join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(project.join(".git/objects")).unwrap();
    std::fs::write(
        project.join(".git/config"),
        "[core]\n\trepositoryformatversion = 0\n",
    )
    .unwrap();
    std::fs::write(project.join(".gitmodules"), "[submodule \"sub\"]\n")
        .unwrap();

    let run = |script: &str| {
        let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
        Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                "--protect-git-metadata",
                "/bin/sh",
                "-c",
                script,
            ])
            .current_dir(&project)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("failed to run ai-jail")
    };

    assert!(
        !run("echo pwn > .git/hooks/pre-commit").status.success(),
        "writing .git/hooks/pre-commit must fail under --protect-git-metadata"
    );
    assert!(
        !run("echo pwn >> .git/config").status.success(),
        "modifying .git/config must fail under --protect-git-metadata"
    );
    assert!(
        !run("echo pwn >> .gitmodules").status.success(),
        "modifying .gitmodules must fail under --protect-git-metadata"
    );
    assert!(
        !run("echo ../evil > .git/commondir").status.success(),
        "writing .git/commondir must fail under --protect-git-metadata"
    );
    assert!(
        !run("mv .git .git.old").status.success(),
        "renaming .git must fail under --protect-git-metadata"
    );
    assert_ok(&run(
        "echo ok > .git/objects/probe && echo idx > .git/index.lock && mv .git/index.lock .git/index && echo src > tracked.txt && cat .git/config >/dev/null",
    ));
    assert!(project.join("tracked.txt").is_file());
    assert_eq!(
        std::fs::read_to_string(project.join(".git/commondir")).unwrap(),
        "./\n"
    );

    // Combining `--protect-git-metadata` with `--map .git` must keep `.git`
    // completely read-only (git_dir_pin sits before extra_inside).
    let ro_git = {
        let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
        Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                "--protect-git-metadata",
                "--map",
                ".git",
                "/bin/sh",
                "-c",
                "echo nope > .git/objects/ro-probe",
            ])
            .current_dir(&project)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("failed to run ai-jail")
    };
    assert!(
        !ro_git.status.success(),
        "--map .git must stay read-only when combined with --protect-git-metadata"
    );

    // Linked-worktree checkout: regular `.git` pointer file must be write- and
    // rename-protected both with and without `--worktree`, and worktree
    // `commondir` must stay read-only under `--worktree`.
    let wt_meta = project.join(".git/worktrees/wt1");
    let wt_dir = root.join("wt1");
    std::fs::create_dir_all(&wt_meta).unwrap();
    std::fs::create_dir_all(&wt_dir).unwrap();
    let pointer = format!("gitdir: {}\n", wt_meta.display());
    std::fs::write(wt_dir.join(".git"), &pointer).unwrap();
    std::fs::write(
        wt_meta.join("gitdir"),
        format!("{}\n", wt_dir.join(".git").display()),
    )
    .unwrap();
    std::fs::write(wt_meta.join("commondir"), "../..\n").unwrap();

    for extra_flag in [None, Some("--worktree")] {
        for attempt in [
            "echo 'gitdir: evil' > .git",
            "rm -f .git",
            "mv .git .git.old",
        ] {
            let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
            let mut cmd = Command::new(ai_jail());
            cmd.args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                "--protect-git-metadata",
            ]);
            if let Some(flag) = extra_flag {
                cmd.arg(flag);
            }
            let out = cmd
                .args(["/bin/sh", "-c", attempt])
                .current_dir(&wt_dir)
                .env("HOME", &home)
                .env("XDG_CONFIG_HOME", &xdg)
                .output()
                .expect("failed to run ai-jail in linked worktree");
            assert!(
                !out.status.success(),
                "{attempt:?} (extra={extra_flag:?}) must fail under --protect-git-metadata"
            );
            assert_eq!(
                std::fs::read_to_string(wt_dir.join(".git")).unwrap(),
                pointer
            );
        }
    }

    let redirect_wt_commondir = {
        let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
        let target = format!(
            "echo ../evil > {}",
            super_shell_quote(&wt_meta.join("commondir"))
        );
        Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                "--protect-git-metadata",
                "--worktree",
                "/bin/sh",
                "-c",
                &target,
            ])
            .current_dir(&wt_dir)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("failed to run ai-jail")
    };
    assert!(
        !redirect_wt_commondir.status.success(),
        "rewriting worktree commondir must fail under --protect-git-metadata --worktree"
    );
    assert_eq!(
        std::fs::read_to_string(wt_meta.join("commondir")).unwrap(),
        "../..\n"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn protect_git_metadata_blocks_absent_config_worktree_submodules_and_nested_repos()
 {
    require_bwrap!();
    let root = std::env::temp_dir().join(format!(
        "ai-jail-protect-git-submodules-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let xdg = root.join("xdg");
    let project = root.join("project");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&xdg).unwrap();
    std::fs::create_dir_all(project.join(".git/objects")).unwrap();
    std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
    std::fs::write(project.join(".git/config"), "[core]\n").unwrap();
    // Deliberately omit `.git/config.worktree` to verify absent protection.

    // Submodule layout under `.git/modules/sub` + `sub/.git` pointer file.
    std::fs::create_dir_all(project.join(".git/modules/sub/objects")).unwrap();
    std::fs::create_dir_all(project.join(".git/modules/sub/hooks")).unwrap();
    std::fs::write(project.join(".git/modules/sub/config"), "[core]\n")
        .unwrap();
    std::fs::create_dir_all(project.join("sub")).unwrap();
    std::fs::write(project.join("sub/.git"), "gitdir: ../.git/modules/sub\n")
        .unwrap();
    std::fs::write(
        project.join(".gitmodules"),
        "[submodule \"sub\"]\n\tpath = sub\n\turl = ../sub\n",
    )
    .unwrap();

    // Existing nested repository under `nested/.git`.
    std::fs::create_dir_all(project.join("nested/.git/objects")).unwrap();
    std::fs::create_dir_all(project.join("nested/.git/hooks")).unwrap();
    std::fs::write(project.join("nested/.git/config"), "[core]\n").unwrap();

    let run = |script: &str| {
        let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
        Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                "--protect-git-metadata",
                "/bin/sh",
                "-c",
                script,
            ])
            .current_dir(&project)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .output()
            .expect("failed to run ai-jail")
    };

    for attempt in [
        "printf '[core]\\n\\tfsmonitor = false\\n' > .git/config.worktree",
        "printf x > .git/modules/sub/hooks/post-checkout",
        "printf x >> .git/modules/sub/config",
        "printf x > .git/modules/sub/config.worktree",
        "printf '../evil\\n' > .git/modules/sub/commondir",
        "mv .git/modules/sub .git/modules/sub.bak",
        "mv .git/modules .git/modules.bak",
        "printf 'gitdir: ../evil\\n' > sub/.git",
        "rm sub/.git",
        "mv sub sub.bak",
        "printf x > nested/.git/hooks/post-commit",
        "printf x >> nested/.git/config",
        "printf x > nested/.git/config.worktree",
        "printf '../evil\\n' > nested/.git/commondir",
        "mv nested/.git nested/.git.bak",
        "mv nested nested.bak",
    ] {
        let out = run(attempt);
        assert!(
            !out.status.success(),
            "{attempt:?} must fail under --protect-git-metadata; stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Legitimate working-tree and object writes inside both the submodule and
    // nested repository still succeed.
    let ok = run("set -eu; \
         printf subfile > sub/tracked.txt; \
         printf subblob > .git/modules/sub/objects/probe; \
         printf nestedfile > nested/tracked.txt; \
         printf nestedblob > nested/.git/objects/probe");
    assert!(
        ok.status.success(),
        "legitimate submodule/nested writes must succeed; stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(project.join(".git/config.worktree")).unwrap(),
        ""
    );
    assert_eq!(
        std::fs::read_to_string(project.join("sub/.git")).unwrap(),
        "gitdir: ../.git/modules/sub\n"
    );
    assert_eq!(
        std::fs::read_to_string(project.join("sub/tracked.txt")).unwrap(),
        "subfile"
    );
    assert_eq!(
        std::fs::read_to_string(project.join("nested/tracked.txt")).unwrap(),
        "nestedfile"
    );

    let _ = std::fs::remove_dir_all(&root);
}

fn super_shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', "'\\''"))
}

#[test]
fn same_path_leaf_overrides_an_alternate_source_ancestor() {
    require_bwrap!();
    if !cat_available() {
        return;
    }
    let fixture = MapFixture::new("leaf");
    let output = fixture.read_with_restore(&fixture.leaf);
    assert_eq!(
        assert_ok(&output),
        "ORIGINAL\n",
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn same_path_map_restores_a_previously_remapped_destination() {
    require_bwrap!();
    if !cat_available() {
        return;
    }
    let fixture = MapFixture::new("same-destination");
    let output = fixture.read_with_restore(&fixture.nested);
    assert_eq!(
        assert_ok(&output),
        "ORIGINAL\n",
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn explicitly_mapped_home_directories_can_be_listed() {
    require_bwrap!();
    let ls = Path::new("/usr/bin/ls");
    if !ls.is_file() {
        return;
    }
    let _lock = SANDBOX_RUN_LOCK.lock().unwrap();
    let fixture = MapFixture::new("home-listing");
    let directory = fixture.home.join("explicit-share");
    std::fs::create_dir(&directory).unwrap();
    std::fs::create_dir(directory.join("visible")).unwrap();
    for flag in ["--map", "--rw-map"] {
        let output = Command::new(ai_jail())
            .args([
                "--clean",
                "--no-mise",
                "--no-toolchains",
                "--no-agent-state",
                "--no-network",
                "--no-save-config",
                "--no-status-bar",
                "--exec",
                flag,
            ])
            .arg(&directory)
            .arg(ls)
            .arg(&directory)
            .current_dir(&fixture.project)
            .env_clear()
            .env("HOME", &fixture.home)
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert_eq!(assert_ok(&output), "visible\n", "{flag}");
    }
}
