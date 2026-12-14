use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_TEST_ID: AtomicUsize = AtomicUsize::new(0);

struct TestTree {
    root: PathBuf,
    project: PathBuf,
    home: PathBuf,
}

impl TestTree {
    fn new(name: &str) -> Self {
        Self::new_in(name, Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    fn new_in_trusted_temp(name: &str) -> Self {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        Self::new_in(name, &tmp)
    }

    fn new_in(name: &str, base: &Path) -> Self {
        let id = NEXT_TEST_ID.fetch_add(1, Ordering::Relaxed);
        let root = base
            .join(format!("config-errors-{name}-{}-{id}", std::process::id()));
        let project = root.join("project");
        let home = root.join("home");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::create_dir(&home).unwrap();
        Self {
            root,
            project,
            home,
        }
    }

    fn project_config(&self) -> PathBuf {
        self.project.join(".ai-jail")
    }

    fn global_config(&self) -> PathBuf {
        self.home.join(".ai-jail")
    }

    fn link_current_global(&self, target: &Path) -> PathBuf {
        let store = self.home.join(".config/ai-jail");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::set_permissions(
            &store,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let path = store.join("config.toml");
        symlink(target, &path).unwrap();
        path
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ai-jail"))
            .args(args)
            .current_dir(&self.project)
            .env("HOME", &self.home)
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("AI_JAIL_QUIET")
            .output()
            .expect("failed to run ai-jail")
    }

    fn run_bounded(&self, args: &[&str]) -> Output {
        use std::process::Stdio;
        use std::time::{Duration, Instant};

        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(child) = &mut self.0 {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        let mut child = ChildGuard(Some(
            Command::new(env!("CARGO_BIN_EXE_ai-jail"))
                .args(args)
                .current_dir(&self.project)
                .env("HOME", &self.home)
                .env_remove("XDG_CONFIG_HOME")
                .env_remove("AI_JAIL_QUIET")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if child.0.as_mut().unwrap().try_wait().unwrap().is_some() {
                return child.0.take().unwrap().wait_with_output().unwrap();
            }
            assert!(Instant::now() < deadline, "credential reader blocked");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for TestTree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn assert_parse_failure(output: &Output, path: &Path) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(1),
        "expected exit 1, stdout={stdout:?}, stderr={stderr:?}"
    );
    assert!(stdout.is_empty(), "unexpected stdout: {stdout:?}");
    assert!(
        stderr.contains(&format!("Failed to parse {}", path.display())),
        "missing config path in stderr: {stderr:?}"
    );
    assert!(
        stderr.contains("TOML parse error"),
        "missing parser detail in stderr: {stderr:?}"
    );
}

#[test]
fn malformed_project_config_blocks_dry_run() {
    let tree = TestTree::new("project-dry-run");
    let path = tree.project_config();
    std::fs::write(&path, "command = [\"bash\"\n").unwrap();

    let output = tree.run(&["--dry-run", "--no-save-config", "/bin/true"]);

    assert_parse_failure(&output, Path::new(".ai-jail"));
}

#[test]
fn malformed_project_config_blocks_init_without_rewriting() {
    let tree = TestTree::new("project-init");
    let path = tree.project_config();
    let original = "command = [\"bash\"\n";
    std::fs::write(&path, original).unwrap();

    let output = tree.run(&["--init", "/bin/true"]);

    assert_parse_failure(&output, Path::new(".ai-jail"));
    assert_eq!(std::fs::read_to_string(path).unwrap(), original);
}

#[test]
fn malformed_global_config_is_fatal_even_with_clean() {
    let tree = TestTree::new("global-clean");
    let path = tree.global_config();
    let original = "no_gpu = tru\n";
    std::fs::write(&path, original).unwrap();

    let output = tree.run(&["--clean", "status"]);

    assert_parse_failure(&output, &path);
    assert_eq!(std::fs::read_to_string(path).unwrap(), original);
}

#[test]
fn exec_mode_does_not_suppress_config_errors() {
    let tree = TestTree::new("exec");
    std::fs::write(tree.project_config(), "command = [\"bash\"\n").unwrap();

    let output = tree.run(&["--exec", "status"]);

    assert_parse_failure(&output, Path::new(".ai-jail"));
}

#[test]
fn clean_init_replaces_a_malformed_project_config() {
    let tree = TestTree::new("clean-init");
    let path = tree.project_config();
    std::fs::write(&path, "command = [\"bash\"\n").unwrap();

    let output = tree.run(&["--clean", "--init", "/bin/true"]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "clean init failed: {stderr:?}");
    let saved = std::fs::read_to_string(path).unwrap();
    assert!(
        saved.contains("command = [\"bash\""),
        "legacy input should remain untouched: {saved:?}"
    );
    let projects = tree.home.join(".config/ai-jail/projects");
    let stored = std::fs::read_to_string(
        std::fs::read_dir(projects)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path(),
    )
    .unwrap();
    assert!(stored.contains("schema_version = 1"));
}

#[test]
fn project_tilde_outside_map_is_denied_before_status() {
    let tree = TestTree::new("tilde-map");
    std::fs::write(tree.project_config(), "rw_maps = [\"~/.ssh\"]\n").unwrap();

    let output = tree.run(&["status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "status failed: {stderr:?}");
    assert!(stderr.contains("outside project ignored"));
    assert!(!stderr.contains("RW maps: "), "map leaked: {stderr:?}");
}

#[cfg(unix)]
#[test]
fn project_symlink_map_escape_is_denied_before_status() {
    let tree = TestTree::new("symlink-map");
    let outside = tree.root.join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, tree.project.join("escape")).unwrap();
    std::fs::write(tree.project_config(), "rw_maps = [\"escape\"]\n").unwrap();

    let output = tree.run(&["status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "status failed: {stderr:?}");
    assert!(stderr.contains("outside project ignored"));
    assert!(!stderr.contains("RW maps: "), "map leaked: {stderr:?}");
}

#[cfg(unix)]
#[test]
fn project_symlink_map_to_nonexistent_outside_path_is_denied() {
    // A dangling in-project symlink resolves to a nonexistent path
    // outside the project — canonicalize fails, so the destination
    // cannot be proven inside the project and the map must be
    // rejected, not mounted.
    let tree = TestTree::new("symlink-map-dangling");
    let outside = tree.root.join("outside-missing");
    std::os::unix::fs::symlink(&outside, tree.project.join("escape")).unwrap();
    std::fs::write(tree.project_config(), "rw_maps = [\"escape\"]\n").unwrap();

    let output = tree.run(&["status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "status failed: {stderr:?}");
    assert!(
        stderr.contains("outside project ignored"),
        "dangling symlink map not denied: {stderr:?}"
    );
    assert!(!stderr.contains("RW maps: "), "map leaked: {stderr:?}");
}

#[test]
fn proxy_bridge_is_internal_only() {
    // The in-sandbox bridge mode must refuse top-level invocation; only
    // the landlock wrapper spawns it (with the marker env var set).
    let tree = TestTree::new("proxy-bridge-internal");
    let output = tree.run(&["--proxy-bridge", "15919", "/tmp/x.sock"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        stderr.contains("internal mode"),
        "missing refusal: {stderr:?}"
    );
}

#[test]
fn sandbox_flag_after_command_hard_errors() {
    // Sandbox flags placed after the command would be passed to the
    // child instead of ai-jail — both the space-separated and the
    // `--flag=value` forms must hard-error, never silently forward.
    let tree = TestTree::new("flag-after-command");
    for args in [
        vec!["claude", "--browser", "soft"],
        vec!["claude", "--browser=soft"],
        vec!["claude", "--allow-tcp-port=443"],
    ] {
        let output = tree.run(&args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "args {args:?}: stdout={stdout:?}, stderr={stderr:?}"
        );
        assert!(stdout.is_empty(), "unexpected stdout: {stdout:?}");
        assert!(
            stderr.contains("after command"),
            "args {args:?} not rejected: {stderr:?}"
        );
    }
}

#[test]
fn exec_mode_keeps_project_security_denial_visible() {
    let tree = TestTree::new("exec-security-warning");
    std::fs::write(tree.project_config(), "ssh = true\n").unwrap();

    let output = tree.run(&["--exec", "status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "status failed: {stderr:?}");
    assert!(
        stderr.contains("weakens the baseline sandbox"),
        "security denial suppressed in --exec: {stderr:?}"
    );
}

#[cfg(unix)]
#[test]
fn dangling_project_config_symlink_is_fatal() {
    let tree = TestTree::new("dangling-project-link");
    std::os::unix::fs::symlink(
        tree.root.join("missing"),
        tree.project_config(),
    )
    .unwrap();
    let output = tree.run(&["status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("symlink"));
}

#[cfg(unix)]
#[test]
fn dangling_global_config_symlink_is_fatal() {
    let tree = TestTree::new("dangling-global-link");
    std::os::unix::fs::symlink(tree.root.join("missing"), tree.global_config())
        .unwrap();
    let output = tree.run(&["--clean", "status"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("symlink"));
}

#[test]
fn stow_global_config_is_applied_by_status_and_dry_run() {
    let tree = TestTree::new_in_trusted_temp("stow-global-link");
    let destination = Path::new("dotfiles/ai-jail/.config/ai-jail/config.toml");
    let target = tree.home.join(destination);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    let config = "[profiles.dotfiles]\nprofile_version = 1\nnetwork = false\n";
    std::fs::write(&target, config).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let link_destination = Path::new("../..").join(destination);
    let path = tree.link_current_global(&link_destination);

    for args in [
        &["--profile", "dotfiles", "status"][..],
        &["--profile", "dotfiles", "--dry-run", "/bin/true"][..],
    ] {
        let output = tree.run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?} failed: {stderr}");
    }
    assert_eq!(std::fs::read_link(path).unwrap(), link_destination);
    assert_eq!(std::fs::read_to_string(target).unwrap(), config);
}

#[test]
fn stow_global_config_preserves_link_when_saving_preferences() {
    let tree = TestTree::new_in_trusted_temp("stow-global-save");
    let target = tree.home.join("dotfiles.toml");
    let original = "[commands.example]\nnetwork = false\n";
    std::fs::write(&target, original).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let destination = Path::new("../../dotfiles.toml");
    let path = tree.link_current_global(destination);

    let output = tree.run(&["--init", "--no-status-bar", "/bin/true"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "init failed: {stderr}");
    assert_eq!(std::fs::read_link(path).unwrap(), destination);
    let mut expected: toml::Table = toml::from_str(original).unwrap();
    expected.insert("no_status_bar".into(), true.into());
    let data = std::fs::read_to_string(&target).unwrap();
    let saved: toml::Table = toml::from_str(&data).unwrap();
    assert_eq!(saved, expected);
    assert_eq!(
        std::fs::metadata(target).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn mapped_paths_preserve_linked_global_config_exclusion() {
    let tree = TestTree::new_in_trusted_temp("stow-global-mask");
    let directory = tree.home.join("dotfiles");
    std::fs::create_dir(&directory).unwrap();
    let target = directory.join("ai-jail.toml");
    std::fs::write(&target, "network = false\n").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))
        .unwrap();
    tree.link_current_global(Path::new("../../dotfiles/ai-jail.toml"));

    let output = tree.run(&[
        "--dry-run",
        "--map",
        directory.to_str().unwrap(),
        "/bin/true",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "dry-run failed: {stderr}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    #[cfg(target_os = "linux")]
    {
        let directory = directory.to_str().unwrap();
        let target = target.to_str().unwrap();
        let args: Vec<_> = stdout.split_whitespace().collect();
        let mut mounts = args
            .windows(3)
            .filter(|window| window[0] == "--ro-bind")
            .map(|window| (window[1], window[2]));
        assert!(
            mounts
                .any(|(source, dest)| source == directory && dest == directory),
            "missing read-only parent mapping"
        );
        assert!(
            mounts.any(|(source, dest)| source != target && dest == target),
            "missing later mask on global policy"
        );
    }
    #[cfg(target_os = "macos")]
    for access in ["read", "write"] {
        assert!(
            stdout.contains(&format!(
                "(deny file-{access}* (literal \"{}\"))",
                target.display()
            )),
            "missing {access} denial for global policy"
        );
    }

    for (flag, source) in [("--rw-map", directory), ("--map", target)] {
        let output = tree.run(&[
            "--dry-run",
            flag,
            source.to_str().unwrap(),
            "/bin/true",
        ]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{flag}: {stderr}");
        assert!(
            stderr.contains("would expose linked global config"),
            "{stderr}"
        );
    }
}

#[test]
fn current_global_config_rejects_invalid_symlink_targets() {
    for kind in ["missing", "loose", "hard-linked", "project", "loose-parent"] {
        let tree =
            TestTree::new_in_trusted_temp(&format!("current-global-{kind}"));
        let target = if kind == "project" {
            tree.project.join("config.toml")
        } else {
            tree.home.join("config.toml")
        };
        if kind != "missing" {
            std::fs::write(&target, "network = false\n").unwrap();
            let mode = if kind == "loose" { 0o644 } else { 0o600 };
            std::fs::set_permissions(
                &target,
                std::fs::Permissions::from_mode(mode),
            )
            .unwrap();
        }
        if kind == "hard-linked" {
            std::fs::hard_link(&target, tree.home.join("alias.toml")).unwrap();
        }
        if kind == "loose-parent" {
            std::fs::set_permissions(
                &tree.home,
                std::fs::Permissions::from_mode(0o770),
            )
            .unwrap();
        }
        let path = tree.link_current_global(&target);
        let output = tree.run(&["--clean", "status"]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{kind}: {stderr}");
        assert!(output.stdout.is_empty(), "{kind}: unexpected status");
        let reason = match kind {
            "missing" => "symlink",
            "loose" => "0600",
            "hard-linked" => "hard-link",
            "project" => "project",
            "loose-parent" => "parent directory",
            _ => unreachable!(),
        };
        assert!(stderr.contains(reason), "{kind}: {stderr}");
        assert_eq!(std::fs::read_link(path).unwrap(), target);
    }
}

#[test]
fn current_global_config_does_not_allow_symlinked_store_directory() {
    let tree = TestTree::new("current-global-store-link");
    let target = tree.home.join("external-store");
    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
        .unwrap();
    let config = target.join("config.toml");
    std::fs::write(&config, "network = false\n").unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
        .unwrap();
    let config_home = tree.home.join(".config");
    std::fs::create_dir(&config_home).unwrap();
    symlink(&target, config_home.join("ai-jail")).unwrap();

    let output = tree.run(&["--clean", "status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("symlink component"), "{stderr}");
}

#[test]
fn project_policy_in_current_store_still_rejects_symlinks() {
    let tree = TestTree::new("current-project-policy-link");
    let output = tree.run(&["--clean", "--init", "/bin/true"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "init failed: {stderr}");
    let projects = tree.home.join(".config/ai-jail/projects");
    let policy = std::fs::read_dir(projects)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let target = tree.home.join("policy.toml");
    std::fs::rename(&policy, &target).unwrap();
    symlink(&target, &policy).unwrap();

    let output = tree.run(&["status"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("Refusing to read"), "{stderr}");
}

#[test]
fn env_from_file_refusals_are_bounded_and_visible_in_exec_mode() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    for kind in ["symlink", "directory", "fifo", "loose", "inside"] {
        let tree = TestTree::new(&format!("env-file-{kind}"));
        let file = if kind == "inside" {
            tree.project.join("keys")
        } else {
            tree.root.join("keys")
        };
        let victim = tree.root.join("victim");
        let content = "TOKEN=fixture-secret\n";
        std::fs::write(&victim, content).unwrap();
        std::fs::set_permissions(&victim, PermissionsExt::from_mode(0o600))
            .unwrap();
        match kind {
            "symlink" => std::os::unix::fs::symlink(&victim, &file).unwrap(),
            "directory" => std::fs::create_dir(&file).unwrap(),
            "fifo" => {
                let name = std::ffi::CString::new(file.as_os_str().as_bytes())
                    .unwrap();
                // SAFETY: name is a valid NUL-terminated pathname.
                assert_eq!(
                    unsafe { nix::libc::mkfifo(name.as_ptr(), 0o600) },
                    0
                );
            }
            "loose" | "inside" => {
                std::fs::write(&file, content).unwrap();
                std::fs::set_permissions(
                    &file,
                    PermissionsExt::from_mode(if kind == "loose" {
                        0o644
                    } else {
                        0o600
                    }),
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        let output = tree.run_bounded(&[
            "--clean",
            "--exec",
            "--no-save-config",
            "--dry-run",
            "--env-from-file",
            file.to_str().unwrap(),
            "/bin/true",
        ]);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--env-from-file"), "{output:?}");
        assert!(!stderr.contains("fixture-secret"), "{output:?}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), content);
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
