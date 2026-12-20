//! Launch-only GitHub CLI authentication for the active github.com account.

use crate::config::{self, Config};
use std::ffi::OsStr;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const GH_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_BYTES: u64 = 4096;
const LOOKUP_WARNING: &str = "GitHub token unavailable from host gh; mounted configuration may still authenticate";
const NIX_STORE: &str = "/nix/store";
const SYSTEM_GH_PREFIXES: &[&str] = &[
    "/usr/bin",
    "/bin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
    "/opt/local/bin",
    "/run/current-system/sw/bin",
];

pub struct GitHubSetup {
    pub config_dir: Option<PathBuf>,
    pub warning: Option<&'static str>,
}

pub fn prepare(config: &mut Config, cwd: &Path, dry_run: bool) -> GitHubSetup {
    let host_env: Vec<(String, String)> = std::env::vars().collect();
    prepare_with(config, cwd, dry_run, &host_env, |config_dir| {
        gh_auth_token(cwd, &host_env, config_dir)
    })
}

fn env_value<'a>(env: &'a [(String, String)], name: &str) -> Option<&'a str> {
    env.iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn has_env_entry(config: &Config, name: &str) -> bool {
    config.env_pass.iter().any(|entry| {
        config::parse_env_entry(entry)
            .is_ok_and(|(entry_name, _)| entry_name == name)
    })
}

fn effective_env(
    config: &Config,
    host_env: &[(String, String)],
) -> Vec<(String, String)> {
    if config.inherit_env_enabled() {
        let mut env = host_env.to_vec();
        config::apply_env_pass(&mut env, &config.env_pass, host_env);
        env
    } else {
        config::filtered_child_env(&config.env_pass, host_env)
    }
}

fn prepare_with(
    config: &mut Config,
    cwd: &Path,
    dry_run: bool,
    host_env: &[(String, String)],
    resolve: impl FnOnce(&Path) -> Result<String, ()>,
) -> GitHubSetup {
    if !config.github_enabled() || config.lockdown_enabled() {
        return GitHubSetup {
            config_dir: None,
            warning: None,
        };
    }

    // GH_CONFIG_DIR is not in the default child allowlist. Forward the host
    // setting unless the user explicitly chose a different one for the jail.
    if !has_env_entry(config, "GH_CONFIG_DIR")
        && env_value(host_env, "GH_CONFIG_DIR").is_some_and(|v| !v.is_empty())
    {
        config.env_pass.push("GH_CONFIG_DIR".into());
    }
    let child_env = effective_env(config, host_env);
    let home = env_value(host_env, "HOME").unwrap_or("/tmp");
    let dir = if let Some(value) =
        env_value(&child_env, "GH_CONFIG_DIR").filter(|v| !v.is_empty())
    {
        PathBuf::from(value)
    } else if let Some(value) =
        env_value(&child_env, "XDG_CONFIG_HOME").filter(|v| !v.is_empty())
    {
        PathBuf::from(value).join("gh")
    } else {
        PathBuf::from(home).join(".config/gh")
    };
    let dir = if dir.is_absolute() {
        dir
    } else {
        cwd.join(dir)
    };
    // Make the host lookup and the jailed gh use the same exact directory,
    // including when a relative override was provided by the user.
    let Some(dir_str) = dir.to_str() else {
        return GitHubSetup {
            config_dir: None,
            warning: Some("GitHub config path is not valid UTF-8"),
        };
    };
    config.env_pass.push(format!("GH_CONFIG_DIR={dir_str}"));

    // An explicit launch credential skips the host lookup, including an
    // explicitly empty value. Precedence between the two names is left to
    // gh: under --inherit-env an inherited GH_TOKEN still outranks an
    // explicit GITHUB_TOKEN.
    if has_env_entry(config, "GH_TOKEN")
        || has_env_entry(config, "GITHUB_TOKEN")
    {
        return GitHubSetup {
            config_dir: Some(dir),
            warning: None,
        };
    }
    if dry_run {
        return GitHubSetup {
            config_dir: Some(dir),
            warning: None,
        };
    }
    for name in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if env_value(host_env, name).is_some_and(|value| !value.is_empty()) {
            if !config.inherit_env_enabled() {
                config.env_pass.push(name.to_string());
            }
            return GitHubSetup {
                config_dir: Some(dir),
                warning: None,
            };
        }
    }
    match resolve(&dir).and_then(valid_token) {
        Ok(token) => {
            config.env_pass.push(format!("GH_TOKEN={token}"));
            GitHubSetup {
                config_dir: Some(dir),
                warning: None,
            }
        }
        Err(()) => GitHubSetup {
            config_dir: Some(dir),
            warning: Some(LOOKUP_WARNING),
        },
    }
}

fn valid_token(output: String) -> Result<String, ()> {
    let token = output.trim_end_matches(['\r', '\n']);
    if token.is_empty()
        || token.len() > MAX_TOKEN_BYTES as usize
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(());
    }
    Ok(token.to_string())
}

fn gh_auth_token(
    cwd: &Path,
    host_env: &[(String, String)],
    config_dir: &Path,
) -> Result<String, ()> {
    let executable = resolve_gh_executable(cwd, host_env).ok_or(())?;
    gh_auth_token_from(&executable, config_dir, GH_TIMEOUT)
}

fn resolve_gh_executable(
    cwd: &Path,
    host_env: &[(String, String)],
) -> Option<PathBuf> {
    let path_env = env_value(host_env, "PATH").map(OsStr::new);
    let euid = unsafe { nix::libc::geteuid() };
    let prefixes: Vec<&Path> =
        SYSTEM_GH_PREFIXES.iter().map(Path::new).collect();
    resolve_gh_executable_with(
        cwd,
        path_env,
        &prefixes,
        Path::new("/"),
        Path::new(NIX_STORE),
        euid,
    )
}

fn resolve_gh_executable_with(
    cwd: &Path,
    path_env: Option<&OsStr>,
    system_prefixes: &[&Path],
    trust_anchor: &Path,
    nix_store: &Path,
    euid: u32,
) -> Option<PathBuf> {
    // Fail closed if the project checkout cannot be canonicalized: we run
    // outside the sandbox, so any lookalike inside cwd must never win.
    let canonical_cwd = std::fs::canonicalize(cwd).ok()?;
    let canonical_anchor = std::fs::canonicalize(trust_anchor)
        .unwrap_or_else(|_| trust_anchor.to_path_buf());

    for dir in system_prefixes {
        if let Some(found) = trusted_gh_in_dir(
            dir,
            cwd,
            &canonical_cwd,
            trust_anchor,
            &canonical_anchor,
            nix_store,
            euid,
        ) {
            return Some(found);
        }
    }

    let paths = path_env?;
    for dir in std::env::split_paths(paths) {
        if let Some(found) = trusted_gh_in_dir(
            &dir,
            cwd,
            &canonical_cwd,
            trust_anchor,
            &canonical_anchor,
            nix_store,
            euid,
        ) {
            return Some(found);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn trusted_gh_in_dir(
    dir: &Path,
    cwd: &Path,
    canonical_cwd: &Path,
    raw_anchor: &Path,
    canonical_anchor: &Path,
    nix_store: &Path,
    euid: u32,
) -> Option<PathBuf> {
    // Never resolve empty ("", "."), relative ("./bin", "bin"), or project
    // directories in the unsandboxed host supervisor.
    if dir.as_os_str().is_empty()
        || !dir.is_absolute()
        || dir.starts_with(cwd)
        || dir.starts_with(canonical_cwd)
    {
        return None;
    }

    let canonical_dir = std::fs::canonicalize(dir).ok()?;
    if canonical_dir.starts_with(canonical_cwd) {
        return None;
    }

    let presented = dir.join("gh");
    let canonical_bin = std::fs::canonicalize(&presented).ok()?;
    if canonical_bin.starts_with(canonical_cwd) {
        return None;
    }

    let meta = std::fs::symlink_metadata(&canonical_bin).ok()?;
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.mode() & 0o111 == 0
    {
        return None;
    }

    let in_nix_store = canonical_bin.starts_with(nix_store)
        && nix_store_is_protected(nix_store);
    if in_nix_store {
        if meta.mode() & 0o222 != 0 {
            return None;
        }
    } else if (meta.uid() != 0 && meta.uid() != euid)
        || meta.mode() & 0o022 != 0
    {
        return None;
    }

    if !trusted_ancestors(
        &presented,
        raw_anchor,
        canonical_anchor,
        nix_store,
        euid,
    ) || !trusted_ancestors(
        &canonical_bin,
        raw_anchor,
        canonical_anchor,
        nix_store,
        euid,
    ) {
        return None;
    }

    Some(canonical_bin)
}

fn nix_store_is_protected(store: &Path) -> bool {
    store.metadata().is_ok_and(|meta| {
        let mode = meta.mode();
        meta.is_dir()
            && (meta.uid() == 0 || meta.uid() == 65534)
            && mode & 0o002 == 0
            && (mode & 0o020 == 0 || mode & 0o1000 != 0)
    })
}

fn trusted_ancestors(
    leaf: &Path,
    raw_anchor: &Path,
    canonical_anchor: &Path,
    nix_store: &Path,
    euid: u32,
) -> bool {
    let nix_protected = nix_store_is_protected(nix_store);
    let mut current = leaf.parent();
    while let Some(anc) = current {
        if anc.as_os_str().is_empty() {
            break;
        }
        if nix_protected && anc.starts_with(nix_store) {
            current = anc.parent();
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(anc) else {
            return false;
        };
        if meta.uid() != 0 && meta.uid() != euid {
            return false;
        }
        if !meta.file_type().is_symlink()
            && (!meta.is_dir() || meta.mode() & 0o022 != 0)
        {
            return false;
        }
        if anc == raw_anchor || anc == canonical_anchor {
            break;
        }
        current = anc.parent();
    }
    true
}

fn gh_auth_token_from(
    executable: &Path,
    config_dir: &Path,
    timeout: Duration,
) -> Result<String, ()> {
    let mut child = gh_auth_command(executable, config_dir)
        .spawn()
        .map_err(|_| ())?;

    let mut stdout = child.stdout.take().ok_or(())?;
    // Drain while waiting: a full pipe can prevent gh from exiting, and a
    // helper retaining stdout must not extend the lookup past the deadline.
    let fd = stdout.as_raw_fd();
    // SAFETY: fd is the live pipe owned by stdout; fcntl only changes its
    // blocking flag in this parent process.
    let flags = unsafe { nix::libc::fcntl(fd, nix::libc::F_GETFL) };
    if flags < 0
        || unsafe {
            nix::libc::fcntl(
                fd,
                nix::libc::F_SETFL,
                flags | nix::libc::O_NONBLOCK,
            )
        } < 0
    {
        stop_child(&mut child);
        return Err(());
    }

    let start = Instant::now();
    let mut bytes = Vec::new();
    let mut status = None;
    let mut eof = false;
    loop {
        if !eof {
            let mut chunk = [0_u8; 1024];
            match stdout.read(&mut chunk) {
                Ok(0) => eof = true,
                Ok(n) => {
                    bytes.extend_from_slice(&chunk[..n]);
                    if bytes.len() > MAX_TOKEN_BYTES as usize + 2 {
                        stop_child(&mut child);
                        return Err(());
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error)
                    if error.kind() == std::io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) => {
                    stop_child(&mut child);
                    return Err(());
                }
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(result) => status = result,
                Err(_) => {
                    stop_child(&mut child);
                    return Err(());
                }
            }
        }
        if status.is_some_and(|status| !status.success()) {
            return Err(());
        }
        if status.is_some() && eof {
            return String::from_utf8(bytes).map_err(|_| ());
        }
        if start.elapsed() >= timeout {
            if status.is_none() {
                stop_child(&mut child);
            }
            return Err(());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn gh_auth_command(executable: &Path, config_dir: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .args(["auth", "token", "--hostname", "github.com"])
        .env("GH_CONFIG_DIR", config_dir)
        .env("GH_PROMPT_DISABLED", "1")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    command
}

fn stop_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use std::path::{Path, PathBuf};

    #[test]
    fn keyring_token_reaches_the_child_when_github_is_enabled() {
        let mut config = Config {
            github: Some(true),
            ..Config::default()
        };
        let host_env = vec![("HOME".to_string(), "/home/test".to_string())];

        let setup = prepare_with(
            &mut config,
            Path::new("/work"),
            false,
            &host_env,
            |_| Ok("ghp_synthetic_token".to_string()),
        );
        let child_env =
            crate::config::filtered_child_env(&config.env_pass, &host_env);

        assert_eq!(
            setup.config_dir,
            Some(PathBuf::from("/home/test/.config/gh"))
        );
        assert_eq!(setup.warning, None);
        assert!(child_env.iter().any(|(name, value)| {
            name == "GH_TOKEN" && value == "ghp_synthetic_token"
        }));
    }

    #[test]
    fn dry_run_never_forwards_a_host_github_token() {
        let mut config = Config {
            github: Some(true),
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".to_string(), "/home/test".to_string()),
            ("GH_TOKEN".to_string(), "ghp_synthetic_token".to_string()),
        ];

        let setup = prepare_with(
            &mut config,
            Path::new("/work"),
            true,
            &host_env,
            |_| panic!("dry-run must not look up a token"),
        );

        assert_eq!(setup.warning, None);
        assert!(!config.env_pass.iter().any(|entry| entry == "GH_TOKEN"));
        assert!(
            !config
                .env_pass
                .iter()
                .any(|entry| entry.contains("ghp_synthetic_token"))
        );
    }

    #[test]
    fn explicit_github_token_keeps_gh_precedence_under_inherit_env() {
        let mut config = Config {
            github: Some(true),
            inherit_env: Some(true),
            env_pass: vec!["GITHUB_TOKEN=explicit_token".into()],
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".to_string(), "/home/test".to_string()),
            ("GH_TOKEN".to_string(), "host_token".to_string()),
        ];

        prepare_with(&mut config, Path::new("/work"), false, &host_env, |_| {
            panic!("explicit token must skip gh lookup")
        });
        let child_env = effective_env(&config, &host_env);

        assert_eq!(env_value(&child_env, "GH_TOKEN"), Some("host_token"));
        assert_eq!(
            env_value(&child_env, "GITHUB_TOKEN"),
            Some("explicit_token")
        );
        assert!(
            !config
                .env_pass
                .iter()
                .any(|entry| entry.starts_with("GH_TOKEN="))
        );
    }

    #[test]
    fn secret_bound_github_token_is_not_copied_under_another_name() {
        let mut config = Config {
            github: Some(true),
            inherit_env: Some(true),
            env_pass: vec!["GITHUB_TOKEN=bound_secret".into()],
            secret_hosts: [("GITHUB_TOKEN".into(), "api.github.com".into())]
                .into_iter()
                .collect(),
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".into(), "/home/test".into()),
            ("GH_TOKEN".into(), "different_host_token".into()),
        ];

        prepare_with(&mut config, Path::new("/work"), false, &host_env, |_| {
            panic!("explicit token must skip gh lookup")
        });

        assert!(
            !config
                .env_pass
                .iter()
                .any(|entry| entry == "GH_TOKEN=bound_secret")
        );
    }

    #[test]
    fn disabled_and_lockdown_never_read_or_forward_github_credentials() {
        for config in [
            Config::default(),
            Config {
                github: Some(false),
                ..Config::default()
            },
            Config {
                github: Some(true),
                lockdown: Some(true),
                ..Config::default()
            },
        ] {
            let mut config = config;
            let setup = prepare_with(
                &mut config,
                Path::new("/work"),
                false,
                &[("GH_TOKEN".into(), "host_token".into())],
                |_| panic!("disabled sharing must not invoke gh"),
            );
            assert!(setup.config_dir.is_none());
            assert!(config.env_pass.is_empty());
        }
    }

    #[test]
    fn host_token_precedence_follows_gh_and_skips_keyring_lookup() {
        let mut config = Config {
            github: Some(true),
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".into(), "/home/test".into()),
            ("GITHUB_TOKEN".into(), "second_choice".into()),
            ("GH_TOKEN".into(), "first_choice".into()),
        ];
        prepare_with(&mut config, Path::new("/work"), false, &host_env, |_| {
            panic!("host token must skip gh lookup")
        });
        let child_env = effective_env(&config, &host_env);
        assert_eq!(env_value(&child_env, "GH_TOKEN"), Some("first_choice"));
        assert_eq!(env_value(&child_env, "GITHUB_TOKEN"), None);
    }

    #[test]
    fn github_config_dir_overrides_xdg_and_is_forwarded() {
        let mut config = Config {
            github: Some(true),
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".into(), "/home/test".into()),
            ("XDG_CONFIG_HOME".into(), "/xdg".into()),
            ("GH_CONFIG_DIR".into(), "/custom/gh".into()),
        ];
        let setup = prepare_with(
            &mut config,
            Path::new("/work"),
            true,
            &host_env,
            |_| panic!("dry-run must not invoke gh"),
        );
        assert_eq!(setup.config_dir, Some(PathBuf::from("/custom/gh")));
        let child_env = effective_env(&config, &host_env);
        assert_eq!(env_value(&child_env, "GH_CONFIG_DIR"), Some("/custom/gh"));
    }

    #[test]
    fn xdg_config_home_selects_gh_subdirectory() {
        let mut config = Config {
            github: Some(true),
            ..Config::default()
        };
        let host_env = vec![
            ("HOME".into(), "/home/test".into()),
            ("XDG_CONFIG_HOME".into(), "/xdg".into()),
        ];
        let setup = prepare_with(
            &mut config,
            Path::new("/work"),
            true,
            &host_env,
            |_| panic!("dry-run must not invoke gh"),
        );
        assert_eq!(setup.config_dir, Some(PathBuf::from("/xdg/gh")));
    }

    #[test]
    fn failed_or_invalid_lookup_reports_only_a_sanitized_warning() {
        for result in [
            Err(()),
            Ok(String::new()),
            Ok("token with space".into()),
            Ok("token\nsecond_line".into()),
            Ok("x".repeat(4097)),
        ] {
            let mut config = Config {
                github: Some(true),
                ..Config::default()
            };
            let setup = prepare_with(
                &mut config,
                Path::new("/work"),
                false,
                &[("HOME".into(), "/home/test".into())],
                |_| result,
            );
            assert_eq!(setup.warning, Some(LOOKUP_WARNING));
            assert!(
                !config
                    .env_pass
                    .iter()
                    .any(|entry| entry.starts_with("GH_TOKEN="))
            );
            assert!(!LOOKUP_WARNING.contains("token with space"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn host_gh_lookup_has_a_bounded_timeout() {
        use std::os::unix::fs::PermissionsExt;

        let script = std::env::temp_dir().join(format!(
            "ai-jail-gh-timeout-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&script, "#!/bin/sh\nwhile :; do :; done\n").unwrap();
        std::fs::set_permissions(
            &script,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let started = Instant::now();

        let result = gh_auth_token_from(
            &script,
            Path::new("/tmp/gh-config"),
            Duration::from_millis(100),
        );

        std::fs::remove_file(&script).unwrap();
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn host_gh_lookup_selects_only_active_github_com_token() {
        use std::ffi::OsStr;

        let command = gh_auth_command(
            Path::new("synthetic-gh"),
            Path::new("/tmp/gh-config"),
        );
        assert_eq!(command.get_program(), OsStr::new("synthetic-gh"));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["auth", "token", "--hostname", "github.com"].map(OsStr::new)
        );
        let env = command.get_envs().collect::<Vec<_>>();
        assert!(env.contains(&(
            OsStr::new("GH_CONFIG_DIR"),
            Some(OsStr::new("/tmp/gh-config"))
        )));
        assert!(env.contains(&(
            OsStr::new("GH_PROMPT_DISABLED"),
            Some(OsStr::new("1"))
        )));
        assert!(env.contains(&(OsStr::new("GH_TOKEN"), None)));
        assert!(env.contains(&(OsStr::new("GITHUB_TOKEN"), None)));
    }

    #[cfg(unix)]
    #[test]
    fn host_gh_lookup_timeout_covers_stdout_after_process_exit() {
        use std::os::unix::fs::PermissionsExt;

        let script = std::env::temp_dir().join(format!(
            "ai-jail-gh-pipe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(
            &script,
            "#!/bin/sh\nsleep 1 &\nprintf 'ghp_synthetic_token\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(
            &script,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let started = Instant::now();

        let result = gh_auth_token_from(
            &script,
            Path::new("/tmp/gh-config"),
            Duration::from_millis(100),
        );

        std::fs::remove_file(&script).unwrap();
        assert!(result.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    #[test]
    fn regression_host_gh_resolution_refuses_relative_project_and_writable_paths()
     {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "ai-jail-gh-resolve-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
            .unwrap();

        let project = root.join("project");
        let project_bin = project.join("bin");
        let writable_dir = root.join("writable-bin");
        let link_dir = root.join("outside-link-bin");
        let trusted_user_bin = root.join("user-bin");
        let trusted_sys_bin = root.join("sys-bin");
        for dir in [
            &project_bin,
            &writable_dir,
            &link_dir,
            &trusted_user_bin,
            &trusted_sys_bin,
        ] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::set_permissions(
                dir,
                std::fs::Permissions::from_mode(0o700),
            )
            .unwrap();
        }
        std::fs::set_permissions(
            &project,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();

        let write_exe = |path: &Path| {
            std::fs::write(path, "#!/bin/sh\nprintf 'ghp_test\\n'\n").unwrap();
            std::fs::set_permissions(
                path,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        };

        // Lookalikes in cwd, cwd/bin, a world/group-writable dir, and an
        // outside symlink targeting a binary inside cwd.
        let cwd_gh = project.join("gh");
        let cwd_bin_gh = project_bin.join("gh");
        let writable_gh = writable_dir.join("gh");
        write_exe(&cwd_gh);
        write_exe(&cwd_bin_gh);
        write_exe(&writable_gh);
        std::fs::set_permissions(
            &writable_dir,
            std::fs::Permissions::from_mode(0o775),
        )
        .unwrap();
        std::os::unix::fs::symlink(&cwd_gh, link_dir.join("gh")).unwrap();

        let euid = unsafe { nix::libc::geteuid() };
        let fake_nix = root.join("no-nix-store");
        let poisoned_path = format!(
            ":.:./bin:{}:{}:{}",
            project_bin.display(),
            writable_dir.display(),
            link_dir.display()
        );

        // 1. None of the poisoned entries resolve when no trusted gh exists.
        assert_eq!(
            resolve_gh_executable_with(
                &project,
                Some(OsStr::new(&poisoned_path)),
                &[],
                &root,
                &fake_nix,
                euid,
            ),
            None
        );

        // 2. Even a 0700 directory is refused when an ancestor above it is
        //    sticky/world-writable (01777, like /tmp on Linux and /private/tmp
        //    on macOS; std::env::temp_dir() on macOS is the user-owned 0700
        //    _CS_DARWIN_USER_TEMP_DIR, so build the 01777 ancestor explicitly).
        let world_parent = root.join("world-tmp");
        let world_sub_bin = world_parent.join("sub-bin");
        std::fs::create_dir_all(&world_sub_bin).unwrap();
        std::fs::set_permissions(
            &world_parent,
            std::fs::Permissions::from_mode(0o1777),
        )
        .unwrap();
        std::fs::set_permissions(
            &world_sub_bin,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        write_exe(&world_sub_bin.join("gh"));
        assert_eq!(
            resolve_gh_executable_with(
                &project,
                Some(OsStr::new(&world_sub_bin.display().to_string())),
                &[],
                &root,
                &fake_nix,
                euid,
            ),
            None
        );

        // 3. Under a non-writable anchor, a user-owned non-writable absolute
        //    PATH entry outside cwd resolves after skipping all poisoned ones.
        let user_gh = trusted_user_bin.join("gh");
        write_exe(&user_gh);
        let with_user =
            format!("{poisoned_path}:{}", trusted_user_bin.display());
        assert_eq!(
            resolve_gh_executable_with(
                &project,
                Some(OsStr::new(&with_user)),
                &[],
                &root,
                &fake_nix,
                euid,
            ),
            Some(user_gh.canonicalize().unwrap())
        );

        // 4. Fixed system prefix wins ahead of PATH entries.
        let sys_gh = trusted_sys_bin.join("gh");
        write_exe(&sys_gh);
        assert_eq!(
            resolve_gh_executable_with(
                &project,
                Some(OsStr::new(&with_user)),
                &[trusted_sys_bin.as_path()],
                &root,
                &fake_nix,
                euid,
            ),
            Some(sys_gh.canonicalize().unwrap())
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
