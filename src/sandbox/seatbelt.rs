use crate::config::Config;
use crate::output;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Core runtime and toolchain locations granted read-only so the sandboxed
/// command can exec and resolve its dynamic libraries. This is the macOS
/// counterpart of the Linux base mounts in `bwrap.rs`, and it carries the
/// same entries: `/opt` belongs here because Homebrew on Apple Silicon
/// installs there, exactly as the Intel prefix `/usr/local` — already
/// covered by `/usr` — does on the other architecture (issue #120).
const SYSTEM_READ_PATHS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private/etc",
    "/Library",
    "/opt",
    "/dev",
];

/// The links `xcode-select` keeps to the selected developer directory. The
/// lookup tries both.
const DEVELOPER_DIR_LINKS: &[&str] = &[
    "/private/var/select/developer_dir",
    "/private/var/db/xcode_select_link",
];

pub struct SandboxGuard;

pub fn check() -> Result<(), String> {
    let path = Path::new("/usr/bin/sandbox-exec");
    if path.is_file() {
        Ok(())
    } else {
        Err("sandbox-exec not found at /usr/bin/sandbox-exec. \
             This tool is required for sandboxing on macOS."
            .into())
    }
}

const NESTED_MSG: &str = "ai-jail is already running inside a macOS \
    sandbox (Seatbelt cannot be nested). Run ai-jail from an unsandboxed \
    shell, or disable the outer sandbox.";

unsafe extern "C" {
    // <sandbox.h>; variadic tail unused. Returns non-zero when the pid is
    // sandboxed (verified: 0 unsandboxed, 1 under sandbox-exec).
    fn sandbox_check(pid: i32, operation: *const u8, kind: i32, ...) -> i32;
}

fn already_sandboxed() -> bool {
    // SANDBOX_FILTER_NONE = 0, NULL operation: "is this pid sandboxed".
    unsafe {
        sandbox_check(std::process::id() as i32, std::ptr::null(), 0) != 0
    }
}

/// Seatbelt cannot nest: `sandbox-exec` inside a sandboxed process fails
/// with `sandbox_apply: Operation not permitted`. Fail fast with a clear
/// message; a dry run only gets a warning since it applies nothing.
pub fn check_not_nested(dry_run: bool) -> Result<Option<&'static str>, String> {
    nested_decision(already_sandboxed(), dry_run)
}

fn nested_decision(
    sandboxed: bool,
    dry_run: bool,
) -> Result<Option<&'static str>, String> {
    match (sandboxed, dry_run) {
        (false, _) => Ok(None),
        (true, true) => Ok(Some(NESTED_MSG)),
        (true, false) => Err(NESTED_MSG.into()),
    }
}

pub fn platform_notes(config: &Config) {
    output::warn(
        "macOS backend uses deprecated sandbox-exec; treat this as legacy containment.",
    );
    if !config.gpu_enabled() {
        output::info("--no-gpu has no effect on macOS (Metal is system-level)");
    }
    if !config.display_enabled() {
        output::info(
            "--no-display has no effect on macOS (Cocoa is system-level)",
        );
    }
    if config.systemd_user_enabled() {
        output::warn("--systemd-user has no effect on macOS");
    }
    if config.kvm_enabled() {
        output::warn("--kvm has no effect on macOS");
    }
    if config.prompt_hosts_enabled() {
        output::warn("--prompt-hosts has no effect on macOS");
    }
    if config.tailscale_enabled() {
        output::warn(
            "--tailscale has no effect on macOS (no socket bind; \
             tailscaled is reachable only if seatbelt network rules \
             already allow it)",
        );
        if config.network_mode() == crate::config::NetworkMode::Filtered {
            output::warn(
                "--tailscale is unreachable in filtered egress mode: \
                 the only allowed endpoint is the egress proxy",
            );
        }
    }
    if !config.allow_tcp_ports().is_empty() && config.lockdown_enabled() {
        output::warn(
            "--allow-tcp-port has no effect on macOS \
             lockdown (seatbelt blocks all network)",
        );
    }
    if !config.overlay_maps.is_empty() {
        output::warn(
            "overlay maps are read-only on macOS (no overlayfs); \
             writes to those paths will be denied",
        );
    }
}

pub fn build(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    sandbox_tty: Option<&Path>,
    proxy_port: Option<u16>,
) -> Result<Command, String> {
    let lockdown = config.lockdown_enabled();
    // Profile generation is also used by --dry-run. Prepare writable
    // storage only here, when constructing an actual launch.
    let session_tmpdir = if !lockdown {
        if let Some(state) = super::browser_state_dir(config) {
            let _ = std::fs::create_dir_all(state);
        }
        macos_session_tmpdir()
    } else {
        None
    };
    let codex_ps_shim = if !lockdown && config.has_harness("codex") {
        Some(prepare_codex_ps_shim()?)
    } else {
        None
    };
    let (profile, sockets) =
        build_profile(config, project_dir, verbose, sandbox_tty, proxy_port)?;
    let launch = super::build_launch_command(config);

    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    cmd.arg("-p").arg(&profile);
    cmd.arg("--");
    cmd.arg(&launch.program);
    cmd.args(&launch.args);
    cmd.current_dir(project_dir);

    apply_child_env(&mut cmd, config, proxy_port, codex_ps_shim.as_deref());
    if let Some(socket) = sockets.ssh_agent {
        cmd.env("SSH_AUTH_SOCK", socket);
    }
    // Match the Linux backend: point both Docker-compatible and native
    // Podman clients at the exact socket admitted by the Seatbelt profile.
    // This is especially important for rootless Podman and Colima, whose
    // sockets are not at the Docker default path.
    if let Some(socket) = sockets.docker {
        let endpoint = format!("unix://{}", socket.display());
        cmd.env("DOCKER_HOST", &endpoint);
        cmd.env("CONTAINER_HOST", endpoint);
    }

    // The profile only grants RW inside the dedicated session scratch
    // dir; TMPDIR must point there or every temp operation in the
    // child is denied.
    if let Some(tmpdir) = session_tmpdir {
        cmd.env("TMPDIR", tmpdir);
    }

    Ok(cmd)
}

/// Install an unprivileged `ps` entry point in this session's private temp
/// directory. macOS's `/bin/ps` is setuid and Seatbelt rejects its exec; the
/// ai-jail binary handles only Codex's narrow PID-validation query.
fn prepare_codex_ps_shim() -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    let Some(tmpdir) = macos_session_tmpdir() else {
        return Err(
            "Cannot prepare Codex ps helper without a session temp dir".into(),
        );
    };
    let executable = std::env::current_exe().map_err(|e| {
        format!("Cannot resolve ai-jail for Codex ps helper: {e}")
    })?;
    let executable = std::fs::canonicalize(&executable).map_err(|e| {
        format!(
            "Cannot canonicalize ai-jail for Codex ps helper {}: {e}",
            executable.display()
        )
    })?;
    let bin_dir = tmpdir.join("codex-bin");
    std::fs::create_dir_all(&bin_dir).map_err(|e| {
        format!(
            "Cannot create Codex helper directory {}: {e}",
            bin_dir.display()
        )
    })?;
    std::fs::set_permissions(&bin_dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| {
            format!(
                "Cannot secure Codex helper directory {}: {e}",
                bin_dir.display()
            )
        })?;
    let ps = bin_dir.join("ps");
    match std::fs::remove_file(&ps) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(format!(
                "Cannot replace Codex ps helper {}: {error}",
                ps.display()
            ));
        }
    }
    std::os::unix::fs::symlink(&executable, &ps).map_err(|e| {
        format!("Cannot install Codex ps helper {}: {e}", ps.display())
    })?;
    Ok(bin_dir)
}

/// Build the child environment from the shared allowlist in
/// `config.rs` instead of inheriting the host env wholesale (host env
/// often carries tokens and machine-specific state). `env_pass`
/// entries (`NAME` or `NAME=VALUE`) are always applied verbatim on
/// top. Mirrors `bwrap::env_args` so both backends filter identically.
/// `proxy_port` is the filtered-egress proxy's loopback port, when the
/// launch is in filtered mode.
fn apply_child_env(
    cmd: &mut Command,
    config: &Config,
    proxy_port: Option<u16>,
    codex_ps_shim: Option<&Path>,
) {
    cmd.env_clear();

    let host_env: Vec<(String, String)> = std::env::vars().collect();
    let mut env = if config.inherit_env_enabled() {
        // The whole parent environment, secrets included — that is what
        // the opt-in means. Starting from an empty vector here handed the
        // child nothing at all (not even PATH), because `env_clear` above
        // has already dropped what `Command` would otherwise inherit;
        // bwrap reaches the same result by omitting `--clearenv`.
        let mut env = host_env.clone();
        crate::config::apply_env_pass(&mut env, config.env_pass(), &host_env);
        env
    } else {
        crate::config::filtered_child_env(config.env_pass(), &host_env)
    };

    let caches = config.dependency_caches.env();
    // npm reads its variable in any case, so an inherited one could win.
    env.retain(|(name, _)| {
        !caches.iter().any(|entry| {
            entry
                .split_once('=')
                .is_some_and(|(var, _)| var.eq_ignore_ascii_case(name))
        })
    });
    crate::config::apply_env_pass(&mut env, &caches, &host_env);
    if let Some(shim_dir) = codex_ps_shim
        && let Some((_, path)) = env.iter_mut().find(|(key, _)| key == "PATH")
    {
        let mut paths = vec![shim_dir.to_path_buf()];
        paths.extend(std::env::split_paths(OsStr::new(path)));
        if let Ok(joined_path) = std::env::join_paths(paths) {
            *path = joined_path.to_string_lossy().into_owned();
        }
    }
    if let Some(bin) = super::cache_redirect::host_cargo_bin(config)
        && let Some((_, path)) = env.iter_mut().find(|(key, _)| key == "PATH")
        && !std::env::split_paths(OsStr::new(path)).any(|dir| dir == bin)
    {
        path.push_str(&format!(":{}", bin.display()));
    }
    for (key, value) in env {
        cmd.env(key, value);
    }

    // Claude Code looks up its macOS Keychain item using the login name as
    // the item account. Keep USER filtered for other tools, but preserve it
    // for Claude's explicit agent-state passthrough when the caller did not
    // already choose a value through --env.
    let claude_agent_state = !config.lockdown_enabled()
        && config.agent_state_enabled()
        && config.has_harness("claude");
    if claude_agent_state
        && !config.env_pass().iter().any(|entry| {
            crate::config::parse_env_entry(entry)
                .is_ok_and(|(name, _)| name == "USER")
        })
        && let Some((_, value)) =
            host_env.iter().find(|(name, _)| name == "USER")
    {
        cmd.env("USER", value);
    }

    if config.lockdown_enabled() {
        cmd.env("PATH", super::LOCKDOWN_PATH);
    }

    cmd.env("PS1", super::JAIL_PS1);
    cmd.env("_ZO_DOCTOR", "0");

    if let Some(dir) = &config.claude_dir {
        cmd.env("CLAUDE_CONFIG_DIR", dir);
    }

    cmd.envs(super::devin_child_env(config));

    // Filtered egress: force the proxy env onto the child, pointing at
    // the outer proxy's loopback TCP port. Emitted after the env_pass
    // application above: Command::env replaces earlier values, so a
    // user `--env http_proxy=...` cannot redirect the child to a
    // different proxy -- the same guarantee the Linux bwrap env gives.
    if config.network_mode() == crate::config::NetworkMode::Filtered
        && let Some(port) = proxy_port
    {
        for (key, value) in crate::proxy::env_vars(
            port,
            config.forward_ports(),
            config.allow_loopback_connect_enabled(),
        ) {
            cmd.env(key, value);
        }
    }
}

pub fn dry_run(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    proxy_port: Option<u16>,
) -> Result<String, String> {
    // No PTY exists for a dry run, so no terminal ioctl rule is emitted.
    let (profile, _) =
        build_profile(config, project_dir, verbose, None, proxy_port)?;
    let launch = super::build_launch_command(config);

    let mut command_line = String::from("sandbox-exec -p '<profile>' -- ");
    command_line.push_str(&super::quote_shell_arg(&launch.program));
    for arg in &launch.args {
        command_line.push(' ');
        command_line.push_str(&super::quote_shell_arg(arg));
    }

    Ok(format_dry_run_macos(&command_line, &profile))
}

fn build_profile(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    sandbox_tty: Option<&Path>,
    proxy_port: Option<u16>,
) -> Result<(String, HostSockets), String> {
    let (profile, sockets) =
        generate_launch_profile(config, project_dir, sandbox_tty, proxy_port)?;

    if verbose {
        output::verbose("SBPL profile:");
        for line in profile.lines() {
            output::verbose(&format!("  {line}"));
        }
    }

    Ok((profile, sockets))
}

fn canonicalize_or_keep(p: &Path) -> PathBuf {
    super::canonicalize_existing_prefix(p)
}

/// Append one character to an SBPL-string-escaped output.
fn push_sbpl_escaped(c: char, out: &mut String) {
    match c {
        '\\' => out.push_str("\\\\"),
        '"' => out.push_str("\\\""),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        _ => out.push(c),
    }
}

fn sbpl_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        push_sbpl_escaped(c, &mut out);
    }
    out
}

/// Escape a literal path for use in an SBPL regex pattern: regex
/// metacharacters and backslashes get a backslash. Wrap the finished
/// pattern with `sbpl_regex`, which adds the SBPL string escaping.
fn sbpl_regex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for c in input.chars() {
        match c {
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '^'
            | '$' | '|' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

/// A `(regex ...)` filter for `pattern`, as a plain string literal. A raw
/// `#"..."` literal cannot hold a `"`, and it would hand the regex an
/// escaped newline as `\n`, which the regex reads as a plain `n`. The
/// SBPL string escaping also doubles the pattern's regex backslashes.
fn sbpl_regex(pattern: &str) -> String {
    format!("(regex \"{}\")", sbpl_escape(pattern))
}

fn sbpl_path(p: &Path) -> String {
    sbpl_escape(canonicalize_or_keep(p).to_string_lossy().as_ref())
}

/// Profile with no terminal ioctl grant, for tests that do not exercise a
/// PTY; see [`generate_sbpl_profile_for_tty`].
#[cfg(test)]
fn generate_sbpl_profile(config: &Config, project_dir: &Path) -> String {
    generate_sbpl_profile_for_tty(config, project_dir, None, None).unwrap()
}

/// Profile for a filtered-egress launch whose outer proxy listens on
/// the given loopback port; see [`generate_sbpl_profile_for_tty`].
#[cfg(test)]
fn generate_sbpl_profile_filtered(
    config: &Config,
    project_dir: &Path,
    proxy_port: u16,
) -> String {
    generate_sbpl_profile_for_tty(config, project_dir, None, Some(proxy_port))
        .unwrap()
}

#[cfg(test)]
fn generate_sbpl_profile_for_tty(
    config: &Config,
    project_dir: &Path,
    sandbox_tty: Option<&Path>,
    proxy_port: Option<u16>,
) -> Result<String, String> {
    generate_launch_profile(config, project_dir, sandbox_tty, proxy_port)
        .map(|(profile, _)| profile)
}

/// Host sockets the profile admits. The child is pointed at these resolved
/// paths, so it never has to follow a link the profile does not grant.
struct HostSockets {
    ssh_agent: Option<PathBuf>,
    docker: Option<PathBuf>,
}

fn generate_launch_profile(
    config: &Config,
    project_dir: &Path,
    sandbox_tty: Option<&Path>,
    proxy_port: Option<u16>,
) -> Result<(String, HostSockets), String> {
    #[cfg(not(test))]
    crate::config_store::validate_project_dir(&canonicalize_or_keep(
        project_dir,
    ))?;
    let lockdown = config.lockdown_enabled();
    let exempt = super::dotdir_exemptions(config);
    let agent_state = agent_state_paths(config);
    let credentials = if !lockdown {
        super::credential_ro_paths(config)
    } else {
        Vec::new()
    };
    let mut deny_paths = macos_read_deny_paths(&config.hide_dotdirs, &exempt);
    if !agent_state.is_empty() {
        // Agent-state passthrough is an explicit opt-in; like the
        // Linux backend's per-command state binds, the mounted dirs
        // outrank the generic dotdir-deny list (e.g. .kimi is a
        // built-in hide) or the opt-in would be silently defeated.
        // Explicit --deny-path/--mask entries still win: they are
        // appended below, after this retain.
        deny_paths.retain(|p| !agent_state.contains(p));
    }
    if !credentials.is_empty() {
        // Credential passthrough (--aws, --kube, --gcloud,
        // --docker-config) injects a read-only map for its own path; a
        // built-in dotdir deny for that same path would win — SBPL is
        // last-match-wins — and silently defeat the opt-in: ~/.aws
        // under --aws stayed unreadable (#187). Drop the deny for
        // exactly the granted paths, like agent-state above. A grant
        // nested inside a still-denied dir (--docker-config's
        // config.json under ~/.docker) is re-allowed AFTER the deny
        // loop in push_file_read_section, which also covers the
        // mask/explicit denies appended after this point. Lockdown
        // keeps its denies: the injection itself is lockdown-gated.
        deny_paths.retain(|p| !credentials.contains(p));
    }
    let mask_patterns = super::effective_mask_patterns(config, project_dir);
    deny_paths.extend(mask_patterns.clone());
    let explicit_deny_paths = super::expand_mask_patterns(
        &config.deny_paths,
        &config.deny_path_exceptions,
        project_dir,
    );
    deny_paths.extend(explicit_deny_paths.clone());
    let home = super::home_dir();
    let mut user_deny_paths: Vec<PathBuf> = config
        .hide_dotdirs
        .iter()
        .map(|name| home.join(format!(".{}", name.trim_start_matches('.'))))
        .collect();
    user_deny_paths.extend(
        mask_patterns
            .iter()
            .chain(explicit_deny_paths.iter())
            .cloned(),
    );
    let ssh_agent = if ssh_active(config) {
        std::env::var_os("SSH_AUTH_SOCK").and_then(|path| {
            resolve_host_socket(Path::new(&path), &user_deny_paths)
        })
    } else {
        None
    };
    // Shared with Linux: honours $DOCKER_HOST before the well-known paths.
    // Docker Desktop, Colima, and `podman machine` place their socket under
    // $HOME, and OrbStack links /var/run/docker.sock to one there.
    let docker_socket = if docker_active(config, lockdown) {
        super::docker_socket().and_then(|path| {
            let socket = resolve_host_socket(&path, &user_deny_paths);
            if socket.is_none() {
                output::warn(&format!(
                    "Docker socket {} is not shared: a --deny-path, --mask \
                     or --hide-dotdir covers it, or its resolved path is too \
                     long for a Unix socket",
                    path.display()
                ));
            }
            socket
        })
    } else {
        None
    };
    let user_deny_paths: Vec<_> = user_deny_paths
        .iter()
        .map(|path| canonicalize_or_keep(path))
        .collect();
    let writable_paths = macos_writable_paths(project_dir, config, lockdown);
    let atomic_paths = macos_atomic_write_paths(config);
    let resolved_read_paths = macos_read_paths(config, project_dir);
    crate::config_store::validate_resolved_exposures(
        writable_paths
            .iter()
            .chain(atomic_paths.iter())
            .map(|path| (path.as_path(), path.as_path(), true))
            .chain(
                resolved_read_paths
                    .iter()
                    .map(|path| (path.as_path(), path.as_path(), false)),
            ),
        deny_paths.iter().map(PathBuf::as_path),
        config.linked_global_policy.as_deref(),
    )?;
    // Read-only intents need explicit write denies: SBPL is
    // last-match-wins, so an `--map` or `--overlay-map` path inside the
    // project would otherwise stay writable through the project-subtree
    // write allowance (#83). Overlay maps are read-only fallbacks on
    // macOS (no overlayfs), so they get the same deny.
    let mut write_deny_paths = explicit_deny_paths.clone();
    // Masks are read-deny AND write-deny (advisory GHSA-w976-gw52-hvx2 #5):
    // without the write deny, a `--mask`ed project file the agent cannot read
    // could still be overwritten blindly through the project write allowance.
    write_deny_paths.extend(mask_patterns);
    for p in &config.ro_maps {
        let source = crate::config::map_source(p);
        if !super::path_exists(&source) {
            output::warn(&format!(
                "Map: {} does not exist; read grant skipped, write deny applied",
                source.display()
            ));
        }
        write_deny_paths.push(source);
    }
    for p in &config.overlay_maps {
        if !super::path_exists(p) {
            output::warn(&format!(
                "Overlay map: {} does not exist; read grant skipped, write deny applied",
                p.display()
            ));
        }
        write_deny_paths.push(p.clone());
    }
    let devin_installation_paths = devin_installation_write_denies(config);

    let mut profile = String::new();
    profile.push_str("(version 1)\n");
    profile.push_str("(deny default)\n\n");

    push_static_sections(
        &mut profile,
        config.macos_host_ipc_enabled(),
        sandbox_tty,
    );
    push_claude_keychain_section(&mut profile, config);
    push_codex_mach_section(&mut profile, config);
    push_chromium_rendezvous_section(&mut profile, config);
    push_trustd_section(&mut profile, config);
    push_pasteboard_section(&mut profile, config);
    push_allow_pty_section(&mut profile, config);
    push_network_section(&mut profile, config, proxy_port);
    push_codex_control_socket_section(&mut profile, config);
    push_ssh_section(&mut profile, config, ssh_agent.as_deref());
    // Before the file sections, so that their denies win.
    push_dependency_cache_section(&mut profile, &config.dependency_caches);
    let is_claude = config.has_harness("claude");
    push_file_read_section(
        &mut profile,
        config,
        project_dir,
        &deny_paths,
        &user_deny_paths,
        &credentials,
        is_claude,
    );
    push_file_write_section(
        &mut profile,
        lockdown,
        &writable_paths,
        &atomic_paths,
        &write_deny_paths,
        is_claude,
    );
    push_dependency_cache_denies(&mut profile, &config.dependency_caches);
    if !lockdown {
        push_session_tmpdir_deny(&mut profile);
    }
    push_docker_section(&mut profile, docker_socket.as_deref());
    // These must follow all write grants, including the optional Docker socket
    // rule emitted above, because SBPL uses last-match-wins semantics.
    push_git_metadata_write_denies(&mut profile, config, project_dir, lockdown);
    push_devin_installation_write_denies(
        &mut profile,
        &devin_installation_paths,
    );

    Ok((
        profile,
        HostSockets {
            ssh_agent,
            docker: docker_socket,
        },
    ))
}

/// Resolve an ambient socket (the SSH agent or the Docker daemon) before
/// exposing it. Walk each link and its ancestors so an explicit restriction
/// still applies when a link leads outside the restricted directory. The
/// child uses the resolved path.
fn resolve_host_socket(path: &Path, denied: &[PathBuf]) -> Option<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::Component;

    if !path.is_absolute() {
        return None;
    }
    let original = path.metadata().ok()?;
    if !original.file_type().is_socket() {
        return None;
    }
    let denied_nodes: Vec<_> = denied
        .iter()
        .flat_map(|path| [path.symlink_metadata(), path.metadata()])
        .filter_map(Result::ok)
        .map(|metadata| (metadata.dev(), metadata.ino()))
        .collect();

    let mut pending = path.to_path_buf();
    'resolve: for _ in 0..=32 {
        let mut resolved = PathBuf::new();
        let mut components = pending.components();
        while let Some(component) = components.next() {
            match component {
                Component::ParentDir if resolved.parent().is_some() => {
                    resolved.pop();
                }
                Component::ParentDir => {}
                _ => resolved.push(component),
            }
            if denied.iter().any(|path| {
                !path.as_os_str().is_empty() && resolved.starts_with(path)
            }) {
                return None;
            }
            let metadata = resolved.symlink_metadata().ok()?;
            if denied_nodes.contains(&(metadata.dev(), metadata.ino())) {
                return None;
            }
            if metadata.is_symlink() {
                let target = resolved.read_link().ok()?;
                resolved.pop();
                pending = resolved.join(target).join(components.as_path());
                continue 'resolve;
            }
            if !components.as_path().as_os_str().is_empty()
                && !metadata.is_dir()
            {
                return None;
            }
        }

        let socket = resolved.canonicalize().ok()?;
        let metadata = socket.symlink_metadata().ok()?;
        // Darwin caps sun_path at 104 bytes including the terminating NUL.
        return (socket.to_str()?.len() < 104
            && metadata.file_type().is_socket()
            && (metadata.dev(), metadata.ino())
                == (original.dev(), original.ino())
            && !denied_nodes.contains(&(metadata.dev(), metadata.ino())))
        .then_some(socket);
    }
    None
}

/// Let Claude use the macOS Keychain services for its OAuth credential.
/// Claude Code keeps that credential outside `~/.claude`; exposing only the
/// state directory leaves it looking logged out. These services are limited
/// to normal Claude agent-state launches.
fn push_claude_keychain_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled()
        || !config.agent_state_enabled()
        || !config.has_harness("claude")
    {
        return;
    }

    profile.push_str(
        "; Claude Code OAuth credential lookup through macOS Keychain\n\
         (allow mach-lookup (global-name \"com.apple.securityd.xpc\"))\n\
         (allow mach-lookup (global-name \"com.apple.SecurityServer\"))\n",
    );
}

/// Emit an allow/deny rule for a single host path. Uses `subpath` if
/// the path is (or will be) a directory, otherwise `literal`. This is
/// the helper that used to be open-coded four times inside
/// generate_sbpl_profile.
fn push_path_rule(profile: &mut String, verb: &str, action: &str, path: &Path) {
    let canonical = canonicalize_or_keep(path);
    let escaped = sbpl_escape(canonical.to_string_lossy().as_ref());
    let pattern = if canonical.is_dir() || !canonical.exists() {
        "subpath"
    } else {
        "literal"
    };
    profile.push_str(&format!("({verb} {action} ({pattern} \"{escaped}\"))\n"));
}

/// Grant read-metadata on every directory above an allowed path.
///
/// Seatbelt resolves a path one component at a time, so an allowed leaf stays
/// unreachable unless each directory above it can be `stat`ed. The allow-list
/// names leaves, never the chain to them, and nothing else supplies it. The
/// clearest symptom is that no Node script can run inside the mounted project:
///
/// ```text
/// $ node script.js
/// Error: EPERM: operation not permitted, lstat '/Users'
///     at Object.realpathSync (node:fs)
/// ```
///
/// `node -e` works, because it never resolves an entry file. The same applies
/// to any tool that calls `realpath(3)` on its own argv\[0\] or entry point.
///
/// `(literal ...)` on a directory grants `stat()` of that node alone — not
/// listing it, and not reaching anything inside it. Verified against the
/// shipped profile: `ls /Users`, `ls ~`, `stat ~/.ssh/config`,
/// `stat ~/.aws/credentials` and `stat ~/.oci` all stay denied; the only new
/// answer is the existence and mtime of directories the profile already
/// grants access underneath.
///
/// Emitted before the deny-list so an explicit `--deny-path` on one of these
/// directories still wins.
fn push_ancestor_metadata_rules(profile: &mut String, read_paths: &[PathBuf]) {
    let root = Path::new("/");
    let mut seen: Vec<PathBuf> = Vec::new();
    for path in read_paths {
        let mut cur = path.parent();
        while let Some(dir) = cur {
            if dir == root {
                break;
            }
            if !seen.contains(&dir.to_path_buf()) {
                seen.push(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    seen.sort();
    for dir in seen {
        let escaped = sbpl_escape(dir.to_string_lossy().as_ref());
        profile.push_str(&format!(
            "(allow file-read-metadata (literal \"{escaped}\"))\n"
        ));
    }
}

/// Let a sandboxed process follow the `xcode-select` links that exist: read
/// the link itself, and stat() the directories above it.
fn push_developer_dir_link_rules(
    profile: &mut String,
    links: &[impl AsRef<Path>],
) {
    let links: Vec<PathBuf> = links
        .iter()
        .map(|link| link.as_ref().to_path_buf())
        .filter(|link| link.is_symlink())
        .collect();
    for link in &links {
        let escaped = sbpl_escape(link.to_string_lossy().as_ref());
        profile
            .push_str(&format!("(allow file-read* (literal \"{escaped}\"))\n"));
    }
    push_ancestor_metadata_rules(profile, &links);
}

/// Grant read-metadata on a path that *is* a symlink, using the path as
/// given rather than its resolved target.
///
/// `push_path_rule` canonicalizes, so a symlink only ever reaches the profile
/// as the thing it points at. Seatbelt checks read-metadata on the symlink
/// node itself while resolving a path, so the allowed target stays
/// unreachable through the path callers actually walk. For a PATH entry that
/// is fatal in a quiet way: `command_paths_under` picks
/// `~/.local/bin/<tool>`, the profile only names its target, `execvp` cannot
/// see the entry, and exec falls through to whatever build of the same tool
/// sits further down PATH inside an already-readable prefix such as
/// `/opt/homebrew/bin` -- so the sandbox runs a binary it never vetted.
///
/// Metadata on the node grants stat() of the link itself, never its contents.
fn push_symlink_node_rule(profile: &mut String, path: &Path) {
    let is_symlink = path
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if !is_symlink {
        return;
    }
    // Resolve the ancestors but keep the final component as written: the
    // kernel matches rules against the path it has already resolved, so a
    // wholly raw literal misses whenever a directory above the link is
    // itself a symlink (a PATH entry under /var, say), while a wholly
    // canonical one collapses onto the target and misses the node.
    let Some(node) = symlink_node_rule_path(path) else {
        return;
    };
    let escaped = sbpl_escape(node.to_string_lossy().as_ref());
    profile.push_str(&format!(
        "(allow file-read-metadata (literal \"{escaped}\"))\n"
    ));
}

/// The path a symlink node must be named by in the profile: its parent
/// canonicalized, its own name left alone.
fn symlink_node_rule_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let name = path.file_name()?;
    Some(canonicalize_or_keep(parent).join(name))
}

/// The symlinks on the way to each map that `macos_read_paths` grants, the
/// map's own path included. The read grant names only the resolved path,
/// so a map reached through a link stays unreachable without these.
///
/// The walk stops at the first link under a deny. In Seatbelt a
/// `file-read-metadata` allow outranks a `file-read*` deny, wherever each
/// sits in the profile, so a rule for that link would undo the deny for it.
fn map_symlink_nodes(config: &Config, deny_paths: &[PathBuf]) -> Vec<PathBuf> {
    // A deny that names a link covers the link, as named here, and its
    // target.
    let denied: Vec<PathBuf> = deny_paths
        .iter()
        .filter(|path| !path.as_os_str().is_empty())
        .flat_map(|path| {
            let node = symlink_node_rule_path(path)
                .unwrap_or_else(|| path.to_path_buf());
            [node, canonicalize_or_keep(path)]
        })
        .collect();
    let ro_sources = config
        .ro_maps
        .iter()
        .map(|map| crate::config::map_source(map))
        .chain(config.overlay_maps.iter().cloned())
        .filter(|source| super::path_exists(source));
    let sources = config
        .rw_maps
        .iter()
        .map(|map| crate::config::map_source(map))
        .chain(ro_sources);
    let mut nodes = Vec::new();
    for source in sources {
        for node in symlink_nodes(&source) {
            if denied.iter().any(|path| node.starts_with(path)) {
                break;
            }
            // push_file_read_section already names these three.
            let static_link = ["/etc", "/tmp", "/var"]
                .iter()
                .any(|link| node == Path::new(link));
            if !static_link && !nodes.contains(&node) {
                nodes.push(node);
            }
        }
    }
    nodes
}

/// Every symlink met while resolving `path`, named the way Seatbelt checks
/// it: the resolved directory above it, then its own name. The walk stops
/// where the lookup would fail: at a component that does not exist, or at
/// one that is not a directory with more of the path still to go.
fn symlink_nodes(path: &Path) -> Vec<PathBuf> {
    use std::path::Component;

    let mut nodes = Vec::new();
    if !path.is_absolute() {
        return nodes;
    }
    let mut pending = path.to_path_buf();
    // Darwin follows at most 32 links (MAXSYMLINKS) in one lookup.
    'resolve: for _ in 0..=32 {
        let mut resolved = PathBuf::new();
        let mut components = pending.components();
        while let Some(component) = components.next() {
            if component == Component::ParentDir {
                resolved.pop();
            } else {
                resolved.push(component);
            }
            let Ok(metadata) = resolved.symlink_metadata() else {
                break 'resolve;
            };
            if metadata.is_symlink() {
                let Ok(target) = resolved.read_link() else {
                    break 'resolve;
                };
                nodes.push(resolved.clone());
                resolved.pop();
                pending = resolved.join(target).join(components.as_path());
                continue 'resolve;
            }
            if !components.as_path().as_os_str().is_empty()
                && !metadata.is_dir()
            {
                break 'resolve;
            }
        }
        break;
    }
    nodes
}

/// Sections that don't depend on filesystem policy. Always emitted first so
/// the file structure is predictable across modes.
fn push_static_sections(
    profile: &mut String,
    allow_host_ipc: bool,
    sandbox_tty: Option<&Path>,
) {
    profile.push_str("; Process operations\n");
    profile.push_str("(allow process-exec)\n");
    profile.push_str("(allow process-fork)\n");
    profile.push_str("(allow process-info* (target same-sandbox))\n");
    // Signalling stays inside the sandbox. A fork-pool test runner (vitest,
    // jest, pytest-xdist) kills its own workers to shut down, and with no
    // signal rule at all that kill(2) is EPERM: the suite finishes and then
    // hangs, or reports a teardown error. `same-sandbox` cannot reach a host
    // process, so this is not the broad `(allow signal)` the host-IPC opt-in
    // below grants — same split already applied to `process-info*` above.
    profile.push_str("(allow signal (target same-sandbox))\n");
    profile.push_str("(allow sysctl-read)\n\n");

    profile.push_str("; IPC and Mach\n");
    // Minimal literal bootstrap services required to exec an ordinary
    // dynamically linked command. A global `(allow mach-lookup)` would
    // expose arbitrary host services; only these two literals are
    // permitted by default:
    // - com.apple.cfprefsd.daemon: CFPreferences lookups nearly every
    //   Apple-linked binary performs during startup (locale, system
    //   directories, tool settings); hard failures abort some tools.
    // - com.apple.system.logger: the unified logging service (os_log)
    //   that libSystem itself initializes at exec.
    for service in ["com.apple.cfprefsd.daemon", "com.apple.system.logger"] {
        profile.push_str(&format!(
            "(allow mach-lookup (global-name \"{service}\"))\n"
        ));
    }
    profile.push('\n');

    if allow_host_ipc {
        // Explicit compatibility opt-in; nothing in this block is ever
        // allowed by default because each rule is a broad host-IPC
        // surface that escapes the file policy:
        // - signal: signaling host processes outside the sandbox
        // - ipc-posix-shm*: reading/writing/creating host-visible
        //   POSIX shared-memory segments
        // - ipc-posix-sem: host POSIX named semaphores
        // - mach-lookup: every host bootstrap service
        // - mach-host*: host statistics and privilege ports
        // - file-ioctl / iokit-open: device ioctls and IOKit drivers
        profile.push_str("; Explicit macOS host IPC compatibility opt-in\n");
        profile.push_str("(allow signal)\n");
        profile.push_str("(allow ipc-posix-shm-read-data)\n");
        profile.push_str("(allow ipc-posix-shm-write-data)\n");
        profile.push_str("(allow ipc-posix-shm-read-metadata)\n");
        profile.push_str("(allow ipc-posix-shm-write-create)\n");
        profile.push_str("(allow ipc-posix-sem)\n");
        profile.push_str("(allow mach-lookup)\n");
        profile.push_str("(allow mach-host*)\n");
        profile.push_str("(allow file-ioctl)\n");
        profile.push_str("(allow iokit-open)\n");
        profile.push('\n');
    }

    profile.push_str("; Pseudo-terminal\n");
    profile.push_str("(allow pseudo-tty)\n");
    profile
        .push_str("(allow file-read* file-write* (literal \"/dev/ptmx\"))\n");
    // Read/write is scoped to this run's own terminals, not every
    // /dev/ttysN (advisory GHSA-w976-gw52-hvx2 #4). A blanket
    // `^/dev/ttys[0-9]+` let a sandboxed process open and WRITE another of
    // the user's terminals by path — escape sequences straight past the PTY
    // output filter. `/dev/tty` is always the caller's own controlling
    // terminal (writing it is writing your own screen), and the allocated
    // PTY below is this run's. Inherited stdio fds keep working regardless,
    // since SBPL checks file-read*/file-write* at open(), not on an already
    // open descriptor.
    profile.push_str("(allow file-read* file-write* (literal \"/dev/tty\"))\n");
    if let Some(tty) = sandbox_tty {
        profile.push_str(&format!(
            "(allow file-read* file-write* (literal \"{}\"))\n",
            sbpl_path(tty)
        ));
    }
    // Terminal ioctl, scoped to the one PTY ai-jail allocated for this
    // child.
    //
    // Without any grant, every ioctl on the child's own controlling
    // terminal -- including TIOCGETD/TIOCSETA, which Node's
    // tty.setRawMode() and libc's stty/tcsetattr need -- is denied under
    // (deny default), and the agent cannot put its stdin into raw mode.
    //
    // The obvious rule, a regex over ^/dev/ttys[0-9]+, would also cover
    // every *other* terminal this user has open. SBPL cannot filter by
    // ioctl request number, so that would hand the sandbox TIOCSTI on
    // those devices -- injecting keystrokes into another of the user's
    // shells, which is a straightforward escape. Linux denies TIOCSTI
    // through seccomp; macOS has no equivalent, so the grant is narrowed
    // by path instead. When ai-jail is not proxying a PTY the child is
    // talking to the host's own terminal, and no grant is emitted at all.
    if let Some(tty) = sandbox_tty {
        profile.push_str(&format!(
            "(allow file-ioctl (literal \"{}\"))\n",
            sbpl_path(tty)
        ));
    }
    // /dev/ptmx stays allowed so the sandbox can allocate its own PTYs.
    profile.push_str("(allow file-ioctl (literal \"/dev/ptmx\"))\n\n");

    profile.push_str("; Standard devices\n");
    profile.push_str("(allow file-write* (literal \"/dev/null\"))\n");
    profile.push_str("(allow file-write* (literal \"/dev/zero\"))\n");
    profile.push_str("(allow file-write* (literal \"/dev/random\"))\n");
    profile.push_str("(allow file-write* (literal \"/dev/urandom\"))\n\n");

    profile.push('\n');
}

fn push_network_section(
    profile: &mut String,
    config: &Config,
    proxy_port: Option<u16>,
) {
    match config.network_mode() {
        crate::config::NetworkMode::Full if !config.lockdown_enabled() => {
            // Full network can exfiltrate every file this profile
            // permits reading.
            profile.push_str("; Network\n");
            profile.push_str("(allow network-outbound)\n");
            profile.push_str("(allow network-inbound)\n");
            profile.push_str("(allow network-bind)\n");
            profile.push_str("(allow system-socket)\n\n");
        }
        crate::config::NetworkMode::Filtered => {
            // Filtered egress: no blanket network rules, no inbound or
            // bind -- the only reachable endpoint is the outer proxy's
            // loopback port, and the proxy decides which CONNECT
            // targets are allowed (the same rule shape Anthropic's
            // sandbox-runtime ships). Without a started proxy there is
            // nothing to name, and deny-default keeps every network
            // operation refused.
            if let Some(port) = proxy_port {
                profile.push_str("; Filtered egress: CONNECT proxy only\n");
                profile.push_str(&format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))\n\n"
                ));
            }
            // --allow-loopback-listen: let the sandboxed process bind and
            // accept on loopback while egress stays filtered, for tools that
            // start a local server on 127.0.0.1 (issue #213). Off by default
            // and dropped under --lockdown; scoped to localhost so it never
            // opens a routable listener. Seatbelt shares the host network
            // stack, so this is the host's loopback -- the opt-in the user
            // accepts instead of --network, which would drop egress
            // filtering entirely.
            if config.allow_loopback_listen_enabled()
                && !config.lockdown_enabled()
            {
                profile
                    .push_str("; Loopback listen (--allow-loopback-listen)\n");
                profile.push_str(
                    "(allow network-bind (local ip \"localhost:*\"))\n",
                );
                profile.push_str(
                    "(allow network-inbound (local ip \"localhost:*\"))\n\n",
                );
            }
        }
        _ => {}
    }
    // This explicit host-loopback grant is independent of general egress.
    // It must still work when the rest of the jail is offline.
    if config.allow_loopback_connect_enabled() {
        profile
            .push_str("; Host loopback connect (--allow-loopback-connect)\n");
        profile.push_str(
            "(allow network-outbound (remote ip \"localhost:*\"))\n\n",
        );
    }
    push_forward_ports_section(profile, config);
}

/// `--forward-port`: Seatbelt shares the host's network stack, so each
/// forward is one outbound rule naming the port, not a relay.
fn push_forward_ports_section(profile: &mut String, config: &Config) {
    let ports = config.forward_ports();
    if ports.is_empty() {
        return;
    }
    profile.push_str("; Forwarded host loopback ports (--forward-port)\n");
    for port in ports {
        profile.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }
    profile.push('\n');
}

/// Codex 0.16x moved the interactive client onto a persistent app-server
/// daemon. Its control plane is a Unix socket, so Seatbelt classifies the
/// connection as `network-outbound` even though no network access is wanted.
/// Allow only Codex's own control socket when its trusted agent state is
/// mounted; do not widen the sandbox to arbitrary Unix sockets or TCP. The
/// daemon creates its socket after the profile is built, so the canonical
/// target is not always available yet. Its per-user runtime path is stable
/// even though the socket's hash changes between starts.
fn push_codex_control_socket_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled()
        || !config.agent_state_enabled()
        || !config.has_harness("codex")
    {
        return;
    }

    let socket = super::home_dir()
        .join(".codex/app-server-control/app-server-control.sock");
    // The daemon exposes this as a symlink into its per-user runtime
    // directory. Seatbelt evaluates the resolved Unix-socket endpoint, so
    // matching only the symlink path still produces EPERM on connect().
    let socket = canonicalize_or_keep(&socket);
    let escaped = sbpl_escape(socket.to_string_lossy().as_ref());
    profile.push_str("; Codex app-server daemon control socket\n");
    profile.push_str("(allow system-socket (socket-domain AF_UNIX))\n");
    profile.push_str(&format!(
        "(allow network-outbound (remote unix-socket (path-literal \"{escaped}\")))\n\n"
    ));
    let uid = unsafe { nix::libc::getuid() };
    profile.push_str(&format!(
        "(allow network-outbound (remote unix-socket \
         (path-regex #\"^/private/tmp/codex-daemon-{uid}/[0-9a-f]+$\")))\n\n"
    ));
    profile.push_str(&format!(
        "(allow network-bind (local unix-socket \
         (path-regex #\"^/private/tmp/codex-daemon-{uid}/[0-9a-f]+$\")))\n\n"
    ));
}

/// `--ssh` and selected-key SSH. OpenSSH looks up the current user before
/// anything else and exits with "No user exists for uid N" when the directory
/// service is denied, so allow that one service whenever full or selected-key
/// SSH is active outside lockdown and browser mode (unless Codex's section
/// already emitted it). For `--ssh`, the ambient host agent is a Unix socket,
/// which Seatbelt checks as `network-outbound` against the resolved path: name
/// that one path so the agent remains reachable when the network is filtered or
/// off.
fn push_ssh_section(
    profile: &mut String,
    config: &Config,
    ssh_agent: Option<&Path>,
) {
    if !ssh_directory_lookup_active(config) {
        return;
    }
    if !config.has_harness("codex") {
        profile.push_str(
            "; OpenSSH user lookup (--ssh / selected-key SSH)\n\
             (allow mach-lookup \
             (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\n",
        );
    }
    if ssh_active(config)
        && let Some(socket) = ssh_agent.and_then(Path::to_str)
    {
        let escaped = sbpl_escape(socket);
        profile.push_str("; Host SSH agent (--ssh)\n");
        profile.push_str("(allow system-socket (socket-domain AF_UNIX))\n");
        profile.push_str(&format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{escaped}\")))\n\n"
        ));
    }
}

/// `--ssh` applies outside lockdown and browser mode, as on Linux.
fn ssh_active(config: &Config) -> bool {
    config.ssh_enabled()
        && !config.lockdown_enabled()
        && config.browser_profile().is_none()
}

fn ssh_directory_lookup_active(config: &Config) -> bool {
    let selected_key_ssh = config
        .env_pass
        .iter()
        .any(|entry| crate::ssh_restricted::is_runtime_env(entry));
    (config.ssh_enabled() || selected_key_ssh)
        && !config.lockdown_enabled()
        && config.browser_profile().is_none()
}

/// `--macos-chromium`: the Chromium browser process registers a bootstrap
/// service named `<bundle id>.MachPortRendezvousServer.<pid>` and its child
/// processes look it up to receive their ports. Without both rules the
/// browser dies with SIGTRAP (registration denied) or hangs (children cannot
/// find the server). `--macos-host-ipc` does not help: it grants every
/// lookup but no `mach-register`. Only the rendezvous names are opened;
/// every other host service stays denied.
fn push_chromium_rendezvous_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled() || !config.macos_chromium_enabled() {
        return;
    }

    let name = "(global-name-regex #\"^[A-Za-z0-9._-]+\\.\
                MachPortRendezvousServer\\.[0-9]+$\")";
    profile.push_str("; Chromium Mach rendezvous (--macos-chromium)\n");
    profile.push_str(&format!("(allow mach-register {name})\n"));
    profile.push_str(&format!("(allow mach-lookup {name})\n\n"));
}

/// Native clipboard access without the broad host IPC compatibility rules.
/// `pbcopy` also queries `com.apple.lsd.mapdb` (LaunchServices UTI mapping)
/// when writing to the pasteboard; denying it leaves the clipboard cleared
/// (#257).
fn push_pasteboard_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled() || !config.macos_pasteboard_enabled() {
        return;
    }
    profile.push_str("; Native macOS clipboard (--macos-pasteboard)\n");
    profile.push_str(
        "(allow mach-lookup\n\
         \x20 (global-name \"com.apple.pasteboard.1\")\n\
         \x20 (global-name \"com.apple.lsd.mapdb\"))\n\n",
    );
}

/// `--macos-trustd`: Go's crypto/x509 and Security.framework TLS clients
/// (e.g. `gh`) hand certificate chains to `trustd` for evaluation. With the
/// lookup denied, verification fails with `OSStatus -26276` even though the
/// network itself works. Only that one service is opened; the broad
/// `--macos-host-ipc` rules stay off.
fn push_trustd_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled() || !config.macos_trustd_enabled() {
        return;
    }

    profile.push_str("; macOS trust evaluation (--macos-trustd)\n");
    profile.push_str(
        "(allow mach-lookup (global-name \"com.apple.trustd.agent\"))\n\n",
    );
}

/// `--allow-pty`: cover the PTY slave nodes a sandboxed process allocates at
/// runtime (`expect`, `script`, terminal multiplexers, `xcodebuild` driving
/// an iOS Simulator), whose `/dev/ttysNNN` number is unknown when this
/// profile is built. The scoped literal in `push_static_sections` only covers
/// the single PTY ai-jail itself allocated; SBPL cannot scope a rule to the
/// sandbox's own process tree, so reaching arbitrary runtime PTYs needs the
/// blanket `^/dev/ttys[0-9]+$` regex that advisory GHSA-w976-gw52-hvx2 #4
/// removed from the default (it also grants write/TIOCSTI on the user's other
/// terminals). It is therefore off by default and dropped under `--lockdown`.
/// It is still far narrower than the only previous workaround,
/// `rw_maps = ["/dev"]`, which makes every device node writable (issue #209).
fn push_allow_pty_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled() || !config.allow_pty_enabled() {
        return;
    }

    profile.push_str("; Runtime-allocated PTYs (--allow-pty)\n");
    profile.push_str(
        "(allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+$\"))\n",
    );
    profile.push_str("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))\n\n");
}

/// Codex initializes managed preferences and system services before it
/// authenticates. Keychain access remains tied to the agent-state grant.
fn push_codex_mach_section(profile: &mut String, config: &Config) {
    if config.lockdown_enabled() || !config.has_harness("codex") {
        return;
    }

    profile.push_str("; Codex app-server system services\n");
    for service in [
        "com.apple.cfprefsd.agent",
        "com.apple.trustd.agent",
        "com.apple.SystemConfiguration.configd",
        "com.apple.system.notification_center",
        "com.apple.system.opendirectoryd.libinfo",
    ] {
        profile.push_str(&format!(
            "(allow mach-lookup (global-name \"{service}\"))\n"
        ));
    }
    if config.agent_state_enabled() {
        profile.push_str(
            "(allow mach-lookup (global-name \"com.apple.SecurityServer\"))\n",
        );
    }
    profile.push('\n');

    // CFPreferences uses shared memory for managed and per-user defaults.
    // Codex 0.162.1 fails account/read when Seatbelt denies these two names.
    let uid = unsafe { nix::libc::getuid() };
    for name in [
        format!("apple.cfprefs.{uid}v1"),
        "apple.cfprefs.daemonv1".into(),
    ] {
        profile.push_str(&format!(
            "(allow ipc-posix-shm-read-data (ipc-posix-name \"{name}\"))\n"
        ));
        profile.push_str(&format!(
            "(allow ipc-posix-shm-write-data (ipc-posix-name \"{name}\"))\n"
        ));
    }
    profile.push('\n');
}

fn push_file_read_section(
    profile: &mut String,
    config: &Config,
    project_dir: &Path,
    deny_paths: &[PathBuf],
    user_deny_paths: &[PathBuf],
    credentials: &[PathBuf],
    is_claude: bool,
) {
    profile.push_str("; File reads: explicit allow-list\n");
    // dyld needs the root node to resolve absolute paths. This literal rule
    // does not grant any filesystem subtree.
    profile.push_str("(allow file-read* (literal \"/\"))\n");
    // On macOS /etc, /var and /tmp are symlinks into /private. Seatbelt runs a
    // read-metadata check on every component while resolving a path, and the
    // allow-list below only ever names resolved targets (push_path_rule
    // canonicalizes), so without these literals each allowed subtree stays
    // unreachable through the path programs actually use. That breaks
    // getaddrinfo (no DNS) and the TLS trust store at /etc/ssl/cert.pem, and
    // Node refuses to boot from a cwd that resolves through /private.
    // `(literal ...)` grants stat() on those exact nodes only -- never their
    // contents -- so it does not widen the read allow-list or the deny-list.
    profile.push_str(
        "(allow file-read-metadata (literal \"/private\") (literal \"/etc\") \
         (literal \"/var\") (literal \"/tmp\") (literal \"/private/tmp\") \
         (literal \"/private/var\"))\n",
    );
    // Since Catalina, /bin/sh consults /var/select/sh (resolved through
    // /private) to pick its real shell, bash vs zsh. Without these two
    // literals every hook shell exits EPERM before it can exec.
    profile.push_str(
        "(allow file-read-metadata (literal \"/private/var/select\"))\n",
    );
    profile
        .push_str("(allow file-read* (literal \"/private/var/select/sh\"))\n");
    // /usr/bin/git, clang, make, python3 and the like are stubs that look up
    // the selected developer directory through these links, and fail when one
    // of them exists but cannot be read. This allows only the links and
    // stat() of the directories above them; macos_read_paths grants the
    // bundle of a selected Xcode.app.
    push_developer_dir_link_rules(profile, DEVELOPER_DIR_LINKS);
    if is_claude {
        // /tmp is a symlink into /private/tmp; push_path_rule
        // canonicalizes every path it emits, so the write grant for
        // Claude Code's /tmp/claude-<uid> below never covers the /tmp
        // symlink node itself -- only its resolved target. Resolving
        // a symlink needs a separate kernel read-metadata check on
        // the symlink node, so without this, the mkdir Claude Code
        // does via the literal "/tmp/..." path (not "/private/tmp/...")
        // still gets EPERM even with the write rule below in place.
        profile.push_str("(allow file-read* (literal \"/tmp\"))\n");
        // The write grant in push_file_write_section is not enough: Claude Code
        // reads its session and tool-output state back from this directory, and
        // Node's recursive mkdir stat()s the path to confirm it is a directory,
        // so a write-only grant fails at startup with
        //   EEXIST: file already exists, mkdir '/tmp/claude-<uid>'
        // once the directory exists.
        let uid = unsafe { nix::libc::getuid() };
        profile.push_str(&format!(
            "(allow file-read* (subpath \"/private/tmp/claude-{uid}\"))\n"
        ));
        // Claude Code also drops a /tmp/claude-<random-4-hex>-cwd marker
        // file loose in /tmp on every Bash tool call
        // (anthropics/claude-code#8856). The per-uid grants here can
        // never match it -- it has no uid component -- so it needs its
        // own hex-scoped regex. This section grants only the read: the
        // write half lives in push_file_write_section, which is the one
        // place lockdown gates host file-write allowances.
        profile.push_str(
            "(allow file-read* \
             (regex #\"^/private/tmp/claude-[0-9a-f]+-cwd$\"))\n",
        );
    }
    let read_paths = macos_read_paths(config, project_dir);
    for rd_path in &read_paths {
        push_path_rule(profile, "allow", "file-read*", rd_path);
    }
    // macos_read_paths canonicalizes, which is what dedupes the rules but
    // also loses every symlink node on the way to the command. Re-walk the
    // raw paths so the PATH entry itself stays resolvable.
    if !config.lockdown_enabled() {
        for p in super::command_paths_under(config, Path::new("/")) {
            push_symlink_node_rule(profile, &p);
        }
    }
    // Maps lose their symlink nodes the same way. The child opens a map by
    // the path the user gave, and that path is often a link a dotfile
    // manager made, such as `~/.gitconfig`.
    let map_links = map_symlink_nodes(config, deny_paths);
    for link in &map_links {
        let escaped = sbpl_escape(link.to_string_lossy().as_ref());
        profile.push_str(&format!(
            "(allow file-read-metadata (literal \"{escaped}\"))\n"
        ));
    }
    let walked: Vec<PathBuf> =
        read_paths.iter().chain(&map_links).cloned().collect();
    push_ancestor_metadata_rules(profile, &walked);
    profile.push('\n');
    for deny_path in deny_paths {
        push_path_rule(profile, "deny", "file-read*", deny_path);
    }
    // Credential grants that sit inside a still-denied built-in subtree
    // need both their leaf allow and their ancestor read-metadata literals
    // re-emitted AFTER the denies: SBPL is last-match-wins, and `(deny
    // file-read* (subpath ".../.docker"))` covers `file-read-metadata` on
    // `.docker` itself, which otherwise blocks traversal to `config.json`.
    // Explicit user hides, masks, and deny-paths on the credential or any
    // of its ancestors still win.
    let mut allowed_credentials = Vec::new();
    for path in credentials {
        let canonical = canonicalize_or_keep(path);
        let user_denied =
            user_deny_paths.iter().any(|d| canonical.starts_with(d));
        if !deny_paths.contains(path) && !user_denied {
            push_path_rule(profile, "allow", "file-read*", path);
            allowed_credentials.push(canonical);
        }
    }
    if !allowed_credentials.is_empty() {
        push_ancestor_metadata_rules(profile, &allowed_credentials);
    }
    profile.push('\n');
}

/// The jail-owned dependency caches. Unlike a map, these paths are not
/// resolved, here or to validate them: a link that a jail left in the store
/// grants nothing and refuses nothing.
fn push_dependency_cache_section(
    profile: &mut String,
    caches: &super::cache_redirect::CachePlan,
) {
    let writable = caches.writable_paths();
    if writable.is_empty() {
        return;
    }
    profile.push_str("; Jail-owned dependency caches\n");
    for path in &writable {
        let filter = cache_filter(path);
        profile.push_str(&format!("(allow file-read* file-write* {filter})\n"));
    }
    push_ancestor_metadata_rules(profile, &writable);
    profile.push('\n');
}

/// These also apply where a broader rule makes the store writable.
fn push_dependency_cache_denies(
    profile: &mut String,
    caches: &super::cache_redirect::CachePlan,
) {
    for path in caches.blocked_paths() {
        let filter = cache_filter(&path);
        profile.push_str(&format!("(deny file-write* {filter})\n"));
    }
}

/// Keep the session scratch directory where it is. ai-jail removes caches and
/// browser state in it by path when the launch ends, so a link in its place
/// would make it remove something else. What is inside stays writable.
fn push_session_tmpdir_deny(profile: &mut String) {
    if let Some(tmpdir) = macos_session_tmpdir_path() {
        profile.push_str(&format!(
            "(deny file-write* (literal \"{}\"))\n",
            sbpl_path(&tmpdir)
        ));
    }
}

/// A path in the dependency caches, where `*` stands for any part of a name.
fn cache_filter(path: &Path) -> String {
    let path = path.to_string_lossy();
    if !path.contains('*') {
        return format!("(subpath \"{}\")", sbpl_escape(&path));
    }
    let parts: Vec<_> = path.split('*').map(sbpl_regex_escape).collect();
    sbpl_regex(&format!("^{}(/|$)", parts.join("[^/]*")))
}

fn push_file_write_section(
    profile: &mut String,
    lockdown: bool,
    writable_paths: &[PathBuf],
    atomic_paths: &[PathBuf],
    deny_paths: &[PathBuf],
    is_claude: bool,
) {
    if lockdown {
        for deny_path in deny_paths {
            push_path_rule(profile, "deny", "file-write*", deny_path);
        }
        profile.push_str("; Lockdown: no host file-write allowances\n\n");
        return;
    }
    profile.push_str("; File writes: allow specific paths\n");
    for wr_path in writable_paths {
        push_path_rule(profile, "allow", "file-write*", wr_path);
    }
    if is_claude {
        // Claude Code hardcodes a working directory at
        // /tmp/claude-<uid> (session/tool-output scratch state) and
        // creates it unconditionally at startup -- ignoring $TMPDIR,
        // which is otherwise how this sandbox hands out scratch
        // space (see macos_session_tmpdir). Without *some* write
        // access to that exact path, that first mkdir throws and
        // Claude Code never gets past its own startup, regardless of
        // --rw-map:
        //   EPERM: operation not permitted, mkdir '/tmp/claude-501'
        // Scoped to this user's own directory (not `claude-[0-9]+`,
        // which would also cover another account's scratch dir on a
        // shared machine) and not a general /private/tmp grant, so it
        // doesn't require -- or interact with -- --rw-map /tmp at all.
        let uid = unsafe { nix::libc::getuid() };
        profile.push_str(&format!(
            "(allow file-write* (regex #\"^/private/tmp/claude-{uid}(/.*)?$\"))\n"
        ));
        // The /tmp/claude-<random-4-hex>-cwd marker file from
        // anthropics/claude-code#8856 (see the read section, which
        // grants the read half) is written, not just read, so the write
        // side needs the same hex-scoped regex -- the per-uid regex
        // above cannot match it. Keeping the write grant here, not in
        // the read section, is what keeps it under lockdown's
        // early-return above.
        profile.push_str(
            "(allow file-read* file-write* \
             (regex #\"^/private/tmp/claude-[0-9a-f]+-cwd$\"))\n",
        );
    }
    if !atomic_paths.is_empty() {
        profile.push('\n');
        profile.push_str(
            "; Atomic-write paths (literal + bounded temp siblings)\n",
        );
        for ap in atomic_paths {
            let canonical = canonicalize_or_keep(ap);
            let path_str = canonical.to_string_lossy();
            let escaped = sbpl_escape(&path_str);
            profile.push_str(&format!(
                "(allow file-write* (literal \"{escaped}\"))\n"
            ));
            let regex_escaped = sbpl_regex_escape(&path_str);
            let siblings = format!(
                "^{regex_escaped}(\\.tmp\\.[0-9]+\\.[0-9a-f]+|\\.lock)$"
            );
            profile.push_str(&format!(
                "(allow file-write* {})\n",
                sbpl_regex(&siblings)
            ));
        }
    }
    for deny_path in deny_paths {
        push_path_rule(profile, "deny", "file-write*", deny_path);
    }
    profile.push('\n');
}

/// Opt-in write protection (`--protect-git-metadata`) for `.git`,
/// `.git/commondir`, `.git/hooks`, `.git/config`, `config.worktree`,
/// `.git/modules/**`, `.git/worktrees/**`, and `.gitmodules` inside the
/// writable project (and any validated linked-worktree metadata directories
/// when `--worktree` is active). Uses SBPL path regexes so not-yet-created
/// files, linked-worktree and submodule `.git` pointer files, and `.git`
/// directory renames inside the project remain covered, plus literal write
/// denies pinning existing submodule and worktree git directories against
/// directory-swap renames.
fn push_git_metadata_write_denies(
    profile: &mut String,
    config: &Config,
    project_dir: &Path,
    lockdown: bool,
) {
    if lockdown || !config.protect_git_metadata_enabled() {
        return;
    }
    let canonical_project = canonicalize_or_keep(project_dir);
    let proj = sbpl_regex_escape(canonical_project.to_string_lossy().as_ref());
    let proj = proj.trim_end_matches('/');
    profile
        .push_str("; Git metadata write protection (--protect-git-metadata)\n");
    profile.push_str(&format!(
        "(deny file-write*\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {})\n",
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/commondir$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/hooks(/.*)?$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/config(\\.worktree)?$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/modules$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/modules/.*/commondir$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/modules/.*/hooks(/.*)?$")),
        sbpl_regex(&format!(
            "^{proj}/(.*/)?\\.git/modules/.*/config(\\.worktree)?$"
        )),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/worktrees$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/worktrees/.*/commondir$")),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.git/worktrees/.*/hooks(/.*)?$")),
        sbpl_regex(&format!(
            "^{proj}/(.*/)?\\.git/worktrees/.*/config(\\.worktree)?$"
        )),
        sbpl_regex(&format!("^{proj}/(.*/)?\\.gitmodules$")),
    ));
    let mut literal_pins = Vec::new();
    let dot_git = canonical_project.join(".git");
    if dot_git.is_dir() && !dot_git.is_symlink() {
        for sub_dir in super::discover_git_sub_dirs(&dot_git) {
            super::collect_ancestor_dirs_between(
                &dot_git,
                &sub_dir,
                &mut literal_pins,
            );
        }
    }
    for nested_git in
        super::discover_nested_project_git_entries(&canonical_project)
    {
        if let Some(parent) = nested_git.parent() {
            super::collect_ancestor_dirs_between(
                &canonical_project,
                parent,
                &mut literal_pins,
            );
        }
        if nested_git.is_dir() && !nested_git.is_symlink() {
            for sub_dir in super::discover_git_sub_dirs(&nested_git) {
                super::collect_ancestor_dirs_between(
                    &nested_git,
                    &sub_dir,
                    &mut literal_pins,
                );
            }
        }
    }
    for pin in &literal_pins {
        push_write_deny_literal(profile, pin);
    }
    if let Some(worktree) =
        super::discover_git_worktree_paths(config, project_dir, false)
    {
        let mut wt_pins = Vec::new();
        for dir in worktree.unique_paths() {
            let canonical_wt = canonicalize_or_keep(&dir);
            let wt = sbpl_regex_escape(canonical_wt.to_string_lossy().as_ref());
            let wt = wt.trim_end_matches('/');
            profile.push_str(&format!(
                "(deny file-write*\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {}\n  {})\n",
                sbpl_regex(&format!("^{wt}/commondir$")),
                sbpl_regex(&format!("^{wt}/hooks(/.*)?$")),
                sbpl_regex(&format!("^{wt}/config(\\.worktree)?$")),
                sbpl_regex(&format!("^{wt}/modules$")),
                sbpl_regex(&format!("^{wt}/modules/.*/commondir$")),
                sbpl_regex(&format!("^{wt}/modules/.*/hooks(/.*)?$")),
                sbpl_regex(&format!(
                    "^{wt}/modules/.*/config(\\.worktree)?$"
                )),
                sbpl_regex(&format!("^{wt}/worktrees$")),
                sbpl_regex(&format!("^{wt}/worktrees/.*/commondir$")),
                sbpl_regex(&format!("^{wt}/worktrees/.*/hooks(/.*)?$")),
                sbpl_regex(&format!(
                    "^{wt}/worktrees/.*/config(\\.worktree)?$"
                )),
            ));
            for sub_dir in super::discover_git_sub_dirs(&canonical_wt) {
                super::collect_ancestor_dirs_between(
                    &canonical_wt,
                    &sub_dir,
                    &mut wt_pins,
                );
            }
        }
        for pin in &wt_pins {
            push_write_deny_literal(profile, pin);
        }
    }
    profile.push('\n');
}

/// Add a write denial for Devin's version tree and mutable `current`
/// selector. The version tree lives inside the broadly writable Devin data
/// directory, so an ancestor RW rule alone would permit in-jail upgrades.
/// The selector is emitted as a raw final path component because resolving
/// the symlink would only protect the selected version, not replacement of
/// the selector itself.
fn devin_installation_write_denies(config: &Config) -> Vec<PathBuf> {
    if !config.has_harness("devin") {
        return Vec::new();
    }
    let Some(versions) = super::devin_installation_dir(config) else {
        return Vec::new();
    };
    let data = versions
        .parent()
        .and_then(Path::parent)
        .expect("Devin data path");
    let installation = super::devin_installation(data);
    if config.agent_state_enabled()
        && data.is_dir()
        && super::devin_state_paths(config).contains(&data.to_path_buf())
        && installation == super::DevinInstallation::Invalid
    {
        output::warn(&format!(
            "Devin: cli/_versions is missing, unreadable, or a symlink under {}; writable state sharing skipped",
            data.display()
        ));
    }
    if installation == super::DevinInstallation::Absent {
        return Vec::new();
    }
    vec![versions.clone(), versions.join("current")]
}

fn push_write_deny_literal(profile: &mut String, path: &Path) {
    let node = symlink_node_rule_path(path)
        .unwrap_or_else(|| canonicalize_or_keep(path));
    let escaped = sbpl_escape(node.to_string_lossy().as_ref());
    profile.push_str(&format!("(deny file-write* (literal \"{escaped}\"))\n"));
}

fn push_devin_installation_write_denies(
    profile: &mut String,
    paths: &[PathBuf],
) {
    if paths.is_empty() {
        return;
    }
    profile.push_str("; Devin installation stays read-only\n");
    for path in paths {
        push_path_rule(profile, "deny", "file-write*", path);
    }
    // Pin the launcher ancestor without denying writes to CLI metadata.
    let cli = paths[0].parent().expect("Devin cli path");
    push_write_deny_literal(profile, cli);
    let data = cli.parent().expect("Devin data path");
    if data.is_dir()
        && super::devin_installation(data) == super::DevinInstallation::Invalid
    {
        push_path_rule(profile, "deny", "file-write*", data);
    }
    for node in paths {
        // Preserve each final component here: canonicalizing a symlink would
        // only deny writes to its target, leaving the node replaceable.
        push_write_deny_literal(profile, node);
    }
    profile.push('\n');
}

fn docker_active(config: &Config, lockdown: bool) -> bool {
    config.docker_enabled() && config.browser_profile().is_none() && !lockdown
}

/// `--docker`. Seatbelt checks a Unix-socket connect as `network-outbound`
/// against the resolved path. Name that one socket, so the daemon stays
/// reachable when the network is filtered or off.
fn push_docker_section(profile: &mut String, socket: Option<&Path>) {
    let Some(socket) = socket else {
        return;
    };
    let escaped = sbpl_path(socket);
    profile.push_str("; Docker socket\n");
    profile.push_str(&format!("(allow file-write* (literal \"{escaped}\"))\n"));
    profile.push_str("(allow system-socket (socket-domain AF_UNIX))\n");
    profile.push_str(&format!(
        "(allow network-outbound (remote unix-socket (path-literal \"{escaped}\")))\n"
    ));
    profile.push('\n');
}

fn validated_macos_tmpdir() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    // Only Darwin's trusted, per-user root is eligible. A TMPDIR value is
    // accepted only when it canonicalizes to that exact directory.
    let length = unsafe {
        nix::libc::confstr(
            nix::libc::_CS_DARWIN_USER_TEMP_DIR,
            std::ptr::null_mut(),
            0,
        )
    };
    if length == 0 {
        return None;
    }
    let mut bytes = vec![0_u8; length as usize];
    if unsafe {
        nix::libc::confstr(
            nix::libc::_CS_DARWIN_USER_TEMP_DIR,
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    } == 0
    {
        return None;
    }
    let trusted = PathBuf::from(std::ffi::OsStr::from_bytes(
        &bytes[..bytes.len().saturating_sub(1)],
    ));
    let trusted = std::fs::canonicalize(trusted).ok()?;
    let metadata = trusted.metadata().ok()?;
    let mode = metadata.mode();
    // Darwin's mode_t is u16, so S_ISVTX must widen to match mode().
    let sticky = u32::from(nix::libc::S_ISVTX);
    let unsafe_writable = mode & 0o022 != 0 && mode & sticky == 0;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { nix::libc::geteuid() }
        || unsafe_writable
    {
        return None;
    }
    if let Some(tmpdir) = std::env::var_os("TMPDIR")
        && std::fs::canonicalize(tmpdir).ok().as_ref() != Some(&trusted)
    {
        output::warn(
            "ignoring TMPDIR that differs from Darwin's trusted per-user temporary directory",
        );
    }
    Some(trusted)
}

/// Planned per-session scratch directory inside Darwin's trusted
/// per-user temp root: `<tmp>/ai-jail-<pid>`. Resolving the profile's
/// paths must not create storage during --dry-run.
/// Allowing the whole validated root would expose every host temp
/// file to the sandbox; the child only ever sees its own session
/// subtree, and the child's TMPDIR is pointed at it in [`build`].
/// A link there is ignored, because its rules would apply to the target.
pub(super) fn macos_session_tmpdir_path() -> Option<PathBuf> {
    session_tmpdir_name().filter(|session| !session.is_symlink())
}

fn session_tmpdir_name() -> Option<PathBuf> {
    let root = validated_macos_tmpdir()?;
    Some(root.join(format!("ai-jail-{}", std::process::id())))
}

fn application_bundle_root(path: &Path) -> Option<PathBuf> {
    if !path.starts_with("/Applications") {
        return None;
    }
    let mut root = PathBuf::new();
    for component in path.components() {
        root.push(component.as_os_str());
        if component
            .as_os_str()
            .to_str()
            .is_some_and(|name| name.ends_with(".app"))
        {
            return Some(root);
        }
    }
    None
}

/// The Xcode.app selected with `xcode-select`: the whole bundle, as its tools
/// load frameworks from outside the developer directory. `None` unless every
/// existing link leads to the same `Contents/Developer` of an Xcode.app, so
/// that no other target of a link becomes readable. The standalone command
/// line tools need nothing, as /Library is readable already.
fn selected_xcode_bundle(links: &[impl AsRef<Path>]) -> Option<PathBuf> {
    let mut selected: Option<PathBuf> = None;
    for link in links {
        let link = link.as_ref();
        match std::fs::symlink_metadata(link) {
            Ok(metadata) if metadata.is_symlink() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                continue;
            }
            _ => return None,
        }
        let dir = std::fs::canonicalize(link).ok()?;
        if selected.as_ref().is_some_and(|other| *other != dir) {
            return None;
        }
        selected = Some(dir);
    }

    let dir = selected?;
    let bundle = dir.ancestors().nth(2)?;
    let is_xcode = bundle.extension().is_some_and(|ext| ext == "app")
        && dir == bundle.join("Contents/Developer")
        && dir.join("usr/bin/xcodebuild").is_file()
        && bundle.join("Contents/MacOS/Xcode").is_file();
    is_xcode.then(|| bundle.to_path_buf())
}

/// Prepare the real launch's session directory with mode 0700.
pub(super) fn macos_session_tmpdir() -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let session = session_tmpdir_name()?;
    let is_dir = || session.symlink_metadata().is_ok_and(|m| m.is_dir());
    if std::fs::create_dir(&session).is_err() && !is_dir() {
        output::warn(&format!(
            "cannot create session temp dir {}; temp access disabled",
            session.display()
        ));
        return None;
    }
    // Enforce the mode on every call: a stale directory left by an
    // earlier process that recycled this pid must not carry looser
    // group/other bits.
    let _ = std::fs::set_permissions(
        &session,
        std::fs::Permissions::from_mode(0o700),
    );
    Some(session)
}

fn format_dry_run_macos(command_line: &str, profile: &str) -> String {
    let mut out = String::new();
    out.push_str("# sandbox-exec command:\n");
    out.push_str(command_line);
    out.push('\n');
    out.push_str("\n# SBPL profile:\n");
    out.push_str(profile);
    out
}

fn macos_read_deny_paths(
    hide_dotdirs: &[String],
    exempt: &[&str],
) -> Vec<PathBuf> {
    let home = super::home_dir();

    let mut candidates: Vec<PathBuf> =
        super::denied_dotdirs(hide_dotdirs, exempt)
            .map(|name| home.join(format!(".{}", name)))
            .collect();

    candidates.extend([
        home.join("Library/Mail"),
        home.join("Library/Messages"),
        home.join("Library/Safari"),
        home.join("Library/Cookies"),
    ]);

    candidates
        .into_iter()
        .filter(|p| super::path_exists(p))
        .collect()
}

/// Command-specific agent state paths (state directories plus
/// claude's `~/.claude.json` status file) that are mounted read-write
/// when agent-state passthrough is enabled. Returns an empty list
/// otherwise — agent state never leaks in by default.
///
fn agent_state_paths(config: &Config) -> Vec<PathBuf> {
    if !config.agent_state_enabled() {
        return Vec::new();
    }
    let home = super::home_dir();
    let mut paths: Vec<PathBuf> = Vec::new();
    for harness in config.effective_harnesses() {
        if harness == "devin" {
            let data_root =
                super::devin_installation_dir(config).and_then(|versions| {
                    versions.parent()?.parent().map(Path::to_path_buf)
                });
            for path in super::devin_state_paths(config) {
                let is_data = data_root.as_ref() == Some(&path);
                if is_data
                    && super::devin_installation(&path)
                        == super::DevinInstallation::Invalid
                {
                    continue;
                }
                if super::path_exists(&path) && !paths.contains(&path) {
                    paths.push(path);
                }
            }
        } else {
            for state in crate::authority_inventory::resolve_harness_state(
                harness,
                crate::authority_inventory::LocationBasis::Home,
                crate::authority_inventory::Platform::Macos,
                &home,
            ) {
                if super::path_exists(&state.path)
                    && !paths.contains(&state.path)
                {
                    paths.push(state.path);
                }
            }
            // macOS uses Application Support as the data location for Kiro.
            for state in crate::authority_inventory::resolve_harness_state(
                harness,
                crate::authority_inventory::LocationBasis::XdgData,
                crate::authority_inventory::Platform::Macos,
                &home.join("Library/Application Support"),
            ) {
                if super::path_exists(&state.path)
                    && !paths.contains(&state.path)
                {
                    paths.push(state.path);
                }
            }
        }
    }
    paths
}

// macOS needs no symlink-preservation equivalent of the bwrap command
// exemption: seatbelt profiles operate on the host filesystem (no bind
// flattening), so command symlink chains resolve naturally.

fn macos_writable_paths(
    project_dir: &Path,
    config: &Config,
    lockdown: bool,
) -> Vec<PathBuf> {
    if lockdown {
        return Vec::new();
    }

    let home = super::home_dir();
    let mut paths = Vec::new();
    let agent_state = agent_state_paths(config);

    let browser_mode = config.browser_profile().is_some();
    let private_home = config.private_home_enabled();

    if browser_mode {
        for p in &agent_state {
            paths.push(p.clone());
        }
        if let Some(state) = super::browser_state_dir(config) {
            paths.push(state);
        }
        if let Some(tmpdir) = macos_session_tmpdir_path() {
            paths.push(tmpdir);
        }
        return paths;
    }

    paths.push(project_dir.to_path_buf());

    if let Some(worktree) =
        super::discover_git_worktree_paths(config, project_dir, false)
    {
        // Both the per-worktree git dir (HEAD, index, ORIG_HEAD,
        // worktree-local refs) and the shared common dir need writes:
        // the common dir holds the object database, refs, and
        // packed-refs, so `git add` and `git commit` write there.
        // Granting only the git dir made every write fail with
        // "Read-only file system" (issue #101). Lockdown returns
        // early above, so these stay read-only there.
        for path in worktree.unique_paths() {
            paths.push(path);
        }
    }

    // Explicit agent-state opt-in: mount the command's state dirs RW.
    // Independent of --no-private-home below; an explicit
    // --claude-dir is likewise its own opt-in and handled further
    // down.
    for p in agent_state {
        if !paths.contains(&p) {
            paths.push(p);
        }
    }

    if !private_home {
        for name in super::DOTDIR_RW {
            let p = home.join(name);
            if super::path_exists(&p) {
                paths.push(p);
            }
        }

        let local = home.join(".local");
        if super::path_exists(&local) {
            paths.push(local);
        }
    }

    if let Some(dir) = &config.claude_dir
        && super::path_exists(dir)
    {
        paths.push(dir.clone());
    }

    // Grant only the dedicated session scratch dir, never the whole
    // validated per-user temp root (host temp files stay invisible).
    if let Some(tmpdir) = macos_session_tmpdir_path() {
        paths.push(tmpdir);
    }

    // macOS-native caches (Xcode tooling, Homebrew, etc.)
    if !private_home {
        let lib_caches = home.join("Library/Caches");
        if super::path_exists(&lib_caches) {
            paths.push(lib_caches);
        }
    }

    // A missing rw map still gets its rule (#208): a tool may create the
    // path during the run, and Seatbelt rules do not need it to exist.
    paths.extend(config.rw_maps.iter().cloned());

    paths
}

fn macos_atomic_write_paths(config: &Config) -> Vec<PathBuf> {
    if config.lockdown_enabled() || !config.agent_state_enabled() {
        return Vec::new();
    }
    config
        .effective_harnesses()
        .into_iter()
        .flat_map(|harness| {
            crate::authority_inventory::resolve_harness_state(
                harness,
                crate::authority_inventory::LocationBasis::Home,
                crate::authority_inventory::Platform::Macos,
                &super::home_dir(),
            )
        })
        .filter(|state| {
            matches!(
                state.authority.exposure,
                crate::authority_inventory::ExposureMode::HarnessState {
                    kind: crate::authority_inventory::StateKind::File,
                    ..
                }
            ) && state.path.is_file()
        })
        .map(|state| state.path)
        .collect()
}

fn macos_read_paths(config: &Config, project_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };

    // Every mode may read its project tree, but only non-lockdown profiles
    // receive write access through macos_writable_paths.
    push_unique(canonicalize_or_keep(project_dir));

    // Codex's ps helper is this executable, reached through a private temp
    // symlink. Name its canonical target explicitly so Seatbelt can resolve
    // that symlink without exposing the rest of the installation directory.
    if !config.lockdown_enabled()
        && config.has_harness("codex")
        && let Ok(executable) = std::env::current_exe()
    {
        push_unique(canonicalize_or_keep(&executable));
    }

    if let Some(worktree) =
        super::discover_git_worktree_paths(config, project_dir, false)
    {
        for path in worktree.unique_paths() {
            push_unique(canonicalize_or_keep(&path));
        }
    }

    // Overlay maps degrade to read-only on macOS (no overlayfs), so
    // they are always readable but never writable. Writes are denied
    // because the paths are not in the writable set — this protects
    // the original directory. A warning is emitted in platform_notes.
    for p in &config.overlay_maps {
        if super::path_exists(p) {
            push_unique(canonicalize_or_keep(p));
        }
    }

    for p in SYSTEM_READ_PATHS {
        let pb = PathBuf::from(p);
        if super::path_exists(&pb) {
            // Canonicalize before deduplicating: `/etc` and `/private/etc`
            // are the same directory on macOS and the rules are emitted
            // canonically, so the raw forms would produce one duplicate
            // allow in every profile.
            push_unique(canonicalize_or_keep(&pb));
        }
    }

    if let Some(bundle) = selected_xcode_bundle(DEVELOPER_DIR_LINKS) {
        push_unique(bundle);
    }

    let browser_mode = config.browser_profile().is_some();
    let private_home = config.private_home_enabled();

    if browser_mode && let Some(state) = super::browser_state_dir(config) {
        push_unique(canonicalize_or_keep(&state));
    }

    // Explicit agent-state opt-in: the command's state dirs must be
    // readable as well as writable. Under private-home these are the
    // only home paths exposed; under --no-private-home they are
    // already covered by the compat list below.
    for path in agent_state_paths(config) {
        push_unique(canonicalize_or_keep(&path));
    }

    // Claude Code's macOS OAuth credential lives in the login Keychain,
    // outside ~/.claude. Expose only the login database read-only; the
    // Keychain daemon performs item access and writes through its XPC API.
    if !config.lockdown_enabled()
        && config.agent_state_enabled()
        && config.has_harness("claude")
    {
        let keychain_db =
            super::home_dir().join("Library/Keychains/login.keychain-db");
        if keychain_db.is_file() {
            push_unique(canonicalize_or_keep(&keychain_db));
        }
    }

    if !private_home {
        for filename in [".gitconfig", ".gitignore"] {
            let git_file = super::home_dir().join(filename);
            if git_file.is_file() {
                push_unique(canonicalize_or_keep(&git_file));
            }
        }
        // XDG-style global git settings: $XDG_CONFIG_HOME/git/{config,ignore,...}
        // (defaults to $HOME/.config/git when XDG_CONFIG_HOME is unset).
        // Push the directory; push_path_rule emits a subpath allow that
        // covers every file Git reads from there.
        let xdg_git = super::xdg_config_home().join("git");
        if xdg_git.is_dir() {
            push_unique(canonicalize_or_keep(&xdg_git));
        }
    }

    if !private_home && !browser_mode {
        // --no-private-home is explicit compatibility opt-in. Keep it to
        // agent/tool state dotdirs rather than granting the whole home.
        for name in [
            ".gemini",
            ".claude",
            ".crush",
            ".codex",
            ".aider",
            ".kiro",
            ".soulforge",
            ".grok",
            ".jcode",
            ".agents",
            ".omp",
            ".pi",
            ".pi-lens",
            ".config",
            ".cargo",
            ".cache",
            ".bundle",
            ".gem",
            ".rustup",
            ".npm",
            ".bun",
            ".deno",
            ".yarn",
            ".pnpm",
            ".m2",
            ".gradle",
            ".dotnet",
            ".nuget",
            ".pub-cache",
            ".mix",
            ".hex",
            ".local",
        ] {
            let path = super::home_dir().join(name);
            if path.is_dir() {
                push_unique(canonicalize_or_keep(&path));
            }
        }
    }

    let command_paths = super::command_paths_under(config, Path::new("/"));
    if !browser_mode && !config.lockdown_enabled() {
        for p in config.rw_maps.iter().chain(config.ro_maps.iter()) {
            if super::path_exists(p) {
                push_unique(canonicalize_or_keep(p));
            }
        }
        // macos_writable_paths grants --claude-dir under the same
        // conditions; Claude Code also has to read its settings there.
        if let Some(dir) = &config.claude_dir
            && super::path_exists(dir)
        {
            push_unique(canonicalize_or_keep(dir));
        }
        // macos_writable_paths grants ~/Library/Caches under
        // --no-private-home; tools that keep their caches there, such as
        // Go's build cache, have to read them back.
        if !private_home {
            let lib_caches = super::home_dir().join("Library/Caches");
            if super::path_exists(&lib_caches) {
                push_unique(canonicalize_or_keep(&lib_caches));
            }
        }
        // Without a read allowance on the command's install paths the
        // exec fails before the agent starts (#81). Unlike Linux, where
        // everything outside the private $HOME is already bind-mounted,
        // a macOS profile denies by default everywhere, so the search
        // covers the whole filesystem rather than just $HOME — an agent
        // installed under /Applications or /nix/store needs the same
        // grant that a ~/.local/bin one does (issue #120).
        for p in &command_paths {
            push_unique(canonicalize_or_keep(p));
        }
        if config.ssh_enabled() {
            let ssh_dir = super::home_dir().join(".ssh");
            if ssh_dir.is_dir() {
                push_unique(canonicalize_or_keep(&ssh_dir));
            }
        }
        if config.pictures_enabled() {
            let pictures = super::home_dir().join("Pictures");
            if pictures.is_dir() {
                push_unique(canonicalize_or_keep(&pictures));
            }
        }
    }

    // Native applications load libraries and resources from throughout their
    // selected .app bundle. Grant that one bundle, never /Applications as a
    // whole. This is required in browser mode too, where the broad command
    // install-path discovery above is intentionally skipped.
    for path in &command_paths {
        if let Some(bundle) = application_bundle_root(path) {
            push_unique(canonicalize_or_keep(&bundle));
        }
    }

    // Keep the literal executable visible as a fallback when path discovery
    // cannot resolve it. Resolved native applications receive their selected
    // bundle above; neither path exposes all installed applications.
    for command in crate::command::executable_candidates(&config.command) {
        let path = PathBuf::from(command);
        if path.starts_with("/Applications") && path.exists() {
            push_unique(canonicalize_or_keep(&path));
        }
    }

    // A missing rw map is granted like its write rule (#208). A missing
    // ro map stays skipped: there is nothing to read, and the launch
    // warns about it.
    for p in &config.rw_maps {
        push_unique(canonicalize_or_keep(&crate::config::map_source(p)));
    }
    for p in &config.ro_maps {
        let source = crate::config::map_source(p);
        if super::path_exists(&source) {
            push_unique(canonicalize_or_keep(&source));
        }
    }

    // Only the dedicated session scratch dir is readable/writable in
    // the temp area; the rest of the per-user temp root stays hidden.
    // Lockdown gets no temp access at all (no writes anywhere, so a
    // fresh TMPDIR would only mislead).
    if !config.lockdown_enabled()
        && let Some(tmpdir) = macos_session_tmpdir_path()
    {
        push_unique(tmpdir);
    }

    paths
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::test_support::linked_worktree_fixture;
    use crate::test_utils::{ENV_LOCK, EnvVarGuard};

    fn create_linked_worktree_fixture()
    -> crate::sandbox::test_support::LinkedWorktreeFixture {
        linked_worktree_fixture("seatbelt-worktree")
    }

    #[test]
    fn masked_project_path_is_read_and_write_denied() {
        // Advisory GHSA-w976-gw52-hvx2 #5: a masked project file must be denied
        // for writes as well as reads, or the agent could blindly overwrite it
        // through the project write allowance.
        let project = std::env::temp_dir().join(format!(
            "ai-jail-mask-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&project).unwrap();
        let secret = project.join(".env");
        std::fs::write(&secret, "TOKEN=xyz\n").unwrap();
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            mask: vec![secret.clone()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        let path = sbpl_path(&secret);
        assert!(
            profile
                .contains(&format!("(deny file-read* (subpath \"{path}\"))"))
                || profile.contains(&format!(
                    "(deny file-read* (literal \"{path}\"))"
                )),
            "masked path must be read-denied:\n{profile}"
        );
        assert!(
            profile
                .contains(&format!("(deny file-write* (subpath \"{path}\"))"))
                || profile.contains(&format!(
                    "(deny file-write* (literal \"{path}\"))"
                )),
            "masked path must be write-denied:\n{profile}"
        );
        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn sbpl_profile_has_deny_default() {
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let profile = generate_sbpl_profile(&config, &project);
        assert!(profile.contains("(deny default)"));
    }

    #[test]
    fn docker_is_disabled_in_browser_and_lockdown_modes() {
        let enabled = Config {
            no_docker: Some(false),
            ..Config::default()
        };
        assert!(docker_active(&enabled, false));
        let browser = Config {
            browser_profile: Some("soft".into()),
            ..enabled.clone()
        };
        assert!(!docker_active(&browser, false));
        assert!(!docker_active(&enabled, true));
    }

    #[test]
    fn aws_grant_outranks_builtin_dotdir_deny() {
        // Regression for #187: --aws injects a read-only map for ~/.aws,
        // but the built-in dotdir deny for .aws is emitted after the
        // allow and SBPL is last-match-wins, so ~/.aws stayed unreadable.
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-aws-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join(".aws")).unwrap();
        // macOS temp paths sit behind /var -> /private/var; the profile
        // canonicalizes, so the expectations must too.
        let home = std::fs::canonicalize(&home).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            aws: Some(true),
            // main.rs injects the credential path into ro_maps before the
            // backend builds the profile; a direct Config here must mirror
            // that or the read allow never exists.
            ro_maps: vec![home.join(".aws")],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        let aws = home.join(".aws");
        assert!(profile.contains(&format!(
            "(allow file-read* (subpath \"{}\"))",
            aws.display()
        )));
        assert!(
            !profile.contains(&format!(
                "(deny file-read* (subpath \"{}\"))",
                aws.display()
            )),
            "--aws must outrank the built-in .aws read deny"
        );
        // Read-only passthrough: the write deny from the injected
        // read-only map stays.
        assert!(profile.contains(&format!(
            "(deny file-write* (subpath \"{}\"))",
            aws.display()
        )));

        // Lockdown keeps its deny: the credential injection is
        // lockdown-gated, so nothing outranks it there.
        let lockdown = Config {
            lockdown: Some(true),
            ..config
        };
        let profile =
            generate_sbpl_profile(&lockdown, Path::new("/tmp/test-project"));
        assert!(profile.contains(&format!(
            "(deny file-read* (subpath \"{}\"))",
            aws.display()
        )));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn docker_config_grant_inside_denied_dir_reemits_leaf_and_parent_metadata()
    {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-docker-config-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(home.join(".docker")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(home.join(".docker/config.json"), "{\"auths\":{}}\n")
            .unwrap();
        std::fs::write(home.join(".docker/key.pem"), "secret-key\n").unwrap();
        // Canonical like the profile: /var -> /private/var on macOS.
        let home = std::fs::canonicalize(&home).unwrap();
        let project = std::fs::canonicalize(&project).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let docker = home.join(".docker");
        let config_json = docker.join("config.json");
        let key_pem = docker.join("key.pem");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            docker_config: Some(true),
            // Mirrors main.rs's ro_maps injection for the credential.
            ro_maps: vec![config_json.clone()],
            ..Config::default()
        };
        let deny =
            format!("(deny file-read* (subpath \"{}\"))", docker.display());
        let allow = format!(
            "(allow file-read* (literal \"{}\"))",
            config_json.display()
        );
        let metadata = format!(
            "(allow file-read-metadata (literal \"{}\"))",
            docker.display()
        );
        let broad_allow =
            format!("(allow file-read* (subpath \"{}\"))", docker.display());
        let profile = generate_sbpl_profile(&config, &project);

        let deny_at = profile
            .find(&deny)
            .expect(".docker subtree deny must remain in place");
        let allow_at = profile
            .rfind(&allow)
            .expect("config.json literal allow must be present");
        let metadata_at = profile
            .rfind(&metadata)
            .expect(".docker read-metadata literal must be re-emitted");
        assert!(
            allow_at > deny_at && metadata_at > deny_at,
            "both config.json allow and .docker metadata literal must follow \
             the .docker subpath deny (SBPL is last-match-wins):\n{profile}"
        );
        assert!(
            !profile.contains(&broad_allow),
            "the config opt-in must not grant the whole .docker directory"
        );

        // Live Seatbelt enforcement check (when unsandboxed): config.json is
        // readable, while sibling secrets (key.pem) and directory listing
        // stay denied.
        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            assert!(
                run_with_profile(&profile, "/bin/cat", &config_json),
                "config.json must be readable under sandbox-exec"
            );
            assert!(
                !run_with_profile(&profile, "/bin/cat", &key_pem),
                "sibling ~/.docker/key.pem must remain unreadable"
            );
            assert!(
                !run_with_profile(&profile, "/bin/ls", &docker),
                "listing ~/.docker must remain denied"
            );

            // Explicit user deny on ~/.docker still wins over --docker-config.
            let explicitly_denied = Config {
                deny_paths: vec![docker.clone()],
                ..config
            };
            let denied_profile =
                generate_sbpl_profile(&explicitly_denied, &project);
            assert!(
                !run_with_profile(&denied_profile, "/bin/cat", &config_json),
                "explicit --deny-path ~/.docker must override --docker-config"
            );
        } else {
            let explicitly_denied = Config {
                deny_paths: vec![docker.clone()],
                ..config
            };
            let denied_profile =
                generate_sbpl_profile(&explicitly_denied, &project);
            assert_eq!(
                denied_profile.matches(&allow).count(),
                1,
                "explicit --deny-path ~/.docker must suppress post-deny allow"
            );
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn regression_208_profile_grants_rw_map_whose_target_is_missing() {
        // A tool that creates, locks and unlinks a fixed-path file finds it
        // absent at launch. prepare_seatbelt_config keeps that map (#208);
        // the profile must grant it too, or the tool gets EPERM.
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-208-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        // Canonical like the profile: /var -> /private/var on macOS.
        let home = std::fs::canonicalize(&home).unwrap();
        let project = std::fs::canonicalize(&project).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let lock = home.join(".example-lock");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            rw_maps: vec![lock.clone()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        for action in ["file-read*", "file-write*"] {
            let rule =
                format!("(allow {action} (subpath \"{}\"))", lock.display());
            assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        }

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            assert!(
                run_with_profile(&profile, "/usr/bin/touch", &lock),
                "creating the mapped path must be allowed"
            );
            assert!(lock.exists());
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn maps_given_as_symlinks_are_reachable_by_that_path() {
        // The child opens a map by the path the user gave, often a link a
        // dotfile manager made. The read grant names only the target, so
        // every link on the way needs its own rule, as a PATH entry does.
        let _env = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-map-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("home/dotfiles/nvim")).unwrap();
        std::fs::create_dir_all(root.join("home/.config")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::create_dir_all(root.join("chain/a")).unwrap();
        std::fs::create_dir_all(root.join("chain/b")).unwrap();
        std::fs::create_dir_all(root.join("chain/c")).unwrap();
        // Canonical like the profile: /var -> /private/var on macOS.
        let root = std::fs::canonicalize(&root).unwrap();
        let home = root.join("home");
        let project = root.join("project");
        std::fs::write(home.join("dotfiles/gitconfig"), "[user]\n").unwrap();
        std::fs::write(home.join("dotfiles/nvim/init.lua"), "").unwrap();
        std::fs::write(home.join("dotfiles/rwfile"), "").unwrap();
        std::fs::write(root.join("chain/c/file"), "").unwrap();
        // Relative links, as GNU Stow makes them.
        use std::os::unix::fs::symlink;
        let gitconfig = home.join(".gitconfig");
        symlink("dotfiles/gitconfig", &gitconfig).unwrap();
        let nvim = home.join(".config/nvim");
        symlink("../dotfiles/nvim", &nvim).unwrap();
        let rwfile = home.join(".rwfile");
        symlink("dotfiles/rwfile", &rwfile).unwrap();
        // A link to a path that runs through another link.
        let chained = root.join("chain/a/link");
        symlink("../b/dir/file", &chained).unwrap();
        let chain_dir = root.join("chain/b/dir");
        symlink("../c", &chain_dir).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let init = nvim.join("init.lua");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ro_maps: vec![gitconfig.clone(), init.clone(), chained.clone()],
            rw_maps: vec![rwfile.clone()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        for link in [&gitconfig, &nvim, &rwfile, &chained, &chain_dir] {
            let rule = format!(
                "(allow file-read-metadata (literal \"{}\"))",
                link.display()
            );
            assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        }

        // A deny on the directory that holds a link still wins: no rule
        // names the link or that directory.
        let denied = generate_sbpl_profile(
            &Config {
                deny_paths: vec![home.join(".config")],
                ..config.clone()
            },
            &project,
        );
        for path in [&nvim, &home.join(".config")] {
            let rule = format!("(literal \"{}\")", path.display());
            assert!(!denied.contains(&rule), "unexpected {rule}:\n{denied}");
        }

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            for link in [&gitconfig, &init, &chained] {
                assert!(
                    run_with_profile(&profile, "/bin/cat", link),
                    "reading {} must be allowed",
                    link.display()
                );
            }
            assert!(
                run_with_profile(&profile, "/usr/bin/touch", &rwfile),
                "writing through the --rw-map link must be allowed"
            );
            assert!(
                !run_with_profile(&denied, "/bin/cat", &init),
                "a deny on the link's directory must still win"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_dir_is_readable_as_well_as_writable() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-claude-dir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        let claude_dir = home.join(".claude-work");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&claude_dir).unwrap();
        // Canonical like the profile: /var -> /private/var on macOS.
        let home = std::fs::canonicalize(&home).unwrap();
        let project = std::fs::canonicalize(&project).unwrap();
        let claude_dir = std::fs::canonicalize(&claude_dir).unwrap();
        let settings = claude_dir.join("settings.json");
        std::fs::write(&settings, "{}").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            claude_dir: Some(claude_dir.clone()),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        for action in ["file-read*", "file-write*"] {
            let rule = format!(
                "(allow {action} (subpath \"{}\"))",
                claude_dir.display()
            );
            assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        }

        // Lockdown grants neither, as before.
        let lockdown = generate_sbpl_profile(
            &Config {
                lockdown: Some(true),
                ..config.clone()
            },
            &project,
        );
        assert!(
            !lockdown
                .contains(&format!("(subpath \"{}\")", claude_dir.display())),
            "lockdown must not grant --claude-dir:\n{lockdown}"
        );

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            assert!(
                run_with_profile(&profile, "/bin/cat", &settings),
                "reading a file in --claude-dir must be allowed"
            );
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn library_caches_is_readable_as_well_as_writable_without_private_home() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-library-caches-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        let caches = home.join("Library/Caches");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(caches.join("tool")).unwrap();
        // Canonical like the profile: /var -> /private/var on macOS.
        let home = std::fs::canonicalize(&home).unwrap();
        let project = std::fs::canonicalize(&project).unwrap();
        let caches = std::fs::canonicalize(&caches).unwrap();
        let entry = caches.join("tool/entry");
        std::fs::write(&entry, "cached").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        for action in ["file-read*", "file-write*"] {
            let rule =
                format!("(allow {action} (subpath \"{}\"))", caches.display());
            assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        }

        // Private home and lockdown grant neither, as before.
        for other in [
            Config {
                private_home: Some(true),
                ..config.clone()
            },
            Config {
                lockdown: Some(true),
                ..config.clone()
            },
        ] {
            let other = generate_sbpl_profile(&other, &project);
            assert!(
                !other.contains(&format!("(subpath \"{}\")", caches.display())),
                "~/Library/Caches must stay hidden:\n{other}"
            );
        }

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            assert!(
                run_with_profile(&profile, "/bin/cat", &entry),
                "reading a file in ~/Library/Caches must be allowed"
            );
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    fn run_with_profile(profile: &str, prog: &str, arg: &Path) -> bool {
        Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .arg("--")
            .arg(prog)
            .arg(arg)
            .output()
            .expect("failed to run sandbox-exec")
            .status
            .success()
    }

    #[test]
    fn sbpl_profile_defaults_to_no_network_or_global_reads() {
        let _env = ENV_LOCK.lock().unwrap();
        // Empty fixture home: the --no-private-home mode below would
        // otherwise add whatever dotdirs the invoking user happens to
        // have, making the "no home subpath allows" assertion
        // machine-dependent.
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-defaults-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let project = PathBuf::from("/tmp/test-project");
        let modes = [
            Config::default(),
            Config {
                private_home: Some(false),
                ..Config::default()
            },
            Config {
                lockdown: Some(true),
                ..Config::default()
            },
            Config {
                browser_profile: Some("soft".into()),
                ..Config::default()
            },
        ];
        for config in modes {
            let profile = generate_sbpl_profile(&config, &project);
            assert!(!profile.contains("(allow network-outbound)"));
            assert!(!profile.contains("(allow file-read*)\n"));
            assert!(!profile.contains("(subpath \"/Users/"));
            assert!(!profile.contains("(allow mach-lookup)\n"));
            assert!(!profile.contains("(allow mach-host*)"));
            assert!(!profile.contains("(allow mach-register)"));
            assert!(!profile.contains("(allow file-ioctl)"));
            assert!(!profile.contains("(allow iokit-open)"));
            // Broad host IPC is opt-in only: signaling host processes,
            // POSIX shm, and POSIX semaphores stay denied by default.
            assert!(!profile.contains("(allow signal)"));
            // ...while signalling inside the sandbox is always allowed, or a
            // fork-pool test runner cannot kill the workers it spawned.
            assert!(profile.contains("(allow signal (target same-sandbox))"));
            assert!(!profile.contains("ipc-posix-shm"));
            assert!(!profile.contains("(allow ipc-posix-sem)"));
            // The only mach-lookup allowances are the two literal
            // bootstrap services required for exec.
            assert_eq!(
                profile.matches("(allow mach-lookup").count(),
                profile
                    .matches("(allow mach-lookup (global-name \"")
                    .count(),
                "default profile must not allow non-literal mach-lookup"
            );
        }

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn claude_agent_state_can_use_macos_keychain_xpc() {
        // Claude Code keeps macOS OAuth credentials in Keychain rather than
        // ~/.claude. Agent-state passthrough must therefore include its
        // specific Keychain XPC service and read-only login database.
        let fixture = agent_state_fixture_home("claude-keychain");
        let keychain_dir = fixture.home.join("Library/Keychains");
        std::fs::create_dir_all(&keychain_dir).unwrap();
        std::fs::write(keychain_dir.join("login.keychain-db"), b"fixture")
            .unwrap();
        let claude = Config {
            command: vec!["claude".into()],
            agent_state: Some(true),
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&claude, Path::new("/tmp/test-project"));
        let keychain_db =
            canonicalize_or_keep(&keychain_dir.join("login.keychain-db"));
        let keychain_dir = canonicalize_or_keep(&keychain_dir);
        assert!(
            profile.contains(
                "(allow mach-lookup (global-name \"com.apple.securityd.xpc\"))"
            ),
            "Claude agent-state must be able to access its macOS Keychain credential"
        );
        assert!(profile.contains(
            "(allow mach-lookup (global-name \"com.apple.SecurityServer\"))"
        ));
        assert!(profile.contains(&format!(
            "(allow file-read* (literal \"{}\"))",
            sbpl_escape(keychain_db.to_string_lossy().as_ref())
        )));
        assert!(!profile.contains(&format!(
            "(allow file-read* (subpath \"{}\"))",
            sbpl_escape(keychain_dir.to_string_lossy().as_ref())
        )));

        let no_agent_state = Config {
            agent_state: Some(false),
            ..claude.clone()
        };
        let no_agent_state_profile = generate_sbpl_profile(
            &no_agent_state,
            Path::new("/tmp/test-project"),
        );
        assert!(!no_agent_state_profile.contains("com.apple.securityd.xpc"));
        assert!(!no_agent_state_profile.contains("com.apple.SecurityServer"));
        assert!(!no_agent_state_profile.contains("login.keychain-db"));

        let other_agent = Config {
            command: vec!["codex".into()],
            ..claude.clone()
        };
        let other_agent_profile =
            generate_sbpl_profile(&other_agent, Path::new("/tmp/test-project"));
        assert!(!other_agent_profile.contains("com.apple.securityd.xpc"));
        assert!(!other_agent_profile.contains("login.keychain-db"));

        let lockdown = Config {
            lockdown: Some(true),
            ..claude
        };
        let lockdown_profile =
            generate_sbpl_profile(&lockdown, Path::new("/tmp/test-project"));
        assert!(!lockdown_profile.contains("com.apple.securityd.xpc"));
        assert!(!lockdown_profile.contains("com.apple.SecurityServer"));
        assert!(!lockdown_profile.contains("login.keychain-db"));
    }

    #[test]
    fn sbpl_network_and_host_ipc_require_explicit_opt_in() {
        let config = Config {
            network: Some(true),
            macos_host_ipc: Some(true),
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(profile.contains("(allow network-outbound)"));
        assert!(profile.contains("(allow mach-lookup)"));
        assert!(profile.contains("(allow mach-host*)"));
        assert!(profile.contains("(allow file-ioctl)"));
        assert!(profile.contains("(allow iokit-open)"));
        assert!(profile.contains("(allow signal)"));
        assert!(profile.contains("(allow ipc-posix-shm-read-data)"));
        assert!(profile.contains("(allow ipc-posix-shm-write-data)"));
        assert!(profile.contains("(allow ipc-posix-shm-read-metadata)"));
        assert!(profile.contains("(allow ipc-posix-shm-write-create)"));
        assert!(profile.contains("(allow ipc-posix-sem)"));
        assert!(!profile.contains("mach-register"));
    }

    fn chromium_profile(lockdown: bool) -> String {
        let config = Config {
            macos_chromium: Some(true),
            lockdown: Some(lockdown),
            ..Config::default()
        };
        generate_sbpl_profile(&config, Path::new("/tmp/test-project"))
    }

    #[test]
    fn chromium_rendezvous_is_opt_in() {
        let profile = generate_sbpl_profile(
            &Config::default(),
            Path::new("/tmp/test-project"),
        );
        assert!(!profile.contains("MachPortRendezvousServer"));
    }

    #[test]
    fn chromium_rendezvous_grants_only_its_own_service_names() {
        let profile = chromium_profile(false);
        let name = "(global-name-regex #\"^[A-Za-z0-9._-]+\\.\
                    MachPortRendezvousServer\\.[0-9]+$\")";
        assert!(profile.contains(&format!("(allow mach-register {name})")));
        assert!(profile.contains(&format!("(allow mach-lookup {name})")));
        // Not a back door to the broad host-IPC rules.
        assert!(!profile.contains("(allow mach-lookup)\n"));
        assert!(!profile.contains("(allow mach-register)\n"));
    }

    #[test]
    fn chromium_rendezvous_is_dropped_under_lockdown() {
        assert!(!chromium_profile(true).contains("MachPortRendezvousServer"));
    }

    #[test]
    fn pasteboard_is_narrow_opt_in_and_respects_lockdown() {
        let base = Config::default();
        let project = Path::new("/tmp/test-project");
        let disabled = generate_sbpl_profile(&base, project);
        assert!(!disabled.contains("com.apple.pasteboard.1"));
        assert!(!disabled.contains("com.apple.lsd.mapdb"));
        for (grant, lockdown, expected) in [
            (false, false, false),
            (true, false, true),
            (true, true, false),
        ] {
            let config = Config {
                macos_pasteboard: Some(grant),
                lockdown: Some(lockdown),
                ..base.clone()
            };
            let profile = generate_sbpl_profile(&config, project);
            assert_eq!(profile.contains("com.apple.pasteboard.1"), expected);
            assert_eq!(profile.contains("com.apple.lsd.mapdb"), expected);
            assert!(!profile.contains("(allow mach-lookup)"));
            assert!(!profile.contains("(allow iokit-open)"));
            assert!(!profile.contains("(allow signal)"));
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[ignore = "requires a logged-in macOS pasteboard service"]
    fn pasteboard_runtime_access_follows_grant_and_lockdown() {
        use std::process::{Command, Stdio};
        for (grant, lockdown, allowed) in [
            (false, false, false),
            (true, false, true),
            (true, true, false),
        ] {
            let config = Config {
                macos_pasteboard: Some(grant),
                lockdown: Some(lockdown),
                ..Config::default()
            };
            let profile = generate_sbpl_profile(&config, Path::new("/tmp"));
            // Discard the user's clipboard, never print or replace it.
            let status = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "/usr/bin/pbpaste"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("sandbox-exec must run");
            assert_eq!(
                status.success(),
                allowed,
                "grant={grant}, lockdown={lockdown}"
            );
        }
    }

    fn trustd_profile(lockdown: bool) -> String {
        let config = Config {
            command: vec!["gh".into()],
            macos_trustd: Some(true),
            lockdown: Some(lockdown),
            ..Config::default()
        };
        generate_sbpl_profile(&config, Path::new("/tmp/test-project"))
    }

    #[test]
    fn trustd_is_opt_in() {
        let config = Config {
            command: vec!["gh".into()],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(!profile.contains("com.apple.trustd.agent"));
    }

    #[test]
    fn trustd_grants_only_the_trustd_service() {
        let enabled = trustd_profile(false);
        let rule =
            "(allow mach-lookup (global-name \"com.apple.trustd.agent\"))";
        assert_eq!(enabled.matches(rule).count(), 1);
        // The grant lives in its own labelled section, so enabling it adds
        // exactly that one rule.
        assert!(enabled.contains(&format!(
            "; macOS trust evaluation (--macos-trustd)\n{rule}\n"
        )));
        // Not a back door to the broad host-IPC rules.
        assert!(!enabled.contains("(allow mach-lookup)\n"));
        assert!(!enabled.contains("(allow iokit-open)"));
        assert!(!enabled.contains("com.apple.SecurityServer"));
    }

    #[test]
    fn trustd_is_dropped_under_lockdown() {
        assert!(!trustd_profile(true).contains("com.apple.trustd.agent"));
    }

    #[test]
    fn trustd_profile_compiles() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(trustd_profile(false))
            .arg("--")
            .arg("/usr/bin/true")
            .output()
            .expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "profile rejected: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn allow_pty_profile(lockdown: bool) -> String {
        let config = Config {
            command: vec!["bash".into()],
            allow_pty: Some(true),
            lockdown: Some(lockdown),
            ..Config::default()
        };
        generate_sbpl_profile(&config, Path::new("/tmp/test-project"))
    }

    #[test]
    fn allow_pty_is_opt_in() {
        // The default profile grants no blanket /dev/ttys* rule; advisory
        // GHSA-w976-gw52-hvx2 #4 keeps that off by default.
        let profile = generate_sbpl_profile(
            &Config {
                command: vec!["bash".into()],
                ..Config::default()
            },
            Path::new("/tmp/test-project"),
        );
        assert!(!profile.contains("^/dev/ttys[0-9]+$"));
    }

    #[test]
    fn allow_pty_grants_the_blanket_ttys_regex() {
        let enabled = allow_pty_profile(false);
        assert!(enabled.contains(
            "(allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+$\"))"
        ));
        assert!(
            enabled
                .contains("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))")
        );
        // Both rules live in the one labelled section, so enabling the flag
        // adds exactly that block.
        assert!(enabled.contains(
            "; Runtime-allocated PTYs (--allow-pty)\n\
             (allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+$\"))\n\
             (allow file-ioctl (regex #\"^/dev/ttys[0-9]+$\"))\n"
        ));
        // Narrow, not a blanket device grant.
        assert!(!enabled.contains("(allow file-ioctl)\n"));
    }

    #[test]
    fn allow_pty_is_dropped_under_lockdown() {
        assert!(!allow_pty_profile(true).contains("^/dev/ttys[0-9]+$"));
    }

    #[test]
    fn allow_pty_profile_compiles() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(allow_pty_profile(false))
            .arg("--")
            .arg("/usr/bin/true")
            .output()
            .expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "profile rejected: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn chromium_rendezvous_profile_compiles() {
        // A malformed regex makes sandbox-exec reject the whole profile,
        // which would take every --macos-chromium launch down with it.
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(chromium_profile(false))
            .arg("--")
            .arg("/usr/bin/true")
            .output()
            .expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "profile rejected: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn codex_agent_state_allows_only_its_control_unix_socket() {
        let fixture = agent_state_fixture_home("codex-daemon-socket");
        let project = PathBuf::from("/tmp/test-project");
        let config = Config {
            command: vec!["codex".into()],
            no_mise: Some(true),
            agent_state: Some(true),
            ..Config::default()
        };
        let socket = fixture
            .home
            .join(".codex/app-server-control/app-server-control.sock");
        std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
        // Keep the resolved target short enough for Darwin's SUN_LEN limit;
        // the real daemon likewise uses a short hash under /private/tmp.
        let daemon_socket = std::env::temp_dir()
            .join(format!("aj-codex-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&daemon_socket);
        let _listener =
            std::os::unix::net::UnixListener::bind(&daemon_socket).unwrap();
        std::os::unix::fs::symlink(&daemon_socket, &socket).unwrap();

        let profile = generate_sbpl_profile(&config, &project);
        let escaped = sbpl_escape(
            canonicalize_or_keep(&socket).to_string_lossy().as_ref(),
        );
        assert!(profile.contains(&format!(
            "(allow network-outbound (remote unix-socket \
             (path-literal \"{escaped}\")))"
        )));
        assert!(
            profile.contains("(allow system-socket (socket-domain AF_UNIX))")
        );
        for service in [
            "com.apple.cfprefsd.agent",
            "com.apple.SecurityServer",
            "com.apple.trustd.agent",
        ] {
            assert!(profile.contains(service), "missing {service}");
        }
        assert!(profile.contains(
            "(allow mach-lookup (global-name \
             \"com.apple.SystemConfiguration.configd\"))"
        ));
        assert!(profile.contains(
            "(allow mach-lookup (global-name \
             \"com.apple.system.notification_center\"))"
        ));
        assert!(profile.contains(
            "(allow mach-lookup (global-name \
             \"com.apple.system.opendirectoryd.libinfo\"))"
        ));
        let uid = unsafe { nix::libc::getuid() };
        for name in [
            format!("apple.cfprefs.{uid}v1"),
            "apple.cfprefs.daemonv1".into(),
        ] {
            for operation in
                ["ipc-posix-shm-read-data", "ipc-posix-shm-write-data"]
            {
                assert!(profile.contains(&format!(
                    "(allow {operation} (ipc-posix-name \"{name}\"))"
                )));
            }
        }
        assert!(profile.contains(&format!(
            "(path-regex #\"^/private/tmp/codex-daemon-{uid}/[0-9a-f]+$\")"
        )));
        assert!(profile.contains("(allow network-bind (local unix-socket"));
        assert!(!profile.contains("(allow network-outbound)\n"));
        assert!(!profile.contains("(allow network-bind)\n"));

        let no_agent_state = Config {
            agent_state: Some(false),
            ..config.clone()
        };
        let no_agent_state_profile =
            generate_sbpl_profile(&no_agent_state, &project);
        for service in [
            "com.apple.cfprefsd.agent",
            "com.apple.trustd.agent",
            "com.apple.SystemConfiguration.configd",
            "com.apple.system.notification_center",
            "com.apple.system.opendirectoryd.libinfo",
        ] {
            assert!(
                no_agent_state_profile.contains(&format!(
                    "(allow mach-lookup (global-name \"{service}\"))"
                )),
                "missing {service}"
            );
        }
        assert!(!no_agent_state_profile.contains("com.apple.SecurityServer"));
        assert!(!no_agent_state_profile.contains(&escaped));
        let preference_rule = format!(
            "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.cfprefs.{uid}v1\"))"
        );
        assert!(no_agent_state_profile.contains(&preference_rule));

        let lockdown = Config {
            lockdown: Some(true),
            ..no_agent_state
        };
        let lockdown_profile = generate_sbpl_profile(&lockdown, &project);
        assert!(!lockdown_profile.contains("com.apple.cfprefsd.agent"));
        assert!(!lockdown_profile.contains("com.apple.SecurityServer"));
        assert!(!lockdown_profile.contains(&preference_rule));

        let other_tool = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let other_profile = generate_sbpl_profile(
            &other_tool,
            &PathBuf::from("/tmp/test-project"),
        );
        assert!(
            !other_profile.contains("com.apple.system.notification_center")
        );
        assert!(
            !other_profile.contains("com.apple.system.opendirectoryd.libinfo")
        );
        assert!(
            !other_profile.contains("com.apple.SystemConfiguration.configd")
        );
        assert!(!other_profile.contains("com.apple.cfprefsd.agent"));
        assert!(!other_profile.contains("com.apple.SecurityServer"));
        assert!(!other_profile.contains("com.apple.trustd.agent"));
        assert!(!other_profile.contains("ipc-posix-shm-read-data"));
        assert!(!other_profile.contains("ipc-posix-shm-write-data"));

        let _ = std::fs::remove_dir_all(&fixture.home);
        let _ = std::fs::remove_file(&daemon_socket);
    }

    #[test]
    fn sbpl_profile_filtered_egress_allows_only_the_proxy_endpoint() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        // The only allowed endpoint is the outer proxy's loopback port;
        // deny-default covers everything else.
        assert!(profile.contains(
            "(allow network-outbound (remote ip \"localhost:15919\"))"
        ));
        assert!(!profile.contains("(allow network-outbound)\n"));
        assert!(!profile.contains("(allow network-inbound)"));
        assert!(!profile.contains("(allow network-bind)"));
        assert!(!profile.contains("(allow system-socket)"));

        // Lockdown narrows, never widens: filtered + lockdown still
        // gets exactly the proxy endpoint, nothing more.
        let locked = Config {
            lockdown: Some(true),
            ..config
        };
        let locked_profile = generate_sbpl_profile_filtered(
            &locked,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(locked_profile.contains(
            "(allow network-outbound (remote ip \"localhost:15919\"))"
        ));
        assert!(!locked_profile.contains("(allow network-inbound)"));
    }

    #[test]
    fn loopback_listen_is_opt_in_in_filtered_mode() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        // Without the opt-in, filtered mode emits no bind/inbound rule.
        assert!(!profile.contains("(allow network-bind"));
        assert!(!profile.contains("(allow network-inbound"));
    }

    #[test]
    fn loopback_listen_grants_bind_and_inbound_scoped_to_localhost() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_loopback_listen: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(
            profile.contains("(allow network-bind (local ip \"localhost:*\"))")
        );
        assert!(
            profile
                .contains("(allow network-inbound (local ip \"localhost:*\"))")
        );
        // Still scoped to loopback: no blanket bind/inbound to any address.
        assert!(!profile.contains("(allow network-bind)\n"));
        assert!(!profile.contains("(allow network-inbound)\n"));
        // And egress stays filtered to the proxy, not opened up.
        assert!(!profile.contains("(allow network-outbound)\n"));
    }

    #[test]
    fn loopback_listen_is_dropped_under_lockdown() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_loopback_listen: Some(true),
            lockdown: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(!profile.contains("localhost:*"));
        assert!(!profile.contains("(allow network-bind"));
        assert!(!profile.contains("(allow network-inbound"));
    }

    #[test]
    fn loopback_connect_is_explicit_and_scoped_to_localhost() {
        let base = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        let without = generate_sbpl_profile_filtered(
            &base,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(!without.contains("localhost:*"));

        let config = Config {
            allow_loopback_connect: Some(true),
            ..base
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(
            profile.contains(
                "(allow network-outbound (remote ip \"localhost:*\"))"
            )
        );
        assert!(!profile.contains("(allow network-outbound)\n"));

        let offline = Config {
            allow_loopback_connect: Some(true),
            network: Some(false),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &offline,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(
            profile.contains(
                "(allow network-outbound (remote ip \"localhost:*\"))"
            )
        );
    }

    #[test]
    fn loopback_connect_is_dropped_under_lockdown() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_loopback_connect: Some(true),
            lockdown: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        assert!(!profile.contains("localhost:*"));
    }

    #[test]
    fn loopback_listen_profile_compiles() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_loopback_listen: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(profile)
            .arg("--")
            .arg("/usr/bin/true")
            .output()
            .expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "profile rejected: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn sbpl_profile_filtered_egress_without_proxy_fails_closed() {
        // No started proxy -> no port to name -> no network rule at all.
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(!profile.contains("network-outbound"));
        assert!(!profile.contains("network-inbound"));
        assert!(!profile.contains("network-bind"));
    }

    #[test]
    fn sbpl_profile_non_filtered_network_unchanged() {
        // Network on keeps the blanket rules; off keeps nothing. The
        // endpoint-scoped rule must not appear outside filtered mode.
        let on = Config {
            network: Some(true),
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&on, Path::new("/tmp/test-project"));
        assert!(profile.contains("(allow network-outbound)\n"));
        assert!(!profile.contains("remote ip"));

        let off_profile = generate_sbpl_profile(
            &Config::default(),
            Path::new("/tmp/test-project"),
        );
        assert!(!off_profile.contains("network-outbound"));
        assert!(!off_profile.contains("remote ip"));
    }

    #[test]
    fn sbpl_profile_forward_port_allows_only_that_loopback_port() {
        let config = Config {
            forward_ports: vec![49374],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(profile.contains(
            "(allow network-outbound (remote ip \"localhost:49374\"))"
        ));
        // No blanket rule: every other port stays refused.
        assert!(!profile.contains("(allow network-outbound)\n"));
        assert!(!profile.contains("network-inbound"));
        assert!(!profile.contains("network-bind"));

        let without = generate_sbpl_profile(
            &Config::default(),
            Path::new("/tmp/test-project"),
        );
        assert!(!without.contains("49374"));
    }

    #[test]
    fn sbpl_profile_forward_port_composes_with_filtered_egress_and_lockdown() {
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            forward_ports: vec![49374, 5432],
            lockdown: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile_filtered(
            &config,
            Path::new("/tmp/test-project"),
            15919,
        );
        for port in [15919, 49374, 5432] {
            assert!(
                profile.contains(&format!(
                    "(allow network-outbound (remote ip \"localhost:{port}\"))"
                )),
                "port {port}"
            );
        }
        assert!(!profile.contains("(allow network-outbound)\n"));
    }

    #[test]
    fn build_child_env_filtered_forces_proxy_env() {
        let _env = ENV_LOCK.lock().unwrap();
        let _passed = EnvVarGuard::set("AI_JAIL_TEST_SECRET", "hunter2");

        // A hostile env_pass tries to redirect the child to another
        // proxy; the forced values are applied after it and win.
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            env_pass: vec![
                "http_proxy=http://127.0.0.1:1".into(),
                "no_proxy=*".into(),
            ],
            ..Config::default()
        };
        let cmd = build(
            &config,
            Path::new("/tmp/test-project"),
            false,
            None,
            Some(15919),
        )
        .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        let get = |name: &str| {
            env.get(&std::ffi::OsStr::new(name)).copied().flatten()
        };

        let url = std::ffi::OsStr::new("http://127.0.0.1:15919");
        for key in [
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
        ] {
            assert_eq!(get(key), Some(url), "{key}");
        }
        assert_eq!(get("no_proxy"), Some(std::ffi::OsStr::new("")));
        assert_eq!(get("NO_PROXY"), Some(std::ffi::OsStr::new("")));
    }

    #[test]
    fn build_child_env_forward_port_exempts_loopback_from_proxy() {
        let _env = ENV_LOCK.lock().unwrap();
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            forward_ports: vec![49374],
            ..Config::default()
        };
        let cmd = build(
            &config,
            Path::new("/tmp/test-project"),
            false,
            None,
            Some(15919),
        )
        .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        let get = |name: &str| {
            env.get(&std::ffi::OsStr::new(name)).copied().flatten()
        };

        let loopback = std::ffi::OsStr::new("127.0.0.1,localhost,::1");
        assert_eq!(get("no_proxy"), Some(loopback));
        assert_eq!(get("NO_PROXY"), Some(loopback));
        assert_eq!(
            get("http_proxy"),
            Some(std::ffi::OsStr::new("http://127.0.0.1:15919"))
        );
    }

    #[test]
    fn build_child_env_loopback_connect_exempts_loopback_from_proxy() {
        let _env = ENV_LOCK.lock().unwrap();
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_loopback_connect: Some(true),
            ..Config::default()
        };
        let cmd = build(
            &config,
            Path::new("/tmp/test-project"),
            false,
            None,
            Some(15919),
        )
        .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        let loopback = std::ffi::OsStr::new("127.0.0.1,localhost,::1");
        assert_eq!(
            env.get(std::ffi::OsStr::new("no_proxy")).copied().flatten(),
            Some(loopback)
        );
        assert_eq!(
            env.get(std::ffi::OsStr::new("NO_PROXY")).copied().flatten(),
            Some(loopback)
        );
    }

    #[test]
    fn build_child_env_non_filtered_has_no_proxy_env() {
        let _env = ENV_LOCK.lock().unwrap();
        // `*_proxy` vars are on the default inherit allowlist, so a
        // tester shell exporting them would leak into the child env.
        // Remove them for a hermetic run (mirrors the bwrap dry-run
        // tests `forward_port_dry_run_mounts_socket_and_forces_wrapper`
        // and `non_filtered_dry_run_has_no_proxy_wiring`).
        let _http_proxy = EnvVarGuard::remove("http_proxy");
        let _https_proxy = EnvVarGuard::remove("https_proxy");
        let _all_proxy = EnvVarGuard::remove("all_proxy");
        let _no_proxy = EnvVarGuard::remove("no_proxy");
        let _http_proxy_upper = EnvVarGuard::remove("HTTP_PROXY");
        let _https_proxy_upper = EnvVarGuard::remove("HTTPS_PROXY");
        let _all_proxy_upper = EnvVarGuard::remove("ALL_PROXY");
        let _no_proxy_upper = EnvVarGuard::remove("NO_PROXY");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert!(!env.contains_key(std::ffi::OsStr::new("http_proxy")));
        assert!(!env.contains_key(std::ffi::OsStr::new("ALL_PROXY")));
    }

    #[test]
    fn build_child_env_points_container_clients_at_admitted_socket() {
        let _env = ENV_LOCK.lock().unwrap();
        // Short: the child gets the resolved path, which must still fit
        // Darwin's 104-byte Unix socket limit.
        let root = std::env::temp_dir()
            .join(format!("aj-cenv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let socket = root.join("podman.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let endpoint = format!("unix://{}", socket.display());
        let _docker_host = EnvVarGuard::set("DOCKER_HOST", &endpoint);
        let _container_host = EnvVarGuard::remove("CONTAINER_HOST");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            no_docker: Some(false),
            ..Config::default()
        };

        let cmd = build(&config, &root, false, None, None).unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        let expected = std::ffi::OsStr::new(&endpoint);
        for key in ["DOCKER_HOST", "CONTAINER_HOST"] {
            assert_eq!(
                env.get(std::ffi::OsStr::new(key)).copied().flatten(),
                Some(expected),
                "{key}"
            );
        }

        let _ = std::fs::remove_dir_all(root);
    }

    /// A canonical temp dir holding a listening socket and, beside it, a
    /// project dir, so no project grant covers the socket. The name stays
    /// short: Darwin caps a Unix socket path at 104 bytes.
    fn ssh_agent_fixture(
        label: &str,
    ) -> (PathBuf, PathBuf, PathBuf, std::os::unix::net::UnixListener) {
        let root = std::env::temp_dir()
            .join(format!("aj-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("project")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let socket = root.join("agent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        (root.clone(), root.join("project"), socket, listener)
    }

    const SSH_USER_LOOKUP: &str = "(allow mach-lookup \
         (global-name \"com.apple.system.opendirectoryd.libinfo\"))";

    fn ssh_agent_rule(socket: &Path) -> String {
        format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{}\")))",
            socket.display()
        )
    }

    /// Whether `profile` lets a child connect to the Unix socket at `path`.
    fn connects_under_profile(profile: &str, path: &Path) -> bool {
        Command::new("/usr/bin/sandbox-exec")
            .args(["-p", profile, "--", "/usr/bin/nc", "-U", "-w", "1"])
            .arg(path)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("failed to run sandbox-exec")
            .status
            .success()
    }

    fn can_run_live_connect_check() -> bool {
        Path::new("/usr/bin/sandbox-exec").is_file()
            && Path::new("/usr/bin/nc").is_file()
            && !already_sandboxed()
    }

    #[test]
    fn ssh_grants_the_agent_socket_and_user_lookup() {
        let _env = ENV_LOCK.lock().unwrap();
        let (root, project, socket, _listener) = ssh_agent_fixture("ssh");
        let _sock = EnvVarGuard::set("SSH_AUTH_SOCK", &socket);
        let ssh = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ssh: Some(true),
            ..Config::default()
        };
        let rule = ssh_agent_rule(&socket);
        let child_sock = |config: &Config| {
            build(config, &project, false, None, None)
                .unwrap()
                .get_envs()
                .find(|(key, _)| *key == "SSH_AUTH_SOCK")
                .and_then(|(_, value)| value.map(|v| v.to_os_string()))
        };

        let profile = generate_sbpl_profile(&ssh, &project);
        assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        assert_eq!(child_sock(&ssh).as_deref(), Some(socket.as_os_str()));

        let no_ssh = Config {
            ssh: Some(false),
            ..ssh.clone()
        };
        let denied = Config {
            deny_paths: vec![socket.clone()],
            ..ssh.clone()
        };
        // (label, config, whether OpenSSH's user lookup is still allowed)
        for (label, config, lookup) in [
            ("no --ssh", no_ssh.clone(), false),
            (
                "lockdown",
                Config {
                    lockdown: Some(true),
                    ..ssh.clone()
                },
                false,
            ),
            (
                "browser",
                Config {
                    browser_profile: Some("soft".into()),
                    ..ssh.clone()
                },
                false,
            ),
            ("deny-path", denied.clone(), true),
        ] {
            let other = generate_sbpl_profile(&config, &project);
            assert!(!other.contains(&rule), "{label}");
            assert_eq!(other.contains(SSH_USER_LOOKUP), lookup, "{label}");
            assert_eq!(child_sock(&config), None, "{label}");
        }
        assert!(profile.contains(SSH_USER_LOOKUP));
        {
            let _unset = EnvVarGuard::remove("SSH_AUTH_SOCK");
            let without_agent = generate_sbpl_profile(&ssh, &project);
            assert!(without_agent.contains(SSH_USER_LOOKUP));
            assert!(!without_agent.contains("remote unix-socket"));

            // Selected-key SSH sets a launch-scoped SSH_AUTH_SOCK runtime entry
            // while keeping `ssh = false`; it also needs OpenSSH user lookup
            // outside lockdown and browser mode, and must not duplicate the
            // rule when Codex already emitted it.
            let runtime_sock = format!(
                "SSH_AUTH_SOCK=/tmp/ai-jail-ssh-{}-1/agent.sock",
                std::process::id()
            );
            let selected_key = Config {
                ssh: Some(false),
                network: Some(true),
                env_pass: vec![runtime_sock.clone()],
                ..ssh.clone()
            };
            let selected_profile =
                generate_sbpl_profile(&selected_key, &project);
            assert_eq!(selected_profile.matches(SSH_USER_LOOKUP).count(), 1);
            for blocked in [
                Config {
                    lockdown: Some(true),
                    ..selected_key.clone()
                },
                Config {
                    browser_profile: Some("soft".into()),
                    ..selected_key.clone()
                },
            ] {
                let blocked_profile = generate_sbpl_profile(&blocked, &project);
                assert!(!blocked_profile.contains(SSH_USER_LOOKUP));
            }
            let codex_ssh = Config {
                command: vec!["codex".into()],
                ..ssh.clone()
            };
            let codex_profile = generate_sbpl_profile(&codex_ssh, &project);
            assert_eq!(
                codex_profile
                    .matches("com.apple.system.opendirectoryd.libinfo")
                    .count(),
                1
            );
        }

        // The default network posture is offline, so only the socket rule
        // can let the connect through.
        if can_run_live_connect_check() {
            assert!(
                connects_under_profile(&profile, &socket),
                "--ssh must reach the agent socket under sandbox-exec"
            );
            for (label, config) in
                [("no --ssh", &no_ssh), ("deny-path", &denied)]
            {
                assert!(
                    !connects_under_profile(
                        &generate_sbpl_profile(config, &project),
                        &socket
                    ),
                    "{label}: the agent socket must stay closed"
                );
            }
            // ssh exits with "No user exists for uid N" when the user lookup
            // is denied. `-F /dev/null` keeps the host's ssh config out.
            let run_ssh = |profile: &str| {
                Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", profile, "--", "/usr/bin/ssh", "-F"])
                    .args(["/dev/null", "-G", "example.com"])
                    .stdin(std::process::Stdio::null())
                    .output()
                    .expect("failed to run sandbox-exec")
            };
            if Path::new("/usr/bin/ssh").is_file() {
                let with = run_ssh(&profile);
                assert!(
                    with.status.success(),
                    "ssh must start with --ssh: {}",
                    String::from_utf8_lossy(&with.stderr)
                );
                let without =
                    run_ssh(&generate_sbpl_profile(&no_ssh, &project));
                assert!(!without.status.success());
                assert!(
                    String::from_utf8_lossy(&without.stderr)
                        .contains("No user exists"),
                    "the user lookup must stay closed without --ssh"
                );
            }
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn ssh_agent_socket_reached_through_symlinks() {
        // Agents such as 1Password are often reached through a symlinked
        // SSH_AUTH_SOCK. `resolve_host_socket` resolves the symlink chain and
        // forwards the canonical socket path to both Seatbelt and the child.
        let _env = ENV_LOCK.lock().unwrap();
        let (root, project, socket, _listener) = ssh_agent_fixture("ssh-ln");
        let links = root.join("l");
        std::fs::create_dir(&links).unwrap();
        let (outer, inner) = (links.join("a"), links.join("b"));
        std::os::unix::fs::symlink(&socket, &inner).unwrap();
        std::os::unix::fs::symlink("b", &outer).unwrap();
        let _sock = EnvVarGuard::set("SSH_AUTH_SOCK", &outer);
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ssh: Some(true),
            ..Config::default()
        };

        let profile = generate_sbpl_profile(&config, &project);
        let rule = ssh_agent_rule(&socket);
        assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        let child_sock = build(&config, &project, false, None, None)
            .unwrap()
            .get_envs()
            .find(|(key, _)| *key == "SSH_AUTH_SOCK")
            .and_then(|(_, value)| value.map(OsStr::to_os_string));
        assert_eq!(child_sock.as_deref(), Some(socket.as_os_str()));

        // A deny on the links wins even though the socket sits elsewhere.
        let denied = Config {
            deny_paths: vec![links.clone()],
            ..config.clone()
        };
        let denied_profile = generate_sbpl_profile(&denied, &project);
        assert!(!denied_profile.contains(&rule), "{denied_profile}");

        if can_run_live_connect_check() {
            assert!(
                connects_under_profile(&profile, &socket),
                "--ssh must reach the resolved agent socket"
            );
            assert!(
                !connects_under_profile(&denied_profile, &socket),
                "a deny-path on the links must keep the agent closed"
            );
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn docker_reaches_its_socket_with_the_network_off() {
        // The default posture here is offline, so only the socket rule can
        // let the connect through. OrbStack links /var/run/docker.sock to
        // its socket; the profile and the child both use the resolved path.
        let _env = ENV_LOCK.lock().unwrap();
        let (root, project, socket, _listener) = ssh_agent_fixture("dock");
        // A dot dir under HOME, so --hide-dotdir can name it.
        let links = root.join(".l");
        std::fs::create_dir(&links).unwrap();
        let link = links.join("docker.sock");
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        let _home = EnvVarGuard::set("HOME", &root);
        let _docker_host = EnvVarGuard::set(
            "DOCKER_HOST",
            format!("unix://{}", link.display()),
        );
        let _container_host = EnvVarGuard::remove("CONTAINER_HOST");
        let docker = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            no_docker: Some(false),
            ..Config::default()
        };
        let rule = ssh_agent_rule(&socket);
        let child_env = |config: &Config, key: &str| {
            build(config, &project, false, None, None)
                .unwrap()
                .get_envs()
                .find(|(name, _)| *name == key)
                .and_then(|(_, value)| value.map(OsStr::to_os_string))
        };

        let profile = generate_sbpl_profile(&docker, &project);
        assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        let endpoint = format!("unix://{}", socket.display());
        for key in ["DOCKER_HOST", "CONTAINER_HOST"] {
            assert_eq!(
                child_env(&docker, key).as_deref(),
                Some(OsStr::new(&endpoint)),
                "{key}"
            );
        }

        let closed = [
            (
                "no --docker",
                Config {
                    no_docker: Some(true),
                    ..docker.clone()
                },
            ),
            (
                "lockdown",
                Config {
                    lockdown: Some(true),
                    ..docker.clone()
                },
            ),
            (
                "browser",
                Config {
                    browser_profile: Some("soft".into()),
                    ..docker.clone()
                },
            ),
            // As for the SSH agent, a restriction on the links wins.
            (
                "deny-path",
                Config {
                    deny_paths: vec![links.clone()],
                    ..docker.clone()
                },
            ),
            (
                "mask",
                Config {
                    mask: vec![link.clone()],
                    ..docker.clone()
                },
            ),
            (
                "hide-dotdir",
                Config {
                    hide_dotdirs: vec![".l".into()],
                    ..docker.clone()
                },
            ),
        ];
        for (label, config) in &closed {
            let other = generate_sbpl_profile(config, &project);
            assert!(!other.contains(&rule), "{label}");
            assert_eq!(child_env(config, "DOCKER_HOST"), None, "{label}");
        }

        if can_run_live_connect_check() {
            assert!(
                connects_under_profile(&profile, &socket),
                "--docker must reach the daemon socket with the network off"
            );
            for (label, config) in &closed {
                assert!(
                    !connects_under_profile(
                        &generate_sbpl_profile(config, &project),
                        &socket
                    ),
                    "{label}: the daemon socket must stay closed"
                );
            }
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn docker_desktop_socket_stays_reachable_in_the_hidden_docker_dir() {
        // Docker Desktop's socket is ~/.docker/run/docker.sock, and the
        // profile hides ~/.docker. That hide covers reads, not the connect.
        let _env = ENV_LOCK.lock().unwrap();
        let (root, project, _agent, _agent_listener) = ssh_agent_fixture("dd");
        let run = root.join(".docker/run");
        std::fs::create_dir_all(&run).unwrap();
        let socket = run.join("docker.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let _home = EnvVarGuard::set("HOME", &root);
        let _docker_host = EnvVarGuard::remove("DOCKER_HOST");
        let _container_host = EnvVarGuard::remove("CONTAINER_HOST");
        let _runtime = EnvVarGuard::remove("XDG_RUNTIME_DIR");
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            no_docker: Some(false),
            ..Config::default()
        };

        let profile = generate_sbpl_profile(&config, &project);
        let hide = format!(
            "(deny file-read* (subpath \"{}\"))",
            root.join(".docker").display()
        );
        assert!(profile.contains(&hide), "missing {hide}:\n{profile}");
        let rule = ssh_agent_rule(&socket);
        assert!(profile.contains(&rule), "missing {rule}:\n{profile}");
        if can_run_live_connect_check() {
            assert!(
                connects_under_profile(&profile, &socket),
                "--docker must reach Docker Desktop's socket"
            );
        }

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn codex_build_prepends_private_ps_helper_to_path() {
        let _env = ENV_LOCK.lock().unwrap();
        let config = Config {
            command: vec!["codex".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let path = cmd
            .get_envs()
            .find(|(key, _)| key == &std::ffi::OsStr::new("PATH"))
            .and_then(|(_, value)| value)
            .unwrap();
        let mut paths = std::env::split_paths(path);
        let helper_dir = paths.next().unwrap();
        assert_eq!(
            helper_dir.file_name(),
            Some(std::ffi::OsStr::new("codex-bin"))
        );
        assert_eq!(
            std::fs::read_link(helper_dir.join("ps")).unwrap(),
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
    }

    #[test]
    fn sbpl_profile_denies_deny_paths_for_read_and_write() {
        let config = Config {
            deny_paths: vec![PathBuf::from(".env")],
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let profile = generate_sbpl_profile(&config, &project);
        let env_path = sbpl_path(&project.join(".env"));
        assert!(
            profile.contains(&format!(
                "(deny file-read* (subpath \"{env_path}\"))"
            ))
        );
        assert!(
            profile.contains(&format!(
                "(deny file-write* (subpath \"{env_path}\"))"
            ))
        );
    }

    #[test]
    fn sbpl_profile_honors_exceptions_but_keeps_policy_hidden() {
        let project = std::env::temp_dir().join("ai-jail-seatbelt-exceptions");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join(".ai-jail"), "mask = []").unwrap();
        let config = Config {
            mask: vec![PathBuf::from(".env")],
            mask_exceptions: vec![PathBuf::from(".env")],
            deny_paths: vec![PathBuf::from("secret")],
            deny_path_exceptions: vec![PathBuf::from("secret")],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        assert!(!profile.contains("/.env\"))"));
        assert!(!profile.contains("/secret\"))"));
        assert!(profile.contains(&format!("{}/.ai-jail", project.display())));

        let visible = Config {
            no_hide_config: Some(true),
            ..Config::default()
        };
        let visible_profile = generate_sbpl_profile(&visible, &project);
        assert!(
            !visible_profile
                .contains(&format!("{}/.ai-jail", project.display()))
        );
        let _ = std::fs::remove_dir_all(project);
    }

    #[test]
    fn mandatory_store_deny_is_emitted_after_ancestor_allows() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root =
            std::fs::canonicalize(std::env::temp_dir())
                .unwrap()
                .join(format!(
                    "ai-jail-seatbelt-store-order-{}",
                    std::process::id()
                ));
        let home = root.join("home");
        let xdg = home.join(".config");
        let store = xdg.join("ai-jail");
        let project = root.join("project");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _xdg = EnvVarGuard::set("XDG_CONFIG_HOME", &xdg);
        let config = Config {
            rw_maps: vec![home.clone()],
            mask_exceptions: vec![store.clone()],
            private_home: Some(false),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        let allow = profile
            .find(&format!("(subpath \"{}\")", home.display()))
            .expect("ancestor allow");
        let deny = profile
            .rfind(&format!("(subpath \"{}\")", store.display()))
            .expect("mandatory store deny");
        assert!(
            deny > allow,
            "mandatory trusted-store deny must win by appearing later"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sbpl_profile_grants_var_select_shell_resolution() {
        // Since Catalina /bin/sh reads /var/select/sh to pick bash vs
        // zsh; without these literals every hook shell exits EPERM.
        let config = Config {
            command: vec!["bash".into()],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(profile.contains(
            "(allow file-read-metadata (literal \"/private/var/select\"))"
        ));
        assert!(profile.contains(
            "(allow file-read* (literal \"/private/var/select/sh\"))"
        ));
    }

    #[test]
    fn selected_xcode_bundle_needs_links_to_one_xcode() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-xcode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();

        let file = |path: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        };
        for app in ["Xcode.app", "Xcode-beta.app", "Xcode"] {
            file(&format!("{app}/Contents/MacOS/Xcode"));
            file(&format!("{app}/Contents/Developer/usr/bin/xcodebuild"));
        }
        file("Other.app/Contents/MacOS/Other");
        file("Other.app/Contents/Developer/usr/bin/xcodebuild");
        file("Empty.app/Contents/MacOS/Xcode");
        std::fs::create_dir_all(root.join("Empty.app/Contents/Developer"))
            .unwrap();
        file("CommandLineTools/usr/bin/make");
        symlink(root.join("Xcode.app"), root.join("Renamed.app")).unwrap();

        let links = [root.join("developer_dir"), root.join("select_link")];
        let xcode = "Xcode.app/Contents/Developer";
        let beta = "Xcode-beta.app/Contents/Developer";
        let clt = "CommandLineTools";
        // Where the two links lead, and the bundle that is readable then.
        for (targets, bundle) in [
            ([Some(xcode), Some(xcode)], Some("Xcode.app")),
            ([Some(xcode), None], Some("Xcode.app")),
            ([None, Some(beta)], Some("Xcode-beta.app")),
            // A link to the bundle is resolved.
            (
                [Some("Renamed.app/Contents/Developer"), Some(xcode)],
                Some("Xcode.app"),
            ),
            // Standalone command line tools, or nothing selected.
            ([Some(clt), Some(clt)], None),
            ([None, Some(clt)], None),
            ([None, None], None),
            // The links disagree, or one of them is broken.
            ([Some(xcode), Some(beta)], None),
            ([Some(xcode), Some(clt)], None),
            ([Some(clt), Some(xcode)], None),
            ([Some(xcode), Some("missing")], None),
            ([Some("missing"), Some(xcode)], None),
            // Not the developer directory of an Xcode.app.
            ([Some("."), Some(".")], None),
            ([Some("Xcode.app"), None], None),
            ([Some("Xcode.app/Contents"), None], None),
            ([Some("Xcode.app/Contents/Developer/usr"), None], None),
            ([Some("Xcode/Contents/Developer"), None], None),
            ([Some("Other.app/Contents/Developer"), None], None),
            ([Some("Empty.app/Contents/Developer"), None], None),
        ] {
            for (link, target) in links.iter().zip(targets) {
                let _ = std::fs::remove_file(link);
                if let Some(target) = target {
                    symlink(root.join(target), link).unwrap();
                }
            }
            assert_eq!(
                selected_xcode_bundle(&links),
                bundle.map(|name| root.join(name)),
                "links to {targets:?}"
            );
        }

        // A directory in the place of a link is not a selection.
        for link in &links {
            let _ = std::fs::remove_file(link);
        }
        std::fs::create_dir(&links[0]).unwrap();
        symlink(root.join(xcode), &links[1]).unwrap();
        assert_eq!(selected_xcode_bundle(&links), None);

        let directory_selection = root.join("Plain.app/Contents/Developer");
        file("Plain.app/Contents/MacOS/Xcode");
        file("Plain.app/Contents/Developer/usr/bin/xcodebuild");
        assert_eq!(selected_xcode_bundle(&[directory_selection]), None);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn developer_dir_link_rules_cover_the_directories_above() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-devlink-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("db")).unwrap();
        std::fs::create_dir_all(root.join("select")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let link = root.join("db/xcode_select_link");
        let missing = root.join("select/developer_dir");
        symlink("/Library/Developer/CommandLineTools", &link).unwrap();

        let mut profile = String::new();
        push_developer_dir_link_rules(&mut profile, &[&missing, &link]);

        let read = |path: &Path| {
            format!("(allow file-read* (literal \"{}\"))\n", path.display())
        };
        let stat = |path: &Path| {
            format!(
                "(allow file-read-metadata (literal \"{}\"))\n",
                path.display()
            )
        };
        assert!(profile.contains(&read(&link)), "{profile}");
        assert!(profile.contains(&stat(&root.join("db"))), "{profile}");
        assert!(profile.contains(&stat(&root)), "{profile}");
        // The directory itself is not readable, and a link that does not
        // exist adds nothing.
        assert!(!profile.contains(&read(&root.join("db"))), "{profile}");
        assert!(!profile.contains("developer_dir"), "{profile}");
        assert!(!profile.contains(&stat(&root.join("select"))), "{profile}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn selected_xcode_tools_run_in_the_sandbox() {
        let Some(bundle) = selected_xcode_bundle(DEVELOPER_DIR_LINKS) else {
            eprintln!("skipped: no Xcode.app is selected");
            return;
        };
        if already_sandboxed() {
            eprintln!("skipped: already in a sandbox");
            return;
        }

        let project = std::env::current_dir().unwrap();
        for lockdown in [false, true] {
            let config = Config {
                command: vec!["bash".into()],
                lockdown: Some(lockdown),
                ..Config::default()
            };
            let profile = generate_sbpl_profile(&config, &project);
            let run = |tool: &str, arg: &str| {
                let output = Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", &profile, "--", tool, arg])
                    .env_remove("DEVELOPER_DIR")
                    .env_remove("TOOLCHAINS")
                    .output()
                    .expect("failed to run sandbox-exec");
                assert!(
                    output.status.success(),
                    "{tool} must run with lockdown {lockdown}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                String::from_utf8(output.stdout).unwrap()
            };

            // /usr/bin/clang is a stub. The clang it starts prints its own
            // directory, which tells the selected Xcode from the standalone
            // command line tools.
            let version = run("/usr/bin/clang", "--version");
            let installed_dir = version
                .lines()
                .find_map(|line| line.strip_prefix("InstalledDir: "))
                .expect("clang must print its directory");
            assert!(
                std::fs::canonicalize(installed_dir)
                    .unwrap()
                    .starts_with(&bundle),
                "clang must run from {}, not {installed_dir} \
                 (lockdown {lockdown})",
                bundle.display()
            );
            // The standalone command line tools have no working xcodebuild.
            let version = run("/usr/bin/xcodebuild", "-version");
            assert!(version.starts_with("Xcode "), "{version}");
        }
    }

    #[test]
    fn sbpl_profile_claude_grants_tmp_cwd_marker() {
        // anthropics/claude-code#8856: Claude Code writes
        // /tmp/claude-<random-4-hex>-cwd loose in /tmp on every Bash
        // call; the per-uid grant can never match it.
        let config = Config {
            command: vec!["claude".into()],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        let rule = "claude-[0-9a-f]+-cwd$";
        assert!(profile.contains(rule));
        // The non-lockdown profile grants both read and write on the
        // marker (read in the read section, the combined rule in the
        // write section).
        assert!(profile.contains(&format!(
            "(allow file-read* file-write* (regex #\"^/private/tmp/{rule}\")"
        )));
        // The marker grant is independent of the per-uid grant: it must
        // not embed the invoking user's uid.
        let uid = unsafe { nix::libc::getuid() };
        for line in profile.lines().filter(|line| line.contains(rule)) {
            assert!(!line.contains(&uid.to_string()));
        }
    }

    #[test]
    fn sbpl_profile_lockdown_keeps_tmp_cwd_marker_read_only() {
        // The read section has no lockdown gating, so the marker's write
        // grant must come only from the write section, which
        // early-returns under lockdown -- otherwise lockdown's "no host
        // file-write allowances" invariant leaks.
        let config = Config {
            command: vec!["claude".into()],
            lockdown: Some(true),
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        let rule = "claude-[0-9a-f]+-cwd$";
        assert!(profile.contains(&format!(
            "(allow file-read* (regex #\"^/private/tmp/{rule}\")"
        )));
        assert!(!profile.contains(&format!(
            "file-write* (regex #\"^/private/tmp/{rule}\")"
        )));
    }

    #[test]
    fn sbpl_profile_non_claude_has_no_tmp_cwd_marker() {
        let config = Config {
            command: vec!["bash".into()],
            ..Config::default()
        };
        let profile =
            generate_sbpl_profile(&config, Path::new("/tmp/test-project"));
        assert!(!profile.contains("claude-[0-9a-f]+-cwd"));
    }

    #[test]
    fn sbpl_profile_lockdown_disables_network_and_writes() {
        let config = Config {
            lockdown: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let profile = generate_sbpl_profile(&config, &project);
        assert!(!profile.contains("(allow network-outbound)"));
        assert!(!profile.contains("(allow file-read*)\n"));
        assert!(profile.contains(&format!(
            "(allow file-read* (subpath \"{}\"))",
            sbpl_path(&project)
        )));
        // Lockdown should have no path-based write allowances (project, dotfiles, tmp)
        // but still allows device writes (/dev/null etc.) and PTY writes
        assert!(profile.contains("no host file-write allowances"));
        assert!(!profile.contains("(allow file-write* (subpath"));
    }

    #[test]
    fn sbpl_profile_escapes_quotes_in_paths() {
        let escaped = sbpl_escape("/tmp/with\"quote");
        assert_eq!(escaped, "/tmp/with\\\"quote");
    }

    #[test]
    fn regression_sbpl_escape_controls() {
        let escaped = sbpl_escape("line1\nline2\t\\");
        assert_eq!(escaped, "line1\\nline2\\t\\\\");
    }

    #[test]
    fn sbpl_regex_escape_dots_and_specials() {
        // Dots must be escaped so they match literally in the regex
        let escaped = sbpl_regex_escape("/Users/user/.claude.json");
        assert_eq!(escaped, "/Users/user/\\.claude\\.json");
    }

    #[test]
    fn sbpl_regex_escape_handles_all_metacharacters() {
        let escaped = sbpl_regex_escape("/a.b*c+d?e(f)g[h]i{j}k^l$m|n");
        assert_eq!(
            escaped,
            "/a\\.b\\*c\\+d\\?e\\(f\\)g\\[h\\]i\\{j\\}k\\^l\\$m\\|n"
        );
    }

    #[test]
    fn sbpl_regex_keeps_quote_backslash_and_newline_in_a_path() {
        let filter =
            sbpl_regex(&format!("^{}$", sbpl_regex_escape("/a\"b\\c.d\ne")));
        assert_eq!(filter, "(regex \"^/a\\\"b\\\\\\\\c\\\\.d\\ne$\")");
    }

    #[test]
    fn atomic_paths_gets_bounded_atomic_write_rules() {
        let _env = ENV_LOCK.lock().unwrap();
        use std::fs;
        let fake_home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-atomic-{}", std::process::id()));
        fs::create_dir_all(&fake_home).unwrap();
        let claude_json = fake_home.join(".claude.json");
        fs::write(&claude_json, "{}").unwrap();
        let _home = EnvVarGuard::set("HOME", fake_home.as_os_str());

        // ~/.claude.json is command agent state: the atomic-write rules
        // only exist behind the explicit agent-state opt-in (secure
        // default: private home on, agent state off).
        let config = Config {
            command: vec!["claude".into()],
            no_mise: Some(true),
            agent_state: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, Path::new("/tmp/proj"));

        let canonical = canonicalize_or_keep(&claude_json);
        let path_str = canonical.to_string_lossy();
        // The regex is a plain SBPL string, so its backslashes are doubled.
        let regex_escaped = sbpl_escape(&sbpl_regex_escape(&path_str));

        let _ = fs::remove_dir_all(&fake_home);

        assert!(
            profile.contains(&format!(
                "(allow file-write* (literal \"{path_str}\"))"
            )),
            ".claude.json must have a literal write rule"
        );
        let bounded = format!(
            "(allow file-write* (regex \"^{regex_escaped}\
             (\\\\.tmp\\\\.[0-9]+\\\\.[0-9a-f]+|\\\\.lock)$\"))"
        );
        assert!(
            profile.contains(&bounded),
            ".claude.json must have a bounded temp-sibling regex rule"
        );
        // Unbounded prefix would grant access to unrelated paths like
        // .claude.json.bak — the regex must be anchored at both ends.
        assert!(
            !profile.contains(&format!(
                "(allow file-write* (regex \"^{regex_escaped}\"))"
            )),
            "regex must not be an unbounded prefix"
        );
    }

    #[test]
    fn ssh_agent_launch_uses_the_validated_socket() {
        use std::os::unix::{fs::symlink, net::UnixListener};
        use std::process::Stdio;

        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("ssh");
        let socket = fixture.root.join("a.sock");
        let _listener = UnixListener::bind(&socket).unwrap();
        let links = fixture.home.join(".links");
        std::fs::create_dir(&links).unwrap();
        symlink(&socket, links.join("sock")).unwrap();
        let alias = fixture.root.join("alias");
        symlink(&links, &alias).unwrap();
        let host_socket = alias.join("sock");
        let _home = EnvVarGuard::set("HOME", &fixture.home);
        let _agent = EnvVarGuard::set("SSH_AUTH_SOCK", &host_socket);
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ssh: Some(true),
            network: Some(false),
            ..Config::default()
        };
        let rule = format!(
            "(allow network-outbound (remote unix-socket (path-literal \"{}\")))",
            sbpl_path(&socket)
        );
        let child_agent = |config: &Config| {
            build(config, &fixture.project_dir, false, None, None)
                .unwrap()
                .get_envs()
                .find(|(key, _)| *key == "SSH_AUTH_SOCK")
                .and_then(|(_, value)| value.map(OsStr::to_os_string))
        };

        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        assert!(profile.contains(&rule));
        assert_eq!(child_agent(&config).as_deref(), Some(socket.as_os_str()));
        assert!(profile.contains("com.apple.system.opendirectoryd.libinfo"));

        if !already_sandboxed() && Path::new("/usr/bin/nc").is_file() {
            let status = Command::new("/usr/bin/sandbox-exec")
                .args(["-p", &profile, "--", "/usr/bin/nc", "-U", "-w", "1"])
                .arg(&socket)
                .stdin(Stdio::null())
                .status()
                .unwrap();
            assert!(
                status.success(),
                "cannot connect to the synthetic SSH agent"
            );
        }

        for restricted in [
            Config {
                ssh: Some(false),
                ..config.clone()
            },
            Config {
                lockdown: Some(true),
                ..config.clone()
            },
            Config {
                browser_profile: Some("soft".into()),
                ..config.clone()
            },
            Config {
                deny_paths: vec![socket.clone()],
                ..config.clone()
            },
            Config {
                mask: vec![alias.clone()],
                ..config.clone()
            },
            Config {
                hide_dotdirs: vec!["links".into()],
                ..config.clone()
            },
        ] {
            let profile =
                generate_sbpl_profile(&restricted, &fixture.project_dir);
            assert!(!profile.contains(&rule), "{restricted:?}");
            assert_eq!(child_agent(&restricted), None);
        }

        let ordinary_file = fixture.root.join("file");
        std::fs::write(&ordinary_file, "").unwrap();
        for invalid in [
            &ordinary_file,
            &fixture.root.join("missing"),
            Path::new("a.sock"),
        ] {
            let _agent = EnvVarGuard::set("SSH_AUTH_SOCK", invalid);
            let profile = generate_sbpl_profile(&config, &fixture.project_dir);
            assert!(!profile.contains("; Host SSH agent (--ssh)"));
            assert_eq!(child_agent(&config), None);
        }
    }

    #[test]
    fn nested_sandbox_fails_fast_but_dry_run_only_warns() {
        assert_eq!(nested_decision(false, false), Ok(None));
        assert_eq!(nested_decision(false, true), Ok(None));
        let err = nested_decision(true, false).unwrap_err();
        assert!(err.contains("already running inside a macOS sandbox"));
        assert_eq!(nested_decision(true, true), Ok(Some(NESTED_MSG)));
    }

    #[test]
    fn dry_run_macos_output() {
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let output = dry_run(&config, &project, false, None).unwrap();
        assert!(output.contains("sandbox-exec"));
        assert!(output.contains("SBPL profile"));
    }

    #[test]
    fn dependency_cache_grants_name_only_the_downloads() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _data = EnvVarGuard::set("XDG_DATA_HOME", "/nonexistent/data");
        let store = "/nonexistent/data/ai-jail/cache";
        let project = PathBuf::from("/tmp/test-project");
        let finalized = |config: &Config| {
            crate::finalize_launch_config(config.clone(), &project, true)
                .unwrap()
                .config
        };
        let writes = |config: &Config| -> Vec<String> {
            generate_sbpl_profile(&finalized(config), &project)
                .lines()
                .filter(|l| l.contains("file-write*"))
                .filter_map(|l| {
                    let (rule, path) = l.split_once(store)?;
                    Some(format!("{} {path}", &rule[1..6]))
                })
                .collect()
        };
        let own = |var: &str| format!("{var}=/elsewhere");
        let config = Config {
            env_pass: vec![own("YARN_GLOBAL_FOLDER")],
            ..Config::default()
        };
        assert_eq!(
            writes(&config),
            [
                "allow /cargo/registry\"))",
                "allow /cargo/git\"))",
                "allow /cargo/.package-cache\"))",
                "allow /cargo/.package-cache-mutate\"))",
                "allow /go/pkg/mod\"))",
                "allow /go/pkg/sumdb\"))",
                "allow /npm/_cacache\"))",
                "deny  /go/pkg/mod/golang\\\\.org/toolchain@[^/]*(/|$)\"))",
                "deny  /go/pkg/mod/cache/download/golang.org/toolchain\"))",
            ]
        );

        // A deny inside a cache comes later, so it wins. One that covers the
        // cache leaves no grant to win against.
        let deny = |path: &str| {
            let config = Config {
                deny_paths: vec![format!("{store}/{path}").into()],
                ..config.clone()
            };
            generate_sbpl_profile(&finalized(&config), &project)
        };
        let allow = format!(
            "(allow file-read* file-write* (subpath \"{store}/npm/_cacache\"))"
        );
        let profile = deny("npm/_cacache/tmp");
        for access in ["file-read*", "file-write*"] {
            let rule = format!(
                "(deny {access} (subpath \"{store}/npm/_cacache/tmp\"))"
            );
            assert!(profile.find(&rule) > profile.find(&allow), "{access}");
        }
        assert!(profile.contains(&allow));
        assert!(!deny("npm").contains(&allow));

        // A map that makes the store writable does not let toolchains in.
        let mapped = Config {
            rw_maps: vec![store.into()],
            ..config.clone()
        };
        let profile = generate_sbpl_profile(&finalized(&mapped), &project);
        let map = format!("(allow file-write* (subpath \"{store}\"))");
        let go = "go/pkg/mod/cache/download/golang.org/toolchain";
        let go = format!("(deny file-write* (subpath \"{store}/{go}\"))");
        assert!(profile.contains(&map), "{profile}");
        assert!(profile.find(&go) > profile.find(&map));

        for off in [
            Config {
                no_toolchains: Some(true),
                ..config.clone()
            },
            Config {
                lockdown: Some(true),
                ..config.clone()
            },
            Config {
                private_home: Some(false),
                ..config.clone()
            },
            Config {
                browser_profile: Some("hard".into()),
                ..config
            },
        ] {
            assert!(writes(&off).is_empty(), "{off:?}");
        }
    }

    /// The child's environment, the grants and the access review must agree
    /// on which caches a launch uses, whatever is in the store and whatever
    /// the user passes.
    #[test]
    fn environment_grants_and_review_follow_one_cache_plan() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-one-plan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = root.join("data/ai-jail/cache");
        let project = root.join("project");
        let host_bin = root.join("host/bin");
        for dir in [
            &project,
            &store.join("cargo"),
            &root.join("other"),
            &host_bin,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let _cargo = EnvVarGuard::set("CARGO_HOME", root.join("host"));
        let _data = EnvVarGuard::set("XDG_DATA_HOME", root.join("data"));
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", root.join("xdg"));

        // Skipped by the preflight.
        let link = |name: &str| {
            std::os::unix::fs::symlink(root.join("other"), store.join(name))
                .unwrap()
        };
        link("npm");
        link("cargo/registry");
        // Set by the user: elsewhere, and at the very path of a cache.
        let go = format!("GOPATH={}", store.join("go").display());
        let config = Config {
            env_pass: vec!["DENO_DIR=/elsewhere".into(), go.clone()],
            ..Config::default()
        };
        let launch =
            crate::finalize_launch_config(config, &project, false).unwrap();
        let config = launch.config.clone();

        let mut cmd = Command::new("true");
        apply_child_env(&mut cmd, &config, None, None);
        let env = |name: &str| -> Option<String> {
            let (_, value) = cmd.get_envs().find(|(key, _)| *key == name)?;
            Some(value?.to_str()?.to_string())
        };
        let profile = generate_sbpl_profile(&config, &project);
        let review = crate::onboarding::render_effective_access(
            &config,
            &project,
            "bash",
            None,
            &[],
        )
        .unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        let line = |start: &str| {
            review.lines().find(|l| l.contains(start)).unwrap_or("")
        };
        let caches = line("jail-owned dependency caches");
        let variables = line("jail-owned dependency cache,");

        for (var, dir, used) in [
            ("YARN_GLOBAL_FOLDER", "yarn", true),
            ("CARGO_HOME", "cargo", false),
            ("GOPATH", "go", false),
        ] {
            let dir = store.join(dir).display().to_string();
            // Up to the closing quote or the next component.
            let names = |text: &str| {
                text.match_indices(&dir).any(|(at, _)| {
                    !text[at + dir.len()..].starts_with(char::is_alphanumeric)
                })
            };
            let generated = env(var) == Some(dir.clone()) && var != "GOPATH";
            assert_eq!(generated, used, "{var} in the environment");
            assert_eq!(names(&profile), used, "{var} in the profile");
            assert_eq!(names(caches), used, "{var} in {caches}");
            assert_eq!(variables.contains(var), used, "{var} in {variables}");
        }
        // For this launch only: in its temporary directory, never the store.
        let session = macos_session_tmpdir_path().unwrap();
        let variables = line("temporary directory");
        for (var, dir, used) in [
            ("GOCACHE", "go-build", true),
            ("UV_CACHE_DIR", "uv", true),
            ("DENO_DIR", "deno", false),
            ("npm_config_cache", "npm", false),
        ] {
            let at = session.join("ai-jail-cache").join(dir);
            let generated = env(var) == at.to_str().map(String::from);
            assert_eq!(generated, used, "{var} in the environment");
            assert_eq!(variables.contains(var), used, "{var} in {variables}");
            let stored = store.join(dir).display().to_string();
            assert!(!profile.contains(&stored), "{stored}");
            assert!(!caches.contains(&stored), "{stored}");
        }
        // Cargo was not moved, so its host `bin` is not needed on PATH.
        assert!(!env("PATH").unwrap().contains(host_bin.to_str().unwrap()));
        assert_eq!(env("DENO_DIR").as_deref(), Some("/elsewhere"));
        assert_eq!(env("GOPATH"), Some(go["GOPATH=".len()..].into()));
        for var in ["GOPATH", "DENO_DIR"] {
            assert!(
                line(&format!("host environment variable {var} "))
                    .contains("[ERROR] OPEN"),
                "{review}"
            );
        }
    }

    /// Go builds, uv and Deno keep nothing in the store, so only the session
    /// directory tells whether they can use their caches.
    #[test]
    fn a_closed_session_directory_leaves_its_caches_out() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ai-jail-closed-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _data = EnvVarGuard::set("XDG_DATA_HOME", root.join("data"));
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", root.join("xdg"));
        let session = macos_session_tmpdir_path().unwrap();
        let closed = vec![session.join("ai-jail-cache")];
        let deny = Config {
            deny_paths: closed.clone(),
            ..Config::default()
        };
        let mask = Config {
            mask: closed,
            ..Config::default()
        };
        for (config, used) in
            [(Config::default(), true), (deny, false), (mask, false)]
        {
            let launch =
                crate::finalize_launch_config(config, &project, false).unwrap();
            let mut cmd = Command::new("true");
            apply_child_env(&mut cmd, &launch.config, None, None);
            let review = crate::onboarding::render_effective_access(
                &launch.config,
                &project,
                "bash",
                None,
                &[],
            )
            .unwrap();
            let is_set =
                |var: &str| cmd.get_envs().any(|(name, _)| name == var);
            for var in
                ["GOCACHE", "UV_CACHE_DIR", "DENO_DIR", "npm_config_cache"]
            {
                assert_eq!(is_set(var), used, "{var}");
                assert_eq!(review.contains(var), used, "{var} in {review}");
            }
            for var in ["CARGO_HOME", "GOPATH", "YARN_GLOBAL_FOLDER"] {
                assert!(is_set(var) && review.contains(var), "{var}");
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_inherited_npm_cache_counts_in_any_case() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _data = EnvVarGuard::set("XDG_DATA_HOME", "/nonexistent/data");
        let _host = EnvVarGuard::set("NPM_CONFIG_CACHE", "/nonexistent/npm");
        let npm = |rw_maps: Vec<PathBuf>| -> Vec<(String, String)> {
            let config = Config {
                inherit_env: Some(true),
                rw_maps,
                ..Config::default()
            };
            let project = Path::new("/tmp/test-project");
            let config = crate::finalize_launch_config(config, project, true)
                .unwrap()
                .config;
            let mut cmd = Command::new("true");
            apply_child_env(&mut cmd, &config, None, None);
            cmd.get_envs()
                .filter(|(name, _)| {
                    name.eq_ignore_ascii_case("npm_config_cache")
                })
                .filter_map(|(name, value)| {
                    Some((name.to_str()?.into(), value?.to_str()?.into()))
                })
                .collect()
        };
        let pair = |name: &str, value: &str| vec![(name.into(), value.into())];
        let own = macos_session_tmpdir_path().unwrap();
        let own = own.join("ai-jail-cache/npm").display().to_string();
        assert_eq!(npm(vec![]), pair("npm_config_cache", &own));
        // Mapping the host's location keeps it.
        assert_eq!(
            npm(vec!["/nonexistent/npm".into()]),
            pair("NPM_CONFIG_CACHE", "/nonexistent/npm")
        );
    }

    #[test]
    fn macos_writable_paths_empty_in_lockdown() {
        let config = Config {
            lockdown: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let paths = macos_writable_paths(&project, &config, true);
        assert!(paths.is_empty());
    }

    #[test]
    fn private_home_writable_paths_skip_host_home_state() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-private-home-{}",
            std::process::id()
        ));
        let project = home.join("project");
        let extra = home.join("extra");
        std::fs::create_dir_all(home.join(".config")).unwrap();
        std::fs::create_dir_all(home.join(".local")).unwrap();
        std::fs::create_dir_all(home.join("Library/Caches")).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&extra).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            private_home: Some(true),
            rw_maps: vec![extra.clone()],
            ..Config::default()
        };
        let paths = macos_writable_paths(&project, &config, false);

        assert!(paths.contains(&project));
        assert!(paths.contains(&extra));
        assert!(!paths.contains(&home.join(".config")));
        assert!(!paths.contains(&home.join(".local")));
        assert!(!paths.contains(&home.join("Library/Caches")));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn private_home_profile_uses_restricted_reads() {
        let config = Config {
            private_home: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let profile = generate_sbpl_profile(&config, &project);
        assert!(profile.contains("; File reads: explicit allow-list"));
        assert!(!profile.contains("(allow file-read*)\n"));
    }

    /// Regression for #83 on the macOS side: SBPL is last-match-wins,
    /// so without an explicit write deny an `--map` (or `--overlay-map`)
    /// path inside the project stays writable through the project
    /// subtree's write allowance.
    #[test]
    fn ro_and_overlay_maps_get_write_denies_after_project_allow() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-ro-map-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::create_dir_all(project.join("vendor")).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            ro_maps: vec![project.join(".git")],
            overlay_maps: vec![project.join("vendor")],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);

        let allow_project = format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_path(&project)
        );
        let deny_ro_map = format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_path(&project.join(".git"))
        );
        let deny_overlay = format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_path(&project.join("vendor"))
        );
        let allow_at = profile
            .find(&allow_project)
            .expect("project write allowance present");
        let deny_ro_at = profile
            .find(&deny_ro_map)
            .expect("ro map write deny present");
        assert!(
            profile.contains(&deny_overlay),
            "overlay map write deny present (read-only fallback on macOS)"
        );
        assert!(
            deny_ro_at > allow_at,
            "write deny must come after the project allow (last match wins)"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn absent_ro_and_overlay_maps_still_emit_write_denies_after_project_allow()
    {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-absent-ro-map-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let real_project = root.join("real-project");
        let link_project = root.join("link-project");
        std::fs::create_dir_all(&real_project).unwrap();
        std::os::unix::fs::symlink(&real_project, &link_project).unwrap();
        let _home = EnvVarGuard::set("HOME", &root);

        let absent_ro = link_project.join("absent.ro");
        let absent_overlay = link_project.join("absent-vendor");
        let absent_deny = link_project.join("nested/blocked");
        let config = Config {
            ro_maps: vec![absent_ro],
            overlay_maps: vec![absent_overlay],
            deny_paths: vec![absent_deny],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &link_project);
        let canonical_project = std::fs::canonicalize(&real_project).unwrap();

        let allow_project = format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(canonical_project.to_string_lossy().as_ref())
        );
        let deny_ro = format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_escape(
                canonical_project
                    .join("absent.ro")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        let deny_overlay = format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_escape(
                canonical_project
                    .join("absent-vendor")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        let deny_nested_read = format!(
            "(deny file-read* (subpath \"{}\"))",
            sbpl_escape(
                canonical_project
                    .join("nested/blocked")
                    .to_string_lossy()
                    .as_ref()
            )
        );
        let deny_nested_write = format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_escape(
                canonical_project
                    .join("nested/blocked")
                    .to_string_lossy()
                    .as_ref()
            )
        );

        let allow_at = profile
            .find(&allow_project)
            .expect("project write allowance present");
        let deny_ro_at = profile
            .find(&deny_ro)
            .expect("absent ro_map write deny present on canonical target");
        let deny_overlay_at = profile.find(&deny_overlay).expect(
            "absent overlay_map write deny present on canonical target",
        );
        assert!(deny_ro_at > allow_at);
        assert!(deny_overlay_at > allow_at);
        assert!(profile.contains(&deny_nested_read));
        assert!(profile.contains(&deny_nested_write));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protect_git_metadata_denies_hooks_config_and_gitmodules_while_keeping_objects_writable()
     {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-protect-git-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(project.join(".git/objects")).unwrap();
        std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n").unwrap();
        std::fs::create_dir_all(project.join(".git/modules/sub/objects"))
            .unwrap();
        std::fs::create_dir_all(project.join(".git/modules/sub/hooks"))
            .unwrap();
        std::fs::write(project.join(".git/modules/sub/config"), "[core]\n")
            .unwrap();
        std::fs::create_dir_all(project.join("sub")).unwrap();
        std::fs::write(
            project.join("sub/.git"),
            "gitdir: ../.git/modules/sub\n",
        )
        .unwrap();
        let _home = EnvVarGuard::set("HOME", &root);

        let default_profile =
            generate_sbpl_profile(&Config::default(), &project);
        assert!(
            !default_profile.contains("--protect-git-metadata"),
            "default profile must not enable git metadata write protection"
        );

        let config = Config {
            protect_git_metadata: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        let canonical = std::fs::canonicalize(&project).unwrap();
        let allow_project = format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_escape(canonical.to_string_lossy().as_ref())
        );
        let allow_at = profile.find(&allow_project).expect("project allow");
        let deny_at = profile
            .find("; Git metadata write protection (--protect-git-metadata)")
            .expect("git metadata protection section");
        assert!(deny_at > allow_at);

        let proj_regex =
            sbpl_regex_escape(canonical.to_string_lossy().as_ref());
        let proj_regex = proj_regex.trim_end_matches('/');
        for expected in [
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.git$")),
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.git/commondir$")),
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.git/hooks(/.*)?$")),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/config(\\.worktree)?$"
            )),
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.git/modules$")),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/modules/.*/commondir$"
            )),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/modules/.*/hooks(/.*)?$"
            )),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/modules/.*/config(\\.worktree)?$"
            )),
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.git/worktrees$")),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/worktrees/.*/commondir$"
            )),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/worktrees/.*/hooks(/.*)?$"
            )),
            sbpl_regex(&format!(
                "^{proj_regex}/(.*/)?\\.git/worktrees/.*/config(\\.worktree)?$"
            )),
            sbpl_regex(&format!("^{proj_regex}/(.*/)?\\.gitmodules$")),
        ] {
            assert!(
                profile.contains(&expected),
                "missing {expected} in:\n{profile}"
            );
        }
        for pinned in
            [canonical.join(".git/modules/sub"), canonical.join("sub")]
        {
            let literal = format!(
                "(deny file-write* (literal \"{}\"))",
                sbpl_escape(pinned.to_string_lossy().as_ref())
            );
            assert!(
                profile.contains(&literal),
                "missing literal pin {literal} in:\n{profile}"
            );
        }

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            let output = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &profile,
                    "--",
                    "/bin/sh",
                    "-c",
                    "set -eu; \
                     if (printf x > .git/hooks/pre-commit) 2>/dev/null; then exit 10; fi; \
                     if (printf x >> .git/config) 2>/dev/null; then exit 11; fi; \
                     if (printf x > .git/config.worktree) 2>/dev/null; then exit 12; fi; \
                     if (printf x > .gitmodules) 2>/dev/null; then exit 13; fi; \
                     if (printf '../evil\\n' > .git/commondir) 2>/dev/null; then exit 14; fi; \
                     if /bin/mv .git .git.bak 2>/dev/null; then exit 15; fi; \
                     if (printf x > .git/modules/sub/hooks/post-checkout) 2>/dev/null; then exit 16; fi; \
                     if (printf x >> .git/modules/sub/config) 2>/dev/null; then exit 17; fi; \
                     if (printf x > .git/modules/sub/config.worktree) 2>/dev/null; then exit 18; fi; \
                     if (printf 'gitdir: evil\\n' > sub/.git) 2>/dev/null; then exit 19; fi; \
                     if /bin/mv sub sub.bak 2>/dev/null; then exit 20; fi; \
                     if /bin/mv .git/modules/sub .git/modules/sub.bak 2>/dev/null; then exit 21; fi; \
                     printf blob > .git/objects/probe; \
                     printf subblob > .git/modules/sub/objects/probe; \
                     printf subfile > sub/tracked.txt; \
                     printf idx > .git/index.lock; \
                     /bin/mv .git/index.lock .git/index; \
                     /bin/cat .git/config >/dev/null",
                ])
                .current_dir(&canonical)
                .output()
                .expect("sandbox-exec");
            assert!(
                output.status.success(),
                "status={:?}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(!canonical.join(".git/hooks/pre-commit").exists());
            assert!(!canonical.join(".git/config.worktree").exists());
            assert!(!canonical.join(".git/commondir").exists());
            assert!(!canonical.join(".gitmodules").exists());
            assert!(!canonical.join(".git.bak").exists());
            assert!(
                !canonical
                    .join(".git/modules/sub/hooks/post-checkout")
                    .exists()
            );
            assert!(
                !canonical.join(".git/modules/sub/config.worktree").exists()
            );
            assert!(!canonical.join("sub.bak").exists());
            assert!(!canonical.join(".git/modules/sub.bak").exists());
            assert_eq!(
                std::fs::read_to_string(canonical.join(".git/config")).unwrap(),
                "[core]\n"
            );
            assert_eq!(
                std::fs::read_to_string(
                    canonical.join(".git/modules/sub/config")
                )
                .unwrap(),
                "[core]\n"
            );
            assert_eq!(
                std::fs::read_to_string(canonical.join("sub/.git")).unwrap(),
                "gitdir: ../.git/modules/sub\n"
            );
            assert_eq!(
                std::fs::read_to_string(canonical.join(".git/objects/probe"))
                    .unwrap(),
                "blob"
            );
            assert_eq!(
                std::fs::read_to_string(
                    canonical.join(".git/modules/sub/objects/probe")
                )
                .unwrap(),
                "subblob"
            );
            assert_eq!(
                std::fs::read_to_string(canonical.join("sub/tracked.txt"))
                    .unwrap(),
                "subfile"
            );
            assert_eq!(
                std::fs::read_to_string(canonical.join(".git/index")).unwrap(),
                "idx"
            );

            // Linked-worktree checkout: regular `.git` pointer file cannot be
            // overwritten, unlinked, or renamed even without `--worktree`.
            let wt = root.join("linked-wt");
            std::fs::create_dir_all(&wt).unwrap();
            let wt_canonical = std::fs::canonicalize(&wt).unwrap();
            let pointer = format!(
                "gitdir: {}\n",
                canonical.join(".git/worktrees/linked-wt").display()
            );
            std::fs::write(wt_canonical.join(".git"), &pointer).unwrap();
            let wt_profile = generate_sbpl_profile(&config, &wt_canonical);
            let wt_output = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &wt_profile,
                    "--",
                    "/bin/sh",
                    "-c",
                    "set -eu; \
                     if (printf 'gitdir: evil\\n' > .git) 2>/dev/null; then exit 20; fi; \
                     if /bin/rm .git 2>/dev/null; then exit 21; fi; \
                     if /bin/mv .git .git.old 2>/dev/null; then exit 22; fi; \
                     printf ok > tracked.txt",
                ])
                .current_dir(&wt_canonical)
                .output()
                .expect("sandbox-exec");
            assert!(
                wt_output.status.success(),
                "status={:?}, stderr={}",
                wt_output.status,
                String::from_utf8_lossy(&wt_output.stderr)
            );
            assert_eq!(
                std::fs::read_to_string(wt_canonical.join(".git")).unwrap(),
                pointer
            );
            assert_eq!(
                std::fs::read_to_string(wt_canonical.join("tracked.txt"))
                    .unwrap(),
                "ok"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protect_git_metadata_holds_with_quote_or_newline_in_project_path() {
        // The rules are regexes built from the project path. They used to
        // be raw #"..." literals: a `"` ended the literal early, so the
        // profile failed to compile, and a newline or tab went in as `\n`
        // or `\t`, which the regex reads as a plain `n` or `t`, so the
        // rules missed and `.git/hooks` stayed writable.
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-special-project-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let _home = EnvVarGuard::set("HOME", &root);
        let config = Config {
            protect_git_metadata: Some(true),
            ..Config::default()
        };

        for (name, in_profile) in [
            ("quote\"and\\backslash", "quote\\\"and\\\\\\\\backslash/"),
            ("new\nline\ttab", "new\\nline\\ttab/"),
        ] {
            let project = root.join(name);
            std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
            let profile = generate_sbpl_profile(&config, &project);
            assert!(
                profile.contains(&format!(
                    "{in_profile}(.*/)?\\\\.git/hooks(/.*)?$\")"
                )),
                "{profile}"
            );

            if Path::new("/usr/bin/sandbox-exec").is_file()
                && !already_sandboxed()
            {
                let canonical = std::fs::canonicalize(&project).unwrap();
                let output = Command::new("/usr/bin/sandbox-exec")
                    .args([
                        "-p",
                        &profile,
                        "--",
                        "/bin/sh",
                        "-c",
                        "set -eu; \
                         if (printf x > .git/hooks/pre-commit) 2>/dev/null; then exit 10; fi; \
                         printf ok > probe",
                    ])
                    .current_dir(&canonical)
                    .output()
                    .expect("sandbox-exec");
                assert!(
                    output.status.success(),
                    "{name:?}: status={:?}, stderr={}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(!canonical.join(".git/hooks/pre-commit").exists());
                assert_eq!(
                    std::fs::read_to_string(canonical.join("probe")).unwrap(),
                    "ok"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn protect_git_metadata_holds_with_quote_or_newline_in_worktree_paths() {
        // Linked worktree git dirs get the same regex rules as the project.
        let _lock = ENV_LOCK.lock().unwrap();
        let fixture = linked_worktree_fixture("seatbelt-protect-wt-\"q\nnl");
        let _home = EnvVarGuard::set("HOME", &fixture.root);
        let config = Config {
            protect_git_metadata: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        for dir in [&fixture.git_dir, &fixture.common_dir] {
            let hooks = sbpl_regex(&format!(
                "^{}/hooks(/.*)?$",
                sbpl_regex_escape(dir.to_string_lossy().as_ref())
            ));
            assert!(profile.contains(&hooks), "{profile}");
        }

        if Path::new("/usr/bin/sandbox-exec").is_file() && !already_sandboxed()
        {
            let output = Command::new("/usr/bin/sandbox-exec")
                .args([
                    "-p",
                    &profile,
                    "--",
                    "/bin/sh",
                    "-c",
                    "set -eu; \
                     for d in \"$1\" \"$2\"; do \
                     if /bin/mkdir \"$d/hooks\" 2>/dev/null; then exit 10; fi; \
                     if (printf x > \"$d/config\") 2>/dev/null; then exit 11; fi; \
                     done; \
                     printf ok > \"$1/HEAD\"",
                    "sh",
                    fixture.git_dir.to_str().unwrap(),
                    fixture.common_dir.to_str().unwrap(),
                ])
                .current_dir(&fixture.project_dir)
                .output()
                .expect("sandbox-exec");
            assert!(
                output.status.success(),
                "status={:?}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            for dir in [&fixture.git_dir, &fixture.common_dir] {
                assert!(!dir.join("hooks").exists());
                assert!(!dir.join("config").exists());
            }
            assert_eq!(
                std::fs::read_to_string(fixture.git_dir.join("HEAD")).unwrap(),
                "ok"
            );
        }
    }

    #[test]
    fn private_home_reads_allow_home_installed_command() {
        // Regression for #81: an agent installed the official way
        // (~/.local/bin symlink into ~/.local/share/<tool>/versions)
        // must stay readable in private-home mode or the exec fails
        // before the agent starts.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-cmd-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let versions = home.join(".local/share/agent/versions");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(&versions).unwrap();
        let target = versions.join("1.0");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, home.join(".local/bin/agent"))
            .unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path =
            EnvVarGuard::set("PATH", home.join(".local/bin").as_os_str());

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            ..Config::default()
        };
        let project = home.join("project");
        let profile = generate_sbpl_profile(&config, &project);

        // The versions dir surfaces as a subpath read allowance; the
        // PATH entry canonicalizes to the target file (literal rule).
        assert!(
            profile
                .contains(&format!("(subpath \"{}\")", sbpl_path(&versions)))
        );
        assert!(
            profile.contains(&format!("(literal \"{}\")", sbpl_path(&target)))
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn system_reads_cover_both_homebrew_prefixes() {
        // Regression for #120. The Intel prefix /usr/local is reachable
        // through /usr, so only the Apple Silicon prefix can go missing —
        // and it did, leaving Homebrew-installed agents unexecutable on
        // exactly one architecture.
        assert!(SYSTEM_READ_PATHS.contains(&"/opt"));
        assert!(SYSTEM_READ_PATHS.contains(&"/usr"));
    }

    #[test]
    fn application_bundle_root_selects_only_the_invoked_bundle() {
        assert_eq!(
            application_bundle_root(Path::new(
                "/Applications/Firefox.app/Contents/MacOS/firefox"
            )),
            Some(PathBuf::from("/Applications/Firefox.app"))
        );
        assert_eq!(
            application_bundle_root(Path::new(
                "/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
            )),
            Some(PathBuf::from("/Applications/Utilities/Terminal.app"))
        );
        assert_eq!(
            application_bundle_root(Path::new("/Applications/helper/bin/run")),
            None
        );
        assert_eq!(
            application_bundle_root(Path::new(
                "/tmp/Firefox.app/Contents/MacOS/firefox"
            )),
            None
        );
    }

    #[test]
    fn reads_allow_command_installed_outside_home() {
        // Regression for #120: the read grant for the invoked command
        // used to stop at $HOME, so an agent installed anywhere else —
        // a Homebrew prefix, /Applications, /nix/store — was denied and
        // the exec failed before the agent started. Covers every path the
        // exec needs: the PATH entry, what it resolves to, and the
        // directory that target lives in.
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-cmd-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let prefix = root.join("prefix");
        let libexec = prefix.join("libexec");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(prefix.join("bin")).unwrap();
        std::fs::create_dir_all(&libexec).unwrap();
        let target = libexec.join("agent-1.0");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let entry = prefix.join("bin/agent");
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", prefix.join("bin").as_os_str());

        // The install prefix is deliberately outside $HOME; if the fixture
        // ever landed inside it, the test would pass without proving
        // anything.
        assert!(!prefix.starts_with(&home));

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &home.join("project"));

        assert!(
            profile.contains(&format!("(subpath \"{}\")", sbpl_path(&libexec)))
        );
        assert!(
            profile.contains(&format!("(literal \"{}\")", sbpl_path(&target)))
        );
        // The install directory and the target are not sufficient on their
        // own: exec walks the PATH entry, and naming only what that entry
        // resolves to leaves the node itself unreachable, which sends
        // execvp on to the next readable match instead of failing (#124).
        // Assert the whole set the exec actually needs, so this test
        // cannot go green again while the agent is unreachable.
        let node = symlink_node_rule_path(&entry).unwrap();
        assert!(
            profile.contains(&format!(
                "(allow file-read-metadata (literal \"{}\"))",
                sbpl_escape(node.to_string_lossy().as_ref())
            )),
            "the PATH entry itself must be named:\n{profile}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn claude_tmp_dir_is_readable_not_only_writable() {
        // #100 granted this path but only for writing, and its probe only
        // ever issued a mkdir. Claude Code reads its session and
        // tool-output state back, and Node's recursive mkdir stat()s the
        // path to confirm it is a directory — that denied stat is what
        // surfaces to the user as
        //   EEXIST: file already exists, mkdir '/tmp/claude-<uid>'
        // on the second launch, once the directory exists.
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let _lock = ENV_LOCK.lock().unwrap();
        let profile = generate_sbpl_profile(
            &Config {
                command: vec!["claude".into()],
                ..Config::default()
            },
            &PathBuf::from("/tmp/test-project"),
        );

        // Probe a throwaway child so a live Claude Code session's own
        // directory is left alone.
        let parent = format!("/tmp/claude-{}", unsafe { nix::libc::getuid() });
        let probe =
            format!("{parent}/ai-jail-read-probe-{}", std::process::id());
        let real = format!("/private{probe}");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(format!("{real}/x"), "hi\n").unwrap();

        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg("/bin/cat")
            .arg(format!("{probe}/x"))
            .output()
            .expect("sandbox-exec should run");

        let _ = std::fs::remove_dir_all(&real);
        assert!(
            output.status.success(),
            "reading back from {probe} was denied: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn reads_allow_the_command_path_entry_itself() {
        // #121 grants "the symlink chain plus the final target's
        // directory", but macos_read_paths canonicalizes every path it
        // collects, so each chain element collapses onto its target and
        // the PATH entry — the node execvp actually walks — is never
        // named. The assertions above pass either way, which is why this
        // stayed hidden.
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-entry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let bin = root.join("prefix/bin");
        let libexec = root.join("prefix/libexec");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&libexec).unwrap();
        let target = libexec.join("agent-1.0");
        std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let entry = bin.join("agent");
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", bin.as_os_str());

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &home.join("project"));

        // The entry itself, not just what it points at.
        let node = symlink_node_rule_path(&entry).unwrap();
        assert!(
            profile.contains(&format!(
                "(allow file-read-metadata (literal \"{}\"))",
                sbpl_escape(node.to_string_lossy().as_ref())
            )),
            "profile never names the PATH entry:\n{profile}"
        );
        // ... and it must not have been collapsed onto the target.
        assert_ne!(node, canonicalize_or_keep(&entry));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn command_path_entry_is_reachable_under_generated_profile() {
        // End-to-end counterpart: without the rule above, execvp cannot
        // see the entry ai-jail resolved and vetted, and falls through to
        // whatever build of the same tool sits further down PATH inside an
        // already-readable prefix — /opt became one of those in #121. The
        // sandbox then runs a binary it never inspected, with no warning.
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-exec-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let bin = root.join("prefix/bin");
        let libexec = root.join("prefix/libexec");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&libexec).unwrap();
        let target = libexec.join("agent-1.0");
        std::fs::write(&target, "#!/bin/sh\nexit 0\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let entry = bin.join("agent");
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", bin.as_os_str());

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &home.join("project"));

        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg("/bin/test")
            .arg("-x")
            .arg(&entry)
            .output()
            .expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "PATH entry {} unreachable under the profile: {}",
            entry.display(),
            String::from_utf8_lossy(&output.stderr)
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn reads_allow_metadata_on_ancestors_but_not_their_contents() {
        // Seatbelt resolves a path component by component, so an allowed
        // leaf is unreachable unless every directory above it can be
        // stat()ed. Nothing else supplies that: the allow-list names
        // leaves, never the chain to them, which is why `node script.js`
        // in the mounted project dies with EPERM lstat '/Users' while
        // `node -e` is fine.
        //
        // The grant must stay metadata-only: stat() of the directory
        // node, never a listing and never anything inside it.
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-anc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("nested/project");
        std::fs::create_dir_all(&project).unwrap();
        let sibling = root.join("nested/secret.txt");
        std::fs::write(&sibling, "secret\n").unwrap();

        let config = Config {
            command: vec!["bash".into()],
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &project);
        let ancestor = canonicalize_or_keep(&root.join("nested"));

        let run = |args: &[&std::ffi::OsStr]| {
            Command::new("/usr/bin/sandbox-exec")
                .arg("-p")
                .arg(&profile)
                .arg("--")
                .args(args)
                .output()
                .expect("sandbox-exec should run")
                .status
                .success()
        };

        assert!(
            run(&["/usr/bin/stat".as_ref(), ancestor.as_os_str()]),
            "ancestor {} should be stat-able",
            ancestor.display()
        );
        assert!(
            !run(&["/bin/ls".as_ref(), ancestor.as_os_str()]),
            "ancestor {} must not be listable",
            ancestor.display()
        );
        assert!(
            !run(&[
                "/bin/cat".as_ref(),
                canonicalize_or_keep(&sibling).as_os_str()
            ]),
            "a sibling of the project must stay unreadable"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn restricted_reads_allow_root_node() {
        // Regression: without a read rule on the root node itself, the
        // dyld loader on macOS 26 aborts every dynamically-linked process
        // with SIGABRT. Must be `literal "/"` (not `subpath "/"`, which
        // would grant read of the whole filesystem). All three restricted
        // modes (private-home, lockdown, browser) need it.
        let private_home = Config {
            private_home: Some(true),
            ..Config::default()
        };
        let lockdown = Config {
            lockdown: Some(true),
            ..Config::default()
        };
        let browser = Config {
            browser_profile: Some("soft".into()),
            ..Config::default()
        };
        let cases = [
            ("private-home", private_home),
            ("lockdown", lockdown),
            ("browser", browser),
        ];
        for (mode, config) in cases {
            let project = PathBuf::from("/tmp/test-project");
            let profile = generate_sbpl_profile(&config, &project);
            assert!(
                profile.contains("(allow file-read* (literal \"/\"))"),
                "restricted read profile must grant the root node ({mode})"
            );
            assert!(
                !profile.contains("(allow file-read* (subpath \"/\"))"),
                "must not grant subpath / (would expose everything, {mode})"
            );
        }
    }

    #[test]
    fn static_section_grants_ioctl_on_pty_devices() {
        // Without this, any ioctl on the child's own controlling
        // terminal (TIOCGETD/TIOCSETA -- what tty.setRawMode() and
        // stty/tcsetattr need) is denied under (deny default). The
        // child then can't switch its stdin into raw mode: canonical
        // line discipline still delivers plain Enter as a normal
        // line, but special key encodings (Shift+Enter's xterm/kitty
        // CSI sequences) are never intercepted and show up as
        // literal bytes instead.
        let tty = PathBuf::from("/dev/ttys003");
        let profile = generate_sbpl_profile_for_tty(
            &Config::default(),
            &PathBuf::from("/tmp/test-project"),
            Some(&tty),
            None,
        )
        .unwrap();
        assert!(
            profile.contains("(allow file-ioctl (literal \"/dev/ttys003\"))")
        );
        assert!(profile.contains("(allow file-ioctl (literal \"/dev/ptmx\"))"));
        // A regex over every terminal would also hand the sandbox TIOCSTI
        // on the user's other shells, which is an escape.
        assert!(
            !profile
                .contains("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+\"))"),
            "terminal ioctl must not be granted on every /dev/ttys*"
        );
        // Advisory GHSA-w976-gw52-hvx2 #4: read/write must not be a blanket
        // regex over every terminal either — only this run's PTY and the
        // caller's own /dev/tty.
        assert!(
            !profile.contains(
                "(allow file-read* file-write* (regex #\"^/dev/ttys[0-9]+\"))"
            ),
            "terminal read/write must not be granted on every /dev/ttys*"
        );
        assert!(profile.contains(
            "(allow file-read* file-write* (literal \"/dev/ttys003\"))"
        ));
        assert!(
            profile.contains(
                "(allow file-read* file-write* (literal \"/dev/tty\"))"
            )
        );
    }

    #[test]
    fn no_terminal_ioctl_granted_without_a_sandbox_pty() {
        // Without a proxied PTY the child talks to the host's own
        // terminal, so granting ioctl there is exactly the case that
        // would allow injecting input into the user's shell.
        let profile = generate_sbpl_profile_for_tty(
            &Config::default(),
            &PathBuf::from("/tmp/test-project"),
            None,
            None,
        )
        .unwrap();
        assert!(!profile.contains("(allow file-ioctl (literal \"/dev/ttys"));
        assert!(
            !profile
                .contains("(allow file-ioctl (regex #\"^/dev/ttys[0-9]+\"))")
        );
        // Allocating a fresh PTY inside the sandbox stays possible.
        assert!(profile.contains("(allow file-ioctl (literal \"/dev/ptmx\"))"));
    }

    #[test]
    fn stty_ioctl_on_pty_succeeds_under_generated_profile() {
        // Regression for the bug above, exercised for real: allocate
        // an actual PTY, attach it as the sandboxed child's stdin, and
        // confirm `stty -a` can query it (TIOCGETD et al.) instead of
        // failing with "Operation not permitted".
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let config = Config::default();
        let project = PathBuf::from("/tmp/test-project");

        // Allocate through the same path main.rs uses, so the profile is
        // scoped to this exact device rather than to every terminal.
        let pty = crate::pty::open().expect("openpty");
        let tty = pty.slave_path().expect("ptsname");
        let profile =
            generate_sbpl_profile_for_tty(&config, &project, Some(&tty), None)
                .unwrap();

        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg("/bin/stty")
            .arg("-a")
            .stdin(pty.slave_try_clone().expect("dup slave"))
            .output()
            .expect("failed to run sandbox-exec");
        drop(pty);

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stderr.contains("Operation not permitted"),
            "stty ioctl on the child's controlling PTY was denied: \
             status={:?} stderr={stderr} profile:\n{profile}",
            output.status,
        );
    }

    #[test]
    fn claude_profile_grants_tmp_claude_dir_write_and_tmp_symlink_read() {
        // Claude Code hardcodes mkdir('/tmp/claude-<uid>') at startup,
        // unconditionally, ignoring $TMPDIR -- with neither of these
        // two rules, that first mkdir throws EPERM before the agent
        // does anything. Scoped to the "claude" command only: a
        // different command has no reason to touch this path.
        let claude_profile = generate_sbpl_profile(
            &Config {
                command: vec!["claude".into()],
                ..Config::default()
            },
            &PathBuf::from("/tmp/test-project"),
        );
        let uid = unsafe { nix::libc::getuid() };
        assert!(claude_profile.contains(&format!(
            "(allow file-write* (regex #\"^/private/tmp/claude-{uid}(/.*)?$\"))"
        )));
        assert!(
            claude_profile.contains("(allow file-read* (literal \"/tmp\"))")
        );

        let other_profile = generate_sbpl_profile(
            &Config {
                command: vec!["bash".into()],
                ..Config::default()
            },
            &PathBuf::from("/tmp/test-project"),
        );
        assert!(!other_profile.contains("/private/tmp/claude-"));
        assert!(
            !other_profile.contains("(allow file-read* (literal \"/tmp\"))")
        );
    }

    #[test]
    fn mkdir_tmp_claude_dir_succeeds_under_generated_claude_profile() {
        // Real end-to-end reproduction of the reported failure:
        //   EPERM: operation not permitted, mkdir '/tmp/claude-501'
        // Probes a throwaway subdirectory of the real uid-scoped path
        // rather than the path itself: the rule covers descendants, so
        // this still exercises the grant without disturbing a live
        // Claude Code session's own /tmp/claude-<uid> directory.
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let profile = generate_sbpl_profile(
            &Config {
                command: vec!["claude".into()],
                ..Config::default()
            },
            &PathBuf::from("/tmp/test-project"),
        );

        // Must match the uid-scoped rule the profile emits.
        let parent = format!("/tmp/claude-{}", unsafe { nix::libc::getuid() });
        let target = format!("{parent}/ai-jail-probe-{}", std::process::id());
        let _ = std::fs::remove_dir(format!("/private{target}"));

        // One non-recursive mkdir, which is the call Claude Code makes.
        // `mkdir -p` would instead walk down from `/tmp` and try to create
        // it: the sandbox answers a denied write with EPERM rather than
        // the EEXIST that mkdir tolerates, so the probe would fail on a
        // path the agent never touches. Create the uid-scoped dir itself
        // when it is absent — the exact reported operation — and fall
        // back to a throwaway child so a live Claude Code session's
        // directory is left alone.
        let parent_exists = Path::new(&format!("/private{parent}")).is_dir();
        let probe = if parent_exists { &target } else { &parent };

        let output = Command::new("/usr/bin/sandbox-exec")
            .arg("-p")
            .arg(&profile)
            .arg("--")
            .arg("/bin/mkdir")
            .arg(probe)
            .output()
            .expect("failed to run sandbox-exec");

        // Remove only what this probe created; the parent may belong to
        // a real session, and remove_dir leaves it alone unless empty.
        let _ = std::fs::remove_dir(format!("/private{target}"));
        let _ = std::fs::remove_dir(format!("/private{parent}"));

        assert!(
            output.status.success(),
            "mkdir of Claude Code's /tmp/claude-<uid> dir was denied: \
             status={:?} stderr={} profile:\n{profile}",
            output.status,
            String::from_utf8_lossy(&output.stderr),
        );
    }

    #[test]
    fn read_paths_include_project() {
        let project = PathBuf::from("/tmp/test-project");
        let paths = macos_read_paths(&Config::default(), &project);
        assert!(paths.contains(&canonicalize_or_keep(&project)));
    }

    #[test]
    fn lockdown_read_paths_include_home_gitignore() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-gitignore-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let gitignore = home.join(".gitignore");
        std::fs::write(&gitignore, b"target\n").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let paths = macos_read_paths(
            &Config {
                lockdown: Some(true),
                // Private home is the default; git config exposure is a
                // --no-private-home compatibility opt-in.
                private_home: Some(false),
                ..Config::default()
            },
            Path::new("/tmp/test-project"),
        );

        assert!(paths.contains(&canonicalize_or_keep(&gitignore)));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn lockdown_read_paths_include_xdg_git_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-xdg-git-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let xdg_git = home.join(".config").join("git");
        std::fs::create_dir_all(&xdg_git).unwrap();
        std::fs::write(xdg_git.join("ignore"), b"target\n").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());
        let _xdg = EnvVarGuard::remove("XDG_CONFIG_HOME");

        let paths = macos_read_paths(
            &Config {
                lockdown: Some(true),
                // Private home is the default; git config exposure is a
                // --no-private-home compatibility opt-in.
                private_home: Some(false),
                ..Config::default()
            },
            Path::new("/tmp/test-project"),
        );

        assert!(paths.contains(&canonicalize_or_keep(&xdg_git)));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn writable_paths_grant_worktree_git_dir_and_common_dir() {
        let fixture = create_linked_worktree_fixture();
        // Worktree metadata is opt-in; without --worktree discovery
        // returns nothing and the assertions below have no subject.
        let config = Config {
            no_mise: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };
        let paths = macos_writable_paths(&fixture.project_dir, &config, false);
        // Compare via canonicalize: on macOS the fixture path contains
        // `..` segments (e.g. project_dir/../common/.git/worktrees/...)
        // because validate_linked_git_worktree resolves the gitdir
        // relative to the project dir without collapsing. Raw PathBuf
        // equality fails even though the paths refer to the same dir.
        let same = |a: &Path, b: &Path| {
            std::fs::canonicalize(a).ok() == std::fs::canonicalize(b).ok()
        };
        // Regression for #101: the per-worktree git dir carries HEAD,
        // index and worktree-local refs, but the object database and
        // shared refs live in the common dir, so both must be
        // writable or `git add` fails with "Read-only file system".
        assert!(paths.iter().any(|path| same(path, &fixture.git_dir)));
        assert!(
            paths.iter().any(|path| same(path, &fixture.common_dir)),
            "common git dir must be writable so git can write objects"
        );
    }

    #[test]
    fn lockdown_read_paths_include_linked_worktree_git_dirs() {
        let fixture = create_linked_worktree_fixture();
        let config = Config {
            lockdown: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };
        let paths = macos_read_paths(&config, &fixture.project_dir);
        assert!(
            paths
                .iter()
                .any(|path| path == &canonicalize_or_keep(&fixture.git_dir))
        );
        assert!(
            paths
                .iter()
                .any(|path| path == &canonicalize_or_keep(&fixture.common_dir))
        );
    }

    /// Fake `$HOME` containing every command-state path, with the env
    /// lock held and HOME pointed at the fixture.
    struct AgentStateFixture {
        home: PathBuf,
        _home: EnvVarGuard,
        _env: std::sync::MutexGuard<'static, ()>,
    }

    fn agent_state_fixture_home(prefix: &str) -> AgentStateFixture {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-seatbelt-{prefix}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        for dir in [
            ".claude",
            ".codex",
            ".config/opencode",
            ".local/share/opencode",
            ".crush",
            ".kimi",
            ".kimi-code",
            ".gemini",
            ".grok",
            ".pi",
            ".pi-lens",
            ".aider",
            ".soulforge",
            ".omp",
            ".kiro",
            "Library/Application Support/kiro-cli",
            ".prime/agent",
        ] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::write(home.join(".claude.json"), "{}").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());
        AgentStateFixture { home, _home, _env }
    }

    #[test]
    fn agent_state_is_on_by_default_and_opt_out_and_lockdown_disable_it() {
        let fixture = agent_state_fixture_home("state-default");
        let home = &fixture.home;
        let project = PathBuf::from("/tmp/test-project");

        // Default (agent-state on): ~/.claude and ~/.claude.json are writable
        // so the harness starts pre-authenticated.
        let config = Config {
            command: vec!["claude".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        assert_eq!(
            agent_state_paths(&config),
            vec![home.join(".claude"), home.join(".claude.json")]
        );
        let writable = macos_writable_paths(&project, &config, false);
        assert!(writable.contains(&home.join(".claude")));
        assert!(writable.contains(&home.join(".claude.json")));
        assert!(
            generate_sbpl_profile(&config, &project).contains(".claude.json")
        );

        // Opt out with --no-agent-state: state dir and file stay hidden.
        let opted_out = Config {
            agent_state: Some(false),
            ..config.clone()
        };
        assert!(agent_state_paths(&opted_out).is_empty());
        let writable = macos_writable_paths(&project, &opted_out, false);
        assert!(!writable.contains(&home.join(".claude")));
        assert!(!writable.contains(&home.join(".claude.json")));

        // Lockdown always disables it, even with no explicit opt-out.
        let locked = Config {
            lockdown: Some(true),
            ..config.clone()
        };
        assert!(agent_state_paths(&locked).is_empty());

        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn agent_state_mounts_claude_state_read_write() {
        let fixture = agent_state_fixture_home("state-claude");
        let home = &fixture.home;
        let config = Config {
            command: vec!["claude".into()],
            no_mise: Some(true),
            agent_state: Some(true),
            ..Config::default()
        };
        let expected = vec![home.join(".claude"), home.join(".claude.json")];
        assert_eq!(agent_state_paths(&config), expected);

        let project = PathBuf::from("/tmp/test-project");
        let writable = macos_writable_paths(&project, &config, false);
        assert!(writable.contains(&home.join(".claude")));
        assert!(writable.contains(&home.join(".claude.json")));

        let reads = macos_read_paths(&config, &project);
        assert!(reads.contains(&canonicalize_or_keep(&home.join(".claude"))));

        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn agent_state_covers_full_command_list() {
        let fixture = agent_state_fixture_home("state-list");
        let home = &fixture.home;
        for (command, expected) in [
            (vec!["claude"], vec![".claude", ".claude.json"]),
            (vec!["codex"], vec![".codex"]),
            (
                vec!["opencode"],
                vec![".config/opencode", ".local/share/opencode"],
            ),
            (vec!["crush"], vec![".crush"]),
            (vec!["kimi"], vec![".kimi", ".kimi-code"]),
            (vec!["gemini"], vec![".gemini"]),
            (vec!["antigravity"], vec![".gemini"]),
            (vec!["agy"], vec![".gemini"]),
            (vec!["antigravity-cli"], vec![".gemini"]),
            (vec!["grok"], vec![".grok"]),
            (vec!["pi"], vec![".pi", ".pi-lens"]),
            (vec!["aider"], vec![".aider"]),
            (vec!["soulforge"], vec![".soulforge"]),
            (vec!["omp"], vec![".omp"]),
            (
                vec!["kiro-cli"],
                vec![".kiro", "Library/Application Support/kiro-cli"],
            ),
            // Only .prime/agent, never the whole ~/.prime: sibling
            // config.json holds the prime CLI's API key.
            (vec!["prime-agent"], vec![".prime/agent"]),
        ] {
            let config = Config {
                command: command
                    .clone()
                    .into_iter()
                    .map(String::from)
                    .collect(),
                no_mise: Some(true),
                agent_state: Some(true),
                ..Config::default()
            };
            let expected: Vec<PathBuf> =
                expected.iter().map(|rel| home.join(rel)).collect();
            assert_eq!(
                agent_state_paths(&config),
                expected,
                "state mapping mismatch for {}",
                command[0]
            );
        }
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn agent_state_opt_in_outranks_builtin_dotdir_deny() {
        let fixture = agent_state_fixture_home("state-kimi");
        let home = &fixture.home;
        let config = Config {
            command: vec!["kimi".into()],
            no_mise: Some(true),
            agent_state: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-project");
        let profile = generate_sbpl_profile(&config, &project);
        let kimi = home.join(".kimi");
        assert!(
            !profile.contains(&format!(
                "(deny file-read* (subpath \"{}\"))",
                sbpl_path(&kimi)
            )),
            ".kimi is a built-in hide, but the explicit state \
             opt-in must outrank it"
        );
        assert!(profile.contains(&format!(
            "(allow file-write* (subpath \"{}\"))",
            sbpl_path(&kimi)
        )));

        let _ = std::fs::remove_dir_all(home);
    }

    struct DevinStateFixture {
        root: PathBuf,
        home: PathBuf,
        data_home: PathBuf,
        config_home: PathBuf,
        project_dir: PathBuf,
        versions_dir: PathBuf,
        current_selector: PathBuf,
    }

    impl Drop for DevinStateFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn devin_state_fixture(prefix: &str) -> DevinStateFixture {
        use std::fs;

        // macOS runners put the temp dir deep under /private/var/folders/…,
        // and canonicalizing this fixture's root plus the deepest path it
        // builds (`devin/cli/_versions/…`) can exceed a Unix socket name
        // (SUN_LEN), which a test below needs for its Docker socket bind.
        // Pick a short base when the canonical temp root is too long for
        // the fixture tree.
        const MAX_ROOT: usize = 60;
        let make_root = |base: &Path| {
            base.join(format!("ai-jail-sb-{prefix}-{}", std::process::id()))
        };
        let mut root = make_root(&std::env::temp_dir());
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root = fs::canonicalize(&root).unwrap();
        if root.to_string_lossy().len() > MAX_ROOT {
            let _ = fs::remove_dir_all(&root);
            let short = make_root(Path::new("/tmp"));
            let _ = fs::remove_dir_all(&short);
            fs::create_dir_all(&short).unwrap();
            root = fs::canonicalize(&short)
                .expect("short fixture base must stay within SUN_LEN");
        }
        let home = root.join("home");
        let data_home = root.join("xdg-data");
        let config_home = root.join("xdg-config");
        let project_dir = root.join("project");
        let cli_dir = data_home.join("devin/cli");
        let versions_dir = cli_dir.join("_versions");
        let version_bin = versions_dir.join("3000.11.3/bin");
        let current_selector = versions_dir.join("current");

        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&project_dir).unwrap();
        fs::create_dir_all(&version_bin).unwrap();
        fs::create_dir_all(config_home.join("devin")).unwrap();
        fs::write(config_home.join("devin/config.json"), "{}\n").unwrap();
        fs::write(version_bin.join("devin"), "fixture executable\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("3000.11.3", &current_selector).unwrap();

        DevinStateFixture {
            root,
            home,
            data_home,
            config_home,
            project_dir,
            versions_dir,
            current_selector,
        }
    }

    #[test]
    fn devin_state_is_rw_but_installation_tree_and_selector_are_write_denied() {
        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("state-profile");
        let _home = EnvVarGuard::set("HOME", fixture.home.as_os_str());
        let _data =
            EnvVarGuard::set("XDG_DATA_HOME", fixture.data_home.as_os_str());
        let _config = EnvVarGuard::set(
            "XDG_CONFIG_HOME",
            fixture.config_home.as_os_str(),
        );
        let docker_socket = fixture.root.join("docker.sock");
        let _docker_listener =
            std::os::unix::net::UnixListener::bind(&docker_socket).unwrap();
        let _docker_host = EnvVarGuard::set(
            "DOCKER_HOST",
            format!("unix://{}", docker_socket.display()),
        );

        let data_state = fixture.data_home.join("devin");
        let config_state = fixture.config_home.join("devin");
        let config = Config {
            command: vec!["devin".into()],
            no_mise: Some(true),
            no_docker: Some(false),
            ..Config::default()
        };
        let expected = vec![data_state.clone(), config_state.clone()];
        assert_eq!(agent_state_paths(&config), expected);

        let writable =
            macos_writable_paths(&fixture.project_dir, &config, false);
        assert!(writable.contains(&data_state));
        assert!(writable.contains(&config_state));

        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        let data_state = sbpl_path(&data_state);
        let config_state = sbpl_path(&config_state);
        let versions = sbpl_path(&fixture.versions_dir);
        let cli = sbpl_path(fixture.versions_dir.parent().unwrap());
        assert!(
            profile
                .contains(&format!("(deny file-write* (literal \"{cli}\"))"))
        );
        assert!(profile.contains(&format!(
            "(allow file-read* (subpath \"{data_state}\"))"
        )));
        assert!(profile.contains(&format!(
            "(allow file-write* (subpath \"{data_state}\"))"
        )));
        assert!(profile.contains(&format!(
            "(allow file-read* (subpath \"{config_state}\"))"
        )));
        assert!(profile.contains(&format!(
            "(allow file-write* (subpath \"{config_state}\"))"
        )));
        assert!(
            profile.contains(&format!(
                "(deny file-write* (subpath \"{versions}\"))"
            ))
        );

        let current_node =
            symlink_node_rule_path(&fixture.current_selector).unwrap();
        let current_node = sbpl_escape(current_node.to_string_lossy().as_ref());
        assert!(profile.contains(&format!(
            "(deny file-write* (literal \"{current_node}\"))"
        )));
        let state_write = profile
            .find(&format!("(allow file-write* (subpath \"{data_state}\"))"))
            .unwrap();
        let versions_deny = profile
            .find(&format!("(deny file-write* (subpath \"{versions}\"))"))
            .unwrap();
        let docker_allow = profile
            .find(&format!(
                "(allow file-write* (literal \"{}\"))",
                sbpl_path(&docker_socket)
            ))
            .unwrap();
        let current_deny = profile
            .find(&format!("(deny file-write* (literal \"{current_node}\"))"))
            .unwrap();
        assert!(state_write < versions_deny);
        assert!(docker_allow < versions_deny);
        assert!(versions_deny < current_deny);
        assert!(
            !profile.contains(&format!(
                "(deny file-read* (subpath \"{versions}\"))"
            )),
            "the version tree stays readable for execution"
        );

        let _ = std::fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn devin_incomplete_and_symlink_installations_skip_writable_data() {
        let _env = ENV_LOCK.lock().unwrap();
        for layout in ["missing-versions", "symlink-cli"] {
            let fixture = devin_state_fixture(layout);
            let _home = EnvVarGuard::set("HOME", &fixture.home);
            let _data = EnvVarGuard::set("XDG_DATA_HOME", &fixture.data_home);
            let _config =
                EnvVarGuard::set("XDG_CONFIG_HOME", &fixture.config_home);
            let cli = fixture.versions_dir.parent().unwrap();
            match layout {
                "missing-versions" => {
                    std::fs::remove_dir_all(&fixture.versions_dir).unwrap()
                }
                _ => {
                    let target = fixture.root.join("external-cli");
                    std::fs::rename(cli, &target).unwrap();
                    std::os::unix::fs::symlink(target, cli).unwrap();
                }
            }
            let config = Config {
                command: vec!["devin".into()],
                no_mise: Some(true),
                ..Config::default()
            };
            assert_eq!(
                agent_state_paths(&config),
                vec![fixture.config_home.join("devin")]
            );
            let profile = generate_sbpl_profile(&config, &fixture.project_dir);
            assert!(profile.contains(&format!(
                "(deny file-write* (subpath \"{}\"))",
                sbpl_path(&fixture.data_home.join("devin"))
            )));
        }
    }

    #[test]
    fn devin_external_installation_shares_state_without_installation_denies() {
        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("external-installation");
        let _home = EnvVarGuard::set("HOME", &fixture.home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &fixture.data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &fixture.config_home);
        std::fs::remove_dir_all(fixture.versions_dir.parent().unwrap())
            .unwrap();
        let data = fixture.data_home.join("devin");
        let config = Config {
            command: vec!["devin".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        assert_eq!(
            agent_state_paths(&config),
            vec![data.clone(), fixture.config_home.join("devin")]
        );
        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        let data_rule = sbpl_path(&data);
        assert!(profile.contains(&format!(
            "(allow file-write* (subpath \"{data_rule}\"))"
        )));
        assert!(!profile.contains(&format!(
            "(deny file-write* (subpath \"{data_rule}\"))"
        )));
        assert!(devin_installation_write_denies(&config).is_empty());
        assert!(!data.join("cli").exists());
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            eprintln!(
                "SKIPPED: sandbox-exec unavailable for external installation runtime probe"
            );
            return;
        }
        let output = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "--", "/bin/sh", "-c",
                "set -eu; printf rotated > \"$1/credentials.tmp\"; /bin/mv \"$1/credentials.tmp\" \"$1/credentials.toml\"; /bin/mkdir -p \"$1/history\"; printf session > \"$1/history/session.log\"",
                "probe"])
            .arg(&data).output().expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "status={:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(data.join("credentials.toml")).unwrap(),
            "rotated"
        );
        assert_eq!(
            std::fs::read_to_string(data.join("history/session.log")).unwrap(),
            "session"
        );
        assert!(!data.join("cli").exists());
    }

    #[test]
    fn devin_current_target_outside_versions_remains_write_denied() {
        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("external-current");
        let _home = EnvVarGuard::set("HOME", &fixture.home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &fixture.data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &fixture.config_home);
        let target = fixture.project_dir.join("external-version");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::remove_file(&fixture.current_selector).unwrap();
        std::os::unix::fs::symlink(&target, &fixture.current_selector).unwrap();
        let config = Config {
            command: vec!["devin".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        assert!(profile.contains(&format!(
            "(deny file-write* (subpath \"{}\"))",
            sbpl_path(&target)
        )));
        let current =
            symlink_node_rule_path(&fixture.current_selector).unwrap();
        assert!(profile.contains(&format!(
            "(deny file-write* (literal \"{}\"))",
            sbpl_escape(current.to_string_lossy().as_ref())
        )));
    }

    #[test]
    fn devin_runtime_blocks_cli_rename_and_preserves_metadata_writes() {
        if !Path::new("/usr/bin/sandbox-exec").is_file() {
            return;
        }
        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("runtime-installation");
        let _home = EnvVarGuard::set("HOME", &fixture.home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &fixture.data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &fixture.config_home);
        let config = Config {
            command: vec!["devin".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let profile = generate_sbpl_profile(&config, &fixture.project_dir);
        let data = fixture.data_home.join("devin");
        let output = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "--", "/bin/sh", "-c",
                "set -eu; if /bin/mv \"$1/cli\" \"$1/cli.moved\" 2>/dev/null; then exit 10; fi; printf metadata > \"$1/cli/installation_id\"; if printf tampered > \"$1/cli/_versions/3000.11.3/bin/devin\" 2>/dev/null; then exit 11; fi; printf credential > \"$1/credentials.tmp\"; /bin/mv \"$1/credentials.tmp\" \"$1/credentials.toml\"",
                "probe"])
            .arg(&data).output().expect("sandbox-exec should run");
        assert!(
            output.status.success(),
            "status={:?}, stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!data.join("cli.moved").exists());
        assert_eq!(
            std::fs::read_to_string(data.join("cli/installation_id")).unwrap(),
            "metadata"
        );
        assert_eq!(
            std::fs::read_to_string(
                fixture.versions_dir.join("3000.11.3/bin/devin")
            )
            .unwrap(),
            "fixture executable\n"
        );
    }

    #[test]
    fn devin_state_keeps_masks_hides_and_optouts_in_force() {
        let _env = ENV_LOCK.lock().unwrap();
        let fixture = devin_state_fixture("state-policy");
        let _home = EnvVarGuard::set("HOME", fixture.home.as_os_str());
        let _data =
            EnvVarGuard::set("XDG_DATA_HOME", fixture.data_home.as_os_str());
        let _config = EnvVarGuard::set(
            "XDG_CONFIG_HOME",
            fixture.config_home.as_os_str(),
        );

        let data_state = fixture.data_home.join("devin");
        let config_state = fixture.config_home.join("devin");
        let project = &fixture.project_dir;
        let base = Config {
            command: vec!["devin".into()],
            no_mise: Some(true),
            ..Config::default()
        };

        let explicitly_denied = Config {
            mask: vec![data_state.clone()],
            deny_paths: vec![config_state.clone()],
            ..base.clone()
        };
        let profile = generate_sbpl_profile(&explicitly_denied, project);
        for state in [&data_state, &config_state] {
            let state = sbpl_path(state);
            assert!(
                profile.contains(&format!(
                    "(deny file-read* (subpath \"{state}\"))"
                ))
            );
            assert!(profile.contains(&format!(
                "(deny file-write* (subpath \"{state}\"))"
            )));
        }

        // The logical defaults remain hideable even when Devin's selected
        // XDG roots are custom paths outside HOME.
        let hidden_data = Config {
            hide_dotdirs: vec![".local".into()],
            ..base.clone()
        };
        assert_eq!(agent_state_paths(&hidden_data), vec![config_state.clone()]);
        let hidden_config = Config {
            hide_dotdirs: vec![".config".into()],
            ..base.clone()
        };
        assert_eq!(agent_state_paths(&hidden_config), vec![data_state.clone()]);

        let opted_out = Config {
            agent_state: Some(false),
            ..base.clone()
        };
        assert!(agent_state_paths(&opted_out).is_empty());
        let browser = Config {
            browser_profile: Some("soft".into()),
            ..base.clone()
        };
        assert!(agent_state_paths(&browser).is_empty());
        let locked = Config {
            lockdown: Some(true),
            ..base.clone()
        };
        assert!(agent_state_paths(&locked).is_empty());

        // A broad --no-private-home grant includes the default Devin data
        // root. The specific install deny must still follow that broad RW
        // rule, including when XDG overrides are absent.
        let default_data = fixture.home.join(".local/share/devin");
        let default_config = fixture.home.join(".config/devin");
        let default_versions = default_data.join("cli/_versions");
        std::fs::create_dir_all(default_versions.join("3000.11.3/bin"))
            .unwrap();
        std::fs::create_dir_all(&default_config).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            "3000.11.3",
            default_versions.join("current"),
        )
        .unwrap();
        let _unset_data = EnvVarGuard::remove("XDG_DATA_HOME");
        let _unset_config = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let broad_home = Config {
            private_home: Some(false),
            ..base
        };
        let profile = generate_sbpl_profile(&broad_home, project);
        let local = sbpl_path(&fixture.home.join(".local"));
        let versions = sbpl_path(&default_versions);
        let broad_write = profile
            .find(&format!("(allow file-write* (subpath \"{local}\"))"))
            .unwrap();
        let versions_deny = profile
            .find(&format!("(deny file-write* (subpath \"{versions}\"))"))
            .unwrap();
        assert!(broad_write < versions_deny);

        let _ = std::fs::remove_dir_all(&fixture.root);
    }

    #[test]
    fn writable_paths_use_dedicated_session_tmpdir() {
        let Some(root) = validated_macos_tmpdir() else {
            // Trusted temp root unavailable (unusual host setup);
            // macos_session_tmpdir then disables temp access.
            assert!(macos_session_tmpdir().is_none());
            return;
        };
        let session = root.join(format!("ai-jail-{}", std::process::id()));
        let config = Config::default();
        let project = PathBuf::from("/tmp/test-project");
        let writable = macos_writable_paths(&project, &config, false);
        assert!(writable.contains(&session));
        assert!(
            !writable.contains(&root),
            "the whole per-user temp root must not be writable"
        );
    }

    #[test]
    fn build_sets_child_tmpdir_to_session_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let Some(root) = validated_macos_tmpdir() else {
            return;
        };
        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let session = root.join(format!("ai-jail-{}", std::process::id()));
        let tmpdir = cmd
            .get_envs()
            .find(|(key, _)| key == &std::ffi::OsStr::new("TMPDIR"))
            .and_then(|(_, value)| value);
        assert_eq!(tmpdir, Some(session.as_os_str()));
        use std::os::unix::fs::PermissionsExt;
        let mode = session.metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "session tmpdir must be mode 0700");
    }

    #[test]
    fn build_creates_browser_profile_storage() {
        let _env = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-seatbelt-browser-storage-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = root.join("project");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());
        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("soft".into()),
            no_mise: Some(true),
            ..Config::default()
        };
        let state = super::super::browser_state_dir(&config).unwrap();
        assert!(!state.exists());
        build(&config, &project, false, None, None).unwrap();
        assert!(state.is_dir(), "a real launch must prepare browser storage");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn build_child_env_is_allowlisted_with_env_pass() {
        let _env = ENV_LOCK.lock().unwrap();
        let _dropped = EnvVarGuard::set("AI_JAIL_HOST_STATE", "secret");
        let _locale = EnvVarGuard::set("LC_CTYPE", "UTF-8");
        let _xdg = EnvVarGuard::set("XDG_DATA_HOME", "/tmp/xdg-data");
        let _passed = EnvVarGuard::set("AI_JAIL_TEST_SECRET", "hunter2");

        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            env_pass: vec![
                "AI_JAIL_TEST_SECRET".into(),
                "AI_JAIL_LITERAL=xyz".into(),
            ],
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();

        let get = |name: &str| {
            env.get(&std::ffi::OsStr::new(name)).copied().flatten()
        };
        assert!(
            get("AI_JAIL_HOST_STATE").is_none(),
            "non-allowlisted host state must be dropped"
        );
        assert!(get("PATH").is_some());
        assert!(get("HOME").is_some());
        assert_eq!(get("LC_CTYPE"), Some(std::ffi::OsStr::new("UTF-8")));
        assert_eq!(
            get("XDG_DATA_HOME"),
            Some(std::ffi::OsStr::new("/tmp/xdg-data"))
        );
        // env_pass: bare NAME passes the host value, NAME=VALUE sets it.
        assert_eq!(
            get("AI_JAIL_TEST_SECRET"),
            Some(std::ffi::OsStr::new("hunter2"))
        );
        assert_eq!(get("AI_JAIL_LITERAL"), Some(std::ffi::OsStr::new("xyz")));
        assert_eq!(
            get("PS1"),
            Some(std::ffi::OsStr::new(crate::sandbox::JAIL_PS1))
        );
    }

    #[test]
    fn claude_agent_state_passes_user_for_keychain_lookup() {
        let _env = ENV_LOCK.lock().unwrap();
        let _user = EnvVarGuard::set("USER", "ai-jail-test-user");
        let config = Config {
            command: vec!["claude".into()],
            agent_state: Some(true),
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            env.get(&std::ffi::OsStr::new("USER")).copied().flatten(),
            Some(std::ffi::OsStr::new("ai-jail-test-user"))
        );

        let other_agent = Config {
            command: vec!["codex".into()],
            ..config.clone()
        };
        let cmd = build(
            &other_agent,
            Path::new("/tmp/test-project"),
            false,
            None,
            None,
        )
        .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert!(!env.contains_key(&std::ffi::OsStr::new("USER")));
    }

    #[test]
    fn inherit_env_opt_in_passes_host_environment() {
        let _env = ENV_LOCK.lock().unwrap();
        let _state = EnvVarGuard::set("AI_JAIL_HOST_STATE", "secret");

        let config = Config {
            command: vec!["bash".into()],
            no_mise: Some(true),
            inherit_env: Some(true),
            ..Config::default()
        };
        let cmd =
            build(&config, Path::new("/tmp/test-project"), false, None, None)
                .unwrap();
        let env: std::collections::HashMap<_, _> = cmd.get_envs().collect();
        assert_eq!(
            env.get(&std::ffi::OsStr::new("AI_JAIL_HOST_STATE"))
                .copied()
                .flatten(),
            Some(std::ffi::OsStr::new("secret"))
        );
    }
}
