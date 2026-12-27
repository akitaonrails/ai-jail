use crate::config::{Config, MapSpec};
use crate::output;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{
    FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const WSL_DOCKER_DESKTOP_CLI_TOOLS: &str = "/mnt/wsl/docker-desktop/cli-tools";
const NIXOS_SYSTEM_BIN: &str = "/run/current-system/sw/bin";
/// Also granted read-write by Landlock (`collect_normal_paths`) —
/// keep the two in sync via this shared constant.
pub(crate) const TAILSCALE_SOCKET: &str = "/var/run/tailscale/tailscaled.sock";
/// DBus session bus socket, relative to `XDG_RUNTIME_DIR`.
const SYSTEMD_USER_BUS_SUBPATH: &str = "bus";
/// Socket paths (relative to `XDG_RUNTIME_DIR`) that `--systemd-user`
/// exposes. Also granted read-write by Landlock (`systemd_user_paths`)
/// — keep the two in sync via this shared constant.
pub(crate) const SYSTEMD_USER_SUBPATHS: &[&str] =
    &[SYSTEMD_USER_BUS_SUBPATH, "systemd/private"];
/// Audio server sockets (relative to `XDG_RUNTIME_DIR`) that `--audio`
/// exposes: PipeWire's client and manager sockets and the PulseAudio
/// compat socket. Also granted read-write by Landlock
/// (`collect_normal_paths_with_mounted_paths`) — keep the two in sync
/// via the shared `audio_socket_paths` helper.
pub(crate) const AUDIO_SOCKET_SUBPATHS: &[&str] =
    &["pipewire-0", "pipewire-0-manager", "pulse/native"];

#[derive(Debug, Clone)]
enum Mount {
    RoBind {
        src: PathBuf,
        dest: PathBuf,
    },
    Bind {
        src: PathBuf,
        dest: PathBuf,
    },
    DevBind {
        src: PathBuf,
        dest: PathBuf,
    },
    Dev {
        dest: PathBuf,
    },
    Proc {
        dest: PathBuf,
    },
    Tmpfs {
        dest: PathBuf,
    },
    Symlink {
        src: String,
        dest: PathBuf,
    },
    FileRoBind {
        src: PathBuf,
        dest: PathBuf,
    },
    /// Copy-on-write overlay: `lower` is mounted read-only as the base
    /// at `dest`, writes go to `upper` (with overlayfs scratch in
    /// `work`). The original `lower` directory is never modified.
    Overlay {
        lower: PathBuf,
        upper: PathBuf,
        work: PathBuf,
        dest: PathBuf,
    },
}

impl Mount {
    #[cfg(not(test))]
    fn host_exposures(&self) -> Vec<(&Path, &Path, bool)> {
        match self {
            Mount::RoBind { src, dest } | Mount::FileRoBind { src, dest } => {
                vec![(src, dest, false)]
            }
            Mount::Bind { src, dest } | Mount::DevBind { src, dest } => {
                vec![(src, dest, true)]
            }
            Mount::Overlay {
                lower,
                upper,
                work,
                dest,
            } => vec![
                (lower, dest, false),
                (upper, dest, true),
                (work, dest, true),
            ],
            _ => Vec::new(),
        }
    }

    fn dest(&self) -> &Path {
        match self {
            Mount::RoBind { dest, .. }
            | Mount::FileRoBind { dest, .. }
            | Mount::Bind { dest, .. }
            | Mount::DevBind { dest, .. }
            | Mount::Dev { dest }
            | Mount::Proc { dest }
            | Mount::Tmpfs { dest }
            | Mount::Symlink { dest, .. }
            | Mount::Overlay { dest, .. } => dest,
        }
    }

    fn to_args(&self) -> Vec<String> {
        match self {
            Mount::RoBind { src, dest } | Mount::FileRoBind { src, dest } => {
                vec![
                    "--ro-bind".into(),
                    src.display().to_string(),
                    dest.display().to_string(),
                ]
            }
            Mount::Bind { src, dest } => {
                vec![
                    "--bind".into(),
                    src.display().to_string(),
                    dest.display().to_string(),
                ]
            }
            Mount::DevBind { src, dest } => {
                vec![
                    "--dev-bind".into(),
                    src.display().to_string(),
                    dest.display().to_string(),
                ]
            }
            Mount::Dev { dest } => {
                vec!["--dev".into(), dest.display().to_string()]
            }
            Mount::Proc { dest } => {
                vec!["--proc".into(), dest.display().to_string()]
            }
            Mount::Tmpfs { dest } => {
                vec!["--tmpfs".into(), dest.display().to_string()]
            }
            Mount::Symlink { src, dest } => {
                vec![
                    "--symlink".into(),
                    src.clone(),
                    dest.display().to_string(),
                ]
            }
            Mount::Overlay {
                lower,
                upper,
                work,
                dest,
            } => {
                // `--overlay-src` sets the read-only lower layer for
                // the `--overlay` that immediately follows it.
                vec![
                    "--overlay-src".into(),
                    lower.display().to_string(),
                    "--overlay".into(),
                    upper.display().to_string(),
                    work.display().to_string(),
                    dest.display().to_string(),
                ]
            }
        }
    }
}

fn mounted_map_args<'a>(
    mounts: impl IntoIterator<Item = &'a Mount>,
) -> Vec<String> {
    let mut args = Vec::new();
    for mount in mounts {
        match mount {
            Mount::RoBind { dest, .. } => {
                // Internal flags carry mounted destinations opaquely; public
                // map flags would reinterpret ':' as source/destination syntax.
                args.push("--landlock-ro-path".into());
                args.push(dest.display().to_string());
            }
            Mount::Bind { dest, .. } => {
                args.push("--landlock-rw-path".into());
                args.push(dest.display().to_string());
            }
            _ => {}
        }
    }
    args
}

#[cfg_attr(test, derive(Default))]
struct MountSet {
    base: Vec<Mount>,
    sys_masks: Vec<Mount>,
    home_dotfiles: Vec<Mount>,
    devin_env: Vec<(String, String)>,
    /// Devin state roots are read-write; the installation below its data
    /// root is remounted read-only afterward.
    devin_state: Vec<Mount>,
    config_hide: Vec<Mount>,
    cache_hide: Vec<Mount>,
    local_overrides: Vec<Mount>,
    /// Read-only binds keeping the invoked command startable when a private
    /// tmpfs hides its host path (`$HOME` in private-home mode, or `/run`).
    command_binary: Vec<Mount>,
    git_worktree: Vec<Mount>,
    gpu: Vec<Mount>,
    kvm: Vec<Mount>,
    docker: Vec<Mount>,
    docker_env: Vec<(String, String)>,
    tailscale: Vec<Mount>,
    shm: Vec<Mount>,
    display: Vec<Mount>,
    display_env: Vec<(String, String)>,
    audio: Vec<Mount>,
    audio_env: Vec<(String, String)>,
    systemd_user: Vec<Mount>,
    systemd_env: Vec<(String, String)>,
    ssh_agent: Vec<Mount>,
    ssh_env: Vec<(String, String)>,
    claude_env: Vec<(String, String)>,
    /// Forced proxy environment in filtered-egress mode
    /// (http_proxy/https_proxy/all_proxy + a no_proxy that names only
    /// loopback, and only when a port is forwarded), empty otherwise.
    proxy_env: Vec<(String, String)>,
    pictures: Vec<Mount>,
    browser_state: Vec<Mount>,
    extra: Vec<Mount>,
    overlay: Vec<Mount>,
    project: Vec<Mount>,
    /// Self-bind on `<project>/.git` when `--protect-git-metadata` is active
    /// on a directory repository so `.git` cannot be renamed away inside the
    /// writable project root. Sits before `extra_inside` so an explicit
    /// read-only `--map .git` still overlays on top of it.
    git_dir_pin: Vec<Mount>,
    /// `--map` / `--rw-map` mounts whose destination sits inside the
    /// project directory. Applied after the project bind — bwrap gives
    /// the later mount precedence, so emitting these earlier would let
    /// the read-write project bind silently shadow them (#83).
    devin_state_inside: Vec<Mount>,
    extra_inside: Vec<Mount>,
    /// `--overlay-map` mounts inside the project directory; same
    /// shadowing rule as `extra_inside` (#83). Without this, writes
    /// bypassed the copy-on-write layer and landed in the real files.
    overlay_inside: Vec<Mount>,
    git_metadata_protect: Vec<Mount>,
    mask: Vec<Mount>,
    deny: Vec<Mount>,
    /// tmpfs that hides the on-host overlay upper/work storage from
    /// inside the sandbox. Applied last so it sits on top of the
    /// project mount that contains it.
    overlay_hide: Vec<Mount>,
}

impl MountSet {
    #[cfg(not(test))]
    fn validate_trusted_store_exclusion(
        &self,
        linked_global: Option<&Path>,
    ) -> Result<(), String> {
        crate::config_store::validate_resolved_exposures(
            self.ordered_mounts()
                .into_iter()
                .flatten()
                .flat_map(Mount::host_exposures),
            self.mask.iter().chain(self.deny.iter()).map(Mount::dest),
            linked_global,
        )
    }

    fn landlock_map_mounts(&self) -> impl Iterator<Item = &Mount> {
        self.devin_state
            .iter()
            .chain(self.devin_state_inside.iter())
            .chain(self.extra.iter())
            .chain(self.extra_inside.iter())
    }
    fn ordered_mounts(&self) -> [&[Mount]; 31] {
        [
            &self.base,
            &self.sys_masks,
            &self.gpu,
            &self.kvm,
            &self.docker,
            &self.tailscale,
            &self.shm,
            &self.display,
            &self.audio,
            &self.systemd_user,
            &self.home_dotfiles,
            &self.devin_state,
            &self.config_hide,
            &self.cache_hide,
            &self.local_overrides,
            &self.command_binary,
            &self.git_worktree,
            &self.ssh_agent,
            &self.pictures,
            &self.browser_state,
            &self.extra,
            &self.overlay,
            &self.project,
            &self.git_dir_pin,
            &self.devin_state_inside,
            &self.extra_inside,
            &self.overlay_inside,
            &self.git_metadata_protect,
            &self.mask,
            &self.deny,
            &self.overlay_hide,
        ]
    }

    fn all_mount_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        for group in self.ordered_mounts() {
            for m in group {
                args.extend(m.to_args());
            }
        }
        args
    }

    fn isolation_args(
        &self,
        project_dir: &Path,
        lockdown: bool,
        network_enabled: bool,
        inherit_env: bool,
        env_pass: &[String],
    ) -> Vec<String> {
        let mut args = vec![
            "--chdir".into(),
            project_dir.display().to_string(),
            "--die-with-parent".into(),
            "--unshare-pid".into(),
            "--unshare-uts".into(),
            "--unshare-ipc".into(),
            "--hostname".into(),
            JAIL_HOSTNAME.into(),
        ];

        if lockdown || should_use_new_session() {
            args.push("--new-session".into());
        }

        // Lockdown always isolates the network namespace, even if --network
        // was also passed: lockdown is the maximum-isolation posture and must
        // not fail open on kernels without Landlock V4 net enforcement.
        // Filtered egress is unaffected — it runs with --no-network
        // (network_enabled == false), so this branch already applied.
        if !network_enabled || lockdown {
            args.push("--unshare-net".into());
        }

        if lockdown {
            args.push("--clearenv".into());

            args.extend([
                "--setenv".into(),
                "PATH".into(),
                super::LOCKDOWN_PATH.into(),
            ]);
            args.extend([
                "--setenv".into(),
                "HOME".into(),
                super::home_dir().display().to_string(),
            ]);
            // Pass through terminal-related env vars so child
            // programs can detect capabilities (truecolor, kitty
            // keyboard protocol, etc.).
            for &var in super::TERM_ENV_VARS {
                if let Ok(val) = std::env::var(var) {
                    args.extend(["--setenv".into(), var.into(), val]);
                }
            }
        } else {
            for var in [
                "SSH_AUTH_SOCK",
                "GPG_AGENT_INFO",
                "DOCKER_HOST",
                "BWRAP_BIN",
            ] {
                args.extend(["--unsetenv".into(), var.into()]);
            }
            if self.systemd_env.is_empty() {
                args.extend([
                    "--unsetenv".into(),
                    "DBUS_SESSION_BUS_ADDRESS".into(),
                ]);
            }
            // Environment hardening: by default the sandbox inherits
            // only the safe allowlist (plus explicit env_pass
            // entries); --inherit-env keeps the full host
            // environment. Landlock-wrapper inner args are argv, not
            // environment, and are unaffected.
            args.extend(env_args(inherit_env, env_pass));
            // Capability env must follow env_args, because that is what
            // carries --clearenv and bwrap drops every --setenv preceding
            // it. Emitted earlier, these were silently discarded while
            // their sockets stayed bound, so --display bound the Wayland
            // socket to a client that could not be told where it was, and
            // --systemd-user did the same with the session bus (#122).
            // This is also where audio/ssh/claude/PS1 already sit, below.
            for (key, val) in &self.display_env {
                args.push("--setenv".into());
                args.push(key.clone());
                args.push(val.clone());
            }
            for (key, val) in &self.audio_env {
                args.push("--setenv".into());
                args.push(key.clone());
                args.push(val.clone());
            }
            for (key, val) in &self.docker_env {
                args.push("--setenv".into());
                args.push(key.clone());
                args.push(val.clone());
            }
            for (key, val) in &self.systemd_env {
                args.push("--setenv".into());
                args.push(key.clone());
                args.push(val.clone());
            }
        }

        // SSH agent env (non-lockdown only — lockdown clears env)
        if !lockdown {
            for (key, val) in &self.ssh_env {
                args.push("--setenv".into());
                args.push(key.clone());
                args.push(val.clone());
            }
        }

        // Claude config dir env (always, even in lockdown)
        for (key, val) in &self.claude_env {
            args.push("--setenv".into());
            args.push(key.clone());
            args.push(val.clone());
        }
        if !lockdown {
            for (key, val) in &self.devin_env {
                args.extend(["--setenv".into(), key.clone(), val.clone()]);
            }
        }

        // Filtered egress proxy env (always, even in lockdown). Must
        // follow env_args like the other capability env (#122): bwrap
        // applies --setenv in order, so these forced values also win
        // over a user-supplied `--env http_proxy=...` -- in filtered
        // mode the child must not be told to use a different proxy,
        // and no_proxy must not exempt anything beyond loopback.
        for (key, val) in &self.proxy_env {
            args.push("--setenv".into());
            args.push(key.clone());
            args.push(val.clone());
        }

        args.extend([
            "--setenv".into(),
            "PS1".into(),
            super::JAIL_PS1.into(),
            "--setenv".into(),
            "_ZO_DOCTOR".into(),
            "0".into(),
        ]);

        args
    }
}

/// bwrap environment arguments for normal (non-lockdown) mode.
///
/// Full inheritance (`--inherit-env`) recreates the host environment through
/// explicit `--setenv` arguments, with env_pass entries forced verbatim
/// (winning over the inherited values). The outer bwrap process itself is
/// launched with an empty environment so host-only values are not readable
/// through its `/proc/<pid>/environ`. The
/// default filters to the safe allowlist: `--clearenv` followed by a
/// `--setenv` per kept variable.
///
/// Argv order is load-bearing: bwrap applies these operations in
/// sequence, so `--clearenv` discards every `--setenv` before it and
/// keeps every `--setenv` after it. Anything that must reach the child
/// has to be emitted after this function's output — which is why the
/// display, systemd, ssh, claude and PS1 setenvs all follow it (#122).
fn env_args(inherit_env: bool, env_pass: &[String]) -> Vec<String> {
    let host_env: Vec<(String, String)> = std::env::vars().collect();
    let mut args = Vec::new();
    if inherit_env {
        let mut env = host_env.clone();
        crate::config::apply_env_pass(&mut env, env_pass, &host_env);
        for (name, value) in env {
            args.extend(["--setenv".into(), name, value]);
        }
    } else {
        args.push("--clearenv".into());
        for (name, value) in
            crate::config::filtered_child_env(env_pass, &host_env)
        {
            args.extend(["--setenv".into(), name, value]);
        }
        for (name, value) in login_name_env(env_pass) {
            args.extend(["--setenv".into(), name.into(), value]);
        }
    }
    args
}

/// `USER` and `LOGNAME` for the filtered environment, from the passwd
/// entry of the invoking uid: the same name `whoami`, `id -un` and the
/// shell prompt already read from the jail's `/etc/passwd`, so this
/// exposes nothing new. Without them, everything that reads `$USER`
/// (`/tmp/$USER` paths, the `psql` default role, shell prompts and
/// titles) sees an empty name. A name chosen with `--env` wins.
fn login_name_env(env_pass: &[String]) -> Vec<(&'static str, String)> {
    let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::getuid())
    else {
        return Vec::new();
    };
    ["USER", "LOGNAME"]
        .into_iter()
        .filter(|var| {
            !env_pass.iter().any(|entry| {
                crate::config::parse_env_entry(entry)
                    .is_ok_and(|(name, _)| name == *var)
            })
        })
        .map(|var| (var, user.name.clone()))
        .collect()
}

struct MountSources<'a> {
    hosts_mount: (&'a Path, &'a Path),
    /// The sandbox's `/etc/hostname` and the host path it covers.
    hostname_mount: Option<(&'a Path, &'a Path)>,
    resolv_mount: Option<(&'a Path, &'a Path)>,
    resolv_intermediate_mount: Option<(&'a Path, &'a Path)>,
    empty_path: &'a Path,
    deny_file_path: &'a Path,
    deny_dir_path: &'a Path,
    /// Whether discovery may create the host-side directories a mount
    /// needs (the soft browser profile, overlay layer storage). `--dry-run`
    /// turns it off: it prints the same mounts without creating them.
    create_dirs: bool,
}

impl<'a> MountSources<'a> {
    fn from_guard(guard: &'a SandboxGuard) -> Self {
        Self {
            hosts_mount: guard.hosts_mount(),
            hostname_mount: guard.hostname_mount(),
            resolv_mount: guard.resolv_mount(),
            resolv_intermediate_mount: guard.resolv_intermediate_mount(),
            empty_path: guard.empty_path(),
            deny_file_path: guard.deny_file_path(),
            deny_dir_path: guard.deny_dir_path(),
            create_dirs: true,
        }
    }

    #[cfg(test)]
    fn legacy(
        hosts_mount: (&'a Path, &'a Path),
        resolv_mount: Option<(&'a Path, &'a Path)>,
        empty_path: &'a Path,
    ) -> Self {
        Self {
            hosts_mount,
            hostname_mount: None,
            resolv_mount,
            resolv_intermediate_mount: None,
            empty_path,
            deny_file_path: empty_path,
            deny_dir_path: empty_path,
            create_dirs: true,
        }
    }
}

/// The sandbox's host name: `uname -n`, `/etc/hosts` and `/etc/hostname`.
const JAIL_HOSTNAME: &str = "ai-sandbox";

pub struct SandboxGuard {
    hosts_path: PathBuf,
    /// Where to mount the private hosts file inside the sandbox.
    /// If /etc/hosts is a symlink (e.g. NixOS), this is the symlink
    /// target so the symlink inherited from --ro-bind /etc resolves.
    /// If it is a regular file, this is /etc/hosts itself.
    hosts_dest: PathBuf,
    /// The sandbox's `/etc/hostname` and the host path it covers. `None`
    /// when the host has no such file.
    hostname_file: Option<(PathBuf, PathBuf)>,
    resolv_path: Option<PathBuf>,
    /// Where to mount the resolv temp file inside the sandbox.
    /// If /etc/resolv.conf is a symlink, this is the symlink target
    /// so the symlink inside /etc (from --ro-bind /etc) resolves.
    /// If it's a regular file, this is /etc/resolv.conf itself.
    resolv_dest: Option<PathBuf>,
    /// Additional mount point for intermediate symlink hops that live
    /// under /run or /tmp (e.g. Fedora toolbox's /run/host/etc/resolv.conf).
    resolv_intermediate_dest: Option<PathBuf>,
    /// Empty tempfile used as the source for --mask file overlays.
    empty_path: PathBuf,
    /// Mode-000 tempfile used as the source for --deny-path file overlays.
    deny_file_path: PathBuf,
    /// Mode-000 temp directory used as the source for --deny-path directory overlays.
    deny_dir_path: PathBuf,
}

impl SandboxGuard {
    #[cfg(test)]
    fn hosts_path(&self) -> &Path {
        &self.hosts_path
    }

    fn hosts_mount(&self) -> (&Path, &Path) {
        (&self.hosts_path, &self.hosts_dest)
    }

    fn hostname_mount(&self) -> Option<(&Path, &Path)> {
        self.hostname_file
            .as_ref()
            .map(|(src, dest)| (src.as_path(), dest.as_path()))
    }

    fn resolv_mount(&self) -> Option<(&Path, &Path)> {
        match (&self.resolv_path, &self.resolv_dest) {
            (Some(src), Some(dest)) => Some((src, dest)),
            _ => None,
        }
    }

    fn resolv_intermediate_mount(&self) -> Option<(&Path, &Path)> {
        match (&self.resolv_path, &self.resolv_intermediate_dest) {
            (Some(src), Some(dest)) => Some((src, dest)),
            _ => None,
        }
    }

    fn empty_path(&self) -> &Path {
        &self.empty_path
    }

    fn deny_file_path(&self) -> &Path {
        &self.deny_file_path
    }

    fn deny_dir_path(&self) -> &Path {
        &self.deny_dir_path
    }
}

impl Drop for SandboxGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.hosts_path);
        if let Some((ref p, _)) = self.hostname_file {
            let _ = std::fs::remove_file(p);
        }
        if let Some(ref p) = self.resolv_path {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_file(&self.empty_path);
        let _ = std::fs::remove_file(&self.deny_file_path);
        let _ = std::fs::remove_dir(&self.deny_dir_path);
    }
}

#[cfg(test)]
impl SandboxGuard {
    fn test_with_hosts(path: PathBuf) -> Self {
        SandboxGuard {
            hosts_path: path,
            hosts_dest: PathBuf::from("/etc/hosts"),
            hostname_file: None,
            resolv_path: None,
            resolv_dest: None,
            resolv_intermediate_dest: None,
            empty_path: PathBuf::from("/tmp/ai-jail-test-empty"),
            deny_file_path: PathBuf::from("/tmp/ai-jail-test-deny-file"),
            deny_dir_path: PathBuf::from("/tmp/ai-jail-test-deny-dir"),
        }
    }
}

const CONFIG_DENY: &[&str] = &["BraveSoftware", "Bitwarden"];

const CACHE_DENY: &[&str] = &[
    "BraveSoftware",
    "basilisk-dev",
    "chromium",
    "spotify",
    "nvidia",
    "mesa_shader_cache",
];

const LOCAL_SHARE_RW: &[&str] = &[
    "ai-memory",
    "zoxide",
    "crush",
    "kiro-cli",
    "opencode",
    "soulforge",
    "atuin",
    "mise",
    "yarn",
    "flutter",
    "kotlin",
    "NuGet",
    "pipx",
    "ruby-advisory-db",
    "uv",
];

const BWRAP_ENV_VAR: &str = "BWRAP_BIN";
const NIX_STORE: &str = "/nix/store";
const BWRAP_CANDIDATES: &[&str] = &[
    "/usr/bin/bwrap",
    "/bin/bwrap",
    "/usr/local/bin/bwrap",
    "/run/wrappers/bin/bwrap",
    "/run/current-system/sw/bin/bwrap",
];

/// Fixed path inside the sandbox where ai-jail is bind-mounted
/// for the Landlock wrapper.  Lives under /tmp (always a fresh
/// tmpfs in the sandbox) so it works regardless of where the host
/// binary is installed.
const LANDLOCK_WRAPPER_DEST: &str = "/tmp/.ai-jail-landlock";

fn self_binary_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
}

pub(crate) fn bwrap_binary_path() -> Result<PathBuf, String> {
    let mut override_error: Option<String> = None;
    let mut rejected: Vec<(PathBuf, String)> = Vec::new();

    if let Some(raw) = std::env::var_os(BWRAP_ENV_VAR) {
        let p = PathBuf::from(raw);
        if let Some(path) = trusted_bwrap_candidate(&p, &mut rejected) {
            return Ok(path);
        }
        output::security_warn(
            "ignoring BWRAP_BIN: target failed trusted binary validation",
        );
        override_error = Some(format!(
            "{BWRAP_ENV_VAR} is set to {} but it is not a trusted executable",
            p.display()
        ));
    }

    for candidate in BWRAP_CANDIDATES {
        let p = PathBuf::from(candidate);
        if let Some(path) = trusted_bwrap_candidate(&p, &mut rejected) {
            return Ok(path);
        }
    }

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("bwrap");
            if let Some(path) =
                trusted_bwrap_candidate(&candidate, &mut rejected)
            {
                return Ok(path);
            }
        }
    }

    Err(bwrap_lookup_error(&rejected, override_error))
}

fn bwrap_lookup_error(
    rejected: &[(PathBuf, String)],
    override_error: Option<String>,
) -> String {
    let mut msg = if rejected.is_empty() {
        String::from(
            "bwrap (bubblewrap) not found in trusted locations. Install it:\n  \
             Arch: pacman -S bubblewrap\n  \
             Debian/Ubuntu: apt install bubblewrap\n  \
             Fedora: dnf install bubblewrap\n\
             Or set BWRAP_BIN=/absolute/path/to/bwrap",
        )
    } else {
        let mut msg = String::from(
            "bwrap (bubblewrap) was found but failed trusted binary \
             validation. ai-jail only runs a bwrap that is an executable \
             file owned by root (or in a protected Nix store) and not \
             writable by group or others:",
        );
        for (_, line) in rejected {
            msg.push_str("\n  ");
            msg.push_str(line);
        }
        msg
    };
    if let Some(err) = override_error {
        msg.push('\n');
        msg.push_str(&err);
    }
    msg
}

/// Use --new-session only when stdin is NOT a terminal.
///
/// bwrap's --new-session calls setsid() inside the sandbox, which
/// creates a new session with NO controlling terminal. This
/// completely blocks SIGWINCH delivery, so the child never sees
/// terminal resize events.
///
/// When stdin IS a terminal (interactive use), we skip
/// --new-session so the child stays in the same session and
/// receives SIGWINCH from the kernel when the terminal is
/// resized. The PTY proxy (status bar) path already skips
/// --new-session because the child has its own controlling
/// terminal (the PTY slave).
///
/// --new-session is still used for non-interactive invocations
/// (piped input, scripts) where SIGWINCH doesn't apply and the
/// extra session isolation is beneficial.
fn should_use_new_session() -> bool {
    use std::io::IsTerminal;
    !crate::statusbar::is_active() && !std::io::stdin().is_terminal()
}

/// Trusted system copy of the helper `name`, under the same ownership rules
/// as bwrap. Never a PATH lookup: the supervisor runs it outside the
/// sandbox, so a copy planted in a writable PATH entry must not win.
pub(crate) fn trusted_system_binary(name: &str) -> Option<PathBuf> {
    if name.contains('/') {
        return None;
    }
    let mut rejected = Vec::new();
    [
        "/usr/bin",
        "/bin",
        "/usr/local/bin",
        "/run/current-system/sw/bin",
    ]
    .iter()
    .find_map(|dir| {
        trusted_bwrap_candidate(&Path::new(dir).join(name), &mut rejected)
    })
}

/// Returns the canonical path when `path` is a trusted bwrap. A candidate
/// that exists but is refused is recorded in `rejected` (once per canonical
/// path) with the reason, so the final error can say it was found rather
/// than "not found".
fn trusted_bwrap_candidate(
    path: &Path,
    rejected: &mut Vec<(PathBuf, String)>,
) -> Option<PathBuf> {
    let canonical = path.canonicalize().ok()?;
    let metadata = canonical.metadata().ok()?;
    let in_nix_store = canonical.starts_with(NIX_STORE)
        && nix_store_is_protected(Path::new(NIX_STORE));
    let (is_file, uid, mode) = (
        metadata.file_type().is_file(),
        metadata.uid(),
        metadata.mode(),
    );
    if trusted_binary_metadata(is_file, uid, mode, in_nix_store) {
        return Some(canonical);
    }
    if rejected.iter().any(|(seen, _)| *seen == canonical) {
        return None;
    }

    let shown = if canonical == path {
        path.display().to_string()
    } else {
        format!("{} -> {}", path.display(), canonical.display())
    };
    let line = format!(
        "{shown}: {}",
        untrusted_binary_reason(
            is_file,
            uid,
            mode,
            in_nix_store,
            overflow_uid()
        )
    );
    rejected.push((canonical, line));
    None
}

/// The kernel's overflow uid: what `stat` reports, inside a user
/// namespace, for an owner that namespace does not map (usually 65534).
fn overflow_uid() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()
        .and_then(|s| s.trim().parse().ok())
}

/// Why `trusted_binary_metadata` refused a binary, for the error message.
fn untrusted_binary_reason(
    is_file: bool,
    uid: u32,
    mode: u32,
    in_nix_store: bool,
    overflow_uid: Option<u32>,
) -> String {
    let perms = mode & 0o7777;
    if !is_file {
        "not a regular file".into()
    } else if mode & 0o111 == 0 {
        format!("not executable (mode {perms:04o})")
    } else if uid == 0 || in_nix_store {
        format!("writable by group or others (mode {perms:04o})")
    } else if overflow_uid == Some(uid) {
        format!(
            "owned by uid {uid} (the overflow uid), not root. Inside a user \
             namespace that does not map root, such as a rootless \
             container, a root-owned file shows up as this uid"
        )
    } else {
        format!("owned by uid {uid}, not root")
    }
}

/// Whether the Nix store itself is beyond the reach of whoever runs
/// ai-jail.
///
/// Deliberately ownership and mode only, with no "can I write here?" probe:
/// inside a Nix build sandbox the build user is in group `nixbld` and the
/// standard multi-user store (`root:nixbld` mode 1775) is legitimately
/// group-writable by that user, so a kernel writability probe rejected every
/// NixOS install (issue #114). The sticky bit is what makes group write
/// safe — a member may create new store paths but cannot replace someone
/// else's — so `nix_store_metadata_is_protected` explicitly requires it on
/// group-writable stores. A store owned by a non-root user (e.g. a single-user
/// install) is never protected: its owner can restore write permission even
/// when the current mode has no write bits.
fn nix_store_is_protected(store: &Path) -> bool {
    store.metadata().is_ok_and(|m| {
        m.is_dir() && nix_store_metadata_is_protected(m.uid(), m.mode())
    })
}

fn nix_store_metadata_is_protected(uid: u32, mode: u32) -> bool {
    // A group-writable store requires the sticky bit so a group member
    // cannot replace someone else's files (0775 is refused, 1775 is trusted).
    if (mode & 0o020 != 0) && (mode & 0o1000 == 0) {
        return false;
    }

    (uid == 0 || uid == 65534) && mode & 0o002 == 0
}

fn trusted_binary_metadata(
    is_file: bool,
    uid: u32,
    mode: u32,
    in_nix_store: bool,
) -> bool {
    if !is_file || mode & 0o111 == 0 {
        return false;
    }
    if uid == 0 {
        mode & 0o022 == 0
    } else if in_nix_store {
        mode & 0o222 == 0
    } else {
        false
    }
}

fn new_hosts_file() -> Result<(PathBuf, std::fs::File), String> {
    new_private_file("bwrap-hosts", "temp hosts file")
}

/// An owner-only tempfile named `<prefix>.<pid>.<nonce>.<attempt>`, created
/// exclusively so no other process can have placed it first.
fn new_private_file(
    prefix: &str,
    what: &str,
) -> Result<(PathBuf, std::fs::File), String> {
    let tmp = std::env::temp_dir();

    for attempt in 0..128_u32 {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name =
            format!("{prefix}.{}.{}.{}", std::process::id(), nonce, attempt);
        let path = tmp.join(name);

        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Failed to create {what}: {e}"));
            }
        }
    }

    Err(format!(
        "Failed to create unique {what} after multiple attempts"
    ))
}

/// First bubblewrap release with the fix for CVE-2026-87766
/// (GHSA-pxhw-h44j-8pfx): before it, a symlink in a directory bubblewrap
/// sets up could send a file it creates to a path outside the sandbox.
const BWRAP_SETUP_FIX: [u32; 3] = [0, 12, 0];

/// `bubblewrap 0.11.2` -> `[0, 11, 2]`. A part that is missing counts as
/// zero; anything that does not start as a version is `None`.
fn parse_bwrap_version(output: &str) -> Option<[u32; 3]> {
    let version = output.trim().strip_prefix("bubblewrap ")?;
    let mut parts = version.split('.');
    let mut parsed = [0; 3];
    for (index, slot) in parsed.iter_mut().enumerate() {
        let Some(part) = parts.next() else { break };
        let digits = part
            .find(|c: char| !c.is_ascii_digit())
            .map_or(part, |end| &part[..end]);
        match digits.parse() {
            Ok(number) => *slot = number,
            Err(_) if index == 0 => return None,
            Err(_) => break,
        }
    }
    Some(parsed)
}

fn old_bwrap_note(version_output: &str) -> Option<String> {
    let version = parse_bwrap_version(version_output)?;
    if version >= BWRAP_SETUP_FIX {
        return None;
    }
    let [major, minor, patch] = version;
    Some(format!(
        "bubblewrap {major}.{minor}.{patch} is older than 0.12.0, the \
         release that fixes CVE-2026-87766; update it, unless your \
         distribution already carries the fix in this version"
    ))
}

pub fn check() -> Result<Option<String>, String> {
    let bwrap = bwrap_binary_path()?;
    match Command::new(&bwrap).arg("--version").output() {
        Ok(out) if out.status.success() => {
            Ok(old_bwrap_note(&String::from_utf8_lossy(&out.stdout)))
        }
        Ok(_) => Err(format!(
            "bwrap found at {} but returned an error. Check your installation.",
            bwrap.display()
        )),
        Err(e) => Err(format!(
            "Failed to execute bwrap at {}: {e}",
            bwrap.display()
        )),
    }
}

pub fn prepare() -> Result<SandboxGuard, String> {
    let (path, mut file) = new_hosts_file()?;
    let hosts_dest = resolved_hosts_dest();
    let contents = format!(
        "127.0.0.1 localhost {JAIL_HOSTNAME}\n::1       localhost {JAIL_HOSTNAME}\n"
    );

    file.write_all(contents.as_bytes())
        .map_err(|e| format!("Failed to create temp hosts file: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("Failed to sync temp hosts file: {e}"))?;

    let (resolv_path, resolv_dest, resolv_intermediate_dest) =
        new_resolv_file();
    let empty_path = new_empty_file()?;
    let deny_file_path = new_deny_file()?;
    let deny_dir_path = new_deny_dir()?;

    let mut guard = SandboxGuard {
        hosts_path: path,
        hosts_dest,
        hostname_file: None,
        resolv_path,
        resolv_dest,
        resolv_intermediate_dest,
        empty_path,
        deny_file_path,
        deny_dir_path,
    };
    guard.hostname_file = new_hostname_file(Path::new("/etc/hostname"))?;
    Ok(guard)
}

/// Replace a regular hostname file at its own path. A symlink may point to a
/// shared file or outside the sandbox's base mounts.
fn new_hostname_file(
    dest: &Path,
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    if !dest
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_file())
    {
        return Ok(None);
    }
    let (path, mut file) =
        new_private_file("ai-jail-hostname", "temp hostname file")?;
    file.write_all(format!("{JAIL_HOSTNAME}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| {
            let _ = std::fs::remove_file(&path);
            format!("Failed to write temp hostname file: {e}")
        })?;
    Ok(Some((path, dest.to_path_buf())))
}

fn resolved_hosts_dest() -> PathBuf {
    std::fs::canonicalize("/etc/hosts")
        .unwrap_or_else(|_| PathBuf::from("/etc/hosts"))
}

/// Create a zero-byte tempfile used as the source for --mask
/// overlays. Same permissions pattern as the hosts file.
fn new_empty_file() -> Result<PathBuf, String> {
    let tmp = std::env::temp_dir();
    for attempt in 0..128_u32 {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!(
            "ai-jail-empty.{}.{}.{}",
            std::process::id(),
            nonce,
            attempt
        );
        let path = tmp.join(name);
        match OpenOptions::new().create_new(true).write(true).open(&path) {
            Ok(_file) => {
                let _ = std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(0o400),
                );
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Failed to create empty tempfile: {e}"));
            }
        }
    }
    Err("Failed to create empty tempfile after 128 attempts".into())
}

/// Create a mode-000 tempfile used as the source for --deny-path file overlays.
fn new_deny_file() -> Result<PathBuf, String> {
    let path = new_empty_file()?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))
        .map_err(|e| format!("Failed to chmod deny tempfile: {e}"))?;
    Ok(path)
}

/// Create a mode-000 temp directory used as the source for --deny-path directory overlays.
fn new_deny_dir() -> Result<PathBuf, String> {
    let tmp = std::env::temp_dir();
    for attempt in 0..128_u32 {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!(
            "ai-jail-deny-dir.{}.{}.{}",
            std::process::id(),
            nonce,
            attempt
        );
        let path = tmp.join(name);
        match std::fs::create_dir(&path) {
            Ok(()) => {
                std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(0o000),
                )
                .map_err(|e| format!("Failed to chmod deny tempdir: {e}"))?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!("Failed to create deny tempdir: {e}"));
            }
        }
    }
    Err("Failed to create deny tempdir after 128 attempts".into())
}

/// Create a temp copy of /etc/resolv.conf and determine where to
/// mount it inside the sandbox.
///
/// If /etc/resolv.conf is a symlink (common on WSL and systemd-resolved),
/// we mount the temp file at the symlink *target* so the symlink inside
/// the sandbox (inherited from --ro-bind /etc) resolves correctly.
/// If it is a regular file, we mount directly over /etc/resolv.conf.
///
/// On systemd-resolved systems the stub resolv.conf contains
/// `nameserver 127.0.0.53`.  While the stub listener is reachable
/// over a shared network namespace, some runtimes (notably Go's
/// pure-Go resolver) fail to use it reliably inside a sandbox.
/// When we detect the stub address we replace the contents with the
/// real upstream nameservers from `/run/systemd/resolve/resolv.conf`.
fn new_resolv_file() -> (Option<PathBuf>, Option<PathBuf>, Option<PathBuf>) {
    let resolv = Path::new("/etc/resolv.conf");

    // canonicalize resolves all symlinks and normalizes ".." segments.
    // read_link only reads one level and can produce paths like
    // /etc/../run/systemd/resolve/stub-resolv.conf which may confuse
    // bwrap when creating intermediate mount-point directories.
    let canonical_dest = match std::fs::canonicalize(resolv) {
        Ok(canonical) => canonical,
        Err(_) => resolv.to_path_buf(),
    };

    // Detect intermediate symlink hops that live in tmpfs directories and
    // would not survive the sandbox's private /run and /tmp mounts.
    let intermediate_dest =
        std::fs::read_link(resolv).ok().and_then(|target| {
            let first_hop = if target.is_absolute() {
                target
            } else {
                resolve_relative_symlink(resolv, &target)
            };
            let under_tmpfs = first_hop.starts_with("/run/")
                || first_hop.starts_with("/tmp/");
            if under_tmpfs && first_hop != canonical_dest {
                Some(first_hop)
            } else {
                None
            }
        });

    let contents = match std::fs::read(resolv) {
        Ok(c) => c,
        Err(e) => {
            output::warn(&format!("Cannot read /etc/resolv.conf: {e}"));
            return (None, None, None);
        }
    };

    // Replace systemd-resolved stub address with real upstream
    // nameservers when available.
    let contents = resolve_real_nameservers(contents);

    let tmp = std::env::temp_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!("bwrap-resolv.{}.{}", std::process::id(), nonce);
    let path = tmp.join(name);

    match OpenOptions::new().create_new(true).write(true).open(&path) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(&contents) {
                output::warn(&format!("Cannot write temp resolv.conf: {e}"));
                let _ = std::fs::remove_file(&path);
                return (None, None, None);
            }
            let _ = f.sync_all();
            let _ = std::fs::set_permissions(
                &path,
                std::fs::Permissions::from_mode(0o600),
            );
            (Some(path), Some(canonical_dest), intermediate_dest)
        }
        Err(e) => {
            output::warn(&format!("Cannot create temp resolv.conf: {e}"));
            (None, None, None)
        }
    }
}

/// Resolve a symlink target that is relative to the symlink itself.
fn resolve_relative_symlink(link: &Path, target: &Path) -> PathBuf {
    let base = link.parent().unwrap_or(Path::new("/"));
    normalize_path(&base.join(target))
}

/// Remove `.` and `..` components from a path without touching the filesystem.
fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Normal(p) => out.push(p),
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::RootDir => out = PathBuf::from("/"),
            _ => {}
        }
    }
    out
}

/// If `contents` references the systemd-resolved stub listener
/// (`nameserver 127.0.0.53`), try to replace with the real upstream
/// nameservers from `/run/systemd/resolve/resolv.conf`.
///
/// The substitution exists because some sandboxed runtimes (notably
/// Go's pure-Go resolver) cannot reliably dial the 127.0.0.53 stub
/// from inside the bwrap mount/PID namespace.
///
/// **Exception — split-DNS scenarios** (issue #49). When tailscale or
/// a similar tunnel registers its DNS with systemd-resolved, the
/// uplink file lists the tunnel's DNS server alongside (or instead of)
/// the real upstream. Flattening that into resolv.conf loses
/// systemd-resolved's per-domain routing knowledge: the resolver
/// dials the first nameserver, gets NXDOMAIN for a public host the
/// tunnel doesn't know about, and gives up. Detect this and keep the
/// stub, which still does the right routing internally.
fn resolve_real_nameservers(contents: Vec<u8>) -> Vec<u8> {
    if !contents_have_stub(&contents) {
        return contents;
    }
    let real = Path::new("/run/systemd/resolve/resolv.conf");
    let Ok(real_contents) = std::fs::read(real) else {
        return contents;
    };
    pick_resolv_contents(contents, real_contents)
}

fn contents_have_stub(contents: &[u8]) -> bool {
    String::from_utf8_lossy(contents).lines().any(|line| {
        let line = line.trim();
        line.starts_with("nameserver") && line.contains("127.0.0.53")
    })
}

/// Decide which resolv.conf body to mount into the sandbox.
///
/// When `uplink` shows split-DNS markers (tunnel DNS in the CGNAT
/// range or link-local DNS), or either file mentions Tailscale
/// MagicDNS search domains, we keep the original stub so the stub
/// listener at 127.0.0.53 keeps doing the per-domain routing. In
/// every other case we use the uplink, preserving the original
/// Go-resolver workaround.
fn pick_resolv_contents(original: Vec<u8>, uplink: Vec<u8>) -> Vec<u8> {
    if uplink_has_split_dns_markers(&uplink)
        || resolv_has_tailscale_magicdns_domain(&original)
        || resolv_has_tailscale_magicdns_domain(&uplink)
    {
        original
    } else {
        uplink
    }
}

/// True iff `uplink` lists any nameserver address that strongly
/// suggests split-DNS (tunnel/VPN). Currently:
///
/// * Carrier-grade NAT (`100.64.0.0/10`) — tailscale's DNS sits at
///   `100.100.100.100` by default; many other tunnels use this range.
/// * Link-local (`169.254.0.0/16`) — sometimes used by VPN agents
///   for split-DNS forwarders.
///
/// Public DNS (8.8.8.8, 1.1.1.1, ISP ranges) and RFC1918 home/office
/// LAN ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are NOT
/// flagged: they're far more often the legitimate upstream than a
/// tunnel forwarder.
fn uplink_has_split_dns_markers(uplink: &[u8]) -> bool {
    String::from_utf8_lossy(uplink).lines().any(|line| {
        let Some(rest) = line.trim().strip_prefix("nameserver") else {
            return false;
        };
        let token = rest.split_whitespace().next().unwrap_or("");
        is_split_dns_marker_ip(token)
    })
}

fn is_split_dns_marker_ip(s: &str) -> bool {
    let Ok(addr) = s.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let [a, b, _, _] = addr.octets();
    // 100.64.0.0/10  →  first octet 100 AND second octet in [64, 127]
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 169.254.0.0/16
    if a == 169 && b == 254 {
        return true;
    }
    false
}

/// Tailscale MagicDNS domains always live under this public TLD
/// (`<tailnet>.ts.net`); its presence in resolv.conf search/domain
/// lines signals a tailscale split-DNS setup.
const TAILSCALE_MAGICDNS_TLD: &str = "ts.net";

fn resolv_has_tailscale_magicdns_domain(contents: &[u8]) -> bool {
    String::from_utf8_lossy(contents).lines().any(|line| {
        let mut fields = line.split_whitespace();
        let Some(kind) = fields.next() else {
            return false;
        };
        if kind != "search" && kind != "domain" {
            return false;
        }
        fields.any(|token| {
            let token = token.trim_end_matches('.');
            token == TAILSCALE_MAGICDNS_TLD
                || token
                    .strip_suffix(TAILSCALE_MAGICDNS_TLD)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
    })
}

fn resolve_landlock_wrapper(
    config: &Config,
    teardown_report: bool,
) -> Result<Option<PathBuf>, String> {
    if !config.landlock_enabled()
        && !config.seccomp_enabled()
        && !config.rlimits_enabled()
        // Filtered egress has new work for the wrapper even with every
        // restriction control off: spawning the in-sandbox proxy bridge
        // before the agent execs.
        && config.network_mode() != crate::config::NetworkMode::Filtered
        // Port forwards and publishes need it for the same reason: their
        // bridges.
        && config.forward_ports().is_empty()
        && config.publish_ports().is_empty()
        // Explicit limits and the CPU set are applied only by the
        // wrapper; skipping it would drop them while `--dry-run` and the
        // audit record still report them.
        && config.rlimit.is_empty()
        && config.cpus.is_none()
        // A teardown report needs the wrapper as the command's sub-reaper.
        && !teardown_report
    {
        return Ok(None);
    }

    match self_binary_path() {
        Some(path) => Ok(Some(path)),
        None => Err(
            "Cannot resolve ai-jail binary for enabled sandbox wrapper controls"
                .into(),
        ),
    }
}

fn landlock_wrapper_args(
    config: &Config,
    map_args: &[String],
    verbose: bool,
    teardown_report_fd: Option<String>,
) -> Vec<String> {
    landlock_wrapper_args_with_ecryptfs(
        config,
        map_args,
        verbose,
        teardown_report_fd,
        &[],
    )
}

fn landlock_wrapper_args_with_ecryptfs(
    config: &Config,
    map_args: &[String],
    verbose: bool,
    teardown_report_fd: Option<String>,
    ecryptfs_lower_fds: &[std::os::fd::RawFd],
) -> Vec<String> {
    let mut args = vec![
        LANDLOCK_WRAPPER_DEST.into(),
        "--landlock-exec".into(),
        if config.landlock_enabled() {
            "--landlock".into()
        } else {
            "--no-landlock".into()
        },
    ];

    if config.lockdown_enabled() {
        args.push("--lockdown".into());
    }
    if config.private_home_enabled() {
        args.push("--private-home".into());
    }
    // Forward the agent_state capability so the inner wrapper's
    // Landlock rules match the outer bwrap state mounts.
    if config.agent_state_enabled() {
        args.push("--agent-state".into());
    }
    // Forward the network capability so the inner wrapper's seccomp filter
    // can make the same decision the outer process did. Landlock's network
    // rules key on lockdown and allowed ports, never on this, so forwarding
    // it cannot loosen them. Filtered egress forwards --no-network: the
    // child only needs loopback TCP to the bridge, so the seccomp netlink
    // carve-out stays off exactly as in network-off mode.
    args.push(if config.network_enabled() {
        "--network".into()
    } else {
        "--no-network".into()
    });
    args.push(if config.seccomp_enabled() {
        "--seccomp".into()
    } else {
        "--no-seccomp".into()
    });
    args.push(if config.rlimits_enabled() {
        "--rlimits".into()
    } else {
        "--no-rlimits".into()
    });
    // Explicit limits travel to the wrapper, which recomputes the same
    // `rlimits::effective()` set and applies it inside the sandbox.
    for (name, value) in &config.rlimit {
        args.push("--rlimit".into());
        args.push(format!("{name}={value}"));
    }
    // --cpus: the wrapper pins itself to these CPUs right before its
    // seccomp filter, which then refuses sched_setaffinity.
    if let Some(cpus) = &config.cpus {
        args.push("--cpus".into());
        args.push(cpus.clone());
    }

    args.push(if config.gpu_enabled() {
        "--gpu".into()
    } else {
        "--no-gpu".into()
    });
    args.push(if config.kvm_enabled() {
        "--kvm".into()
    } else {
        "--no-kvm".into()
    });
    args.push(if config.docker_enabled() {
        "--docker".into()
    } else {
        "--no-docker".into()
    });
    args.push(if config.tailscale_enabled() {
        "--tailscale".into()
    } else {
        "--no-tailscale".into()
    });
    args.push(if config.display_enabled() {
        "--display".into()
    } else {
        "--no-display".into()
    });
    if let Some(enabled) = config.systemd_user {
        args.push(if enabled {
            "--systemd-user".into()
        } else {
            "--no-systemd-user".into()
        });
    }
    if let Some(enabled) = config.no_worktree.map(|value| !value) {
        args.push(if enabled {
            "--worktree".into()
        } else {
            "--no-worktree".into()
        });
    }
    if config.ssh_enabled() {
        args.push("--ssh".into());
    }
    if config.pictures_enabled() {
        args.push("--pictures".into());
    }
    if let Some(profile) = config.browser_profile() {
        args.push(format!("--browser={}", profile.as_str()));
    }

    for port in config.allow_tcp_ports() {
        args.push("--allow-tcp-port".into());
        args.push(port.to_string());
    }

    // Filtered egress: the wrapper's inner config must see the
    // allowlist so its network_mode() resolves Filtered -- the inner
    // Landlock V4 net ruleset keys the bridge-port ConnectTcp rule off
    // it, and the wrapper spawns the bridge on that port.
    for host in &config.allow_hosts {
        args.push("--allow-host".into());
        args.push(host.clone());
    }
    for host in config.allow_private_hosts() {
        args.push("--allow-private-host".into());
        args.push(host.clone());
    }
    if config.network_mode() == crate::config::NetworkMode::Filtered {
        args.push("--proxy-bridge-port".into());
        args.push(crate::proxy::BRIDGE_PORT.to_string());
    }
    // Port forwards: the inner config must see them too -- the wrapper
    // spawns one in-sandbox bridge per port, and lockdown's Landlock V4
    // net ruleset adds each to its ConnectTcp allow set.
    for port in config.forward_ports() {
        args.push("--forward-port".into());
        args.push(port.to_string());
    }
    // Published ports likewise: one reverse bridge per port, and lockdown's
    // ruleset lets the jailed service bind each one.
    for port in config.publish_ports() {
        args.push("--publish-port".into());
        args.push(port.to_string());
    }
    // Teardown report: the descriptor number the supervisor
    // makes inheritable right before the spawn. Internal, so it always
    // follows --landlock-exec, which the wrapper's parser requires first.
    if let Some(fd) = teardown_report_fd {
        args.push("--teardown-report-fd".into());
        args.push(fd);
    }
    for &fd in ecryptfs_lower_fds {
        args.push("--landlock-ecryptfs-lower-fd".into());
        args.push(fd.to_string());
    }

    if config.browser_profile().is_none() {
        args.extend_from_slice(map_args);
    }
    for path in &config.mask {
        args.push("--mask".into());
        args.push(path.display().to_string());
    }
    for path in &config.deny_paths {
        args.push("--deny-path".into());
        args.push(path.display().to_string());
    }
    if let Some(dir) = &config.claude_dir {
        args.push("--claude-dir".into());
        args.push(dir.display().to_string());
    }

    if verbose {
        args.push("--verbose".into());
    }

    args.push("--".into());
    args
}

#[allow(clippy::too_many_arguments)]
pub fn build(
    guard: &SandboxGuard,
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    legacy_mask_mountable: bool,
    proxy_socket: Option<&Path>,
    bridge_sockets: &super::BridgeSockets,
    teardown_report_fd: Option<std::os::fd::RawFd>,
    ecryptfs_lower_fds: &mut Vec<std::os::fd::OwnedFd>,
) -> Result<Command, String> {
    let sources = MountSources::from_guard(guard);
    let mount_set = discover_mounts_full(
        config,
        project_dir,
        &sources,
        verbose,
        legacy_mask_mountable,
    )?;
    let map_args = mounted_map_args(mount_set.landlock_map_mounts());
    let lockdown = config.lockdown_enabled();
    let bwrap = bwrap_binary_path()?;
    let launch = super::build_launch_command(config);

    // Landlock wrapper: bind-mount ai-jail into /tmp inside the
    // sandbox so it can apply Landlock after bwrap namespace setup.
    let wrapper =
        resolve_landlock_wrapper(config, teardown_report_fd.is_some())?;

    // #147: bwrap OPTIONS (which include every `--setenv NAME VALUE` pair,
    // and therefore all `--env`/`--env-from-file` values) go into a memfd
    // handed to bwrap via `--args FD`, so they never land on bwrap's argv
    // where same-user processes could read them from /proc/<pid>/cmdline.
    // bwrap's `--args` is options-only: the `--` separator and the command
    // must stay on the real argv, which they do below. Secrets are options,
    // so this split keeps them off argv; the command itself is not secret.
    let mut opt_args: Vec<String> = Vec::new();

    opt_args.extend(mount_set.all_mount_args());

    // Self binary mount for Landlock wrapper (after all other
    // mounts so /tmp tmpfs already exists)
    if let Some(ref wrapper_path) = wrapper {
        let m = Mount::FileRoBind {
            src: wrapper_path.clone(),
            dest: PathBuf::from(LANDLOCK_WRAPPER_DEST),
        };
        opt_args.extend(m.to_args());
    }

    opt_args.extend(proxy_socket_mount_args(config, proxy_socket)?);
    opt_args.extend(bridge_socket_mount_args(config, bridge_sockets)?);

    opt_args.extend(mount_set.isolation_args(
        project_dir,
        lockdown,
        config.network_enabled(),
        config.inherit_env_enabled(),
        config.env_pass(),
    ));

    // Propagate quiet mode into the sandbox so the inner
    // landlock-exec process suppresses its output too.
    if crate::output::is_quiet() {
        opt_args.push("--setenv".into());
        opt_args.push("AI_JAIL_QUIET".into());
        opt_args.push("1".into());
    }

    let mut cmd = Command::new(bwrap);
    // Environment filtering must cover the long-lived bwrap supervisor as
    // well as its child. All intended child values are encoded in opt_args.
    cmd.env_clear();
    let args_fd = write_bwrap_args_fd(&opt_args)?;
    cmd.arg("--args").arg(args_fd.to_string());

    ecryptfs_lower_fds.clear();
    if wrapper.is_some() && config.landlock_enabled() {
        *ecryptfs_lower_fds =
            collect_ecryptfs_lower_fds(&mount_set, project_dir);
    }
    let ecryptfs_raw_fds: Vec<std::os::fd::RawFd> = ecryptfs_lower_fds
        .iter()
        .map(std::os::fd::AsRawFd::as_raw_fd)
        .collect();

    // The separator and command stay on the real argv (bwrap --args does not
    // accept the command from the fd).
    cmd.arg("--");
    if wrapper.is_some() {
        for arg in landlock_wrapper_args_with_ecryptfs(
            config,
            &map_args,
            verbose,
            teardown_report_fd.map(|fd| fd.to_string()),
            &ecryptfs_raw_fds,
        ) {
            cmd.arg(arg);
        }
    }
    cmd.arg(&launch.program);
    for arg in &launch.args {
        cmd.arg(arg);
    }

    // The memfd shares its single open-file description (and read offset)
    // with this parent across the fork, so just before exec reopen it via
    // /proc to give bwrap an independent description positioned at the start.
    // Registering pre_exec also forces std onto the fork+exec path, since
    // posix_spawn does not reliably pass a non-stdio fd through. (#147)
    let proc_path = std::ffi::CString::new(format!("/proc/self/fd/{args_fd}"))
        .map_err(|e| format!("building bwrap args fd path: {e}"))?;
    // SAFETY: the closure calls only async-signal-safe libc functions.
    unsafe {
        cmd.pre_exec(move || {
            let fresh = nix::libc::open(
                proc_path.as_ptr(),
                nix::libc::O_RDONLY | nix::libc::O_CLOEXEC,
            );
            if fresh < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // dup2 onto args_fd gives bwrap the fresh description at offset 0
            // and clears CLOEXEC on the target so it survives exec.
            if nix::libc::dup2(fresh, args_fd) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if fresh != args_fd {
                nix::libc::close(fresh);
            }
            Ok(())
        });
    }

    Ok(cmd)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EcryptfsMount {
    mount_point: PathBuf,
    lower_root: PathBuf,
    fnek_enabled: bool,
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d1 = bytes[i + 1];
            let d2 = bytes[i + 2];
            let d3 = bytes[i + 3];
            if (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
                && (b'0'..=b'7').contains(&d3)
            {
                let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_ecryptfs_mounts(mountinfo: &str) -> Vec<EcryptfsMount> {
    let mut mounts = Vec::new();
    for line in mountinfo.lines() {
        let Some((pre, post)) = line.split_once(" - ") else {
            continue;
        };
        let pre_fields: Vec<&str> = pre.split(' ').collect();
        if pre_fields.len() < 5 {
            continue;
        }
        let mut post_fields = post.split(' ');
        let Some(fs_type) = post_fields.next() else {
            continue;
        };
        if fs_type != "ecryptfs" {
            continue;
        }
        let Some(source) = post_fields.next() else {
            continue;
        };
        let super_opts = post_fields.next().unwrap_or("");
        let mount_point =
            PathBuf::from(unescape_mountinfo_field(pre_fields[4]));
        let lower_root = PathBuf::from(unescape_mountinfo_field(source));
        if !mount_point.is_absolute() || !lower_root.is_absolute() {
            continue;
        }
        let fnek_enabled = super_opts
            .split(',')
            .any(|opt| opt.starts_with("ecryptfs_fnek_sig="));
        mounts.push(EcryptfsMount {
            mount_point,
            lower_root,
            fnek_enabled,
        });
    }
    // Longest mount point first so nested mounts match most specifically.
    mounts.sort_by(|a, b| {
        b.mount_point
            .as_os_str()
            .len()
            .cmp(&a.mount_point.as_os_str().len())
    });
    mounts
}

fn open_ecryptfs_lower_dir(
    mount: &EcryptfsMount,
    upper_dir: &Path,
) -> Option<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let rel = upper_dir.strip_prefix(&mount.mount_point).ok()?;
    let root_c = CString::new(mount.lower_root.as_os_str().as_bytes()).ok()?;
    let flags = nix::libc::O_PATH
        | nix::libc::O_DIRECTORY
        | nix::libc::O_NOFOLLOW
        | nix::libc::O_CLOEXEC;
    // SAFETY: `root_c` is NUL-terminated; returns a fresh fd or -1.
    let raw_root = unsafe { nix::libc::open(root_c.as_ptr(), flags) };
    if raw_root < 0 {
        return None;
    }
    // SAFETY: `raw_root` is a newly opened owned fd.
    let mut cur = unsafe { OwnedFd::from_raw_fd(raw_root) };

    if mount.fnek_enabled {
        // With filename encryption, lower directory names are encrypted
        // (ECRYPTFS_FNEK_ENCRYPTED.*), so plaintext relative components do not
        // exist under `lower_root`. Grant ReadDir only on `lower_root`; the
        // lower tree stays unmounted inside the sandbox and the fd is closed
        // before exec.
        return Some(cur);
    }

    for comp in rel.components() {
        let Component::Normal(seg) = comp else {
            return None;
        };
        let seg_c = CString::new(seg.as_bytes()).ok()?;
        // SAFETY: `cur` is a valid directory fd, `seg_c` is NUL-terminated,
        // and O_NOFOLLOW prevents symlink traversal outside `lower_root`.
        let next = unsafe {
            nix::libc::openat(cur.as_raw_fd(), seg_c.as_ptr(), flags)
        };
        if next < 0 {
            return None;
        }
        // SAFETY: `next` is a newly opened owned fd.
        cur = unsafe { OwnedFd::from_raw_fd(next) };
    }
    Some(cur)
}

fn fd_dev_ino(fd: std::os::fd::RawFd) -> Option<(u64, u64)> {
    let mut st = std::mem::MaybeUninit::<nix::libc::stat>::zeroed();
    // SAFETY: `fd` is a valid open descriptor and `st` is writable.
    if unsafe { nix::libc::fstat(fd, st.as_mut_ptr()) } < 0 {
        return None;
    }
    // SAFETY: `fstat` succeeded.
    let st = unsafe { st.assume_init() };
    Some((st.st_dev, st.st_ino))
}

fn collect_ecryptfs_lower_fds(
    mount_set: &MountSet,
    project_dir: &Path,
) -> Vec<std::os::fd::OwnedFd> {
    use std::collections::HashSet;
    use std::os::fd::AsRawFd;

    let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mounts = parse_ecryptfs_mounts(&mountinfo);
    if mounts.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    candidates.push(project_dir.to_path_buf());
    for group in [
        &mount_set.home_dotfiles,
        &mount_set.devin_state,
        &mount_set.local_overrides,
        &mount_set.command_binary,
        &mount_set.git_worktree,
        &mount_set.ssh_agent,
        &mount_set.pictures,
        &mount_set.browser_state,
        &mount_set.extra,
        &mount_set.overlay,
        &mount_set.project,
        &mount_set.devin_state_inside,
        &mount_set.extra_inside,
        &mount_set.overlay_inside,
    ] {
        for m in group {
            match m {
                Mount::RoBind { src, .. } | Mount::Bind { src, .. } => {
                    candidates.push(src.clone());
                }
                Mount::Overlay {
                    lower, upper, work, ..
                } => {
                    candidates.push(lower.clone());
                    candidates.push(upper.clone());
                    candidates.push(work.clone());
                }
                _ => {}
            }
        }
    }

    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut fds = Vec::new();
    for path in candidates {
        let Ok(canon) = std::fs::canonicalize(&path) else {
            continue;
        };
        if !canon.is_dir() {
            continue;
        }
        let Some(ecryptfs) =
            mounts.iter().find(|m| canon.starts_with(&m.mount_point))
        else {
            continue;
        };
        if let Some(fd) = open_ecryptfs_lower_dir(ecryptfs, &canon)
            && let Some(key) = fd_dev_ino(fd.as_raw_fd())
            && seen_inodes.insert(key)
        {
            fds.push(fd);
        }
    }
    fds
}

/// Serialize bwrap arguments as a NUL-separated blob for `bwrap --args FD`.
fn bwrap_args_blob(args: &[String]) -> Vec<u8> {
    let mut blob = Vec::new();
    for arg in args {
        blob.extend_from_slice(arg.as_bytes());
        blob.push(0);
    }
    blob
}

/// Write the bwrap arguments into an anonymous in-memory file and return a
/// raw fd positioned at the start, for `bwrap --args <fd>`. The owning handle
/// is deliberately leaked so the fd stays open (and fork-inheritable) until
/// this short-lived process exits; the build() pre_exec hook reopens it per
/// child. This keeps `--setenv` values off bwrap's argv (#147).
fn write_bwrap_args_fd(args: &[String]) -> Result<std::os::fd::RawFd, String> {
    use std::io::{Seek, SeekFrom, Write};
    use std::os::fd::FromRawFd;

    let name = c"ai-jail-bwrap-args";
    // SAFETY: `name` is a valid NUL-terminated C string; memfd_create
    // returns a fresh owned fd or -1 with errno set.
    let raw = unsafe { nix::libc::memfd_create(name.as_ptr(), 0) };
    if raw < 0 {
        return Err(format!(
            "memfd_create for bwrap args failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw` is a fresh fd owned solely by this File.
    let mut file = unsafe { std::fs::File::from_raw_fd(raw) };
    file.write_all(&bwrap_args_blob(args))
        .map_err(|e| format!("writing bwrap args to memfd: {e}"))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("rewinding bwrap args memfd: {e}"))?;
    // Keep the fd open (and fork-inheritable) so the pre_exec hook can reopen
    // it via /proc; reclaimed when this short-lived process exits.
    std::mem::forget(file);
    Ok(raw)
}

/// Filtered egress: bind the outer proxy's Unix socket into the sandbox
/// at the fixed internal path. Only the socket file is mounted -- the
/// temp dir it lives in stays hidden. Emitted after all other mounts so
/// the /tmp tmpfs already exists (the same constraint as the Landlock
/// wrapper binary mount above). Writable bind: the bridge connect()s to
/// it, and Unix socket connect does not cross network namespaces.
fn proxy_socket_mount_args(
    config: &Config,
    proxy_socket: Option<&Path>,
) -> Result<Vec<String>, String> {
    let filtered =
        config.network_mode() == crate::config::NetworkMode::Filtered;
    match (filtered, proxy_socket) {
        (true, Some(sock)) => Ok(Mount::Bind {
            src: sock.to_path_buf(),
            dest: PathBuf::from(crate::proxy::IN_SANDBOX_SOCK_PATH),
        }
        .to_args()),
        // Filtered egress without the outer proxy would silently mean
        // "no egress at all" -- refuse to build the sandbox instead.
        (true, None) => {
            Err("filtered egress requires the outer proxy's Unix socket".into())
        }
        (false, _) => Ok(vec![]),
    }
}

/// Port forwards and publishes: bind each host-side bridge socket into
/// the sandbox at its fixed per-port path. Same placement and reasoning
/// as the proxy socket above. Fails closed when a configured port has no
/// socket -- its bridge would otherwise lead nowhere.
fn bridge_socket_mount_args(
    config: &Config,
    sockets: &super::BridgeSockets,
) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    for (ports, sockets, flag, in_sandbox_path) in [
        (
            config.forward_ports(),
            &sockets.forward,
            "--forward-port",
            crate::proxy::forward_in_sandbox_path as fn(u16) -> PathBuf,
        ),
        (
            config.publish_ports(),
            &sockets.publish,
            "--publish-port",
            crate::proxy::publish_in_sandbox_path,
        ),
    ] {
        for &port in ports {
            let Some((_, sock)) = sockets.iter().find(|(p, _)| *p == port)
            else {
                return Err(format!(
                    "{flag} {port} requires its host-side Unix socket"
                ));
            };
            args.extend(
                Mount::Bind {
                    src: sock.clone(),
                    dest: in_sandbox_path(port),
                }
                .to_args(),
            );
        }
    }
    Ok(args)
}

/// Stands in for the teardown report descriptor in a dry run, which
/// opens no pipe: the real launch picks the number at spawn.
const TEARDOWN_FD_PLACEHOLDER: &str = "<fd>";

pub fn dry_run(
    guard: &SandboxGuard,
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    proxy_socket: Option<&Path>,
    bridge_sockets: &super::BridgeSockets,
    teardown_report: bool,
) -> Result<String, String> {
    let sources = MountSources {
        create_dirs: false,
        ..MountSources::from_guard(guard)
    };
    let args = build_dry_run_args_forwarded(
        config,
        project_dir,
        &sources,
        verbose,
        proxy_socket,
        bridge_sockets,
        teardown_report,
    )?;
    let secret_names = crate::config::env_pass_names(&config.env_pass);
    Ok(format_dry_run_args_redacting(&args, &secret_names))
}

#[cfg(test)]
fn build_dry_run_args(
    config: &Config,
    project_dir: &Path,
    hosts_mount: (&Path, &Path),
    resolv_mount: Option<(&Path, &Path)>,
    empty_path: &Path,
    verbose: bool,
) -> Result<Vec<String>, String> {
    let sources = MountSources::legacy(hosts_mount, resolv_mount, empty_path);
    build_dry_run_args_full(config, project_dir, &sources, verbose, None)
}

#[cfg(test)]
fn build_dry_run_args_full(
    config: &Config,
    project_dir: &Path,
    sources: &MountSources<'_>,
    verbose: bool,
    proxy_socket: Option<&Path>,
) -> Result<Vec<String>, String> {
    build_dry_run_args_forwarded(
        config,
        project_dir,
        sources,
        verbose,
        proxy_socket,
        &super::BridgeSockets::default(),
        false,
    )
}

fn build_dry_run_args_forwarded(
    config: &Config,
    project_dir: &Path,
    sources: &MountSources<'_>,
    verbose: bool,
    proxy_socket: Option<&Path>,
    bridge_sockets: &super::BridgeSockets,
    teardown_report: bool,
) -> Result<Vec<String>, String> {
    let mount_set =
        discover_mounts_full(config, project_dir, sources, verbose, true)?;
    let map_args = mounted_map_args(mount_set.landlock_map_mounts());
    let lockdown = config.lockdown_enabled();
    let launch = super::build_launch_command(config);
    let mut args: Vec<String> =
        vec![bwrap_binary_path()?.display().to_string()];

    args.extend(mount_set.all_mount_args());

    // Self binary mount for Landlock wrapper. A dry run opens no teardown
    // report pipe: it shows the wrapper the launch would run, with a
    // placeholder where the launch puts the descriptor number.
    let wrapper = resolve_landlock_wrapper(config, teardown_report)?;
    if let Some(ref self_bin) = wrapper {
        let m = Mount::FileRoBind {
            src: self_bin.clone(),
            dest: PathBuf::from(LANDLOCK_WRAPPER_DEST),
        };
        args.extend(m.to_args());
    }

    args.extend(proxy_socket_mount_args(config, proxy_socket)?);
    args.extend(bridge_socket_mount_args(config, bridge_sockets)?);

    args.extend(mount_set.isolation_args(
        project_dir,
        lockdown,
        config.network_enabled(),
        config.inherit_env_enabled(),
        config.env_pass(),
    ));

    args.push("--".into());

    if wrapper.is_some() {
        args.extend(landlock_wrapper_args(
            config,
            &map_args,
            verbose,
            teardown_report.then(|| TEARDOWN_FD_PLACEHOLDER.to_string()),
        ));
    }

    args.push(launch.program);
    args.extend(launch.args);

    Ok(args)
}

/// Render a launch command for `--dry-run`.
///
/// Values of variables the user supplied through `env_pass` (config,
/// `--env`, `--env-from-file`) are masked: passing a secret into the
/// sandbox must not print it into scrollback or CI logs. Names stay, and
/// values the sandbox derives itself (allowlist, proxy, mise) are shown.
fn format_dry_run_args_redacting(
    args: &[String],
    secret_names: &[String],
) -> String {
    if args.is_empty() {
        return String::new();
    }

    let mut out = String::new();
    out.push_str(&super::quote_shell_arg(&args[0]));
    out.push_str(" \\\n");

    let mut i = 1;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            out.push_str("  -- \\\n");
            out.push_str("  ");
            for (idx, val) in args.iter().enumerate().skip(i + 1) {
                if idx > i + 1 {
                    out.push(' ');
                }
                out.push_str(&super::quote_shell_arg(val));
            }
            out.push('\n');
            break;
        }

        // `--setenv NAME VALUE`: keep the name, mask a user-supplied value.
        if arg == "--setenv" && i + 2 < args.len() {
            out.push_str("  --setenv ");
            out.push_str(&super::quote_shell_arg(&args[i + 1]));
            out.push(' ');
            // Phantom placeholders are not secrets and stay readable; they
            // show that substitution is in effect.
            let is_placeholder = args[i + 2].starts_with("AIJAIL-PHANTOM-");
            if secret_names.iter().any(|name| name == &args[i + 1])
                && !is_placeholder
            {
                out.push_str("<redacted>");
            } else {
                out.push_str(&super::quote_shell_arg(&args[i + 2]));
            }
            out.push_str(" \\\n");
            i += 3;
            continue;
        }

        if arg.starts_with("--") {
            out.push_str("  ");
            out.push_str(arg);
            let mut j = i + 1;
            while j < args.len()
                && !args[j].starts_with("--")
                && args[j] != "--"
            {
                out.push(' ');
                out.push_str(&super::quote_shell_arg(&args[j]));
                j += 1;
            }
            out.push_str(" \\\n");
            i = j;
            continue;
        }

        out.push_str("  ");
        for (idx, val) in args.iter().enumerate().skip(i) {
            if idx > i {
                out.push(' ');
            }
            out.push_str(&super::quote_shell_arg(val));
        }
        out.push('\n');
        break;
    }

    out
}

fn discover_mounts_full(
    config: &Config,
    project_dir: &Path,
    sources: &MountSources<'_>,
    verbose: bool,
    legacy_mask_mountable: bool,
) -> Result<MountSet, String> {
    #[cfg(not(test))]
    crate::config_store::validate_project_dir(
        &super::canonicalize_existing_prefix(project_dir),
    )?;
    let lockdown = config.lockdown_enabled();
    let browser_profile = config.browser_profile();
    let browser_mode = browser_profile.is_some();
    let private_home =
        lockdown || browser_mode || config.private_home_enabled();
    let enable_gpu = !lockdown && config.gpu_enabled();
    let enable_kvm = !lockdown && config.kvm_enabled();
    let enable_docker = !lockdown && config.docker_enabled();
    let enable_tailscale = !lockdown && config.tailscale_enabled();
    let enable_display = !lockdown && config.display_enabled();
    let enable_x11 = !lockdown && config.x11_enabled();
    let exempt = super::dotdir_exemptions(config);

    let (display_mounts, display_env) =
        discover_display(enable_display, enable_x11, verbose);
    let (audio_mounts, audio_env) = if !lockdown && config.audio_enabled() {
        discover_audio(verbose)
    } else {
        (vec![], vec![])
    };
    let (systemd_mounts, systemd_env) = discover_systemd_user(
        config,
        lockdown,
        browser_mode,
        enable_display,
        sources.deny_file_path,
        verbose,
    );
    let (ssh_agent_mount, ssh_env) =
        discover_ssh(config, lockdown, browser_mode, private_home, verbose);
    let claude_env = discover_claude_env(config);
    // Filtered egress forces the proxy env onto the child. The values
    // name the in-sandbox bridge's fixed loopback port; the proxy's own
    // outer TCP port is unreachable from inside the netns. Under
    // lockdown the env_pass path never runs, so phantom-secret
    // placeholders would not reach the child at all -- force the bound
    // KEY=placeholder entries here too (harmless: placeholders are not
    // credentials).
    let proxy_env = if config.network_mode()
        == crate::config::NetworkMode::Filtered
    {
        let mut vars = crate::proxy::env_vars(
            crate::proxy::BRIDGE_PORT,
            config.forward_ports(),
            true,
        );
        if lockdown {
            for key in config.secret_hosts.keys() {
                if let Some(value) = config.env_pass.iter().find_map(|entry| {
                    entry
                        .split_once('=')
                        .filter(|(name, _)| *name == key)
                        .map(|(_, value)| value.to_string())
                }) {
                    vars.push((key.clone(), value));
                }
            }
        }
        vars
    } else {
        vec![]
    };
    let mask_mounts = discover_mask_mounts(
        config,
        project_dir,
        sources.empty_path,
        verbose,
        legacy_mask_mountable,
    );
    let deny_mounts = discover_deny_mounts(
        config,
        project_dir,
        sources.deny_file_path,
        sources.deny_dir_path,
        verbose,
    );
    let pictures_mount =
        discover_pictures_mount(config, lockdown, browser_mode);
    let browser_state_mount = discover_browser_state_mount(
        config,
        browser_profile,
        sources.create_dirs,
        verbose,
    );
    let home_dotfiles = discover_home_dotfiles_full(
        config,
        private_home,
        &exempt,
        lockdown,
        verbose,
    );
    let (devin_state, devin_state_inside) = split_by_project(
        discover_devin_state_mounts(
            config,
            &home_dotfiles,
            project_dir,
            verbose,
        ),
        project_dir,
    );
    // Overlay maps are opt-in and only meaningful when the sandbox
    // can write: disabled under lockdown (read-only) and browser mode.
    let (overlay_mounts_v, overlay_hide_v) = if lockdown || browser_mode {
        if !config.overlay_maps.is_empty() {
            output::warn(
                "Overlay maps are disabled under lockdown/browser \
                     mode; skipping.",
            );
        }
        (vec![], vec![])
    } else {
        overlay_mounts(
            &config.overlay_maps,
            project_dir,
            sources.create_dirs,
            verbose,
        )?
    };
    // Lockdown clears the environment to paths already supplied by the
    // sandbox, so it intentionally skips host command exemptions.
    let command_binary = if !lockdown {
        discover_command_binary(
            config,
            config.private_home_enabled(),
            &[&home_dotfiles, &devin_state],
            verbose,
        )
    } else {
        vec![]
    };
    let (extra_outside, extra_inside) = if lockdown || browser_mode {
        (vec![], vec![])
    } else {
        let mut extra = extra_mounts(&config.rw_maps, &config.ro_maps);
        extra.extend(mise_wrappers_lock_mount(&extra, sources.create_dirs));
        split_by_project(extra, project_dir)
    };
    let (overlay_outside, overlay_inside) =
        split_by_project(overlay_mounts_v, project_dir);

    let (docker_mounts, docker_env) = if enable_docker {
        discover_docker()
    } else {
        (vec![], vec![])
    };
    let mounts = MountSet {
        base: {
            let mut base = discover_base(
                sources.hosts_mount,
                sources.resolv_mount,
                sources.resolv_intermediate_mount,
                verbose,
            );
            // After the /etc bind it covers.
            if let Some((src, dest)) = sources.hostname_mount {
                base.push(Mount::FileRoBind {
                    src: src.into(),
                    dest: dest.into(),
                });
            }
            base
        },
        sys_masks: {
            let mut masks = discover_sys_masks(lockdown);
            if (!display_mounts.is_empty() || !systemd_mounts.is_empty())
                && let Ok(runtime) = std::env::var("XDG_RUNTIME_DIR")
            {
                let granted: Vec<&Path> =
                    systemd_mounts.iter().map(Mount::dest).collect();
                masks.extend(runtime_dir_masks(Path::new(&runtime), &granted));
            }
            masks
        },
        home_dotfiles,
        devin_env: super::devin_child_env(config),
        devin_state,
        config_hide: if private_home {
            vec![]
        } else {
            discover_subdir_hide(".config", CONFIG_DENY)
        },
        cache_hide: if private_home {
            vec![]
        } else {
            discover_subdir_hide(".cache", CACHE_DENY)
        },
        local_overrides: if private_home {
            vec![]
        } else {
            discover_local_overrides()
        },
        command_binary,
        git_worktree: git_worktree_mounts(config, project_dir, verbose),
        gpu: if enable_gpu {
            discover_gpu(verbose)
        } else {
            vec![]
        },
        kvm: if enable_kvm {
            discover_kvm(verbose)
        } else {
            vec![]
        },
        docker: docker_mounts,
        docker_env,
        tailscale: if enable_tailscale {
            discover_tailscale()
        } else {
            vec![]
        },
        shm: if lockdown {
            vec![]
        } else {
            discover_shm(config.host_shm_enabled())
        },
        display: display_mounts,
        display_env,
        audio: audio_mounts,
        audio_env,
        systemd_user: systemd_mounts,
        systemd_env,
        ssh_agent: ssh_agent_mount,
        ssh_env,
        claude_env,
        proxy_env,
        pictures: pictures_mount,
        browser_state: browser_state_mount,
        extra: extra_outside,
        overlay: overlay_outside,
        project: project_mount(project_dir, lockdown || browser_mode),
        git_dir_pin: discover_git_dir_pin_mounts(
            config,
            project_dir,
            lockdown,
            browser_mode,
        ),
        devin_state_inside,
        extra_inside,
        overlay_inside,
        git_metadata_protect: discover_git_metadata_mounts(
            config,
            project_dir,
            sources.empty_path,
            sources.create_dirs,
            lockdown,
            browser_mode,
            verbose,
        ),
        mask: mask_mounts,
        deny: deny_mounts,
        overlay_hide: overlay_hide_v,
    };
    #[cfg(not(test))]
    mounts.validate_trusted_store_exclusion(
        config.linked_global_policy.as_deref(),
    )?;
    Ok(mounts)
}

/// Split mounts into (outside, inside) the project directory. A mount
/// whose destination sits inside the project must be applied after the
/// project bind: bwrap gives the later mount precedence, so emitting it
/// earlier lets the project bind silently shadow it — `--map .git`
/// stayed writable and `--overlay-map` writes hit the real files (#83).
fn split_by_project(
    mounts: Vec<Mount>,
    project_dir: &Path,
) -> (Vec<Mount>, Vec<Mount>) {
    // "Inside the project" means a *proper descendant* of the project dir, which
    // (per #83) is emitted after the project bind so the project does not shadow
    // it. A mount of the project dir *itself* is NOT inside: it must stay before
    // the project bind so the project's own read-write bind wins over, say, a
    // global read-only `--map` of the project path (issue #149) — otherwise the
    // whole project becomes read-only.
    mounts.into_iter().partition(|m| {
        let dest = m.dest();
        !(dest.starts_with(project_dir) && dest != project_dir)
    })
}

/// SSH agent socket + ~/.ssh + tmpfs over /etc/ssh/ssh_config.d.
/// The tmpfs prevents "bad owner or permissions" errors caused by
/// bwrap's user namespace remapping root-owned ssh config files to
/// nobody. Returns the mount list and any env vars (`SSH_AUTH_SOCK`)
/// to propagate into the sandbox.
fn discover_ssh(
    config: &Config,
    lockdown: bool,
    browser_mode: bool,
    private_home: bool,
    verbose: bool,
) -> (Vec<Mount>, Vec<(String, String)>) {
    if lockdown || browser_mode || !config.ssh_enabled() {
        return (vec![], vec![]);
    }
    let mut mounts = vec![Mount::Tmpfs {
        dest: "/etc/ssh/ssh_config.d".into(),
    }];
    let mut env = vec![];
    let ssh_dir = super::home_dir().join(".ssh");
    if private_home && ssh_dir.is_dir() {
        mounts.push(Mount::RoBind {
            src: ssh_dir.clone(),
            dest: ssh_dir,
        });
    }
    if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
        let sock_path = PathBuf::from(&sock);
        if sock_path.exists() {
            if verbose {
                output::verbose(&format!("SSH agent: {}", sock_path.display()));
            }
            mounts.push(Mount::Bind {
                src: sock_path.clone(),
                dest: sock_path,
            });
            env.push(("SSH_AUTH_SOCK".into(), sock));
        }
    }
    (mounts, env)
}

/// `CLAUDE_CONFIG_DIR` env if --claude-dir is set, else empty.
fn discover_claude_env(config: &Config) -> Vec<(String, String)> {
    config
        .claude_dir
        .as_ref()
        .map(|dir| {
            vec![("CLAUDE_CONFIG_DIR".into(), dir.display().to_string())]
        })
        .unwrap_or_default()
}

/// Mask mounts: user-specified `mask` list, plus the project's own
/// .ai-jail file when `hide_config_enabled()` (issue #41). The latter
/// is deduped against the user list so we don't double-mount the
/// same path.
fn discover_mask_mounts(
    config: &Config,
    project_dir: &Path,
    empty_path: &Path,
    verbose: bool,
    legacy_mask_mountable: bool,
) -> Vec<Mount> {
    let mut expanded = super::effective_mask_patterns(config, project_dir);
    if !legacy_mask_mountable {
        // `prepare` could not create the mountpoint, which only happens when
        // the file is absent on a read-only filesystem. Keep the mask if the
        // name nevertheless exists (including a dangling symlink or concurrent
        // remount).
        let legacy = project_dir.join(".ai-jail");
        let legacy_exists = legacy.symlink_metadata().is_ok();
        expanded.retain(|path| path != &legacy || legacy_exists);
    }
    build_mask_mounts(&expanded, project_dir, empty_path, verbose)
}

fn discover_deny_mounts(
    config: &Config,
    project_dir: &Path,
    deny_file_path: &Path,
    deny_dir_path: &Path,
    verbose: bool,
) -> Vec<Mount> {
    let expanded = super::expand_mask_patterns(
        &config.deny_paths,
        &config.deny_path_exceptions,
        project_dir,
    );
    build_deny_mounts(
        &expanded,
        project_dir,
        deny_file_path,
        deny_dir_path,
        verbose,
    )
}

/// Self-bind `<project>/.git` and any discovered submodule, sibling worktree,
/// or nested repository directories when `--protect-git-metadata` is enabled.
/// Making each directory a mountpoint causes `rename(...)` and `rmdir(...)`
/// inside the writable tree to fail with `EBUSY` while leaving working files,
/// `.git/objects`, `.git/refs`, and `.git/index` writable. Emitted before
/// `extra_inside` so `--map .git` still overlays read-only on top.
fn discover_git_dir_pin_mounts(
    config: &Config,
    project_dir: &Path,
    lockdown: bool,
    browser_mode: bool,
) -> Vec<Mount> {
    if lockdown || browser_mode || !config.protect_git_metadata_enabled() {
        return Vec::new();
    }
    let mut pin_dirs = Vec::new();
    let push_pin = |pin_dirs: &mut Vec<PathBuf>, dir: PathBuf| {
        if !pin_dirs.contains(&dir) {
            pin_dirs.push(dir);
        }
    };

    let dot_git = project_dir.join(".git");
    if let Ok(meta) = std::fs::symlink_metadata(&dot_git)
        && meta.file_type().is_dir()
        && !meta.file_type().is_symlink()
    {
        push_pin(&mut pin_dirs, dot_git.clone());
        for sub_dir in super::discover_git_sub_dirs(&dot_git) {
            super::collect_ancestor_dirs_between(
                &dot_git,
                &sub_dir,
                &mut pin_dirs,
            );
        }
    }

    for nested_git in super::discover_nested_project_git_entries(project_dir) {
        if let Some(parent) = nested_git.parent() {
            super::collect_ancestor_dirs_between(
                project_dir,
                parent,
                &mut pin_dirs,
            );
        }
        if let Ok(meta) = std::fs::symlink_metadata(&nested_git)
            && meta.file_type().is_dir()
            && !meta.file_type().is_symlink()
        {
            push_pin(&mut pin_dirs, nested_git.clone());
            for sub_dir in super::discover_git_sub_dirs(&nested_git) {
                super::collect_ancestor_dirs_between(
                    &nested_git,
                    &sub_dir,
                    &mut pin_dirs,
                );
            }
        }
    }

    if let Some(worktree) =
        super::discover_git_worktree_paths(config, project_dir, false)
    {
        for dir in worktree.unique_paths() {
            for sub_dir in super::discover_git_sub_dirs(&dir) {
                super::collect_ancestor_dirs_between(
                    &dir,
                    &sub_dir,
                    &mut pin_dirs,
                );
            }
        }
    }

    pin_dirs
        .into_iter()
        .map(|dir| Mount::Bind {
            src: dir.clone(),
            dest: dir,
        })
        .collect()
}

/// Opt-in write protection (`--protect-git-metadata`) for `.git/hooks`,
/// `.git/config`, `config.worktree`, `.git/commondir`, linked-worktree `.git`
/// pointer files, `.git/modules/**`, `.git/worktrees/*`, existing nested
/// `<subdir>/.git` entries, and `.gitmodules` inside the writable project
/// (plus linked worktree metadata directories when `--worktree` is active).
/// Applied after the project and worktree binds so the read-only submounts
/// win, and before `--mask` / `--deny-path` so confidentiality overrides still
/// take precedence.
fn discover_git_metadata_mounts(
    config: &Config,
    project_dir: &Path,
    empty_path: &Path,
    create_dirs: bool,
    lockdown: bool,
    browser_mode: bool,
    verbose: bool,
) -> Vec<Mount> {
    if lockdown || browser_mode || !config.protect_git_metadata_enabled() {
        return Vec::new();
    }
    let mut mounts = Vec::new();
    let mut protected_git_dirs: Vec<PathBuf> = Vec::new();
    let mut protect_once = |git_dir: &Path, mounts: &mut Vec<Mount>| {
        let key = std::fs::canonicalize(git_dir)
            .unwrap_or_else(|_| git_dir.to_path_buf());
        if protected_git_dirs.contains(&key) {
            return;
        }
        protected_git_dirs.push(key);
        protect_git_dir_mounts(
            git_dir,
            empty_path,
            create_dirs,
            verbose,
            mounts,
        );
    };

    let dot_git = project_dir.join(".git");
    if let Ok(meta) = std::fs::symlink_metadata(&dot_git) {
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            warn_redirected_common_dir(&dot_git);
            protect_once(&dot_git, &mut mounts);
            for sub_dir in super::discover_git_sub_dirs(&dot_git) {
                protect_once(&sub_dir, &mut mounts);
            }
        } else if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro worktree gitfile)",
                    dot_git.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: dot_git.clone(),
                dest: dot_git,
            });
        } else {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: dot_git,
            });
        }
    }
    protect_gitmodules_mount(
        &project_dir.join(".gitmodules"),
        empty_path,
        verbose,
        &mut mounts,
    );

    for nested_git in super::discover_nested_project_git_entries(project_dir) {
        let Ok(meta) = std::fs::symlink_metadata(&nested_git) else {
            continue;
        };
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            warn_redirected_common_dir(&nested_git);
            protect_once(&nested_git, &mut mounts);
            for sub_dir in super::discover_git_sub_dirs(&nested_git) {
                protect_once(&sub_dir, &mut mounts);
            }
        } else if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro nested gitfile)",
                    nested_git.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: nested_git.clone(),
                dest: nested_git.clone(),
            });
        } else {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: nested_git.clone(),
            });
        }
        if let Some(parent) = nested_git.parent() {
            protect_gitmodules_mount(
                &parent.join(".gitmodules"),
                empty_path,
                verbose,
                &mut mounts,
            );
        }
    }

    if let Some(worktree) =
        super::discover_git_worktree_paths(config, project_dir, false)
    {
        for dir in worktree.unique_paths() {
            protect_once(&dir, &mut mounts);
            for sub_dir in super::discover_git_sub_dirs(&dir) {
                protect_once(&sub_dir, &mut mounts);
            }
        }
    }
    mounts
}

fn protect_gitmodules_mount(
    gitmodules: &Path,
    empty_path: &Path,
    verbose: bool,
    mounts: &mut Vec<Mount>,
) {
    let Ok(meta) = std::fs::symlink_metadata(gitmodules) else {
        return;
    };
    if verbose {
        output::verbose(&format!(
            "Protect git metadata: {} (ro)",
            gitmodules.display()
        ));
    }
    if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
        mounts.push(Mount::RoBind {
            src: gitmodules.to_path_buf(),
            dest: gitmodules.to_path_buf(),
        });
    } else if meta.file_type().is_file() && !meta.file_type().is_symlink() {
        mounts.push(Mount::FileRoBind {
            src: gitmodules.to_path_buf(),
            dest: gitmodules.to_path_buf(),
        });
    } else {
        mounts.push(Mount::FileRoBind {
            src: empty_path.to_path_buf(),
            dest: gitmodules.to_path_buf(),
        });
    }
}

fn warn_redirected_common_dir(git_dir: &Path) {
    let commondir = git_dir.join("commondir");
    let Ok(meta) = std::fs::symlink_metadata(&commondir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        output::security_warn(&format!(
            "--protect-git-metadata: {} is not a regular file",
            output::escape_control_bytes(&commondir.to_string_lossy())
        ));
        return;
    }
    let Ok(raw) = std::fs::read_to_string(&commondir) else {
        return;
    };
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    let resolved = std::fs::canonicalize(git_dir.join(trimmed)).ok();
    let expected = std::fs::canonicalize(git_dir).ok();
    if resolved.is_none() || resolved != expected {
        output::security_warn(&format!(
            "--protect-git-metadata: {} redirects common metadata to {}",
            output::escape_control_bytes(&commondir.to_string_lossy()),
            output::escape_control_bytes(trimmed)
        ));
    }
}

fn protect_git_dir_mounts(
    git_dir: &Path,
    empty_path: &Path,
    create_dirs: bool,
    verbose: bool,
    mounts: &mut Vec<Mount>,
) {
    let Ok(git_meta) = std::fs::symlink_metadata(git_dir) else {
        return;
    };
    if !git_meta.file_type().is_dir() || git_meta.file_type().is_symlink() {
        return;
    }

    let hooks = git_dir.join("hooks");
    match std::fs::symlink_metadata(&hooks) {
        Ok(meta)
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() =>
        {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro dir)",
                    hooks.display()
                ));
            }
            mounts.push(Mount::RoBind {
                src: hooks.clone(),
                dest: hooks,
            });
        }
        Ok(_) => {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: hooks,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let ready = if create_dirs {
                let _ = std::fs::create_dir(&hooks);
                std::fs::symlink_metadata(&hooks).is_ok_and(|m| {
                    m.file_type().is_dir() && !m.file_type().is_symlink()
                })
            } else {
                true
            };
            if ready {
                mounts.push(Mount::RoBind {
                    src: hooks.clone(),
                    dest: hooks,
                });
            }
        }
        Err(_) => {}
    }

    let cfg = git_dir.join("config");
    match std::fs::symlink_metadata(&cfg) {
        Ok(meta)
            if meta.file_type().is_file() && !meta.file_type().is_symlink() =>
        {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro file)",
                    cfg.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: cfg.clone(),
                dest: cfg,
            });
        }
        Ok(meta)
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() =>
        {
            mounts.push(Mount::RoBind {
                src: cfg.clone(),
                dest: cfg,
            });
        }
        Ok(_) => {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: cfg,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let ready = if create_dirs {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&cfg)
                    .is_ok()
            } else {
                true
            };
            if ready {
                mounts.push(Mount::FileRoBind {
                    src: empty_path.to_path_buf(),
                    dest: cfg,
                });
            }
        }
        Err(_) => {}
    }

    let commondir = git_dir.join("commondir");
    match std::fs::symlink_metadata(&commondir) {
        Ok(meta)
            if meta.file_type().is_file() && !meta.file_type().is_symlink() =>
        {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro file)",
                    commondir.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: commondir.clone(),
                dest: commondir,
            });
        }
        Ok(meta)
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() =>
        {
            mounts.push(Mount::RoBind {
                src: commondir.clone(),
                dest: commondir,
            });
        }
        Ok(_) => {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: commondir,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // An empty `commondir` breaks Git (`Not a git repository`), while
            // `./\n` resolves back to `git_dir` itself and keeps commits and
            // `git worktree add` working.
            let ready = if create_dirs {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&commondir)
                {
                    Ok(mut file) => {
                        if file.write_all(b"./\n").is_ok() {
                            true
                        } else {
                            let _ = std::fs::remove_file(&commondir);
                            false
                        }
                    }
                    Err(_) => false,
                }
            } else {
                true
            };
            if ready {
                mounts.push(Mount::FileRoBind {
                    src: commondir.clone(),
                    dest: commondir,
                });
            }
        }
        Err(_) => {}
    }

    let worktree_cfg = git_dir.join("config.worktree");
    match std::fs::symlink_metadata(&worktree_cfg) {
        Ok(meta)
            if meta.file_type().is_file() && !meta.file_type().is_symlink() =>
        {
            if verbose {
                output::verbose(&format!(
                    "Protect git metadata: {} (ro file)",
                    worktree_cfg.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: worktree_cfg.clone(),
                dest: worktree_cfg,
            });
        }
        Ok(meta)
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() =>
        {
            mounts.push(Mount::RoBind {
                src: worktree_cfg.clone(),
                dest: worktree_cfg,
            });
        }
        Ok(_) => {
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: worktree_cfg,
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let ready = if create_dirs {
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&worktree_cfg)
                    .is_ok()
            } else {
                true
            };
            if ready {
                mounts.push(Mount::FileRoBind {
                    src: empty_path.to_path_buf(),
                    dest: worktree_cfg,
                });
            }
        }
        Err(_) => {}
    }
}

fn discover_pictures_mount(
    config: &Config,
    lockdown: bool,
    browser_mode: bool,
) -> Vec<Mount> {
    if lockdown || browser_mode || !config.pictures_enabled() {
        return vec![];
    }
    let p = super::home_dir().join("Pictures");
    if p.is_dir() {
        vec![Mount::RoBind {
            src: p.clone(),
            dest: p,
        }]
    } else {
        vec![]
    }
}

/// `discover_home_dotfiles` plus the post-fix append of an explicit
/// `--claude-dir` bind mount when applicable.
fn discover_home_dotfiles_full(
    config: &Config,
    private_home: bool,
    exempt: &[&str],
    lockdown: bool,
    verbose: bool,
) -> Vec<Mount> {
    // Command-specific agent state (~/.claude, ~/.codex,
    // ~/.claude.json, ...) is a trusted capability: mounted only when
    // explicitly enabled. User hide_dotdirs always win over the
    // capability ("user hides win").
    let agent_state = config.agent_state_enabled();
    let mut mounts = discover_home_dotfiles(
        private_home,
        &config.hide_dotdirs,
        exempt,
        verbose,
    );
    if private_home {
        let home = super::home_dir();
        if agent_state {
            for state in command_state_paths(config) {
                if state_path_hidden(
                    state.authority.relative,
                    &config.hide_dotdirs,
                ) {
                    continue;
                }
                let path = state.path;
                if safe_state_dir(&path) {
                    mounts.push(Mount::Bind {
                        src: path.clone(),
                        dest: path,
                    });
                }
            }
        }
        for name in [".gitconfig", ".gitignore"] {
            let path = home.join(name);
            if safe_state_file(&path) {
                mounts.push(Mount::RoBind {
                    src: path.clone(),
                    dest: path,
                });
            }
        }
        if agent_state {
            for state in command_state_files(config) {
                if state_path_hidden(
                    crate::authority_inventory::state_hide_scope(
                        state.authority,
                    ),
                    &config.hide_dotdirs,
                ) {
                    continue;
                }
                let path = state.path;
                if safe_state_file(&path) {
                    mounts.push(Mount::Bind {
                        src: path.clone(),
                        dest: path,
                    });
                }
            }
        }
    } else if agent_state {
        // Non-private-home passthrough still gates the command-state
        // extras that the generic dotdir enumeration never mounts
        // (kimi's state dirs are in DOTDIR_DENY; .claude.json is a file).
        for name in config.effective_harnesses() {
            for state in crate::authority_inventory::resolve_harness_state(
                name,
                crate::authority_inventory::LocationBasis::Home,
                crate::authority_inventory::Platform::Linux,
                &super::home_dir(),
            )
            .into_iter()
            .filter(|entry| {
                entry.authority.provider == "kimi"
                    && matches!(
                        entry.authority.exposure,
                        crate::authority_inventory::ExposureMode::HarnessState {
                            kind: crate::authority_inventory::StateKind::Directory,
                            ..
                        }
                    )
            })
            {
                if state_path_hidden(
                    state.authority.relative,
                    &config.hide_dotdirs,
                ) {
                    continue;
                }
                let path = state.path;
                if safe_state_dir(&path) {
                    mounts.push(Mount::Bind {
                        src: path.clone(),
                        dest: path,
                    });
                }
            }
        }
        for state in command_state_files(config) {
            if state_path_hidden(
                crate::authority_inventory::state_hide_scope(state.authority),
                &config.hide_dotdirs,
            ) {
                continue;
            }
            let path = state.path;
            if safe_state_file(&path) {
                mounts.push(Mount::Bind {
                    src: path.clone(),
                    dest: path,
                });
            }
        }
    }
    if !private_home && config.docker_enabled() {
        let docker_config = super::home_dir().join(".docker/config.json");
        if docker_config.is_file() {
            mounts.push(Mount::RoBind {
                src: docker_config.clone(),
                dest: docker_config,
            });
        }
    }
    if !lockdown
        && let Some(dir) = &config.claude_dir
        && super::path_exists(dir)
    {
        if verbose {
            output::verbose(&format!("claude-dir: {}", dir.display()));
        }
        mounts.push(Mount::Bind {
            src: dir.clone(),
            dest: dir.clone(),
        });
    }
    mounts
}

/// Share existing state, pin the launcher ancestor, and protect its versions.
/// Never create placeholders inside a writable host bind during discovery.
fn discover_devin_state_mounts(
    config: &Config,
    home_mounts: &[Mount],
    project_dir: &Path,
    verbose: bool,
) -> Vec<Mount> {
    if !config.has_harness("devin")
        || config.lockdown_enabled()
        || config.browser_profile().is_some()
    {
        return Vec::new();
    }
    let Some(installation) = super::devin_installation_dir(config) else {
        return super::devin_state_paths(config)
            .into_iter()
            .filter(|path| safe_state_dir(path))
            .map(|path| Mount::Bind {
                src: path.clone(),
                dest: path,
            })
            .collect();
    };
    let cli = installation.parent().expect("Devin cli path");
    let data = cli.parent().expect("Devin data path");
    let candidates = super::devin_candidate_paths(config);
    let visible = |path: &Path| {
        path.starts_with(project_dir)
            || home_mounts.iter().any(|mount| {
                matches!(mount, Mount::Bind { .. } | Mount::RoBind { .. })
                    && path.starts_with(mount.dest())
            })
    };
    let data_selected = candidates.iter().any(|path| path == data);
    let share_data = config.agent_state_enabled() && data_selected;
    let protect_visible = data_selected && visible(cli);
    let installation_kind = super::devin_installation(data);
    let safe_installation =
        installation_kind == super::DevinInstallation::Managed;
    let mut mounts = Vec::new();
    if data_selected
        && safe_state_dir(data)
        && (share_data || visible(data))
        && installation_kind == super::DevinInstallation::Invalid
    {
        output::warn(&format!(
            "Devin: cli/_versions is missing, unreadable, or a symlink under {}; sharing data read-only",
            data.display()
        ));
        mounts.push(Mount::RoBind {
            src: data.into(),
            dest: data.into(),
        });
    } else if share_data && safe_state_dir(data) {
        mounts.push(Mount::Bind {
            src: data.into(),
            dest: data.into(),
        });
    }
    if config.agent_state_enabled() {
        for path in candidates.iter().filter(|path| path.as_path() != data) {
            if safe_state_dir(path) {
                mounts.push(Mount::Bind {
                    src: path.clone(),
                    dest: path.clone(),
                });
            }
        }
    }
    if safe_state_dir(data)
        && safe_installation
        && (share_data || protect_visible)
    {
        // A mountpoint cannot be renamed. Keep CLI metadata writable when
        // sharing state, without making an existing read-only home writable.
        mounts.push(if share_data {
            Mount::Bind {
                src: cli.into(),
                dest: cli.into(),
            }
        } else {
            Mount::RoBind {
                src: cli.into(),
                dest: cli.into(),
            }
        });
        mounts.push(Mount::RoBind {
            src: installation.clone(),
            dest: installation,
        });
    }
    if verbose {
        for mount in &mounts {
            output::verbose(&format!(
                "Devin: {} {}",
                mount.dest().display(),
                if matches!(mount, Mount::Bind { .. }) {
                    "rw"
                } else {
                    "ro"
                }
            ));
        }
    }
    mounts
}

fn command_state_paths(
    config: &Config,
) -> Vec<crate::authority_inventory::ResolvedStatePath> {
    command_state_entries(
        config,
        crate::authority_inventory::StateKind::Directory,
    )
}

fn command_state_files(
    config: &Config,
) -> Vec<crate::authority_inventory::ResolvedStatePath> {
    command_state_entries(config, crate::authority_inventory::StateKind::File)
}

fn command_state_entries(
    config: &Config,
    wanted: crate::authority_inventory::StateKind,
) -> Vec<crate::authority_inventory::ResolvedStatePath> {
    config
        .effective_harnesses()
        .into_iter()
        .flat_map(|harness| {
            crate::authority_inventory::resolve_harness_state(
                harness,
                crate::authority_inventory::LocationBasis::Home,
                crate::authority_inventory::Platform::Linux,
                &super::home_dir(),
            )
        })
        .filter_map(|entry| match entry.authority.exposure {
            crate::authority_inventory::ExposureMode::HarnessState {
                kind,
                ..
            } if kind == wanted => Some(entry),
            _ => None,
        })
        .collect()
}

/// User hide_dotdirs override for command agent-state mounts: hiding
/// the state path's top-level dotdir wins over the agent_state
/// capability opt-in. Unlike the generic dotdir rules, built-in
/// DOTDIR_DENY does not apply here — these mounts exist precisely to
/// expose the invoked agent's own state on an explicit opt-in
/// (.kimi is in DOTDIR_DENY but is kimi's state dir).
fn state_path_hidden(relative: &str, hide_dotdirs: &[String]) -> bool {
    let top = relative.split('/').next().unwrap_or(relative);
    let normalized = top.strip_prefix('.').unwrap_or(top);
    hide_dotdirs.iter().any(|hide| {
        let hide = hide.strip_prefix('.').unwrap_or(hide.as_str());
        hide == normalized
    })
}

fn safe_state_dir(path: &Path) -> bool {
    path.symlink_metadata()
        .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
        .unwrap_or(false)
}

fn safe_state_file(path: &Path) -> bool {
    path.symlink_metadata()
        .map(|metadata| {
            metadata.is_file() && !metadata.file_type().is_symlink()
        })
        .unwrap_or(false)
}

fn discover_browser_state_mount(
    config: &Config,
    profile: Option<crate::config::BrowserProfile>,
    create_dir: bool,
    verbose: bool,
) -> Vec<Mount> {
    if profile != Some(crate::config::BrowserProfile::Soft) {
        return vec![];
    }
    let Some(path) = super::browser_state_dir(config) else {
        return vec![];
    };
    // --dry-run shows the bind a launch would make without creating the
    // profile directory on the host.
    if create_dir && let Err(e) = std::fs::create_dir_all(&path) {
        output::warn(&format!(
            "Browser profile: cannot create {}: {e}",
            path.display()
        ));
        return vec![];
    }
    if verbose {
        output::verbose(&format!("Browser profile: {} rw", path.display()));
    }
    vec![Mount::Bind {
        src: path.clone(),
        dest: path,
    }]
}

/// Build bwrap mounts that replace each user-specified path with
/// an empty file (for regular files) or a tmpfs (for directories).
/// Relative paths resolve against the project directory so
/// `--mask .env` just works from the project root.
fn build_mask_mounts(
    mask: &[PathBuf],
    project_dir: &Path,
    empty_path: &Path,
    verbose: bool,
) -> Vec<Mount> {
    let mut mounts = Vec::new();
    for p in mask {
        let target = if p.is_absolute() {
            p.clone()
        } else {
            project_dir.join(p)
        };
        let migrated_legacy_name = target == project_dir.join(".ai-jail")
            && crate::config_store::project_has_external_policy(project_dir);
        if !super::path_exists(&target) && !migrated_legacy_name {
            // A skipped mask is a dropped confidentiality control, so it
            // must stay visible even under --exec quiet.
            output::security_warn(&format!(
                "Mask: {} does not exist; rule not applied",
                target.display()
            ));
            continue;
        }
        if target.is_dir() {
            if verbose {
                output::verbose(&format!("Mask: {} (tmpfs)", target.display()));
            }
            mounts.push(Mount::Tmpfs { dest: target });
        } else {
            if verbose {
                output::verbose(&format!(
                    "Mask: {} (empty file)",
                    target.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: empty_path.to_path_buf(),
                dest: target,
            });
        }
    }
    mounts
}

/// Build bwrap mounts that replace each denied path with a mode-000 file or
/// directory, causing reads/listing/writes to fail with permission denied.
fn build_deny_mounts(
    deny_paths: &[PathBuf],
    project_dir: &Path,
    deny_file_path: &Path,
    deny_dir_path: &Path,
    verbose: bool,
) -> Vec<Mount> {
    let mut mounts = Vec::new();
    for p in deny_paths {
        let target = if p.is_absolute() {
            p.clone()
        } else {
            project_dir.join(p)
        };
        if !super::path_exists(&target) {
            // A skipped deny is a dropped confidentiality control, so it
            // must stay visible even under --exec quiet.
            output::security_warn(&format!(
                "Deny: {} does not exist; rule not applied",
                target.display()
            ));
            continue;
        }
        if target.is_dir() {
            if verbose {
                output::verbose(&format!(
                    "Deny: {} (000 dir)",
                    target.display()
                ));
            }
            mounts.push(Mount::RoBind {
                src: deny_dir_path.to_path_buf(),
                dest: target,
            });
        } else {
            if verbose {
                output::verbose(&format!(
                    "Deny: {} (000 file)",
                    target.display()
                ));
            }
            mounts.push(Mount::FileRoBind {
                src: deny_file_path.to_path_buf(),
                dest: target,
            });
        }
    }
    mounts
}

/// Read-only bind for a base directory that may not exist on every host
/// (NixOS has no `/usr`; plenty of systems have no `/opt`). bwrap refuses a
/// missing bind source, so these are skipped rather than fatal — but say so
/// under `--verbose`, since a silently absent `/etc` or `/usr` changes what
/// the sandbox contains and is otherwise invisible.
fn optional_ro_bind(path: &Path, verbose: bool) -> Option<Mount> {
    if path.is_dir() {
        let path = path.to_path_buf();
        return Some(Mount::RoBind {
            src: path.clone(),
            dest: path,
        });
    }
    if verbose {
        output::verbose(&format!(
            "Base mount: {} is not a directory, skipping",
            path.display()
        ));
    }
    None
}

fn path_resolves_under(path: &Path, prefix: &Path) -> bool {
    path.starts_with(prefix)
        || path
            .canonicalize()
            .is_ok_and(|canonical| canonical.starts_with(prefix))
}

fn needs_nix_mount(hosts_dest: &Path, nix_root: &Path) -> bool {
    path_resolves_under(hosts_dest, nix_root)
        || std::env::current_exe()
            .is_ok_and(|p| path_resolves_under(&p, nix_root))
        || std::env::var_os(BWRAP_ENV_VAR)
            .is_some_and(|p| path_resolves_under(Path::new(&p), nix_root))
}

fn discover_base(
    hosts_mount: (&Path, &Path),
    resolv_mount: Option<(&Path, &Path)>,
    resolv_intermediate_mount: Option<(&Path, &Path)>,
    verbose: bool,
) -> Vec<Mount> {
    discover_base_with_nix_root(
        hosts_mount,
        resolv_mount,
        resolv_intermediate_mount,
        Path::new("/nix"),
        verbose,
    )
}

fn discover_base_with_nix_root(
    hosts_mount: (&Path, &Path),
    resolv_mount: Option<(&Path, &Path)>,
    resolv_intermediate_mount: Option<(&Path, &Path)>,
    nix_root: &Path,
    verbose: bool,
) -> Vec<Mount> {
    let (hosts_file, hosts_dest) = hosts_mount;
    let mut mounts = Vec::new();

    if let Some(m) = optional_ro_bind(Path::new("/usr"), verbose) {
        mounts.push(m);
    }

    // /bin, /lib, /lib64, /sbin: on merged-/usr distros these are
    // symlinks to /usr/* and we recreate the symlink inside the
    // sandbox.  On non-merged distros (e.g. Slackware, older
    // Debian) they are real directories with cross-symlinks into
    // /usr; a --symlink would create loops, so we ro-bind them.
    for (dir, usr_sub) in [
        ("/bin", "usr/bin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
        ("/sbin", "usr/sbin"),
    ] {
        let p = Path::new(dir);
        if p.is_symlink() {
            mounts.push(Mount::Symlink {
                src: usr_sub.into(),
                dest: p.into(),
            });
        } else if p.is_dir() {
            mounts.push(Mount::RoBind {
                src: p.into(),
                dest: p.into(),
            });
        }
        // else: does not exist, skip
    }

    // On NixOS and Nix environments, /etc/hosts can be a symlink into /nix/store,
    // or ai-jail/bwrap itself runs from /nix/store and requires its dynamic
    // dependencies.
    if needs_nix_mount(hosts_dest, nix_root) {
        mounts.extend(optional_ro_bind(nix_root, verbose));
    }

    if let Some(m) = optional_ro_bind(Path::new("/etc"), verbose) {
        mounts.push(m);
    }
    mounts.push(Mount::FileRoBind {
        src: hosts_file.to_path_buf(),
        dest: hosts_dest.to_path_buf(),
    });
    // /opt is optional on some hosts; bwrap rejects missing bind sources.
    if let Some(m) = optional_ro_bind(Path::new("/opt"), verbose) {
        mounts.push(m);
    }
    if let Some(m) = optional_ro_bind(Path::new("/sys"), verbose) {
        mounts.push(m);
    }
    mounts.extend([
        Mount::Dev {
            dest: "/dev".into(),
        },
        Mount::Proc {
            dest: "/proc".into(),
        },
        Mount::Tmpfs {
            dest: "/tmp".into(),
        },
        Mount::Tmpfs {
            dest: "/run".into(),
        },
    ]);

    // Keep resolv mount after /run tmpfs. On WSL/systemd-resolved
    // `/etc/resolv.conf` often points into `/run`, which must not
    // be shadowed by a later tmpfs mount.
    if let Some((src, dest)) = resolv_mount {
        mounts.push(Mount::FileRoBind {
            src: src.to_path_buf(),
            dest: dest.to_path_buf(),
        });
    }
    if let Some((src, dest)) = resolv_intermediate_mount {
        mounts.push(Mount::FileRoBind {
            src: src.to_path_buf(),
            dest: dest.to_path_buf(),
        });
    }

    mounts
}

fn discover_home_dotfiles(
    lockdown: bool,
    hide_dotdirs: &[String],
    exempt: &[&str],
    verbose: bool,
) -> Vec<Mount> {
    let home = super::home_dir();
    let mut mounts = vec![Mount::Tmpfs { dest: home.clone() }];

    if lockdown {
        return mounts;
    }

    let entries = match std::fs::read_dir(&home) {
        Ok(e) => e,
        Err(e) => {
            output::warn(&format!("Cannot read home directory: {e}"));
            return mounts;
        }
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with('.') || name_str == "." || name_str == ".." {
            continue;
        }

        let path = entry.path();
        if !safe_state_dir(&path) {
            continue;
        }

        if super::is_dotdir_denied(&name_str, hide_dotdirs, exempt) {
            if verbose {
                output::verbose(&format!("deny: {}", path.display()));
            }
            continue;
        }

        let dest = home.join(name_str.as_ref());
        if super::DOTDIR_RW.contains(&name_str.as_ref()) {
            if verbose {
                output::verbose(&format!("rw: {}", path.display()));
            }
            mounts.push(Mount::Bind { src: path, dest });
        } else {
            if verbose {
                output::verbose(&format!("ro: {}", path.display()));
            }
            mounts.push(Mount::RoBind { src: path, dest });
        }
    }

    for filename in [".gitconfig", ".gitignore"] {
        let git_file = home.join(filename);
        if git_file.is_file() {
            mounts.push(Mount::RoBind {
                src: git_file.clone(),
                dest: git_file,
            });
        }
    }
    // XDG-style global git settings: $XDG_CONFIG_HOME/git/{config,ignore,attributes,...}
    // (defaults to $HOME/.config/git when XDG_CONFIG_HOME is unset).
    // This is Git's default location when ~/.gitconfig/~/.gitignore are absent.
    // Mounted as a read-only directory so all the files Git looks for there
    // (config, ignore, attributes) come through in one shot.
    let xdg_git = super::xdg_config_home().join("git");
    if xdg_git.is_dir() {
        mounts.push(Mount::RoBind {
            src: xdg_git.clone(),
            dest: xdg_git,
        });
    }
    // ~/.claude.json used to be mounted here unconditionally; it is
    // Claude Code state (auth tokens) and now lives in
    // `discover_home_dotfiles_full`, gated on the agent_state
    // capability with the user's hide_dotdirs winning.

    mounts
}

fn discover_subdir_hide(parent: &str, deny_list: &[&str]) -> Vec<Mount> {
    let home = super::home_dir();
    deny_list
        .iter()
        .filter_map(|name| {
            let path = home.join(parent).join(name);
            if path.is_dir() {
                Some(Mount::Tmpfs { dest: path })
            } else {
                None
            }
        })
        .collect()
}

/// Read-only binds for invoked command paths hidden by sandbox tmpfs mounts.
/// Private-home mode hides `$HOME` (#81), including the Nix user profile,
/// while `/run` is always private and contains the NixOS system profile
/// (`/run/current-system/sw/bin`, #117).
fn discover_command_binary(
    config: &Config,
    private_home: bool,
    home_mounts: &[&[Mount]],
    verbose: bool,
) -> Vec<Mount> {
    let mut paths = if private_home {
        super::command_paths_under(config, &super::home_dir())
    } else {
        Vec::new()
    };
    for path in super::command_paths_under(config, Path::new("/run")) {
        let path = command_mount_path(&path);
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    // A path under an already-bound directory is redundant, and binding it
    // can fail: after `~/.local/bin` is mounted, `~/.local/bin/claude` is a
    // dangling symlink until its versions dir is mounted (#138).
    let all = paths.clone();
    paths.retain(|p| !all.iter().any(|a| a != p && p.starts_with(a)));
    // Process each path in the symlink chain. Paths collected by
    // command_paths_under_impl come in order: symlink hops within root,
    // then the terminal directory's parent. Symlinks must preserve their
    // target text so bun's app-root heuristic (dirname of invoked exe)
    // can find package.json in adjacent directories.
    let mut mounts = Vec::new();
    for mut path in paths {
        // Check if this path is a symlink on the host.
        let is_symlink = path
            .symlink_metadata()
            .map(|m| m.is_symlink())
            .unwrap_or(false);
        // A path an earlier home mount exposes as the host's own directory
        // is already visible, symlinks included. Binding over it again can
        // fail: the codex standalone installer's `~/.codex/.../current` is
        // an absolute symlink, and bwrap cannot create a mount point
        // through it. Only a terminal directory whose real path leaves
        // that mount still needs a bind, made at the real path.
        if exposed_by_self_bind(home_mounts, &path) {
            match path.canonicalize() {
                Ok(real)
                    if !is_symlink
                        && !exposed_by_self_bind(home_mounts, &real) =>
                {
                    path = real;
                }
                _ => continue,
            }
        }
        if is_symlink {
            // Read the symlink target text verbatim. The target may be
            // relative (e.g., "../share/prime-agent/bin/prime-agent")
            // or absolute (/home/user/.local/share/prime-agent/bin/prime-agent).
            // Both work inside the sandbox because the HOME tmpfs is mounted at
            // the same destination.
            match std::fs::read_link(&path) {
                Ok(target) => {
                    if verbose {
                        output::verbose(&format!(
                            "Command binary: {} -> {} (symlink)",
                            path.display(),
                            target.display()
                        ));
                    }
                    mounts.push(Mount::Symlink {
                        src: target.to_string_lossy().into_owned(),
                        dest: path,
                    });
                }
                Err(e) => {
                    output::warn(&format!(
                        "Command binary: cannot read symlink {}: {e}; \
                         skipping.",
                        path.display()
                    ));
                }
            }
        } else {
            // Terminal directory: emit as read-only bind mount.
            if verbose {
                output::verbose(&format!(
                    "Command binary: {} ro",
                    path.display()
                ));
            }
            mounts.push(Mount::RoBind {
                src: path.clone(),
                dest: path,
            });
        }
    }
    mounts
}

/// Whether the most specific of `mounts` covering `path` binds the host
/// directory onto itself, so `path` already appears as on the host.
fn exposed_by_self_bind(mounts: &[&[Mount]], path: &Path) -> bool {
    let covering = mounts
        .iter()
        .flat_map(|group| group.iter())
        .filter(|m| path.starts_with(m.dest()))
        .max_by_key(|m| m.dest().components().count());
    matches!(
        covering,
        Some(Mount::Bind { src, dest } | Mount::RoBind { src, dest })
            if src == dest
    )
}

fn command_mount_path(path: &Path) -> PathBuf {
    let system_bin = Path::new(NIXOS_SYSTEM_BIN);
    if path.starts_with(system_bin) {
        // Preserve the complete system-profile bin directory. Besides making
        // `ai-jail bash` start, this keeps PATH useful inside that shell (for
        // example, `wget` from the same NixOS profile).
        system_bin.to_path_buf()
    } else {
        path.to_path_buf()
    }
}

fn discover_local_overrides() -> Vec<Mount> {
    let home = super::home_dir();
    let mut mounts = Vec::new();

    let state = home.join(".local/state");
    if state.is_dir() {
        mounts.push(Mount::Bind {
            src: state.clone(),
            dest: state,
        });
    }

    for name in LOCAL_SHARE_RW {
        let path = home.join(".local/share").join(name);
        if path.is_dir() {
            mounts.push(Mount::Bind {
                src: path.clone(),
                dest: path,
            });
        }
    }

    mounts
}

// Sensitive /sys paths masked with tmpfs to reduce information
// leakage useful for kernel/namespace escape reconnaissance.
const SYS_MASK_ALWAYS: &[&str] = &[
    "/sys/firmware",        // BIOS/UEFI/ACPI tables
    "/sys/kernel/security", // LSM interfaces
    "/sys/kernel/debug",    // debugfs
    "/sys/fs/fuse",         // FUSE control
];

const SYS_MASK_LOCKDOWN: &[&str] = &[
    "/sys/module",              // loaded kernel modules
    "/sys/devices/virtual/dmi", // DMI/SMBIOS tables
    "/sys/class/net",           // network interface enumeration
];

fn discover_sys_masks(lockdown: bool) -> Vec<Mount> {
    let mut mounts = Vec::new();
    let lists: &[&[&str]] = if lockdown {
        &[SYS_MASK_ALWAYS, SYS_MASK_LOCKDOWN]
    } else {
        &[SYS_MASK_ALWAYS]
    };
    for list in lists {
        for &path in *list {
            if super::path_exists(&PathBuf::from(path)) {
                mounts.push(Mount::Tmpfs { dest: path.into() });
            }
        }
    }
    mounts
}

fn discover_gpu(verbose: bool) -> Vec<Mount> {
    let mut mounts = Vec::new();

    if let Ok(entries) = std::fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with("nvidia") {
                let path = entry.path();
                if verbose {
                    output::verbose(&format!("gpu: {}", path.display()));
                }
                mounts.push(Mount::DevBind {
                    src: path.clone(),
                    dest: path,
                });
            }
        }
    }

    let dri = PathBuf::from("/dev/dri");
    if super::path_exists(&dri) {
        if verbose {
            output::verbose(&format!("gpu: {}", dri.display()));
        }
        mounts.push(Mount::DevBind {
            src: dri.clone(),
            dest: dri,
        });
    }

    mounts.extend(discover_wsl_gpu_at(
        Path::new(super::WSL_GPU_DEVICE),
        verbose,
    ));
    mounts
}

fn discover_wsl_gpu_at(path: &Path, verbose: bool) -> Option<Mount> {
    if !super::is_wsl_gpu_device(path) {
        return None;
    }
    if verbose {
        output::verbose(&format!("gpu: {}", path.display()));
    }
    Some(Mount::DevBind {
        src: path.to_path_buf(),
        dest: path.to_path_buf(),
    })
}

/// `/dev/kvm` for hardware-accelerated virtualization (QEMU,
/// Firecracker, the Android emulator). Opt-in via `--kvm`: the KVM
/// ioctl interface is a large kernel attack surface. Disabled under
/// `--lockdown`.
fn discover_kvm(verbose: bool) -> Vec<Mount> {
    discover_kvm_at(Path::new("/dev/kvm"), verbose)
}

/// Bind `kvm` only when it is a character device. `symlink_metadata`
/// refuses a symlink instead of following it.
fn discover_kvm_at(kvm: &Path, verbose: bool) -> Vec<Mount> {
    match std::fs::symlink_metadata(kvm) {
        Ok(meta) if meta.file_type().is_char_device() => {}
        Ok(_) => {
            output::warn(&format!(
                "--kvm: {} is not a character device, skipping",
                kvm.display()
            ));
            return vec![];
        }
        Err(_) => {
            output::warn(&format!(
                "--kvm: {} not found, skipping",
                kvm.display()
            ));
            return vec![];
        }
    }
    if verbose {
        output::verbose(&format!("kvm: {}", kvm.display()));
    }
    vec![Mount::DevBind {
        src: kvm.to_path_buf(),
        dest: kvm.to_path_buf(),
    }]
}

fn discover_docker() -> (Vec<Mount>, Vec<(String, String)>) {
    let Some(sock) = super::docker_socket() else {
        return (Vec::new(), Vec::new());
    };
    let mounts =
        discover_docker_paths(&sock, Path::new(WSL_DOCKER_DESKTOP_CLI_TOOLS));
    if mounts.is_empty() {
        return (mounts, Vec::new());
    }
    let endpoint = format!("unix://{}", sock.display());
    (
        mounts,
        vec![
            ("DOCKER_HOST".into(), endpoint.clone()),
            ("CONTAINER_HOST".into(), endpoint),
        ],
    )
}

fn discover_docker_paths(sock: &Path, wsl_cli_tools: &Path) -> Vec<Mount> {
    let mut mounts = Vec::new();
    if super::docker_socket_usable(sock) {
        mounts.push(Mount::Bind {
            src: sock.to_path_buf(),
            dest: sock.to_path_buf(),
        });

        // Docker Desktop on WSL commonly installs /usr/bin/docker
        // as a symlink into this directory. /usr is already mounted,
        // but the symlink target is outside /usr, so expose it too.
        if wsl_cli_tools.is_dir() {
            mounts.push(Mount::RoBind {
                src: wsl_cli_tools.to_path_buf(),
                dest: wsl_cli_tools.to_path_buf(),
            });
        }
    }

    mounts
}

fn discover_tailscale() -> Vec<Mount> {
    discover_tailscale_paths(Path::new(TAILSCALE_SOCKET))
}

fn discover_tailscale_paths(sock: &Path) -> Vec<Mount> {
    if super::path_exists(sock) {
        vec![Mount::Bind {
            src: sock.to_path_buf(),
            dest: sock.to_path_buf(),
        }]
    } else {
        vec![]
    }
}

fn discover_shm(host_shared: bool) -> Vec<Mount> {
    let shm = PathBuf::from("/dev/shm");
    if host_shared && shm.is_dir() {
        vec![Mount::DevBind {
            src: shm.clone(),
            dest: shm,
        }]
    } else {
        vec![Mount::Tmpfs { dest: shm }]
    }
}

/// Display passthrough. Wayland (`--display`) and X11 (`--x11`) are
/// separate opt-ins: either can be enabled without the other.
fn discover_display(
    display: bool,
    x11: bool,
    verbose: bool,
) -> (Vec<Mount>, Vec<(String, String)>) {
    let mut mounts = Vec::new();
    let mut env = Vec::new();

    let x11_dir = PathBuf::from("/tmp/.X11-unix");
    if x11 && x11_dir.is_dir() {
        mounts.push(Mount::Bind {
            src: x11_dir.clone(),
            dest: x11_dir,
        });
    }

    if x11 && let Ok(display) = std::env::var("DISPLAY") {
        env.push(("DISPLAY".into(), display));
    }

    if x11 && let Ok(xauth) = std::env::var("XAUTHORITY") {
        let xauth_path = PathBuf::from(&xauth);
        if safe_xauthority(&xauth_path) {
            mounts.push(Mount::RoBind {
                src: xauth_path.clone(),
                dest: xauth_path,
            });
            env.push(("XAUTHORITY".into(), xauth));
        } else {
            output::security_warn(
                "ignoring XAUTHORITY mount: failed validation",
            );
        }
    }

    if display
        && let (Ok(xdg_dir), Ok(wayland)) = (
            std::env::var("XDG_RUNTIME_DIR"),
            std::env::var("WAYLAND_DISPLAY"),
        )
    {
        let xdg_path = PathBuf::from(&xdg_dir);
        if is_safe_xdg_runtime(&xdg_path) {
            if let Ok(runtime) = xdg_path.canonicalize()
                && Path::new(&wayland).components().count() == 1
            {
                let socket = runtime.join(&wayland);
                if socket
                    .symlink_metadata()
                    .map(|metadata| metadata.file_type().is_socket())
                    .unwrap_or(false)
                {
                    mounts.push(Mount::Bind {
                        src: socket.clone(),
                        dest: socket,
                    });
                    env.push(("XDG_RUNTIME_DIR".into(), xdg_dir));
                    env.push(("WAYLAND_DISPLAY".into(), wayland));
                }
            }
        } else {
            output::security_warn(
                "ignoring XDG_RUNTIME_DIR mount: failed validation",
            );
        }
    }

    if verbose {
        for m in &mounts {
            if let Mount::Bind { src, .. } | Mount::RoBind { src, .. } = m {
                output::verbose(&format!("display: {}", src.display()));
            }
        }
    }

    (mounts, env)
}

/// Host audio passthrough (`--audio`): bind the validated PipeWire /
/// PulseAudio sockets inside `XDG_RUNTIME_DIR`, plus `/dev/snd` for
/// pure-ALSA setups. Separate opt-in from `--display`: a headless audio
/// workload should not need the display socket, and a displayed app
/// should not get audio unless asked. Disabled under `--lockdown`.
///
/// `XDG_RUNTIME_DIR` is pushed into the child env only when at least
/// one audio socket was actually bound; the value is the same one
/// `audio_socket_paths` already validated.
fn discover_audio(verbose: bool) -> (Vec<Mount>, Vec<(String, String)>) {
    let mut mounts = Vec::new();
    let mut env = Vec::new();

    let sockets = audio_socket_paths();
    if !sockets.is_empty()
        && let Ok(xdg_dir) = std::env::var("XDG_RUNTIME_DIR")
    {
        env.push(("XDG_RUNTIME_DIR".into(), xdg_dir));
    }
    for socket in sockets {
        if verbose {
            output::verbose(&format!("audio: {}", socket.display()));
        }
        mounts.push(Mount::Bind {
            src: socket.clone(),
            dest: socket,
        });
    }

    let snd = PathBuf::from("/dev/snd");
    if snd.is_dir() {
        if verbose {
            output::verbose(&format!("audio: {}", snd.display()));
        }
        mounts.push(Mount::DevBind {
            src: snd.clone(),
            dest: snd,
        });
    }

    (mounts, env)
}

pub(crate) fn is_safe_xdg_runtime(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    // nix's safe wrapper requires its optional `user` feature, which this
    // binary deliberately does not enable.
    let uid = unsafe { nix::libc::geteuid() };
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    let expected = PathBuf::from("/run/user").join(uid.to_string());
    let Ok(expected) = expected.canonicalize() else {
        return false;
    };
    let Ok(metadata) = canonical.metadata() else {
        return false;
    };
    canonical == expected
        && metadata.is_dir()
        && metadata.uid() == uid
        && metadata.mode() & 0o077 <= 0o055
}

/// Validated audio server sockets (PipeWire/PulseAudio) inside the
/// invoking user's runtime directory.
///
/// Shared by the bwrap `--audio` binds and the Landlock read-write
/// grants so the two can never disagree about which sockets are
/// exposed. Returns nothing unless `XDG_RUNTIME_DIR` passes the same
/// validation the Wayland socket requires, and each entry must be a
/// real socket owned by that tree — a symlink is skipped rather than
/// followed out of the validated directory.
pub(crate) fn audio_socket_paths() -> Vec<PathBuf> {
    let Ok(xdg_dir) = std::env::var("XDG_RUNTIME_DIR") else {
        return vec![];
    };
    let xdg_path = PathBuf::from(&xdg_dir);
    if !is_safe_xdg_runtime(&xdg_path) {
        return vec![];
    }
    let Ok(runtime) = xdg_path.canonicalize() else {
        return vec![];
    };
    audio_sockets_in(&runtime)
}

/// The subset of [`AUDIO_SOCKET_SUBPATHS`] that exists as a real socket
/// directly inside `runtime` (no symlinks — bwrap would follow those out
/// of the validated tree).
fn audio_sockets_in(runtime: &Path) -> Vec<PathBuf> {
    AUDIO_SOCKET_SUBPATHS
        .iter()
        .map(|sub| runtime.join(sub))
        .filter(|socket| {
            socket
                .symlink_metadata()
                .map(|metadata| metadata.file_type().is_socket())
                .unwrap_or(false)
        })
        .collect()
}

fn safe_xauthority(path: &Path) -> bool {
    if path
        .symlink_metadata()
        .map(|metadata| metadata.file_type().is_symlink())
        .unwrap_or(true)
    {
        return false;
    }
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    let Some(name) = canonical.file_name().and_then(|name| name.to_str())
    else {
        return false;
    };
    (name.starts_with(".x-") || name.contains("Xauthority"))
        && canonical
            .metadata()
            .map(|metadata| metadata.file_type().is_file())
            .unwrap_or(false)
}

/// tmpfs masks over the sensitive sockets inside `XDG_RUNTIME_DIR`.
///
/// The runtime directory is only ever partially exposed (a validated Wayland
/// socket, or the user bus under `--systemd-user`), so everything else in it
/// is masked rather than left visible.
///
/// `granted` lists the destinations `--systemd-user` is binding. A mask at
/// exactly one of those paths would make that destination a directory, and
/// the socket bind would then fail with "Can't create file at <path>: Is a
/// directory", so `--systemd-user` could never launch (issue #106). A mask on
/// a *parent* is deliberately kept: the tmpfs over `systemd/` hides
/// everything except the single socket bound inside it.
fn runtime_dir_masks(runtime: &Path, granted: &[&Path]) -> Vec<Mount> {
    ["bus", "systemd", "podman", "docker", "docker.sock"]
        .into_iter()
        .map(|name| runtime.join(name))
        .filter(|dest| !granted.contains(&dest.as_path()))
        .map(|dest| Mount::Tmpfs { dest })
        .collect()
}

fn discover_systemd_user(
    config: &Config,
    lockdown: bool,
    browser_mode: bool,
    _display_enabled: bool,
    deny_file_path: &Path,
    verbose: bool,
) -> (Vec<Mount>, Vec<(String, String)>) {
    if !config.systemd_user_enabled() {
        return (vec![], vec![]);
    }
    if lockdown {
        output::warn("--systemd-user is not supported in lockdown; skipping");
        return (vec![], vec![]);
    }
    let Ok(xdg_dir) = std::env::var("XDG_RUNTIME_DIR") else {
        output::warn("--systemd-user requires XDG_RUNTIME_DIR; skipping");
        return (vec![], vec![]);
    };
    let xdg_path = PathBuf::from(&xdg_dir);
    if !is_safe_xdg_runtime(&xdg_path) {
        output::security_warn(
            "--systemd-user XDG_RUNTIME_DIR failed validation; skipping",
        );
        return (vec![], vec![]);
    }

    let candidates: Vec<PathBuf> = SYSTEMD_USER_SUBPATHS
        .iter()
        .map(|sub| xdg_path.join(sub))
        .collect();
    let existing_paths: Vec<&Path> = candidates
        .iter()
        .filter(|path| {
            path.symlink_metadata()
                .map(|metadata| metadata.file_type().is_socket())
                .unwrap_or(false)
        })
        .map(PathBuf::as_path)
        .collect();
    if existing_paths.is_empty() {
        output::warn(
            "--systemd-user found no user bus sockets in XDG_RUNTIME_DIR; skipping",
        );
        return (vec![], vec![]);
    }

    let mut mounts = Vec::new();

    if browser_mode {
        output::warn(
            "--systemd-user is not supported in browser profile mode; denying known user bus sockets",
        );
        for path in existing_paths {
            mounts.push(Mount::FileRoBind {
                src: deny_file_path.to_path_buf(),
                dest: path.to_path_buf(),
            });
        }
        return (mounts, vec![]);
    }

    let mut env = Vec::new();
    env.push(("XDG_RUNTIME_DIR".into(), xdg_dir.clone()));

    for path in existing_paths {
        if verbose {
            output::verbose(&format!("systemd-user: {} rw", path.display()));
        }
        mounts.push(Mount::Bind {
            src: path.to_path_buf(),
            dest: path.to_path_buf(),
        });
    }

    let bus = xdg_path.join(SYSTEMD_USER_BUS_SUBPATH);
    if super::path_exists(&bus) {
        let explicit = format!("unix:path={}", bus.display());
        let value = match std::env::var("DBUS_SESSION_BUS_ADDRESS") {
            Ok(existing) if existing == explicit => existing,
            _ => explicit,
        };
        env.push(("DBUS_SESSION_BUS_ADDRESS".into(), value));
    }

    (mounts, env)
}

fn git_worktree_mounts(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
) -> Vec<Mount> {
    let Some(paths) =
        super::discover_git_worktree_paths(config, project_dir, verbose)
    else {
        return vec![];
    };

    // A linked worktree keeps its object database, refs, and
    // packed-refs in the shared common dir, not in the per-worktree
    // git dir, so `git add` and `git commit` write there. Mounting
    // the common dir read-only made every write fail with
    // "Read-only file system" (issue #101), which left --worktree
    // unable to do the one thing it exists for. Both are writable
    // outside lockdown; lockdown keeps both read-only.
    let readonly = config.lockdown_enabled();
    let mount = |path: PathBuf| {
        if readonly {
            Mount::RoBind {
                src: path.clone(),
                dest: path,
            }
        } else {
            Mount::Bind {
                src: path.clone(),
                dest: path,
            }
        }
    };

    // Common dir first: the per-worktree git dir nests inside it and
    // bwrap gives the later mount precedence.
    let mut mounts = vec![mount(paths.common_dir.clone())];
    if !super::paths_equivalent(&paths.common_dir, &paths.git_dir) {
        mounts.push(mount(paths.git_dir));
    }
    mounts
}

/// A writable, jail-owned file over mise's command-wrapper lock, when a
/// read-only map in `extra` holds the lock's path (see
/// [`super::mise_wrappers_lock`]).
///
/// This is not a user `--rw-map`, so it skips their rule that no read-write
/// map may sit under a read-only one: that rule keeps a map from re-exposing
/// read-only host data as writable, and this bind exposes no host data, only
/// an empty file ai-jail owns. It follows the read-only map in `extra`, so it
/// is emitted after it and wins, and Landlock grants write to that one file.
fn mise_wrappers_lock_mount(extra: &[Mount], create: bool) -> Option<Mount> {
    let (src, dest) = super::mise_wrappers_lock(create)?;
    let under_read_only = extra.iter().any(|mount| {
        matches!(mount, Mount::RoBind { dest: ro, .. } if dest.starts_with(ro))
    });
    under_read_only.then_some(Mount::Bind { src, dest })
}

fn extra_mounts(rw_maps: &[PathBuf], ro_maps: &[PathBuf]) -> Vec<Mount> {
    extra_mounts_with_check(rw_maps, ro_maps, super::path_exists)
}

/// Inner implementation of [`extra_mounts`] that accepts an injectable
/// path-existence predicate. This makes the logic unit-testable in hermetic
/// environments (e.g. the Nix build sandbox) where host paths like `/usr`
/// may not exist.
fn extra_mounts_with_check(
    rw_maps: &[PathBuf],
    ro_maps: &[PathBuf],
    path_exists: impl Fn(&Path) -> bool,
) -> Vec<Mount> {
    let mut mounts = Vec::new();

    let trusted_ro_destinations: Vec<PathBuf> = ro_maps
        .iter()
        .filter_map(|encoded| MapSpec::parse_validated(encoded, "read-only"))
        .map(|spec| spec.destination)
        .collect();

    // Read-only destinations are policy boundaries: no RW map may shadow
    // them or a subtree beneath them.
    for encoded in ro_maps {
        let Some(spec) = MapSpec::parse_validated(encoded, "read-only") else {
            continue;
        };
        if path_exists(&spec.source) {
            mounts.push(Mount::RoBind {
                src: spec.source,
                dest: spec.destination,
            });
        } else {
            output::warn(&format!(
                "Path {} not found, skipping.",
                spec.source.display()
            ));
        }
    }

    for encoded in rw_maps {
        let Some(spec) = MapSpec::parse_validated(encoded, "read-write") else {
            continue;
        };
        // Overlap must be rejected in BOTH directions: an RW child
        // under an RO destination would be shadowed read-only (the
        // original check), and an RW parent over an RO destination
        // would silently re-expose the read-only subtree as writable
        // because the later RW bind wins in bwrap's mount order.
        if trusted_ro_destinations.iter().any(|ro| {
            spec.destination.starts_with(ro)
                || ro.starts_with(&spec.destination)
        }) {
            output::security_warn(
                "ignoring rw-map that overlaps a read-only map destination",
            );
            continue;
        }
        if path_exists(&spec.source) {
            mounts.push(Mount::Bind {
                src: spec.source,
                dest: spec.destination,
            });
        } else {
            output::warn(&format!(
                "Path {} not found, skipping.",
                spec.source.display()
            ));
        }
    }

    // bwrap applies mounts in order and the later mount wins, so a nested
    // destination must be emitted AFTER its ancestor (#183). Stable sorting
    // keeps insertion order for maps of the same destination.
    mounts.sort_by_key(|mount| mount.dest().components().count());

    // A same-path bind is redundant only if the effective earlier mount
    // already exposes that host subtree with the same writability. Skipping
    // it also avoids binding over an already-exposed symlink (#196).
    // Consult the nearest retained destination, including equal destinations:
    // an intervening alternate-source map may have replaced the subtree, so
    // a more distant same-path ancestor alone does not cover the child.
    let mut retained: Vec<Mount> = Vec::with_capacity(mounts.len());
    for mount in mounts {
        let redundant =
            match &mount {
                Mount::Bind { src, dest } | Mount::RoBind { src, dest }
                    if src == dest =>
                {
                    retained
                        .iter()
                        .rev()
                        .find(|previous| dest.starts_with(previous.dest()))
                        .is_some_and(|previous| match (previous, &mount) {
                            (Mount::Bind { src, dest }, Mount::Bind { .. })
                            | (
                                Mount::RoBind { src, dest },
                                Mount::RoBind { .. },
                            ) => src == dest,
                            _ => false,
                        })
                }
                _ => false,
            };
        if !redundant {
            retained.push(mount);
        }
    }

    retained
}

/// Directory (inside the project) that holds the on-host upper and
/// work layers for overlay maps. Masked from inside the sandbox.
const OVERLAY_STORAGE_DIR: &str = ".ai-jail-overlays";

/// Turn an absolute destination path into a filesystem-safe, readable
/// directory name for its overlay layer storage. `/home/u/.claude`
/// becomes `home_u_.claude`. Preserving the full path keeps distinct
/// destinations collision-free.
fn overlay_storage_name(dest: &Path) -> String {
    // A readable prefix plus a hash suffix. The prefix alone is ambiguous —
    // it maps every non-alphanumeric character to `_`, so `/a/b` and `/a_b`
    // collapse to the same name and two distinct overlays would share one
    // upper/work directory (silent data confusion). The suffix is a hash of
    // the canonicalized destination, so distinct destinations never collide.
    use std::os::unix::ffi::OsStrExt;
    let canonical =
        std::fs::canonicalize(dest).unwrap_or_else(|_| dest.to_path_buf());
    let digest = crate::audit::sha256_hex(canonical.as_os_str().as_bytes());
    let s = dest.to_string_lossy();
    let mut name = String::with_capacity(s.len() + 17);
    for ch in s.trim_start_matches('/').chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            name.push(ch);
        } else {
            name.push('_');
        }
    }
    if name.is_empty() {
        name.push_str("root");
    }
    name.push('-');
    name.push_str(&digest[..16]);
    name
}

/// Build overlayfs mounts for `--overlay-map` destinations, plus the
/// tmpfs that hides their on-host upper/work storage from inside the
/// sandbox.
///
/// Each map mounts the real directory (read-only lower) at the same
/// path inside the sandbox with a writable upper layer under
/// `<project>/.ai-jail-overlays/<name>/upper`. Writes land in the
/// upper layer; the original directory is never modified, so the user
/// can diff the upper layer afterwards and promote changes.
///
/// Returns `(overlay_mounts, storage_hide_mounts)`. Overlays that
/// cannot be set up (missing source, unwritable storage, overlapping
/// destination) now fail the launch (fail closed): a requested overlay that
/// silently degraded to the writable original was a security bug.
fn overlay_mounts(
    overlay_maps: &[PathBuf],
    project_dir: &Path,
    create_dirs: bool,
    verbose: bool,
) -> Result<(Vec<Mount>, Vec<Mount>), String> {
    if overlay_maps.is_empty() {
        return Ok((vec![], vec![]));
    }
    let storage_root = project_dir.join(OVERLAY_STORAGE_DIR);
    match storage_root.symlink_metadata() {
        Ok(metadata)
            if metadata.file_type().is_symlink() || !metadata.is_dir() =>
        {
            return Err("overlay storage root failed validation".into());
        }
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err("overlay storage root failed validation".into());
        }
        _ => {}
    }
    let mut mounts = Vec::new();
    let mut accepted: Vec<PathBuf> = Vec::new();

    for dest in overlay_maps {
        // Fail closed on every setup failure. Skipping a requested overlay
        // (the previous behaviour) left the plain read-write project bind in
        // place, so a user relying on copy-on-write silently modified the
        // real files instead (audit finding; overlay is opt-in — if it cannot
        // be provided the launch must not proceed as if it were).
        if !super::path_exists(dest) {
            return Err(format!(
                "overlay map {} not found; refusing to launch without the \
                 requested copy-on-write layer",
                dest.display()
            ));
        }
        // Reject overlapping destinations (equal / parent / child):
        // two overlays sharing a subtree give overlayfs ambiguous
        // layering and risk silent data confusion.
        if let Some(conflict) = accepted
            .iter()
            .find(|a| *a == dest || a.starts_with(dest) || dest.starts_with(a))
        {
            return Err(format!(
                "overlay map {} overlaps {}; refusing ambiguous overlay layering",
                dest.display(),
                conflict.display()
            ));
        }

        let base = storage_root.join(overlay_storage_name(dest));
        let upper = base.join("upper");
        let work = base.join("work");
        if let Err(e) = create_safe_overlay_dirs(
            &[&storage_root, &base, &upper, &work],
            create_dirs,
        ) {
            return Err(format!(
                "overlay map {}: cannot create layer storage {}: {e}",
                dest.display(),
                base.display()
            ));
        }

        // Always surface this, even without --verbose: the feature is
        // opt-in and the whole point is that writes do NOT touch the
        // original. Tell the user where the captured changes live so
        // nobody loses work unknowingly.
        output::info(&format!(
            "Overlay: {} is copy-on-write; changes captured in {} \
             (original untouched)",
            dest.display(),
            upper.display()
        ));

        mounts.push(Mount::Overlay {
            lower: dest.clone(),
            upper,
            work,
            dest: dest.clone(),
        });
        accepted.push(dest.clone());
    }

    if mounts.is_empty() {
        return Ok((vec![], vec![]));
    }

    // Drop a .gitignore so overlay layers never get committed by
    // accident, then hide the raw storage from inside the sandbox so
    // the agent cannot read or tamper with the upper/work layers
    // directly — it must go through the overlay mount at the dest.
    if create_dirs {
        write_overlay_gitignore(&storage_root);
    }
    if verbose {
        output::verbose(&format!("Overlay maps: {} active", mounts.len()));
    }
    let hide = vec![Mount::Tmpfs { dest: storage_root }];
    Ok((mounts, hide))
}

/// Create each overlay component without ever following a pre-existing
/// symlink. Overlay storage is host-writable state, so following one could
/// write outside the project before bwrap starts. With `create` off
/// (`--dry-run`), existing components are still validated and missing
/// ones are left missing.
fn create_safe_overlay_dirs(
    paths: &[&Path],
    create: bool,
) -> std::io::Result<()> {
    for path in paths {
        match path.symlink_metadata() {
            Ok(metadata)
                if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
            Ok(_) => {
                return Err(std::io::Error::other(
                    "overlay storage component is not a directory",
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if !create {
                    continue;
                }
                std::fs::create_dir(path)?;
                let metadata = path.symlink_metadata()?;
                if !metadata.is_dir() || metadata.file_type().is_symlink() {
                    return Err(std::io::Error::other(
                        "overlay storage component failed validation",
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Write a `.gitignore` into the overlay storage root so the layers
/// are never accidentally committed. Best-effort; failure is silent.
fn write_overlay_gitignore(storage_root: &Path) {
    let gitignore = storage_root.join(".gitignore");
    if !super::path_exists(&gitignore) {
        let _ = std::fs::write(
            &gitignore,
            "# ai-jail overlay layers — do not commit\n*\n",
        );
    }
}

fn project_mount(project_dir: &Path, readonly: bool) -> Vec<Mount> {
    if readonly {
        vec![Mount::RoBind {
            src: project_dir.to_path_buf(),
            dest: project_dir.to_path_buf(),
        }]
    } else {
        vec![Mount::Bind {
            src: project_dir.to_path_buf(),
            dest: project_dir.to_path_buf(),
        }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::test_support::linked_worktree_fixture;
    use crate::test_utils::{ENV_LOCK, EnvVarGuard};

    fn create_linked_worktree_fixture()
    -> crate::sandbox::test_support::LinkedWorktreeFixture {
        linked_worktree_fixture("bwrap-worktree")
    }

    fn minimal_test_config() -> Config {
        Config {
            command: vec!["bash".into()],
            no_gpu: Some(true),
            no_docker: Some(true),
            no_display: Some(true),
            no_mise: Some(true),
            ..Config::default()
        }
    }

    #[test]
    fn mount_args_ro_bind() {
        let m = Mount::RoBind {
            src: "/usr".into(),
            dest: "/usr".into(),
        };
        assert_eq!(m.to_args(), vec!["--ro-bind", "/usr", "/usr"]);
    }

    #[test]
    fn mount_args_bind() {
        let m = Mount::Bind {
            src: "/tmp".into(),
            dest: "/tmp".into(),
        };
        assert_eq!(m.to_args(), vec!["--bind", "/tmp", "/tmp"]);
    }

    #[test]
    fn optional_ro_bind_mounts_directories_and_skips_other_paths() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-optional-ro-bind-{}", std::process::id()));
        let directory = root.join("directory");
        let file = root.join("file");
        let missing = root.join("missing");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(&file, b"not a directory").unwrap();

        assert!(matches!(
            optional_ro_bind(&directory, false),
            Some(Mount::RoBind { src, dest })
                if src == directory && dest == directory
        ));
        assert!(optional_ro_bind(&file, false).is_none());
        assert!(optional_ro_bind(&missing, false).is_none());
        // Reporting must not change the outcome, only its visibility.
        assert!(optional_ro_bind(&missing, true).is_none());
        assert!(optional_ro_bind(&file, true).is_none());
        assert!(optional_ro_bind(&directory, true).is_some());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mounted_map_args_forward_only_destinations() {
        let mounts = [
            Mount::RoBind {
                src: "/host/ro".into(),
                dest: "/jail/ro".into(),
            },
            Mount::Bind {
                src: "/host/rw".into(),
                dest: "/jail/rw".into(),
            },
        ];

        assert_eq!(
            mounted_map_args(&mounts),
            vec![
                "--landlock-ro-path",
                "/jail/ro",
                "--landlock-rw-path",
                "/jail/rw",
            ]
        );
    }

    #[test]
    fn docker_discovery_mounts_socket_and_wsl_cli_tools() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-docker-wsl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sock = root.join("docker.sock");
        let cli_tools = root.join("cli-tools");
        std::fs::create_dir_all(&cli_tools).unwrap();
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let mounts = discover_docker_paths(&sock, &cli_tools);

        assert!(matches!(
            &mounts[0],
            Mount::Bind { src, dest } if src == &sock && dest == &sock
        ));
        assert!(matches!(
            &mounts[1],
            Mount::RoBind { src, dest } if src == &cli_tools && dest == &cli_tools
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_discovery_skips_wsl_cli_tools_without_socket() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-docker-no-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let sock = root.join("docker.sock");
        let cli_tools = root.join("cli-tools");
        std::fs::create_dir_all(&cli_tools).unwrap();

        let mounts = discover_docker_paths(&sock, &cli_tools);

        assert!(mounts.is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tailscale_discovery_mounts_socket_when_present() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-tailscale-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let sock = root.join("tailscaled.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();

        let mounts = discover_tailscale_paths(&sock);

        assert_eq!(mounts.len(), 1);
        assert!(matches!(
            &mounts[0],
            Mount::Bind { src, dest } if src == &sock && dest == &sock
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn tailscale_discovery_skips_missing_socket() {
        let sock = std::env::temp_dir().join(format!(
            "ai-jail-missing-tailscale-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&sock);

        let mounts = discover_tailscale_paths(&sock);

        assert!(mounts.is_empty());
    }

    #[test]
    fn tailscale_bind_absent_from_args_when_disabled_or_missing() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        // Disabled (the default) → the socket bind must never be
        // emitted, even on hosts running tailscaled.
        let mut config = minimal_test_config();
        config.no_worktree = Some(false);
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        assert!(!args.iter().any(|a| a == TAILSCALE_SOCKET));

        // Enabled but socket absent → warn-and-skip with no dangling
        // bind (bwrap aborts on a missing bind source). Only
        // assertable on hosts without a live tailscaled.
        if !Path::new(TAILSCALE_SOCKET).exists() {
            let mut config = minimal_test_config();
            config.tailscale = Some(true);
            let args = build_dry_run_args(
                &config,
                &project,
                guard.hosts_mount(),
                guard.resolv_mount(),
                guard.empty_path(),
                false,
            )
            .unwrap();
            assert!(!args.iter().any(|a| a == TAILSCALE_SOCKET));
        }
    }

    #[test]
    fn build_mask_mounts_file_uses_empty_ro_bind() {
        use std::io::Write;
        // Create a temp project dir with a real file to mask
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&project);
        let env_file = project.join(".env");
        let mut f = std::fs::File::create(&env_file).unwrap();
        f.write_all(b"SECRET=xyz").unwrap();

        let empty = std::env::temp_dir().join("ai-jail-mask-empty-src");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = build_mask_mounts(
            &[PathBuf::from(".env")],
            &project,
            &empty,
            false,
        );

        assert_eq!(mounts.len(), 1);
        match &mounts[0] {
            Mount::FileRoBind { src, dest } => {
                assert_eq!(src, &empty);
                assert_eq!(dest, &env_file);
            }
            _ => panic!("expected FileRoBind for mask on a regular file"),
        }

        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn build_mask_mounts_directory_uses_tmpfs() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-dir-{}", std::process::id()));
        let secrets_dir = project.join("secrets");
        let _ = std::fs::create_dir_all(&secrets_dir);
        let empty = std::env::temp_dir().join("ai-jail-mask-empty-dir");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = build_mask_mounts(
            &[PathBuf::from("secrets")],
            &project,
            &empty,
            false,
        );

        assert_eq!(mounts.len(), 1);
        match &mounts[0] {
            Mount::Tmpfs { dest } => assert_eq!(dest, &secrets_dir),
            _ => panic!("expected Tmpfs for mask on a directory"),
        }

        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn build_mask_mounts_missing_path_skips() {
        let project = PathBuf::from("/tmp");
        let empty = std::env::temp_dir().join("ai-jail-mask-empty-miss");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = build_mask_mounts(
            &[PathBuf::from("definitely-not-a-real-file-xyz123")],
            &project,
            &empty,
            false,
        );

        assert!(mounts.is_empty());
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn discover_mask_mounts_skips_absent_legacy_name_without_mountpoint() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&project);
        std::fs::create_dir_all(&project).unwrap();
        let empty = std::env::temp_dir().join("ai-jail-mask-empty-absent");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = discover_mask_mounts(
            &minimal_test_config(),
            &project,
            &empty,
            false,
            false,
        );

        let legacy = project.join(".ai-jail");
        assert!(!mounts.iter().any(|mount| matches!(
            mount,
            Mount::FileRoBind { dest, .. } if dest == &legacy
        )));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn discover_mask_mounts_keeps_present_legacy_name_without_mountpoint() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-present-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&project);
        std::fs::create_dir_all(&project).unwrap();
        let legacy = project.join(".ai-jail");
        std::fs::write(&legacy, "").unwrap();
        let empty = std::env::temp_dir().join("ai-jail-mask-empty-present");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = discover_mask_mounts(
            &minimal_test_config(),
            &project,
            &empty,
            false,
            false,
        );

        assert!(mounts.iter().any(|mount| matches!(
            mount,
            Mount::FileRoBind { dest, .. } if dest == &legacy
        )));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn discover_mask_mounts_keeps_dangling_legacy_symlink_without_mountpoint() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-dangling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&project);
        std::fs::create_dir_all(&project).unwrap();
        let legacy = project.join(".ai-jail");
        std::os::unix::fs::symlink(project.join("nonexistent-target"), &legacy)
            .unwrap();
        let empty = std::env::temp_dir().join("ai-jail-mask-empty-dangling");
        let _ = std::fs::File::create(&empty).unwrap();

        let mounts = discover_mask_mounts(
            &minimal_test_config(),
            &project,
            &empty,
            false,
            false,
        );

        assert!(mounts.iter().any(|mount| matches!(
            mount,
            Mount::FileRoBind { dest, .. } if dest == &legacy
        )));
        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&empty);
    }

    #[test]
    fn deny_temp_file_and_dir_permissions_are_000() {
        let file = new_deny_file().unwrap();
        let dir = new_deny_dir().unwrap();

        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0
        );
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0
        );

        let _ = std::fs::remove_file(file);
        let _ = std::fs::set_permissions(
            &dir,
            std::fs::Permissions::from_mode(0o700),
        );
        let _ = std::fs::remove_dir(dir);
    }

    #[test]
    fn build_deny_mounts_file_and_dir_use_000_ro_bind() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-deny-mounts-{}", std::process::id()));
        let secrets_dir = project.join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        let env_file = project.join(".env");
        std::fs::write(&env_file, "SECRET=xyz").unwrap();
        let deny_file = std::env::temp_dir().join("ai-jail-deny-file-src");
        let deny_dir = std::env::temp_dir().join("ai-jail-deny-dir-src");
        let _ = std::fs::File::create(&deny_file).unwrap();
        let _ = std::fs::create_dir_all(&deny_dir);

        let mounts = build_deny_mounts(
            &[PathBuf::from(".env"), PathBuf::from("secrets")],
            &project,
            &deny_file,
            &deny_dir,
            false,
        );

        assert_eq!(mounts.len(), 2);
        assert!(matches!(
            &mounts[0],
            Mount::FileRoBind { src, dest } if src == &deny_file && dest == &env_file
        ));
        assert!(matches!(
            &mounts[1],
            Mount::RoBind { src, dest } if src == &deny_dir && dest == &secrets_dir
        ));

        let _ = std::fs::remove_dir_all(&project);
        let _ = std::fs::remove_file(&deny_file);
        let _ = std::fs::remove_dir_all(&deny_dir);
    }

    #[test]
    fn mask_glob_expands_into_dry_run_mounts() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-glob-{}", std::process::id()));
        let nested = project.join("app/config");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(project.join(".env"), "root").unwrap();
        std::fs::write(nested.join("local.env"), "nested").unwrap();
        std::fs::write(nested.join("public.txt"), "public").unwrap();

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            mask: vec![PathBuf::from("**/*.env")],
            no_hide_config: Some(true),
            ..minimal_test_config()
        };
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let empty_str = guard.empty_path().display().to_string();
        for masked in [project.join(".env"), nested.join("local.env")] {
            let masked_str = masked.display().to_string();
            assert!(
                args.windows(3).any(|w| {
                    w[0] == "--ro-bind"
                        && w[1] == empty_str
                        && w[2] == masked_str
                }),
                "expected glob-expanded mask for {}",
                masked.display()
            );
        }
        assert!(
            !args.iter().any(|arg| arg.ends_with("public.txt")),
            "non-matching files must not be masked"
        );

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn mask_glob_exception_keeps_maven_target_deletable() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-mask-maven-target-{}", std::process::id()));
        let fixture = project.join("src/test/resources/crypto/private.key");
        let generated = project.join("target/test-classes/crypto/private.key");
        std::fs::create_dir_all(fixture.parent().unwrap()).unwrap();
        std::fs::create_dir_all(generated.parent().unwrap()).unwrap();
        std::fs::write(&fixture, "fixture").unwrap();
        std::fs::write(&generated, "generated").unwrap();

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            mask: vec![PathBuf::from("**/*.key")],
            mask_exceptions: vec![PathBuf::from("**/target/**")],
            no_hide_config: Some(true),
            ..minimal_test_config()
        };
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let empty = guard.empty_path().display().to_string();
        let is_masked = |path: &Path| {
            let destination = path.display().to_string();
            args.windows(3).any(|window| {
                window[0] == "--ro-bind"
                    && window[1] == empty
                    && window[2] == destination
            })
        };
        assert!(is_masked(&fixture));
        assert!(!is_masked(&generated));

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn deny_paths_honor_exceptions_in_dry_run() {
        let project = std::env::temp_dir()
            .join(format!("ai-jail-deny-dry-run-{}", std::process::id()));
        let secrets_dir = project.join("secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        let env_file = project.join(".env");
        std::fs::write(&env_file, "root").unwrap();

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            deny_paths: vec![PathBuf::from(".env"), PathBuf::from("secrets")],
            deny_path_exceptions: vec![PathBuf::from("secrets")],
            no_hide_config: Some(true),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args =
            build_dry_run_args_full(&config, &project, &sources, false, None)
                .unwrap();

        assert!(args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && w[1] == guard.deny_file_path().display().to_string()
                && w[2] == env_file.display().to_string()
        }));
        assert!(!args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && w[1] == guard.deny_dir_path().display().to_string()
                && w[2] == secrets_dir.display().to_string()
        }));

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn runtime_dir_masks_never_collide_with_granted_sockets() {
        // Regression for #106: --systemd-user masked the very bus socket it
        // then bound. The tmpfs made that path a directory, so bwrap failed
        // with "Can't create file at <runtime>/bus: Is a directory" and the
        // flag could never launch at all.
        let runtime = Path::new("/run/user/1000");
        let bus = runtime.join("bus");
        let private = runtime.join("systemd/private");

        let granted = [bus.as_path(), private.as_path()];
        let masks = runtime_dir_masks(runtime, &granted);
        let dests: Vec<&Path> = masks.iter().map(Mount::dest).collect();

        assert!(
            !dests.contains(&bus.as_path()),
            "a granted socket must not also be masked"
        );
        // The parent mask is still wanted: it hides everything in systemd/
        // except the one socket bound inside it.
        assert!(dests.contains(&runtime.join("systemd").as_path()));
        assert!(dests.contains(&runtime.join("podman").as_path()));
        assert!(dests.contains(&runtime.join("docker.sock").as_path()));

        // Without --systemd-user nothing is granted, so the bus stays masked.
        let none = runtime_dir_masks(runtime, &[]);
        let dests: Vec<&Path> = none.iter().map(Mount::dest).collect();
        assert!(dests.contains(&bus.as_path()));
        assert_eq!(none.len(), 5);
    }

    #[test]
    fn systemd_user_dry_run_rejects_untrusted_runtime_paths() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-systemd-user-{}", std::process::id()));
        let systemd_dir = runtime.join("systemd");
        std::fs::create_dir_all(&systemd_dir).unwrap();
        let bus = runtime.join("bus");
        let private = systemd_dir.join("private");
        std::fs::write(&bus, "").unwrap();
        std::fs::write(&private, "").unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());
        let _dbus = EnvVarGuard::remove("DBUS_SESSION_BUS_ADDRESS");

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            systemd_user: Some(true),
            no_display: Some(true),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();

        assert!(!args.iter().any(|arg| arg == &bus.display().to_string()));
        assert!(!args.iter().any(|arg| arg == &private.display().to_string()));

        let _ = std::fs::remove_dir_all(&runtime);
    }

    fn x11_dry_run_args(config: &Config) -> Vec<String> {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let sources = MountSources::from_guard(&guard);
        build_dry_run_args_full(
            config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap()
    }

    fn sets_env(args: &[String], name: &str, value: &str) -> bool {
        args.windows(3)
            .any(|w| w[0] == "--setenv" && w[1] == name && w[2] == value)
    }

    #[test]
    fn x11_is_passed_through_without_display() {
        // `--x11` is its own capability: X11-only apps and browsers use it
        // instead of `--display` (README "Browsers").
        let _env = ENV_LOCK.lock().unwrap();
        let _display = EnvVarGuard::set("DISPLAY", ":42");
        let _xauth = EnvVarGuard::remove("XAUTHORITY");
        let _wayland = EnvVarGuard::remove("WAYLAND_DISPLAY");
        let config = Config {
            no_display: Some(true),
            x11: Some(true),
            ..minimal_test_config()
        };
        let args = x11_dry_run_args(&config);
        assert!(sets_env(&args, "DISPLAY", ":42"));
    }

    #[test]
    fn display_without_x11_passes_no_x11() {
        let _env = ENV_LOCK.lock().unwrap();
        let _display = EnvVarGuard::set("DISPLAY", ":42");
        let _xauth = EnvVarGuard::remove("XAUTHORITY");
        let config = Config {
            no_display: Some(false),
            x11: None,
            ..minimal_test_config()
        };
        let args = x11_dry_run_args(&config);
        assert!(!args.iter().any(|arg| arg == "DISPLAY"));
        assert!(!args.iter().any(|arg| arg == "/tmp/.X11-unix"));
    }

    #[test]
    fn x11_stays_off_under_lockdown() {
        let _env = ENV_LOCK.lock().unwrap();
        let _display = EnvVarGuard::set("DISPLAY", ":42");
        let _xauth = EnvVarGuard::remove("XAUTHORITY");
        let config = Config {
            lockdown: Some(true),
            x11: Some(true),
            ..minimal_test_config()
        };
        let args = x11_dry_run_args(&config);
        assert!(!args.iter().any(|arg| arg == "DISPLAY"));
        assert!(!args.iter().any(|arg| arg == "/tmp/.X11-unix"));
    }

    #[test]
    fn systemd_user_dry_run_skips_in_lockdown_and_browser() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-systemd-user-skip-{}", std::process::id()));
        let systemd_dir = runtime.join("systemd");
        std::fs::create_dir_all(&systemd_dir).unwrap();
        let bus = runtime.join("bus");
        let private = systemd_dir.join("private");
        std::fs::write(&bus, "").unwrap();
        std::fs::write(&private, "").unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let lockdown_config = Config {
            systemd_user: Some(true),
            lockdown: Some(true),
            no_display: Some(true),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &lockdown_config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();
        let bus_str = bus.display().to_string();
        let private_str = private.display().to_string();
        assert!(!args.windows(3).any(|w| {
            w[0] == "--bind" && (w[1] == bus_str || w[1] == private_str)
        }));

        let browser_config = Config {
            systemd_user: Some(true),
            browser_profile: Some("hard".into()),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &browser_config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();
        assert!(!args.iter().any(|arg| arg == &bus_str));
        assert!(!args.iter().any(|arg| arg == &private_str));

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn audio_sockets_in_binds_only_real_sockets() {
        use std::os::unix::net::UnixListener;

        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-audio-sockets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&runtime);
        std::fs::create_dir_all(runtime.join("pulse")).unwrap();
        // A real socket is picked up.
        let pipewire = runtime.join("pipewire-0");
        let _listener = UnixListener::bind(&pipewire).unwrap();
        // A regular file with a socket's name is not.
        std::fs::write(runtime.join("pipewire-0-manager"), "").unwrap();
        // A symlink to the real socket is skipped rather than followed
        // out of the validated tree.
        std::os::unix::fs::symlink(&pipewire, runtime.join("pulse/native"))
            .unwrap();

        let sockets = audio_sockets_in(&runtime);
        assert_eq!(sockets, vec![pipewire]);

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn audio_socket_paths_rejects_unvalidated_runtime_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-audio-paths-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&runtime);
        std::fs::create_dir_all(&runtime).unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());

        // A temp dir is never the invoking user's validated runtime
        // dir, so no socket may be exposed through it.
        assert!(audio_socket_paths().is_empty());

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn audio_dry_run_binds_nothing_without_validated_runtime_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-audio-dry-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&runtime);
        std::fs::create_dir_all(runtime.join("pulse")).unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(runtime.join("pipewire-0"))
                .unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            audio: Some(true),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();

        let socket = runtime.join("pipewire-0").display().to_string();
        assert!(!args.windows(3).any(|w| w[0] == "--bind" && w[1] == socket));

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn audio_dry_run_skips_in_lockdown() {
        let _env = ENV_LOCK.lock().unwrap();
        let _xdg = EnvVarGuard::remove("XDG_RUNTIME_DIR");

        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            audio: Some(true),
            lockdown: Some(true),
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();

        for sub in AUDIO_SOCKET_SUBPATHS {
            assert!(!args.iter().any(|arg| arg.contains(sub)));
        }
    }

    #[test]
    fn wsl_gpu_uses_a_device_bind_for_character_devices() {
        let device = Path::new("/dev/null");
        let mount = discover_wsl_gpu_at(device, false).unwrap();
        assert_eq!(mount.to_args(), ["--dev-bind", "/dev/null", "/dev/null"]);
        assert!(discover_wsl_gpu_at(Path::new("/dev"), false).is_none());
        assert!(
            discover_wsl_gpu_at(Path::new("/dev/no-such-ai-jail-gpu"), false)
                .is_none()
        );
    }

    #[test]
    fn wsl_gpu_mount_discovery_respects_gpu_and_lockdown_settings() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let sources = MountSources::from_guard(&guard);
        let dxg = super::super::WSL_GPU_DEVICE;
        let has_dxg = |config: &Config| {
            discover_mounts_full(
                config,
                &std::env::temp_dir(),
                &sources,
                false,
                false,
            )
            .unwrap()
            .gpu
            .iter()
            .any(|mount| mount.to_args() == ["--dev-bind", dxg, dxg])
        };

        assert!(!has_dxg(&Config {
            no_gpu: Some(true),
            ..minimal_test_config()
        }));
        assert!(!has_dxg(&Config {
            lockdown: Some(true),
            no_gpu: Some(false),
            ..minimal_test_config()
        }));
        assert_eq!(
            has_dxg(&Config {
                no_gpu: Some(false),
                ..minimal_test_config()
            }),
            super::super::is_wsl_gpu_device(Path::new(dxg))
        );
    }

    #[test]
    fn kvm_dry_run_binds_dev_kvm_only_when_enabled() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let sources = MountSources::from_guard(&guard);
        let has_kvm = |config: &Config| {
            build_dry_run_args_full(
                config,
                &std::env::temp_dir(),
                &sources,
                false,
                None,
            )
            .unwrap()
            .windows(3)
            .any(|w| w == ["--dev-bind", "/dev/kvm", "/dev/kvm"])
        };

        assert!(!has_kvm(&minimal_test_config()));
        assert!(!has_kvm(&Config {
            kvm: Some(true),
            lockdown: Some(true),
            ..minimal_test_config()
        }));
        let enabled = Config {
            kvm: Some(true),
            ..minimal_test_config()
        };
        assert_eq!(has_kvm(&enabled), Path::new("/dev/kvm").exists());
    }

    #[test]
    fn discover_kvm_binds_only_a_character_device() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-kvm-node-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("file");
        std::fs::write(&file, "").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink("/dev/null", &link).unwrap();

        // /dev/null stands in for /dev/kvm: any character device binds.
        let null = Path::new("/dev/null");
        assert!(matches!(
            discover_kvm_at(null, false).as_slice(),
            [Mount::DevBind { src, dest }] if src == null && dest == null
        ));
        assert!(discover_kvm_at(&file, false).is_empty());
        assert!(discover_kvm_at(&root, false).is_empty());
        assert!(discover_kvm_at(&link, false).is_empty());
        assert!(discover_kvm_at(&root.join("missing"), false).is_empty());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn filtered_egress_dry_run_wires_socket_bridge_and_env() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            allow_private_hosts: vec!["git.internal.example".into()],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let sock = PathBuf::from("/tmp/ai-jail-proxy-test.sock");
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            Some(&sock),
        )
        .unwrap();

        // The private netns stays: filtered is not unrestricted network.
        assert!(args.iter().any(|arg| arg == "--unshare-net"));
        // The proxy socket is bind-mounted at the fixed internal path,
        // after the /tmp tmpfs mount that backs its parent.
        let sock_src = sock.display().to_string();
        let sock_dest = crate::proxy::IN_SANDBOX_SOCK_PATH.to_string();
        let tmpfs_tmp = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/tmp")
            .expect("expected /tmp tmpfs mount");
        let socket_mount = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[1] == sock_src && w[2] == sock_dest
            })
            .expect("expected proxy socket bind mount");
        assert!(socket_mount > tmpfs_tmp);
        // The wrapper is forced even with every restriction control
        // off, and gets the bridge port forwarded.
        assert!(args.iter().any(|arg| arg == "--landlock-exec"));
        let port_pos = args
            .iter()
            .position(|arg| arg == "--proxy-bridge-port")
            .expect("expected --proxy-bridge-port in wrapper args");
        assert_eq!(args[port_pos + 1], crate::proxy::BRIDGE_PORT.to_string());
        // The wrapper also sees the allowlist: its inner Landlock net
        // ruleset keys the bridge-port rule off network_mode().
        let host_pos = args
            .windows(2)
            .position(|w| w[0] == "--allow-host")
            .expect("expected --allow-host in wrapper args");
        assert_eq!(args[host_pos + 1], "api.anthropic.com");
        let private_host_pos = args
            .windows(2)
            .position(|w| w[0] == "--allow-private-host")
            .expect("expected --allow-private-host in wrapper args");
        assert_eq!(args[private_host_pos + 1], "git.internal.example");
        // The forced proxy env names the in-sandbox bridge port, and
        // Linux loopback belongs to the private network namespace, so local
        // client/server traffic bypasses the proxy without reaching the host.
        let url = format!("http://127.0.0.1:{}", crate::proxy::BRIDGE_PORT);
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv" && w[1] == "http_proxy" && w[2] == url
        }));
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv" && w[1] == "HTTPS_PROXY" && w[2] == url
        }));
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv"
                && w[1] == "no_proxy"
                && w[2] == "127.0.0.1,localhost,::1"
        }));
        // The outer proxy's own TCP port never appears.
        assert!(
            !args
                .iter()
                .any(|arg| arg.contains("ai-jail-proxy-test")
                    && arg != &sock_src)
        );
    }

    #[test]
    fn filtered_egress_without_proxy_socket_fails_closed() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let result = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn forward_port_dry_run_mounts_socket_and_forces_wrapper() {
        // `http_proxy` and friends are on the default inherit allowlist,
        // so a tester shell exporting them would leak `--setenv`
        // entries into the dry-run argv. Strip them for a hermetic run.
        let _env = ENV_LOCK.lock().unwrap();
        let _http_proxy = EnvVarGuard::remove("http_proxy");
        let _https_proxy = EnvVarGuard::remove("https_proxy");
        let _all_proxy = EnvVarGuard::remove("all_proxy");
        let _no_proxy = EnvVarGuard::remove("no_proxy");
        let _http_proxy_upper = EnvVarGuard::remove("HTTP_PROXY");
        let _https_proxy_upper = EnvVarGuard::remove("HTTPS_PROXY");
        let _all_proxy_upper = EnvVarGuard::remove("ALL_PROXY");
        let _no_proxy_upper = EnvVarGuard::remove("NO_PROXY");
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            forward_ports: vec![49374],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let sock = PathBuf::from("/tmp/ai-jail-forward-test.49374.sock");
        let args = build_dry_run_args_forwarded(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
            &crate::sandbox::BridgeSockets {
                forward: vec![(49374, sock.clone())],
                ..Default::default()
            },
            false,
        )
        .unwrap();

        // No network flag: the private netns stays and the forward
        // crosses it through the socket only.
        assert!(args.iter().any(|arg| arg == "--unshare-net"));
        let tmpfs_tmp = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/tmp")
            .expect("expected /tmp tmpfs mount");
        let dest = crate::proxy::forward_in_sandbox_path(49374)
            .display()
            .to_string();
        let socket_mount = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == sock.display().to_string()
                    && w[2] == dest
            })
            .expect("expected forward socket bind mount");
        assert!(socket_mount > tmpfs_tmp);
        // The wrapper is forced (it spawns the bridge) and sees the port.
        assert!(args.iter().any(|arg| arg == "--landlock-exec"));
        let pos = args
            .iter()
            .position(|arg| arg == "--forward-port")
            .expect("expected --forward-port in wrapper args");
        assert_eq!(args[pos + 1], "49374");
        // Forwarding is not filtered egress: no proxy env, no bridge port.
        assert!(!args.iter().any(|arg| arg == "--proxy-bridge-port"));
        assert!(!args.iter().any(|arg| arg == "http_proxy"));
    }

    #[test]
    fn forward_port_under_filtered_egress_exempts_loopback_from_proxy() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            forward_ports: vec![49374],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_forwarded(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            Some(Path::new("/tmp/ai-jail-proxy-test.sock")),
            &crate::sandbox::BridgeSockets {
                forward: vec![(
                    49374,
                    PathBuf::from("/tmp/ai-jail-forward-test.49374.sock"),
                )],
                ..Default::default()
            },
            false,
        )
        .unwrap();

        for key in ["no_proxy", "NO_PROXY"] {
            assert!(
                args.windows(3).any(|w| {
                    w[0] == "--setenv"
                        && w[1] == key
                        && w[2] == "127.0.0.1,localhost,::1"
                }),
                "{key}"
            );
        }
        let url = format!("http://127.0.0.1:{}", crate::proxy::BRIDGE_PORT);
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv" && w[1] == "http_proxy" && w[2] == url
        }));
    }

    #[test]
    fn forward_port_without_its_socket_fails_closed() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            forward_ports: vec![49374, 8080],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let result = build_dry_run_args_forwarded(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
            &crate::sandbox::BridgeSockets {
                forward: vec![(49374, PathBuf::from("/tmp/only-one.sock"))],
                ..Default::default()
            },
            false,
        );
        assert!(result.unwrap_err().contains("--forward-port 8080"));
    }

    #[test]
    fn publish_port_dry_run_mounts_socket_and_forces_wrapper() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            publish_ports: vec![4096],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let sock = PathBuf::from("/tmp/ai-jail-publish-test.4096.sock");
        let args = build_dry_run_args_forwarded(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
            &crate::sandbox::BridgeSockets {
                publish: vec![(4096, sock.clone())],
                ..Default::default()
            },
            false,
        )
        .unwrap();

        // The private netns stays: only the named port crosses it.
        assert!(args.iter().any(|arg| arg == "--unshare-net"));
        let tmpfs_tmp = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == "/tmp")
            .expect("expected /tmp tmpfs mount");
        let dest = crate::proxy::publish_in_sandbox_path(4096)
            .display()
            .to_string();
        let socket_mount = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[1] == sock.display().to_string()
                    && w[2] == dest
            })
            .expect("expected publish socket bind mount");
        assert!(socket_mount > tmpfs_tmp);
        // The wrapper is forced (it spawns the bridge) and sees the port.
        assert!(args.iter().any(|arg| arg == "--landlock-exec"));
        let pos = args
            .iter()
            .position(|arg| arg == "--publish-port")
            .expect("expected --publish-port in wrapper args");
        assert_eq!(args[pos + 1], "4096");
        assert!(!args.iter().any(|arg| arg == "--forward-port"));
        assert!(!args.iter().any(|arg| arg == "--proxy-bridge-port"));
    }

    #[test]
    fn publish_port_without_its_socket_fails_closed() {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = Config {
            publish_ports: vec![4096],
            ..minimal_test_config()
        };
        let sources = MountSources::from_guard(&guard);
        let result = build_dry_run_args_forwarded(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
            &crate::sandbox::BridgeSockets::default(),
            false,
        );
        assert!(result.unwrap_err().contains("--publish-port 4096"));
    }

    #[test]
    fn filtered_lockdown_forces_placeholder_env() {
        // Under lockdown the env_pass path never runs, so phantom
        // secrets would otherwise never reach the child: the bound
        // KEY=placeholder entries are forced alongside the proxy env.
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let mut config = Config {
            lockdown: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            env_pass: vec!["KEY=AIJAIL-PHANTOM-0123456789abcdef".into()],
            ..minimal_test_config()
        };
        config
            .secret_hosts
            .insert("KEY".into(), "api.anthropic.com".into());
        let sources = MountSources::from_guard(&guard);
        let sock = PathBuf::from("/tmp/ai-jail-proxy-test.sock");
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            Some(&sock),
        )
        .unwrap();
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv"
                && w[1] == "KEY"
                && w[2] == "AIJAIL-PHANTOM-0123456789abcdef"
        }));
        // And never a real value: the only KEY setenv is the
        // placeholder.
        assert!(!args.windows(3).any(|w| {
            w[0] == "--setenv"
                && w[1] == "KEY"
                && !w[2].starts_with("AIJAIL-PHANTOM-")
        }));
    }

    #[test]
    fn non_filtered_dry_run_has_no_proxy_wiring() {
        // See `forward_port_dry_run_mounts_socket_and_forces_wrapper`:
        // allowlisted proxy vars from the tester shell would otherwise
        // appear as `--setenv` entries and fail this assertion.
        let _env = ENV_LOCK.lock().unwrap();
        let _http_proxy = EnvVarGuard::remove("http_proxy");
        let _https_proxy = EnvVarGuard::remove("https_proxy");
        let _all_proxy = EnvVarGuard::remove("all_proxy");
        let _no_proxy = EnvVarGuard::remove("no_proxy");
        let _http_proxy_upper = EnvVarGuard::remove("HTTP_PROXY");
        let _https_proxy_upper = EnvVarGuard::remove("HTTPS_PROXY");
        let _all_proxy_upper = EnvVarGuard::remove("ALL_PROXY");
        let _no_proxy_upper = EnvVarGuard::remove("NO_PROXY");
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let config = minimal_test_config();
        let sources = MountSources::from_guard(&guard);
        let args = build_dry_run_args_full(
            &config,
            &std::env::temp_dir(),
            &sources,
            false,
            None,
        )
        .unwrap();
        assert!(!args.iter().any(|arg| arg == "--proxy-bridge-port"));
        assert!(
            !args
                .windows(3)
                .any(|w| { w[0] == "--setenv" && w[1] == "http_proxy" })
        );
        assert!(
            !args
                .iter()
                .any(|arg| arg == crate::proxy::IN_SANDBOX_SOCK_PATH)
        );
    }

    #[test]
    fn hide_config_auto_masks_project_ai_jail_by_default() {
        use std::io::Write;
        let project = std::env::temp_dir()
            .join(format!("ai-jail-hide-config-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&project);
        let cfg = project.join(".ai-jail");
        let mut f = std::fs::File::create(&cfg).unwrap();
        f.write_all(b"command = [\"bash\"]\n").unwrap();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let mut config = minimal_test_config();
        config.mask = vec![PathBuf::from(".ai-jail")];
        config.mask_exceptions = vec![PathBuf::from(".ai-jail")];
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        // The mask mount group puts the .ai-jail file under --ro-bind
        // from the empty tempfile. Find a `--ro-bind <empty> <cfg>` triple.
        let cfg_str = cfg.display().to_string();
        let empty_str = guard.empty_path().display().to_string();
        let found = args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == empty_str && w[2] == cfg_str
        });
        assert!(
            found,
            "default behavior must auto-mask .ai-jail with the empty tempfile"
        );

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn no_hide_config_opts_out_of_auto_mask() {
        use std::io::Write;
        let project = std::env::temp_dir()
            .join(format!("ai-jail-no-hide-config-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&project);
        let cfg = project.join(".ai-jail");
        let mut f = std::fs::File::create(&cfg).unwrap();
        f.write_all(b"command = [\"bash\"]\n").unwrap();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let mut config = minimal_test_config();
        config.no_hide_config = Some(true);
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let cfg_str = cfg.display().to_string();
        let empty_str = guard.empty_path().display().to_string();
        let found = args.windows(3).any(|w| {
            w[0] == "--ro-bind" && w[1] == empty_str && w[2] == cfg_str
        });
        assert!(
            !found,
            "no_hide_config=true must skip the auto-mask of .ai-jail"
        );

        let _ = std::fs::remove_dir_all(&project);
    }

    /// `--browser=soft` must produce a persistent rw bind at the
    /// per-browser state dir under `~/.local/share/ai-jail/browsers/`,
    /// and the dir must be created on disk so bwrap's bind has
    /// something to point at.
    #[test]
    fn browser_soft_profile_emits_persistent_state_mount() {
        let _env = ENV_LOCK.lock().unwrap();
        let fake_home = std::env::temp_dir()
            .join(format!("ai-jail-browser-soft-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();
        let _home = EnvVarGuard::set("HOME", fake_home.as_os_str());

        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("soft".into()),
            ..Config::default()
        };
        let mounts = discover_browser_state_mount(
            &config,
            Some(crate::config::BrowserProfile::Soft),
            true,
            false,
        );

        let expected = fake_home.join(".local/share/ai-jail/browsers/chromium");
        let bind_present = mounts.iter().any(|m| matches!(
            m,
            Mount::Bind { src, dest } if src == &expected && dest == &expected
        ));
        assert!(
            bind_present,
            "soft profile should produce a Bind mount at {} — got {mounts:?}",
            expected.display()
        );
        assert!(
            expected.is_dir(),
            "soft profile should pre-create the state dir on disk"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// `--dry-run` prints the soft profile's bind but must not create the
    /// profile directory on the host.
    #[test]
    fn dry_run_does_not_create_browser_state_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let fake_home = std::env::temp_dir()
            .join(format!("ai-jail-browser-dry-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();
        let _home = EnvVarGuard::set("HOME", fake_home.as_os_str());

        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("soft".into()),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let output = dry_run(
            &guard,
            &config,
            &fake_home,
            false,
            None,
            &crate::sandbox::BridgeSockets::default(),
            false,
        )
        .unwrap();

        let state = fake_home.join(".local/share/ai-jail/browsers/chromium");
        assert!(
            output.contains(&state.display().to_string()),
            "dry run should still show the profile bind: {output}"
        );
        assert!(
            !fake_home.join(".local").exists(),
            "dry run must not create {}",
            state.display()
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// Hard profile is ephemeral; no persistent bind mount should be
    /// emitted regardless of browser command.
    #[test]
    fn browser_hard_profile_emits_no_persistent_state_mount() {
        let _env = ENV_LOCK.lock().unwrap();
        let fake_home = std::env::temp_dir()
            .join(format!("ai-jail-browser-hard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&fake_home);
        std::fs::create_dir_all(&fake_home).unwrap();
        let _home = EnvVarGuard::set("HOME", fake_home.as_os_str());

        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("hard".into()),
            ..Config::default()
        };
        let mounts = discover_browser_state_mount(
            &config,
            Some(crate::config::BrowserProfile::Hard),
            true,
            false,
        );
        assert!(
            mounts.is_empty(),
            "hard profile must not emit any persistent state mount: {mounts:?}"
        );

        let _ = std::fs::remove_dir_all(&fake_home);
    }

    /// If the user already has `.ai-jail` in their `mask`, the auto-
    /// append from `hide_config_enabled` must not produce a duplicate
    /// `--ro-bind <empty> <cfg>` triple. Otherwise bwrap would either
    /// emit a warning or mount the same path twice — pointless and
    /// suggests the dedup logic broke. Tests `discover_mask_mounts`
    /// through the full dry-run pipeline.
    #[test]
    fn hide_config_does_not_duplicate_when_user_already_masks_ai_jail() {
        use std::io::Write;
        let project = std::env::temp_dir()
            .join(format!("ai-jail-hide-config-dedup-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&project);
        let cfg = project.join(".ai-jail");
        let mut f = std::fs::File::create(&cfg).unwrap();
        f.write_all(b"command = [\"bash\"]\n").unwrap();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        // User explicitly listed `.ai-jail` as a mask path. The
        // hide_config auto-add must notice that and skip.
        let mut config = minimal_test_config();
        config.mask = vec![PathBuf::from(".ai-jail")];
        // hide_config_enabled() defaults to true; leave it set.

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let cfg_str = cfg.display().to_string();
        let empty_str = guard.empty_path().display().to_string();
        let occurrences = args
            .windows(3)
            .filter(|w| {
                w[0] == "--ro-bind" && w[1] == empty_str && w[2] == cfg_str
            })
            .count();
        assert_eq!(
            occurrences, 1,
            "Exactly one --ro-bind for .ai-jail expected, got {occurrences}.\n\
             Auto-mask dedup is broken"
        );

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn extra_mounts_rw_child_overrides_ro_parent() {
        // Inject |_| true so the test is hermetic: it doesn't require
        // /usr or /usr/bin to exist on the host (they won't in the Nix
        // build sandbox). The ordering guarantee — ro first, rw after —
        // is the invariant under test, not path existence.
        let ro = vec![PathBuf::from("/usr")];
        let rw = vec![PathBuf::from("/usr/bin")];
        let mounts = extra_mounts_with_check(&rw, &ro, |_| true);
        assert_eq!(mounts.len(), 1);
        match &mounts[0] {
            Mount::RoBind { src, .. } => {
                assert_eq!(src, &PathBuf::from("/usr"));
            }
            _ => panic!("first mount must be RoBind of the ro-parent"),
        }
        assert!(matches!(&mounts[0], Mount::RoBind { .. }));
    }

    #[test]
    fn extra_mounts_rw_parent_shadowing_ro_child_is_rejected() {
        // The reverse overlap: an RW map of a PARENT directory would
        // be mounted after the RO child (rw maps are emitted last),
        // and bwrap's later mount wins — silently re-exposing the
        // read-only subtree as writable. Must be rejected in both
        // directions.
        let ro = vec![PathBuf::from("/data/keys")];
        let rw = vec![PathBuf::from("/data")];
        let mounts = extra_mounts_with_check(&rw, &ro, |_| true);
        assert_eq!(
            mounts.len(),
            1,
            "rw parent must be dropped, keeping only the ro child"
        );
        assert!(matches!(
            &mounts[0],
            Mount::RoBind { src, dest }
                if src == Path::new("/data/keys")
                    && dest == Path::new("/data/keys")
        ));

        // Component boundaries matter: /data-keys is NOT under /data.
        let rw = vec![PathBuf::from("/data-keys")];
        let mounts = extra_mounts_with_check(&rw, &ro, |_| true);
        assert_eq!(mounts.len(), 2);
    }

    #[test]
    fn extra_mounts_use_alternate_source_and_destination() {
        let ro = vec![PathBuf::from("/host/ro:/jail/ro")];
        let rw = vec![PathBuf::from("/host/rw:/jail/rw")];

        let mounts =
            extra_mounts_with_check(&rw, &ro, |path| path.starts_with("/host"));

        assert_eq!(mounts.len(), 2);
        assert!(matches!(
            &mounts[0],
            Mount::RoBind { src, dest }
                if src == Path::new("/host/ro")
                    && dest == Path::new("/jail/ro")
        ));
        assert!(matches!(
            &mounts[1],
            Mount::Bind { src, dest }
                if src == Path::new("/host/rw")
                    && dest == Path::new("/jail/rw")
        ));
    }

    #[test]
    fn extra_mounts_check_source_and_reject_invalid_specs() {
        let ro = vec![
            PathBuf::from("/missing:/existing"),
            PathBuf::from(":/invalid"),
        ];
        let rw = vec![PathBuf::from("/host:/")];
        let checked = std::cell::RefCell::new(Vec::new());

        let mounts = extra_mounts_with_check(&rw, &ro, |path| {
            checked.borrow_mut().push(path.to_path_buf());
            false
        });

        assert!(mounts.is_empty());
        assert_eq!(checked.into_inner(), vec![PathBuf::from("/missing")]);
    }

    #[test]
    fn nested_extra_mounts_emit_parent_first_so_children_win() {
        // Regression for #183: bwrap gives the later mount precedence, so a
        // child destination emitted before an ancestor mount is silently
        // shadowed by it. The auto-injected toolchain cache map for
        // `~/.cache` is appended after user maps, which is exactly how a
        // user `--rw-map ~/.cache/deno` was lost.
        let parent_src = PathBuf::from("/store/xdg");
        let parent_dest = PathBuf::from("/home/u/.cache");
        let child_src = PathBuf::from("/home/u/.cache/deno");
        let mounts = extra_mounts_with_check(
            // Insertion order is the bug's shape: child listed first, the
            // auto-injected parent (appended later) second.
            &[
                child_src.clone(),
                format!("{}:{}", parent_src.display(), parent_dest.display())
                    .into(),
            ],
            &[],
            |_| true,
        );

        let parent_index = mounts
            .iter()
            .position(|m| m.dest() == parent_dest)
            .expect("parent mount present");
        let child_index = mounts
            .iter()
            .position(|m| m.dest() == child_src)
            .expect("child mount present");
        assert!(
            parent_index < child_index,
            "parent must be mounted before the nested child ({mounts:?})"
        );
    }

    #[test]
    fn same_path_map_under_a_same_path_ancestor_is_dropped() {
        // Regression for #196: with the parent-first sort, a file map
        // whose host path is a symlink (e.g. ~/.local/bin/claude) lands
        // after the auto-injected directory map of its parent
        // (~/.local/bin, from mise_auto_map_dirs), and bwrap refuses to
        // "mount on symlink destination". The inner same-path bind is
        // redundant — the ancestor's mount already brings the subtree in —
        // so it is dropped instead.
        let mounts = extra_mounts_with_check(
            &[],
            &[
                PathBuf::from("/home/u/.local/bin/claude"),
                PathBuf::from("/home/u/.local/bin"),
            ],
            |_| true,
        );
        assert!(
            mounts
                .iter()
                .any(|m| m.dest() == Path::new("/home/u/.local/bin")),
            "ancestor dir mount must remain: {mounts:?}"
        );
        assert!(
            !mounts
                .iter()
                .any(|m| m.dest() == Path::new("/home/u/.local/bin/claude")),
            "redundant inner mount must be dropped: {mounts:?}"
        );
    }

    #[test]
    fn same_path_dedupe_keeps_alternate_destination_parent() {
        // An inner same-path mount is not redundant when its ancestor has
        // an alternate destination (source != destination): the in-sandbox
        // subtree then shows the other source, not the host path. This is
        // the #183 toolchain-cache shape and both mounts must survive.
        let mounts = extra_mounts_with_check(
            &[
                PathBuf::from("/home/u/.cache/deno"),
                PathBuf::from("/store/xdg:/home/u/.cache"),
            ],
            &[],
            |_| true,
        );
        assert_eq!(mounts.len(), 2, "{mounts:?}");
    }

    #[test]
    fn same_path_dedupe_keeps_child_below_redirected_ancestor() {
        // The outer same-path map does not make the child redundant:
        // the intervening alternate source replaces that subtree.
        for writable in [false, true] {
            let maps = vec![
                PathBuf::from("/home/u/config/nested/settings"),
                PathBuf::from("/home/u/config"),
                PathBuf::from("/store/defaults:/home/u/config/nested"),
            ];
            let mounts = if writable {
                extra_mounts_with_check(&maps, &[], |_| true)
            } else {
                extra_mounts_with_check(&[], &maps, |_| true)
            };
            let destinations: Vec<_> =
                mounts.iter().map(|mount| mount.dest()).collect();
            assert_eq!(
                destinations,
                vec![
                    Path::new("/home/u/config"),
                    Path::new("/home/u/config/nested"),
                    Path::new("/home/u/config/nested/settings"),
                ],
                "child must override the alternate source (writable={writable})"
            );
        }
    }

    #[test]
    fn same_path_dedupe_honors_the_last_mount_at_equal_depth() {
        let mounts = extra_mounts_with_check(
            &[],
            &[
                PathBuf::from("/home/u/config"),
                PathBuf::from("/store/defaults:/home/u/config/nested"),
                PathBuf::from("/home/u/config/nested"),
            ],
            |_| true,
        );
        assert_eq!(mounts.len(), 3, "{mounts:?}");

        let mounts = extra_mounts_with_check(
            &[],
            &[
                PathBuf::from("/home/u/config"),
                PathBuf::from("/store/defaults:/home/u/config"),
                PathBuf::from("/home/u/config/nested"),
            ],
            |_| true,
        );
        assert_eq!(mounts.len(), 3, "{mounts:?}");

        let mounts = extra_mounts_with_check(
            &[],
            &[
                PathBuf::from("/store/defaults:/home/u/config"),
                PathBuf::from("/home/u/config"),
                PathBuf::from("/home/u/config/nested"),
            ],
            |_| true,
        );
        assert_eq!(mounts.len(), 2, "{mounts:?}");
    }

    #[test]
    fn same_path_dedupe_drops_writable_inner_over_writable_ancestor() {
        // The rw twin of the #196 shape: a same-path rw file under a
        // same-path rw directory bind is likewise redundant.
        // (Writability-mismatched overlaps never reach this dedupe: the
        // ro/rw overlap guard above rejects them first.)
        let mounts = extra_mounts_with_check(
            &[
                PathBuf::from("/home/u/.local/share/claude/key"),
                PathBuf::from("/home/u/.local/share/claude"),
            ],
            &[],
            |_| true,
        );
        assert_eq!(mounts.len(), 1, "{mounts:?}");
        assert_eq!(mounts[0].dest(), Path::new("/home/u/.local/share/claude"));
    }

    #[test]
    fn extra_mounts_reject_non_utf8_before_source_check() {
        use std::os::unix::ffi::OsStringExt;

        let ro = vec![PathBuf::from(std::ffi::OsString::from_vec(
            b"/host/ro:/jail/\xff".to_vec(),
        ))];
        let checks = std::cell::Cell::new(0);

        let mounts = extra_mounts_with_check(&[], &ro, |_| {
            checks.set(checks.get() + 1);
            true
        });

        assert!(mounts.is_empty());
        assert_eq!(checks.get(), 0);
    }

    #[test]
    fn extra_mounts_refuses_root_maps() {
        // Use |_| true so real host paths aren't required (hermetic in
        // the Nix sandbox). The invariant under test is that "/" entries
        // are filtered out regardless of existence.
        let ro = vec![PathBuf::from("/"), PathBuf::from("/usr")];
        let rw = vec![PathBuf::from("/"), PathBuf::from("/usr/bin")];
        let mounts = extra_mounts_with_check(&rw, &ro, |_| true);

        assert_eq!(mounts.len(), 1);
        assert!(mounts.iter().all(|m| match m {
            Mount::Bind { src, dest } | Mount::RoBind { src, dest } => {
                src != Path::new("/") && dest != Path::new("/")
            }
            _ => true,
        }));
        assert!(matches!(
            &mounts[0],
            Mount::RoBind { src, dest }
                if src == Path::new("/usr") && dest == Path::new("/usr")
        ));
    }

    #[test]
    fn local_share_kiro_cli_is_mounted_read_write() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-kiro-cli-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let kiro_cli = home.join(".local/share/kiro-cli");
        std::fs::create_dir_all(&kiro_cli).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_local_overrides();

        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::Bind { src, dest } if src == &kiro_cli && dest == &kiro_cli
        )));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn local_share_ai_memory_is_mounted_read_write() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-ai-memory-home-{}", std::process::id()));
        let ai_memory = home.join(".local/share/ai-memory");
        std::fs::create_dir_all(&ai_memory).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_local_overrides();

        assert!(mounts.iter().any(|mount| matches!(
            mount,
            Mount::Bind { src, dest }
                if src == &ai_memory && dest == &ai_memory
        )));

        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn no_private_home_with_docker_config_does_not_mount_whole_docker_dir() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-bwrap-docker-config-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let docker_dir = home.join(".docker");
        std::fs::create_dir_all(&docker_dir).unwrap();
        std::fs::write(docker_dir.join("config.json"), "{}\n").unwrap();
        std::fs::write(docker_dir.join("key.pem"), "secret\n").unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let config = Config {
            private_home: Some(false),
            docker_config: Some(true),
            ..Config::default()
        };
        let exempt = super::super::dotdir_exemptions(&config);
        let mounts =
            discover_home_dotfiles_full(&config, false, &exempt, false, false);

        assert!(
            !mounts.iter().any(|m| m.dest() == docker_dir),
            "--no-private-home --docker-config must not bind the whole \
             ~/.docker directory: {mounts:?}"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn protect_git_metadata_mounts_hooks_config_and_gitmodules_read_only_after_project()
     {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-protect-git-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        std::fs::create_dir_all(project.join(".git/hooks")).unwrap();
        std::fs::write(project.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(project.join(".gitmodules"), "[submodule \"x\"]\n")
            .unwrap();
        let empty = root.join("empty");
        std::fs::write(&empty, "").unwrap();

        let off = discover_git_metadata_mounts(
            &Config::default(),
            &project,
            &empty,
            false,
            false,
            false,
            false,
        );
        assert!(off.is_empty());

        let enabled = Config {
            protect_git_metadata: Some(true),
            ..Config::default()
        };
        let mounts = discover_git_metadata_mounts(
            &enabled, &project, &empty, false, false, false, false,
        );
        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::RoBind { dest, .. } if dest == &project.join(".git/hooks")
        )));
        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::FileRoBind { src, dest }
                if src == &project.join(".git/config")
                    && dest == &project.join(".git/config")
        )));
        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::FileRoBind { src, dest }
                if src == &project.join(".git/commondir")
                    && dest == &project.join(".git/commondir")
        )));
        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::FileRoBind { src, dest }
                if src == &project.join(".gitmodules")
                    && dest == &project.join(".gitmodules")
        )));
        let pins =
            discover_git_dir_pin_mounts(&enabled, &project, false, false);
        assert!(matches!(
            pins.as_slice(),
            [Mount::Bind { src, dest }]
                if src == &project.join(".git")
                    && dest == &project.join(".git")
        ));

        // Ordering check in MountSet: git_dir_pin follows project and precedes
        // extra_inside (so `--map .git` still overlays read-only on top), while
        // git_metadata_protect precedes mask/deny.
        let set = MountSet {
            project: project_mount(&project, false),
            git_dir_pin: pins,
            extra_inside: vec![Mount::RoBind {
                src: project.join(".git"),
                dest: project.join(".git"),
            }],
            git_metadata_protect: mounts,
            mask: vec![Mount::FileRoBind {
                src: empty.clone(),
                dest: project.join(".git/config"),
            }],
            ..MountSet::default()
        };
        let args = set.all_mount_args();
        let bind_project_pos = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[2] == project.display().to_string()
            })
            .expect("project bind");
        let pin_git_pos = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind"
                    && w[2] == project.join(".git").display().to_string()
            })
            .expect("git dir pin bind");
        let ro_git_pos = args
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind"
                    && w[2] == project.join(".git").display().to_string()
            })
            .expect("extra_inside ro .git bind");
        let ro_hooks_pos = args
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind"
                    && w[2] == project.join(".git/hooks").display().to_string()
            })
            .expect("ro hooks bind");
        let mask_config_pos = args
            .windows(3)
            .rposition(|w| {
                w[0] == "--ro-bind"
                    && w[1] == empty.display().to_string()
                    && w[2] == project.join(".git/config").display().to_string()
            })
            .expect("mask config bind");
        assert!(pin_git_pos > bind_project_pos);
        assert!(ro_git_pos > pin_git_pos);
        assert!(ro_hooks_pos > ro_git_pos);
        assert!(mask_config_pos > ro_hooks_pos);

        // Absent .gitmodules must not be created on disk when create_dirs=true,
        // while absent .git/commondir is initialized to "./\n" and bound ro.
        let bare_project = root.join("bare-project");
        std::fs::create_dir_all(bare_project.join(".git")).unwrap();
        let created = discover_git_metadata_mounts(
            &enabled,
            &bare_project,
            &empty,
            true,
            false,
            false,
            false,
        );
        assert!(!bare_project.join(".gitmodules").exists());
        assert!(bare_project.join(".git/hooks").is_dir());
        assert!(bare_project.join(".git/config").is_file());
        assert!(bare_project.join(".git/config.worktree").is_file());
        assert_eq!(
            std::fs::read_to_string(bare_project.join(".git/commondir"))
                .unwrap(),
            "./\n"
        );
        assert_eq!(created.len(), 4);

        // Submodule gitdirs under `.git/modules/**`, sibling `.git/worktrees/*`,
        // submodule `.git` pointer files, and existing nested repos are all
        // pinned and write-protected.
        let sub_project = root.join("sub-project");
        std::fs::create_dir_all(
            sub_project.join(".git/modules/vendor/sub/hooks"),
        )
        .unwrap();
        std::fs::write(
            sub_project.join(".git/modules/vendor/sub/config"),
            "[core]\n",
        )
        .unwrap();
        std::fs::create_dir_all(sub_project.join(".git/worktrees/other"))
            .unwrap();
        std::fs::write(
            sub_project.join(".git/worktrees/other/commondir"),
            "../..\n",
        )
        .unwrap();
        std::fs::create_dir_all(sub_project.join("vendor/sub")).unwrap();
        std::fs::write(
            sub_project.join("vendor/sub/.git"),
            "gitdir: ../../.git/modules/vendor/sub\n",
        )
        .unwrap();
        std::fs::write(
            sub_project.join(".gitmodules"),
            "[submodule \"vendor/sub\"]\n\tpath = vendor/sub\n\turl = ../sub\n",
        )
        .unwrap();
        std::fs::create_dir_all(sub_project.join("nested/.git/hooks")).unwrap();
        std::fs::write(sub_project.join("nested/.git/config"), "[core]\n")
            .unwrap();

        let sub_pins =
            discover_git_dir_pin_mounts(&enabled, &sub_project, false, false);
        for expected_pin in [
            sub_project.join(".git"),
            sub_project.join(".git/modules"),
            sub_project.join(".git/modules/vendor"),
            sub_project.join(".git/modules/vendor/sub"),
            sub_project.join(".git/worktrees"),
            sub_project.join(".git/worktrees/other"),
            sub_project.join("vendor"),
            sub_project.join("vendor/sub"),
            sub_project.join("nested"),
            sub_project.join("nested/.git"),
        ] {
            assert!(
                sub_pins.iter().any(|m| matches!(
                    m,
                    Mount::Bind { src, dest }
                        if src == &expected_pin && dest == &expected_pin
                )),
                "missing pin for {}",
                expected_pin.display()
            );
        }

        let sub_mounts = discover_git_metadata_mounts(
            &enabled,
            &sub_project,
            &empty,
            true,
            false,
            false,
            false,
        );
        for expected_ro in [
            sub_project.join(".git/modules/vendor/sub/hooks"),
            sub_project.join(".git/modules/vendor/sub/config"),
            sub_project.join(".git/modules/vendor/sub/config.worktree"),
            sub_project.join(".git/modules/vendor/sub/commondir"),
            sub_project.join(".git/worktrees/other/hooks"),
            sub_project.join(".git/worktrees/other/config"),
            sub_project.join(".git/worktrees/other/config.worktree"),
            sub_project.join(".git/worktrees/other/commondir"),
            sub_project.join("vendor/sub/.git"),
            sub_project.join("nested/.git/hooks"),
            sub_project.join("nested/.git/config"),
            sub_project.join("nested/.git/config.worktree"),
            sub_project.join("nested/.git/commondir"),
        ] {
            assert!(
                sub_mounts.iter().any(|m| m.dest() == expected_ro),
                "missing ro metadata mount for {}",
                expected_ro.display()
            );
        }
        assert_eq!(
            std::fs::read_to_string(
                sub_project.join(".git/worktrees/other/commondir")
            )
            .unwrap(),
            "../..\n"
        );

        // Linked-worktree checkout: regular `.git` pointer file is bound
        // read-only even when `--worktree` is not enabled.
        let wt_checkout = root.join("wt-checkout");
        std::fs::create_dir_all(&wt_checkout).unwrap();
        std::fs::write(
            wt_checkout.join(".git"),
            "gitdir: /tmp/main/.git/worktrees/wt\n",
        )
        .unwrap();
        assert!(
            discover_git_dir_pin_mounts(&enabled, &wt_checkout, false, false)
                .is_empty()
        );
        let wt_mounts = discover_git_metadata_mounts(
            &enabled,
            &wt_checkout,
            &empty,
            false,
            false,
            false,
            false,
        );
        assert!(matches!(
            wt_mounts.as_slice(),
            [Mount::FileRoBind { src, dest }]
                if src == &wt_checkout.join(".git")
                    && dest == &wt_checkout.join(".git")
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Index of the first exact `[flag, src, dest]` triple in the args.
    fn mount_arg_index(
        args: &[String],
        flag: &str,
        src: &Path,
        dest: &Path,
    ) -> usize {
        let src = src.display().to_string();
        let dest = dest.display().to_string();
        args.windows(3)
            .position(|w| w[0] == flag && w[1] == src && w[2] == dest)
            .unwrap_or_else(|| panic!("no `{flag} {src} {dest}` in args"))
    }

    /// Regression for #83: an `--map` path inside the project must be
    /// bound after the project mount, or bwrap's later project bind
    /// silently shadows the read-only bind and the path stays writable.
    #[test]
    fn in_project_ro_map_binds_after_project_mount() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-map-order-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(project.join(".git")).unwrap();
        std::fs::write(project.join(".ai-jail"), "").unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            ro_maps: vec![project.join(".git")],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let project_at = mount_arg_index(&args, "--bind", &project, &project);
        let git = project.join(".git");
        let ro_map_at = mount_arg_index(&args, "--ro-bind", &git, &git);
        assert!(
            ro_map_at > project_at,
            "in-project ro map (idx {ro_map_at}) must come after the \
             project bind (idx {project_at})"
        );
        // Mask overlays (the hidden project .ai-jail among them) must
        // still stack above in-project maps.
        let hide = project.join(".ai-jail");
        let hide_at = args
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind" && w[2] == hide.display().to_string()
            })
            .expect("hidden project .ai-jail bind present");
        assert!(hide_at > ro_map_at);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn out_of_project_ro_map_stays_before_project_mount() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-map-order-out-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        let outside = home.join("shared-data");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            ro_maps: vec![outside.clone()],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let project_at = mount_arg_index(&args, "--bind", &project, &project);
        let ro_map_at = mount_arg_index(&args, "--ro-bind", &outside, &outside);
        assert!(ro_map_at < project_at);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn project_dir_ro_map_does_not_shadow_the_project_rw_bind() {
        // Issue #149: a global ro-map of the project directory itself must not
        // win over the project's own read-write bind (which would make the whole
        // project read-only). The ro-map is emitted BEFORE the project bind so
        // the later rw project bind takes precedence.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-map-order-projdir-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            ro_maps: vec![project.clone()],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let project_at = mount_arg_index(&args, "--bind", &project, &project);
        let ro_map_at = mount_arg_index(&args, "--ro-bind", &project, &project);
        assert!(
            ro_map_at < project_at,
            "project-dir ro-map must precede the project rw bind so rw wins"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn alternate_destination_inside_project_binds_after_project() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-alternate-map-order-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        let source = home.join("shared-data");
        let destination = project.join("vendor/shared");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            ro_maps: vec![PathBuf::from(format!(
                "{}:{}",
                source.display(),
                destination.display()
            ))],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let project_at = mount_arg_index(&args, "--bind", &project, &project);
        let ro_map_at =
            mount_arg_index(&args, "--ro-bind", &source, &destination);
        assert!(
            ro_map_at > project_at,
            "alternate in-project destination (idx {ro_map_at}) must come \
             after the project bind (idx {project_at})"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    /// Regression for #83's overlay sibling: an in-project overlay map
    /// emitted before the project bind was shadowed by it, so writes
    /// bypassed the copy-on-write layer and mutated the real files.
    #[test]
    fn in_project_overlay_map_mounts_after_project_mount() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-overlay-order-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let project = home.join("project");
        std::fs::create_dir_all(project.join("vendor")).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);

        let config = Config {
            overlay_maps: vec![project.join("vendor")],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let project_at = mount_arg_index(&args, "--bind", &project, &project);
        let overlay_at = args
            .iter()
            .position(|a| a == "--overlay-src")
            .expect("overlay args present");
        assert!(
            overlay_at > project_at,
            "in-project overlay (idx {overlay_at}) must come after the \
             project bind (idx {project_at})"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    /// Fixture mirroring the official Claude installer layout:
    /// `<home>/.local/bin/agent` → `<home>/.local/share/agent/versions/1.0`.
    fn installer_layout_home(tag: &str) -> PathBuf {
        let home = std::env::temp_dir().join(format!(
            "ai-jail-bwrap-cmd-home-{tag}-{}",
            std::process::id()
        ));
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
        home
    }

    fn has_ro_bind(args: &[String], path: &Path) -> bool {
        let p = path.display().to_string();
        args.windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == p && w[2] == p)
    }

    fn has_symlink(args: &[String], src: &Path, dest: &Path) -> bool {
        let src = src.display().to_string();
        let dest = dest.display().to_string();
        args.windows(3)
            .any(|w| w[0] == "--symlink" && w[1] == src && w[2] == dest)
    }

    fn prepend_path(dir: &Path) -> std::ffi::OsString {
        std::env::var_os("PATH").map_or_else(
            || dir.as_os_str().to_os_string(),
            |old| {
                let mut paths = vec![dir.to_path_buf()];
                paths.extend(std::env::split_paths(&old));
                std::env::join_paths(paths).unwrap()
            },
        )
    }

    #[test]
    fn private_home_binds_command_binary_from_home() {
        // Regression for #81: `ai-jail --private-home claude` must be
        // able to exec an agent installed under $HOME.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = installer_layout_home("private");
        let _home = EnvVarGuard::set("HOME", &home);
        let _path =
            EnvVarGuard::set("PATH", prepend_path(&home.join(".local/bin")));

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &home.join("project"),
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(has_symlink(
            &args,
            &home.join(".local/share/agent/versions/1.0"),
            &home.join(".local/bin/agent")
        ));
        assert!(has_ro_bind(
            &args,
            &home.join(".local/share/agent/versions")
        ));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn command_binary_skips_paths_exposed_by_home_bind() {
        // codex standalone installer: `~/.codex` is already bound, and its
        // `current` symlink is absolute. A ro-bind through it made bwrap
        // abort with "Can't mkdir .../current/bin".
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-bwrap-cmd-home-dirlink-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let codex_dir = home.join(".codex");
        let standalone = codex_dir.join("packages/standalone");
        let release_bin = standalone.join("releases/0.1/bin");
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&release_bin).unwrap();
        std::fs::create_dir_all(&bin).unwrap();
        let target = release_bin.join("codex");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let current = standalone.join("current");
        std::os::unix::fs::symlink(standalone.join("releases/0.1"), &current)
            .unwrap();
        let launcher = bin.join("codex");
        std::os::unix::fs::symlink(current.join("bin/codex"), &launcher)
            .unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", prepend_path(&bin));
        let config = Config {
            command: vec!["codex".into()],
            private_home: Some(true),
            ..minimal_test_config()
        };
        let home_mounts = vec![
            Mount::Tmpfs { dest: home.clone() },
            Mount::Bind {
                src: codex_dir.clone(),
                dest: codex_dir.clone(),
            },
        ];

        let mounts =
            discover_command_binary(&config, true, &[&home_mounts, &[]], false);

        let dests: Vec<&Path> = mounts.iter().map(Mount::dest).collect();
        assert_eq!(dests, vec![launcher.as_path()]);

        // When `current` leaves the bound directory, the release is bound
        // at its real path, which the exposed symlink then resolves to.
        let outside = home.join("opt/codex-0.1");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::rename(release_bin.parent().unwrap(), &outside).unwrap();
        std::fs::remove_file(&current).unwrap();
        std::os::unix::fs::symlink(&outside, &current).unwrap();
        let mounts =
            discover_command_binary(&config, true, &[&home_mounts, &[]], false);
        let real_bin = outside.join("bin");
        let dests: Vec<&Path> = mounts.iter().map(Mount::dest).collect();
        assert_eq!(dests, vec![launcher.as_path(), real_bin.as_path()]);
        assert!(matches!(
            &mounts[1],
            Mount::RoBind { src, .. } if *src == real_bin
        ));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn private_home_skips_command_paths_under_bound_dir() {
        // Regression for #138: with ai-memory and the Claude installer
        // symlink both in ~/.local/bin, binding `~/.local/bin/claude` after
        // the whole dir made bwrap follow a dangling symlink and abort.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-bwrap-cmd-home-nested-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let bin = home.join(".local/bin");
        let versions = home.join(".local/share/claude/versions");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&versions).unwrap();
        use std::os::unix::fs::PermissionsExt;
        for exe in [versions.join("1.0"), bin.join("ai-memory")] {
            std::fs::write(&exe, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(
                &exe,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(versions.join("1.0"), bin.join("claude"))
            .unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", prepend_path(&bin));

        let config = Config {
            command: vec!["ai-memory".into(), "run".into(), "claude".into()],
            private_home: Some(true),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &home.join("project"),
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(has_ro_bind(&args, &bin));
        assert!(has_ro_bind(&args, &versions));
        assert!(!has_ro_bind(&args, &bin.join("claude")));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn private_home_preserves_command_symlink_chain() {
        // Regression (prime-agent): --ro-bind flattened the symlink hops,
        // so bun's app-root heuristic (dirname of the invoked exe) resolved
        // next to the launcher and crashed with ENOENT package.json.
        // The chain launcher -> mid -> release must keep its symlinks, with
        // only the terminal release dir as a read-only bind.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-cmd-chain-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let release = home.join(".local/share/prime-agent/releases/0.9.8");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(home.join(".local/share/prime-agent/bin"))
            .unwrap();
        std::fs::create_dir_all(&release).unwrap();
        std::fs::write(release.join("prime-agent"), "#!/bin/sh\n").unwrap();
        std::fs::write(release.join("package.json"), "{}\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            release.join("prime-agent"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../share/prime-agent/bin/prime-agent",
            home.join(".local/bin/prime-agent"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../releases/0.9.8/prime-agent",
            home.join(".local/share/prime-agent/bin/prime-agent"),
        )
        .unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _path =
            EnvVarGuard::set("PATH", prepend_path(&home.join(".local/bin")));

        let config = Config {
            command: vec!["prime-agent".into()],
            private_home: Some(true),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &home.join("project"),
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        // Both hops keep their relative target text verbatim.
        assert!(has_symlink(
            &args,
            Path::new("../share/prime-agent/bin/prime-agent"),
            &home.join(".local/bin/prime-agent")
        ));
        assert!(has_symlink(
            &args,
            Path::new("../releases/0.9.8/prime-agent"),
            &home.join(".local/share/prime-agent/bin/prime-agent")
        ));
        // Only the terminal release dir is a read-only bind.
        assert!(has_ro_bind(&args, &release));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn nixos_command_mount_keeps_system_profile_bin() {
        assert_eq!(
            command_mount_path(Path::new("/run/current-system/sw/bin/bash")),
            PathBuf::from("/run/current-system/sw/bin")
        );
        assert_eq!(
            command_mount_path(Path::new("/run/user/1000/custom-agent")),
            PathBuf::from("/run/user/1000/custom-agent")
        );
    }

    #[test]
    fn private_home_binds_the_nix_profile_only_when_the_command_lives_there() {
        // The generic resolution already mounts the parent directory of the
        // invoked command, so a Nix profile command exposes its own bin dir
        // exactly like ~/.local/bin does elsewhere — #117 confirms this half
        // already worked ("ai-jail opencode runs fine"). What private home
        // should not do is mount the profile merely because it is on PATH,
        // when the command came from somewhere else entirely.
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-nix-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let profile_bin = root.join("profiles/profile/bin");
        let local_bin = home.join(".local/bin");
        std::fs::create_dir_all(&profile_bin).unwrap();
        std::fs::create_dir_all(&local_bin).unwrap();
        std::os::unix::fs::symlink(
            root.join("profiles/profile"),
            home.join(".nix-profile"),
        )
        .unwrap();
        for exe in [profile_bin.join("from-profile"), local_bin.join("agent")] {
            std::fs::write(&exe, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(
                &exe,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        let _home = EnvVarGuard::set("HOME", &home);
        let path = std::env::join_paths([
            home.join(".nix-profile/bin"),
            local_bin.clone(),
        ])
        .unwrap();
        let _path = EnvVarGuard::set("PATH", path);

        let run = |command: &str| {
            let config = Config {
                command: vec![command.into()],
                private_home: Some(true),
                ..minimal_test_config()
            };
            let guard =
                SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
            build_dry_run_args(
                &config,
                &home.join("project"),
                guard.hosts_mount(),
                guard.resolv_mount(),
                guard.empty_path(),
                false,
            )
            .unwrap()
        };

        // Command from the profile: its bin directory comes along.
        let args = run("from-profile");
        assert!(has_ro_bind(&args, &home.join(".nix-profile/bin")));

        // Command from elsewhere: the profile stays hidden even though it is
        // on PATH, so private home exposes no more than the command needs.
        let args = run("agent");
        assert!(has_ro_bind(&args, &local_bin));
        assert!(
            !has_ro_bind(&args, &home.join(".nix-profile/bin")),
            "profile must not be mounted when the command came from elsewhere"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn lockdown_skips_command_binary_mounts() {
        // Lockdown clears the environment down to the system PATH, so
        // home-installed binaries stay hidden there by design.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = installer_layout_home("lockdown");
        let _home = EnvVarGuard::set("HOME", &home);
        let _path =
            EnvVarGuard::set("PATH", prepend_path(&home.join(".local/bin")));

        let config = Config {
            command: vec!["agent".into()],
            private_home: Some(true),
            lockdown: Some(true),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &home.join("project"),
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(!has_ro_bind(&args, &home.join(".local/bin/agent")));
        assert!(!has_ro_bind(
            &args,
            &home.join(".local/share/agent/versions")
        ));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn dry_run_masks_user_supplied_env_values() {
        let args: Vec<String> = [
            "/usr/bin/bwrap",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin",
            "--setenv",
            "API_TOKEN",
            "s3cr3t-value",
            "--",
            "/bin/bash",
        ]
        .iter()
        .map(|value| (*value).to_string())
        .collect();
        let output =
            format_dry_run_args_redacting(&args, &["API_TOKEN".to_string()]);
        assert!(output.contains("API_TOKEN <redacted>"), "{output}");
        assert!(!output.contains("s3cr3t-value"), "{output}");
        // Values the sandbox derives (the inherited PATH) stay visible.
        assert!(output.contains("/usr/local/bin:/usr/bin"), "{output}");
    }

    #[test]
    fn format_dry_run_empty() {
        let args: Vec<String> = vec![];
        let output = format_dry_run_args_redacting(&args, &[]);
        assert!(output.is_empty());
    }

    #[test]
    fn dry_run_contains_separator_before_command() {
        let config = minimal_test_config();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let sep = args.iter().position(|a| a == "--");
        assert!(sep.is_some(), "dry-run args must include -- separator");
    }

    #[test]
    fn dry_run_contains_isolation_flags() {
        let config = minimal_test_config();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.contains(&"--die-with-parent".to_string()));
        assert!(args.contains(&"--unshare-pid".to_string()));
        assert!(args.contains(&"--unshare-uts".to_string()));
        assert!(args.contains(&"--unshare-ipc".to_string()));
        // --new-session is environment-dependent; see should_use_new_session.
        if should_use_new_session() {
            assert!(args.contains(&"--new-session".to_string()));
        } else {
            assert!(!args.contains(&"--new-session".to_string()));
        }
    }

    #[test]
    fn lockdown_project_is_read_only() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.no_worktree = Some(false);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let has_project_ro = args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && w[1] == "/home/user/project"
                && w[2] == "/home/user/project"
        });
        assert!(has_project_ro);
    }

    #[test]
    fn browser_profile_project_is_read_only_without_network_lockdown() {
        let mut config = minimal_test_config();
        config.command = vec!["chromium".into()];
        config.browser_profile = Some("hard".into());
        config.rw_maps = vec![PathBuf::from("/usr/bin")];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && w[1] == "/home/user/project"
                && w[2] == "/home/user/project"
        }));
        assert!(
            args.contains(&"--unshare-net".to_string()),
            "network is isolated unless explicitly enabled"
        );
        assert!(
            !args.windows(3).any(|w| {
                w[0] == "--bind" && w[1] == "/usr/bin" && w[2] == "/usr/bin"
            }),
            "browser profiles ignore extra rw maps"
        );
    }

    #[test]
    fn private_home_hides_host_dotdirs_but_keeps_normal_mounts() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-private-home-{}", std::process::id()));
        let extra = home.join("extra");
        let project = home.join("project");
        let _ = std::fs::create_dir_all(home.join(".config"));
        let _ = std::fs::create_dir_all(home.join(".cache"));
        let _ = std::fs::create_dir_all(&extra);
        let _ = std::fs::create_dir_all(&project);
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let mut config = minimal_test_config();
        config.private_home = Some(true);
        config.rw_maps = vec![extra.clone()];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let home_s = home.display().to_string();
        let project_s = project.display().to_string();
        let extra_s = extra.display().to_string();
        assert!(args.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == home_s));
        assert!(!args.windows(3).any(|w| {
            (w[0] == "--bind" || w[0] == "--ro-bind")
                && (w[1] == home.join(".config").display().to_string()
                    || w[1] == home.join(".cache").display().to_string())
        }));
        assert!(args.windows(3).any(|w| {
            w[0] == "--bind" && w[1] == project_s && w[2] == project_s
        }));
        assert!(args.windows(3).any(|w| {
            w[0] == "--bind" && w[1] == extra_s && w[2] == extra_s
        }));
        assert!(args.contains(&"--unshare-net".to_string()));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn browser_soft_profile_mounts_only_ai_jail_browser_state() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-browser-home-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&home);
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let mut config = minimal_test_config();
        config.command = vec!["chromium".into()];
        config.browser_profile = Some("soft".into());
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = home.join("project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let state = home.join(".local/share/ai-jail/browsers/chromium");
        assert!(state.is_dir());
        assert!(args.windows(3).any(|w| {
            w[0] == "--bind"
                && w[1] == state.display().to_string()
                && w[2] == state.display().to_string()
        }));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn lockdown_forces_new_session() {
        // --new-session must be present in lockdown mode regardless of
        // whether stdin is a terminal. The README documents lockdown as
        // enabling --new-session unconditionally; should_use_new_session()
        // alone is TTY-dependent, so lockdown needs its own short-circuit.
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(
            args.contains(&"--new-session".to_string()),
            "--new-session must be present in lockdown mode regardless of stdin"
        );
    }

    #[test]
    fn lockdown_disables_network_and_clears_env() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.contains(&"--unshare-net".to_string()));
        assert!(args.contains(&"--clearenv".to_string()));
    }

    #[test]
    fn lockdown_skips_extra_maps() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.rw_maps = vec![PathBuf::from("/tmp")];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let has_tmp_bind = args
            .windows(3)
            .any(|w| w[0] == "--bind" && w[1] == "/tmp" && w[2] == "/tmp");
        assert!(!has_tmp_bind);
    }

    #[test]
    fn root_extra_maps_are_not_emitted_in_dry_run() {
        let mut config = minimal_test_config();
        config.ro_maps = vec![PathBuf::from("/")];
        config.rw_maps = vec![PathBuf::from("/")];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        let has_root_ro_bind = args
            .windows(3)
            .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/");
        let has_root_bind = args
            .windows(3)
            .any(|w| w[0] == "--bind" && w[1] == "/" && w[2] == "/");
        assert!(!has_root_ro_bind);
        assert!(!has_root_bind);
    }

    /// Create a fresh `(project_dir, source_dir)` pair under the temp
    /// dir for overlay tests. Caller removes the parent when done.
    fn overlay_test_dirs(prefix: &str) -> (PathBuf, PathBuf) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "ai-jail-ovl-{prefix}-{}-{nonce}",
            std::process::id()
        ));
        let project = root.join("project");
        let source = root.join("source");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();
        (project, source)
    }

    #[test]
    fn mount_overlay_to_args() {
        let m = Mount::Overlay {
            lower: PathBuf::from("/home/u/.claude"),
            upper: PathBuf::from("/p/.ai-jail-overlays/x/upper"),
            work: PathBuf::from("/p/.ai-jail-overlays/x/work"),
            dest: PathBuf::from("/home/u/.claude"),
        };
        assert_eq!(
            m.to_args(),
            vec![
                "--overlay-src".to_string(),
                "/home/u/.claude".into(),
                "--overlay".into(),
                "/p/.ai-jail-overlays/x/upper".into(),
                "/p/.ai-jail-overlays/x/work".into(),
                "/home/u/.claude".into(),
            ]
        );
    }

    #[test]
    fn overlay_storage_name_sanitizes_path() {
        // Readable sanitized prefix, then a `-<16 hex>` collision-resistant
        // suffix hashed from the canonical destination.
        let name = overlay_storage_name(Path::new("/home/u/.claude"));
        assert!(name.starts_with("home_u_.claude-"), "got: {name}");
        let (prefix, hash) = name.rsplit_once('-').unwrap();
        assert_eq!(prefix, "home_u_.claude");
        assert_eq!(hash.len(), 16);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));

        let name2 = overlay_storage_name(Path::new("/a b/c@d"));
        assert!(name2.starts_with("a_b_c_d-"), "got: {name2}");
    }

    #[test]
    fn overlay_mounts_creates_layers_and_hide() {
        let (project, source) = overlay_test_dirs("create");
        let (mounts, hide) = overlay_mounts(
            std::slice::from_ref(&source),
            &project,
            true,
            false,
        )
        .unwrap();

        assert_eq!(mounts.len(), 1);
        match &mounts[0] {
            Mount::Overlay {
                lower,
                upper,
                work,
                dest,
            } => {
                assert_eq!(lower, &source);
                assert_eq!(dest, &source);
                assert!(upper.is_dir(), "upper layer must be created");
                assert!(work.is_dir(), "work dir must be created");
                assert!(upper.starts_with(project.join(".ai-jail-overlays")));
            }
            other => panic!("expected Overlay, got {other:?}"),
        }

        assert_eq!(hide.len(), 1);
        match &hide[0] {
            Mount::Tmpfs { dest } => {
                assert_eq!(dest, &project.join(".ai-jail-overlays"));
            }
            other => panic!("expected Tmpfs hide, got {other:?}"),
        }
        assert!(
            project.join(".ai-jail-overlays/.gitignore").is_file(),
            "a .gitignore must guard the storage dir"
        );

        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn overlay_mounts_overlapping_fails_closed() {
        // Fail closed: an overlapping destination must abort the launch, not
        // silently drop one overlay and leave its original writable.
        let (project, source) = overlay_test_dirs("overlap");
        let child = source.join("sub");
        std::fs::create_dir_all(&child).unwrap();
        let maps = vec![source.clone(), child];
        let err = overlay_mounts(&maps, &project, true, false).unwrap_err();
        assert!(err.contains("overlaps"), "got: {err}");
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn overlay_mounts_missing_source_fails_closed() {
        // Fail closed: a missing overlay source must abort, not degrade to the
        // writable original.
        let (project, _source) = overlay_test_dirs("missing");
        let missing = project.join("does-not-exist");
        let err = overlay_mounts(
            std::slice::from_ref(&missing),
            &project,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains("not found"), "got: {err}");
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn overlay_storage_name_distinguishes_colliding_prefixes() {
        // `/a/b` and `/a_b` sanitize to the same prefix; the hash suffix must
        // keep their storage directories distinct.
        let a = overlay_storage_name(Path::new("/a/b"));
        let b = overlay_storage_name(Path::new("/a_b"));
        assert_ne!(a, b, "distinct destinations must not share storage");
    }

    #[test]
    fn overlay_mounts_rejects_symlinked_storage_root() {
        let (project, source) = overlay_test_dirs("symlink-storage");
        let outside = project.parent().unwrap().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, project.join(OVERLAY_STORAGE_DIR))
            .unwrap();

        let err = overlay_mounts(
            std::slice::from_ref(&source),
            &project,
            true,
            false,
        )
        .unwrap_err();
        assert!(err.contains("storage root"));
        assert!(std::fs::read_dir(&outside).unwrap().next().is_none());

        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn dry_run_does_not_create_overlay_storage() {
        let (project, source) = overlay_test_dirs("dry-run");
        let mut config = minimal_test_config();
        config.overlay_maps = vec![source.clone()];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let output = dry_run(
            &guard,
            &config,
            &project,
            false,
            None,
            &crate::sandbox::BridgeSockets::default(),
            false,
        )
        .unwrap();

        assert!(
            output.contains("--overlay-src"),
            "dry run should still show the overlay: {output}"
        );
        assert!(
            !project.join(OVERLAY_STORAGE_DIR).exists(),
            "dry run must not create overlay storage in the project"
        );

        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn overlay_present_in_normal_mode() {
        let (project, source) = overlay_test_dirs("normal");
        let mut config = minimal_test_config();
        config.overlay_maps = vec![source.clone()];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.windows(2).any(|w| {
            w[0] == "--overlay-src" && Path::new(&w[1]) == source
        }));
        assert!(args.iter().any(|a| a == "--overlay"));
        // Raw storage is hidden from inside the sandbox.
        let storage = project.join(".ai-jail-overlays");
        assert!(
            args.windows(2)
                .any(|w| { w[0] == "--tmpfs" && Path::new(&w[1]) == storage })
        );

        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn overlay_disabled_in_lockdown() {
        let (project, source) = overlay_test_dirs("lockdown");
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.overlay_maps = vec![source];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(!args.iter().any(|a| a == "--overlay"));
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }

    #[test]
    fn linked_worktree_paths_are_rw_in_normal_mode() {
        let fixture = create_linked_worktree_fixture();
        let mut config = minimal_test_config();
        config.no_worktree = Some(false);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &fixture.project_dir,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.windows(3).any(|w| {
            w[0] == "--bind"
                && super::super::paths_equivalent(
                    Path::new(&w[1]),
                    &fixture.git_dir,
                )
                && super::super::paths_equivalent(
                    Path::new(&w[2]),
                    &fixture.git_dir,
                )
        }));
        // Regression for #101: the common dir holds the object
        // database and shared refs, so it must be read-write outside
        // lockdown. Mounting it --ro-bind made `git add` fail with
        // "Read-only file system" inside a linked worktree.
        assert!(args.windows(3).any(|w| {
            w[0] == "--bind"
                && super::super::paths_equivalent(
                    Path::new(&w[1]),
                    &fixture.common_dir,
                )
                && super::super::paths_equivalent(
                    Path::new(&w[2]),
                    &fixture.common_dir,
                )
        }));
        assert!(
            !args.windows(3).any(|w| {
                w[0] == "--ro-bind"
                    && super::super::paths_equivalent(
                        Path::new(&w[1]),
                        &fixture.common_dir,
                    )
            }),
            "common dir must not also be mounted read-only"
        );
    }

    #[test]
    fn linked_worktree_paths_are_ro_in_lockdown() {
        let fixture = create_linked_worktree_fixture();
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.no_worktree = Some(false);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &fixture.project_dir,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && super::super::paths_equivalent(
                    Path::new(&w[1]),
                    &fixture.git_dir,
                )
                && super::super::paths_equivalent(
                    Path::new(&w[2]),
                    &fixture.git_dir,
                )
        }));
        assert!(args.windows(3).any(|w| {
            w[0] == "--ro-bind"
                && super::super::paths_equivalent(
                    Path::new(&w[1]),
                    &fixture.common_dir,
                )
                && super::super::paths_equivalent(
                    Path::new(&w[2]),
                    &fixture.common_dir,
                )
        }));
    }

    #[test]
    fn invalid_linked_worktree_layout_is_ignored() {
        let fixture = create_linked_worktree_fixture();
        std::fs::remove_file(fixture.git_dir.join("commondir")).unwrap();
        let config = minimal_test_config();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &fixture.project_dir,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(!args.iter().any(|arg| {
            super::super::paths_equivalent(Path::new(arg), &fixture.git_dir)
        }));
        assert!(!args.iter().any(|arg| {
            super::super::paths_equivalent(Path::new(arg), &fixture.common_dir)
        }));
    }

    #[test]
    fn disabled_worktree_passthrough_skips_mounts() {
        let fixture = create_linked_worktree_fixture();
        let mut config = minimal_test_config();
        config.no_worktree = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));

        let args = build_dry_run_args(
            &config,
            &fixture.project_dir,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(!args.iter().any(|arg| {
            super::super::paths_equivalent(Path::new(arg), &fixture.git_dir)
        }));
        assert!(!args.iter().any(|arg| {
            super::super::paths_equivalent(Path::new(arg), &fixture.common_dir)
        }));
    }

    #[test]
    fn lockdown_with_allowed_ports_skips_unshare_net() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.allow_tcp_ports = vec![32000];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(
            args.contains(&"--unshare-net".to_string()),
            "allow-tcp-port does not re-enable host networking"
        );
        assert!(args.contains(&"--clearenv".to_string()));
    }

    #[test]
    fn lockdown_without_allowed_ports_keeps_unshare_net() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(
            args.contains(&"--unshare-net".to_string()),
            "lockdown without allowed ports must keep --unshare-net"
        );
    }

    #[test]
    fn lockdown_with_network_still_unshares_net() {
        // C2 regression: lockdown is the maximum-isolation posture, so even a
        // contradictory --network must not leave the net namespace shared.
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.network = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(
            args.contains(&"--unshare-net".to_string()),
            "lockdown must isolate the net namespace even with --network"
        );
    }

    #[test]
    fn bwrap_args_blob_is_nul_separated() {
        let blob = bwrap_args_blob(&[
            "--setenv".into(),
            "TOKEN".into(),
            "s3cr3t".into(),
            "--".into(),
            "bash".into(),
        ]);
        assert_eq!(blob, b"--setenv\0TOKEN\0s3cr3t\0--\0bash\0");
        // Round-trips back to the original argument vector.
        let parsed: Vec<&str> = blob
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| std::str::from_utf8(s).unwrap())
            .collect();
        assert_eq!(parsed, ["--setenv", "TOKEN", "s3cr3t", "--", "bash"]);
    }

    #[test]
    fn build_keeps_env_values_off_bwrap_argv() {
        // #147 regression: the only args on bwrap's real argv are
        // `--args <fd>`; every --setenv pair (incl. secret --env values)
        // travels through the inherited memfd, never /proc/<pid>/cmdline.
        if bwrap_binary_path().is_err() {
            return; // needs a real bwrap binary (CI/host, not inside the jail)
        }
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-argsfd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let _h = EnvVarGuard::set("HOME", &home);

        let mut config = minimal_test_config();
        config.command = vec!["bash".into()];
        config.env_pass = vec!["SECRET_TOKEN=hunter2".into()];
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");

        let cmd = build(
            &guard,
            &config,
            &project,
            false,
            true,
            None,
            &crate::sandbox::BridgeSockets::default(),
            None,
            &mut Vec::new(),
        )
        .unwrap();
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();

        // bwrap options (incl. every --setenv) travel through the fd; only
        // `--args <fd>` and the `--`-separated command are on the real argv.
        assert_eq!(argv.first().map(String::as_str), Some("--args"));
        assert!(
            argv.iter().any(|a| a == "--"),
            "command separator must be on argv: {argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a == "--setenv"),
            "no --setenv on bwrap argv: {argv:?}"
        );
        assert!(
            !argv.iter().any(|a| a.contains("hunter2")),
            "secret value must not appear on bwrap argv: {argv:?}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn lockdown_wrapper_forwards_allowed_ports() {
        let mut config = minimal_test_config();
        config.lockdown = Some(true);
        config.allow_tcp_ports = vec![32000, 8080];

        let wrapper_args = landlock_wrapper_args(&config, &[], false, None);
        let port_args: Vec<_> = wrapper_args
            .windows(2)
            .filter(|w| w[0] == "--allow-tcp-port")
            .map(|w| w[1].clone())
            .collect();
        assert_eq!(port_args, vec!["32000", "8080"]);
    }

    #[test]
    fn landlock_wrapper_forwards_only_successfully_mounted_destinations() {
        let root = std::env::temp_dir().join(format!(
            "ai-jail-landlock-wrapper-maps-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        let source = root.join("source");
        let destination = project.join("destination");
        let missing_source = root.join("missing-source");
        let missing_destination = project.join("missing-destination");
        std::fs::create_dir_all(&destination).unwrap();
        std::fs::create_dir_all(&source).unwrap();

        let config = Config {
            rw_maps: vec![
                MapSpec {
                    source: source.clone(),
                    destination: destination.clone(),
                }
                .encode(),
                MapSpec {
                    source: missing_source.clone(),
                    destination: missing_destination.clone(),
                }
                .encode(),
            ],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        let wrapper_args = &args[separator + 1..];

        assert!(wrapper_args.windows(2).any(|args| {
            args[0] == "--landlock-rw-path"
                && args[1] == destination.display().to_string()
        }));
        assert!(!wrapper_args.contains(&source.display().to_string()));
        assert!(!wrapper_args.contains(&missing_source.display().to_string()));
        assert!(
            !wrapper_args.contains(&missing_destination.display().to_string())
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn landlock_wrapper_keeps_colon_destination_opaque() {
        let root = std::env::temp_dir().join(format!(
            "ai-jail-landlock-wrapper-colon-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        let source = root.join("source");
        let destination = project.join("name:/etc");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&source).unwrap();

        let config = Config {
            rw_maps: vec![
                MapSpec {
                    source,
                    destination: destination.clone(),
                }
                .encode(),
            ],
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        let wrapper_args = &args[separator + 1..];

        assert!(wrapper_args.windows(2).any(|args| {
            args[0] == "--landlock-rw-path"
                && args[1] == destination.display().to_string()
        }));
        assert!(!wrapper_args.contains(&"--rw-map".to_string()));
        assert!(!wrapper_args.contains(&"--map".to_string()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn browser_wrapper_skips_extra_maps() {
        let mut config = minimal_test_config();
        config.command = vec!["chromium".into()];
        config.browser_profile = Some("hard".into());
        config.rw_maps = vec![PathBuf::from("/tmp/browser-rw")];
        config.ro_maps = vec![PathBuf::from("/tmp/browser-ro")];

        let wrapper_args = landlock_wrapper_args(&config, &[], false, None);

        assert!(!wrapper_args.contains(&"--rw-map".into()));
        assert!(!wrapper_args.contains(&"--map".into()));
        assert!(wrapper_args.contains(&"--browser=hard".into()));
    }

    #[test]
    fn landlock_wrapper_forwards_kvm() {
        // The inner wrapper rebuilds its config from forwarded flags, so
        // its Landlock /dev/kvm rule only exists if --kvm reaches it.
        let wrapper_args =
            landlock_wrapper_args(&minimal_test_config(), &[], false, None);
        assert!(wrapper_args.contains(&"--no-kvm".into()));
        assert!(!wrapper_args.contains(&"--kvm".into()));

        let config = Config {
            kvm: Some(true),
            ..minimal_test_config()
        };
        let wrapper_args = landlock_wrapper_args(&config, &[], false, None);
        assert!(wrapper_args.contains(&"--kvm".into()));
        assert!(!wrapper_args.contains(&"--no-kvm".into()));
    }

    #[test]
    fn teardown_report_forces_the_wrapper() {
        // Every restriction control off, network off, no bridges: the
        // wrapper is only there for the teardown report.
        let config = Config {
            no_landlock: Some(true),
            no_seccomp: Some(true),
            no_rlimits: Some(true),
            network: Some(false),
            ..minimal_test_config()
        };
        assert_eq!(resolve_landlock_wrapper(&config, false), Ok(None));
        assert!(matches!(
            resolve_landlock_wrapper(&config, true),
            Ok(Some(_))
        ));
    }

    #[test]
    fn build_puts_the_teardown_report_fd_on_the_wrapper_argv() {
        // The wrapper's arguments stay on bwrap's real argv, after `--`
        // (only bwrap OPTIONS go through the --args memfd).
        let config = Config {
            no_landlock: Some(true),
            no_seccomp: Some(true),
            no_rlimits: Some(true),
            network: Some(false),
            ..minimal_test_config()
        };
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");
        let argv = |fd| -> Vec<String> {
            build(
                &guard,
                &config,
                &project,
                false,
                true,
                None,
                &crate::sandbox::BridgeSockets::default(),
                fd,
                &mut Vec::new(),
            )
            .unwrap()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
        };
        let with = argv(Some(23));
        let end = with.iter().position(|a| a == "--").unwrap();
        let after = &with[end..];
        assert!(after.contains(&"--landlock-exec".to_string()), "{with:?}");
        assert!(
            after
                .windows(2)
                .any(|w| w[0] == "--teardown-report-fd" && w[1] == "23"),
            "{with:?}"
        );
        assert!(!argv(None).contains(&"--teardown-report-fd".to_string()));
    }

    #[test]
    fn landlock_wrapper_forwards_the_teardown_report_fd() {
        let config = minimal_test_config();
        let without = landlock_wrapper_args(&config, &[], false, None);
        assert!(!without.contains(&"--teardown-report-fd".into()));

        let with =
            landlock_wrapper_args(&config, &[], false, Some("17".into()));
        let at = with
            .windows(2)
            .position(|w| w[0] == "--teardown-report-fd" && w[1] == "17")
            .expect("the fd flag and its number are adjacent");
        // The wrapper's parser accepts it only after --landlock-exec, and
        // everything after `--` is the command.
        let exec_at = with.iter().position(|a| a == "--landlock-exec");
        let end_at = with.iter().position(|a| a == "--");
        assert!(exec_at.is_some_and(|e| e < at), "{with:?}");
        assert!(end_at.is_some_and(|e| at < e), "{with:?}");
    }

    #[test]
    fn regression_omp_home_dir_is_writable() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-omp-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let omp = home.join(".omp");
        std::fs::create_dir_all(omp.join("logs")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest } if src == &omp && dest == &omp
            )),
            "~/.omp must be mounted read-write so OMP can create logs"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn regression_pi_home_dir_is_writable() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-pi-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let pi = home.join(".pi");
        std::fs::create_dir_all(pi.join("agent").join("sessions")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest } if src == &pi && dest == &pi
            )),
            "~/.pi must be mounted read-write so pi can write settings and sessions"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn regression_pi_lens_home_dir_is_writable() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-pi-lens-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let pi_lens = home.join(".pi-lens");
        std::fs::create_dir_all(pi_lens.join("sessions")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest } if src == &pi_lens && dest == &pi_lens
            )),
            "~/.pi-lens must be mounted read-write so pi can write lens state"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn kimi_home_dir_is_writable_only_for_kimi_commands() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-kimi-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        // kimi-cli's real state dir is ~/.kimi (credentials, config.toml).
        let kimi_dir = home.join(".kimi");
        std::fs::create_dir_all(kimi_dir.join("sessions")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mut kimi = minimal_test_config();
        kimi.command = vec!["kimi-code".into()];
        kimi.agent_state = Some(true);
        let mounts =
            discover_home_dotfiles_full(&kimi, false, &[], false, false);

        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest } if src == &kimi_dir && dest == &kimi_dir
            )),
            "~/.kimi must be mounted read-write so kimi can read its credentials and write sessions"
        );

        // Without the agent_state opt-in the state dir stays hidden.
        let gated = minimal_test_config();
        let mounts =
            discover_home_dotfiles_full(&gated, false, &[], false, false);
        assert!(!mounts.iter().any(|m| matches!(
            m,
            Mount::Bind { src, dest } if src == &kimi_dir && dest == &kimi_dir
        )));

        let mut non_kimi = minimal_test_config();
        non_kimi.command = vec!["claude".into()];
        non_kimi.agent_state = Some(true);
        let mounts =
            discover_home_dotfiles_full(&non_kimi, false, &[], false, false);
        assert!(!mounts.iter().any(|m| matches!(
            m,
            Mount::Bind { src, dest } if src == &kimi_dir && dest == &kimi_dir
        )));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn kiro_cli_state_is_mounted_under_private_home() {
        // Regression: #73 put .kiro in DOTDIR_RW and kiro-cli in
        // LOCAL_SHARE_RW, but both only apply without private home, so
        // once private home became the default `ai-jail kiro-cli` started
        // logged out (its login is ~/.local/share/kiro-cli/data.sqlite3).
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-kiro-state-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let kiro_dir = home.join(".kiro");
        let kiro_data = home.join(".local/share/kiro-cli");
        std::fs::create_dir_all(kiro_dir.join("sessions")).unwrap();
        std::fs::create_dir_all(&kiro_data).unwrap();
        let mounted = |mounts: &[Mount], path: &Path| {
            mounts.iter().any(|m| {
                matches!(m, Mount::Bind { src, dest } if src == path && dest == path)
            })
        };

        let _home = EnvVarGuard::set("HOME", &home);
        let mut kiro = minimal_test_config();
        kiro.command = vec!["kiro-cli".into()];
        kiro.agent_state = Some(true);
        let mounts =
            discover_home_dotfiles_full(&kiro, true, &[], false, false);
        assert!(
            mounted(&mounts, &kiro_dir),
            "~/.kiro must be mounted read-write under private home"
        );
        assert!(
            mounted(&mounts, &kiro_data),
            "kiro-cli's login lives in ~/.local/share/kiro-cli; without it the agent starts logged out"
        );

        // With agent state off (--no-agent-state), or for another agent,
        // both stay hidden.
        let mut gated = minimal_test_config();
        gated.command = vec!["kiro-cli".into()];
        gated.agent_state = Some(false);
        let mounts =
            discover_home_dotfiles_full(&gated, true, &[], false, false);
        assert!(!mounted(&mounts, &kiro_dir) && !mounted(&mounts, &kiro_data));

        let mut other = minimal_test_config();
        other.command = vec!["claude".into()];
        other.agent_state = Some(true);
        let mounts =
            discover_home_dotfiles_full(&other, true, &[], false, false);
        assert!(!mounted(&mounts, &kiro_dir) && !mounted(&mounts, &kiro_data));

        let _ = std::fs::remove_dir_all(&home);
    }

    // ── Agent-state capability gating ───────────────────────────

    #[test]
    fn claude_state_requires_agent_state_opt_in() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-agent-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let claude_dir = home.join(".claude");
        std::fs::create_dir_all(claude_dir.join("projects")).unwrap();
        let claude_json = home.join(".claude.json");
        std::fs::write(&claude_json, b"{}").unwrap();

        let _home = EnvVarGuard::set("HOME", &home);

        // Default (agent-state on): ~/.claude and ~/.claude.json are mounted rw
        // so the harness starts pre-authenticated.
        let mut config = minimal_test_config();
        config.command = vec!["claude".into()];
        let mounts =
            discover_home_dotfiles_full(&config, true, &[], false, false);
        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_dir && dest == &claude_dir
            )),
            "~/.claude is mounted by default (agent_state on)"
        );
        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_json && dest == &claude_json
            )),
            "~/.claude.json is mounted by default (agent_state on)"
        );

        // Opt out with --no-agent-state: state dir and file stay hidden.
        config.agent_state = Some(false);
        let mounts =
            discover_home_dotfiles_full(&config, true, &[], false, false);
        assert!(
            !mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_dir && dest == &claude_dir
            )),
            "~/.claude hidden with --no-agent-state"
        );
        assert!(
            !mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_json && dest == &claude_json
            )),
            "~/.claude.json hidden with --no-agent-state"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn hide_dotdir_overrides_agent_state_mounts() {
        // "User hides win": --hide-dotdir .claude suppresses the
        // agent-state mounts even with the capability enabled.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-agent-state-hide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let claude_dir = home.join(".claude");
        std::fs::create_dir_all(&claude_dir).unwrap();
        let claude_json = home.join(".claude.json");
        std::fs::write(&claude_json, b"{}").unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mut config = minimal_test_config();
        config.command = vec!["claude".into()];
        config.agent_state = Some(true);
        config.hide_dotdirs = vec![".claude".into()];
        let mounts =
            discover_home_dotfiles_full(&config, true, &[], false, false);

        assert!(
            !mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_dir && dest == &claude_dir
            )),
            "hidden ~/.claude must not be mounted even with agent_state"
        );
        assert!(
            !mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest }
                    if src == &claude_json && dest == &claude_json
            )),
            "hidden ~/.claude.json must not be mounted even with agent_state"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn opencode_state_paths_hide_under_top_level_dotdir() {
        // Multi-component state paths (".config/opencode") hide via
        // their top-level dotdir (".config").
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-agent-state-opencode-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let state = home.join(".config").join("opencode");
        std::fs::create_dir_all(&state).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mut config = minimal_test_config();
        config.command = vec!["opencode".into()];
        config.agent_state = Some(true);
        config.hide_dotdirs = vec![".config".into()];
        let mounts =
            discover_home_dotfiles_full(&config, true, &[], false, false);

        assert!(
            !mounts.iter().any(|m| matches!(
                m,
                Mount::Bind { src, dest } if src == &state && dest == &state
            )),
            "hidden top-level dotdir must suppress nested state mount"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn command_state_paths_cover_full_command_list() {
        // Parity with the macOS seatbelt agent-state mapping
        // (seatbelt.rs agent_state_paths): both platforms must map the
        // same commands to the same state dirs, including soulforge
        // and omp.
        let cases: &[(&str, &[&str])] = &[
            ("claude", &[".claude"]),
            ("codex", &[".codex"]),
            ("opencode", &[".config/opencode", ".local/share/opencode"]),
            ("crush", &[".crush", ".config/crush", ".local/share/crush"]),
            ("kimi", &[".kimi", ".kimi-code"]),
            ("gemini", &[".gemini"]),
            ("antigravity", &[".gemini"]),
            ("agy", &[".gemini"]),
            ("antigravity-cli", &[".gemini"]),
            ("grok", &[".grok"]),
            // jcode keeps credentials in ~/.jcode/auth.json and reads
            // provider env files from ~/.config/jcode on Linux, so both
            // are needed for --agent-state to mean anything (#108).
            ("jcode", &[".jcode", ".config/jcode"]),
            ("pi", &[".pi", ".pi-lens"]),
            ("aider", &[".aider"]),
            ("soulforge", &[".soulforge"]),
            ("omp", &[".omp"]),
            ("kiro-cli", &[".kiro", ".local/share/kiro-cli"]),
            // Only .prime/agent, never the whole ~/.prime: sibling
            // config.json holds the prime CLI's API key.
            ("prime-agent", &[".prime/agent"]),
        ];
        for (command, expected) in cases {
            let mut config = minimal_test_config();
            config.command = vec![(*command).into()];
            assert_eq!(
                command_state_paths(&config)
                    .iter()
                    .map(|state| state.authority.relative)
                    .collect::<Vec<_>>(),
                *expected,
                "state mapping mismatch for {command}"
            );
        }
    }

    #[test]
    fn explicit_multiple_harnesses_mount_each_state_root() {
        let mut config = minimal_test_config();
        config.command = vec!["ai-memory".into(), "run".into()];
        config.runtime_harnesses = vec!["claude".into(), "codex".into()];
        let paths = command_state_paths(&config)
            .iter()
            .map(|state| state.authority.relative)
            .collect::<Vec<_>>();
        assert!(paths.contains(&".claude"));
        assert!(paths.contains(&".codex"));
    }

    #[test]
    fn devin_state_mounts_rw_and_installation_ro_are_forwarded() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-devin-state-mounts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let data_home = root.join("xdg-data");
        let config_home = root.join("xdg-config");
        let data_state = data_home.join("devin");
        let config_state = config_home.join("devin");
        let installation = data_state.join("cli/_versions");
        std::fs::create_dir_all(installation.join("3000.11.3")).unwrap();
        std::fs::create_dir_all(&config_state).unwrap();
        std::os::unix::fs::symlink("3000.11.3", installation.join("current"))
            .unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &config_home);
        let mut config = minimal_test_config();
        config.command = vec!["devin".into()];

        let mounts = discover_devin_state_mounts(
            &config,
            &[],
            Path::new("/unrelated"),
            false,
        );
        assert_eq!(mounts.len(), 4);
        assert!(matches!(
            &mounts[0],
            Mount::Bind { src, dest }
                if src == &data_state && dest == &data_state
        ));
        assert!(matches!(
            &mounts[1],
            Mount::Bind { src, dest }
                if src == &config_state && dest == &config_state
        ));
        assert!(matches!(
            &mounts[3],
            Mount::RoBind { src, dest }
                if src == &installation && dest == &installation
        ));

        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let guard = SandboxGuard::test_with_hosts(root.join("hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let data_rw = data_state.display().to_string();
        let install_ro = installation.display().to_string();
        let rw_index = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[1] == data_rw && w[2] == data_rw
            })
            .expect("Devin data root should be mounted read-write");
        let ro_index = args
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind" && w[1] == install_ro && w[2] == install_ro
            })
            .expect("Devin installation should be remounted read-only");
        assert!(rw_index < ro_index, "installation RO bind must win");
        assert!(
            args.windows(2)
                .any(|w| { w[0] == "--landlock-rw-path" && w[1] == data_rw })
        );
        assert!(
            args.windows(2).any(|w| {
                w[0] == "--landlock-ro-path" && w[1] == install_ro
            })
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn devin_state_mounts_respect_opt_out_lockdown_and_browser_mode() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-devin-state-gates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let data_home = root.join("xdg-data");
        let config_home = root.join("xdg-config");
        let state = data_home.join("devin");
        std::fs::create_dir_all(state.join("cli/_versions")).unwrap();
        std::fs::create_dir_all(config_home.join("devin")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &config_home);
        let mut config = minimal_test_config();
        config.command = vec!["devin".into()];

        assert!(
            !discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );
        config.agent_state = Some(false);
        assert!(
            discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );
        config.private_home = Some(false);
        // An external XDG root is not exposed merely to protect it.
        assert!(
            discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );
        // Already-visible home state remains protected without RW grants.
        let home_mounts = vec![Mount::RoBind {
            src: data_home.clone(),
            dest: data_home.clone(),
        }];
        let mounts = discover_devin_state_mounts(
            &config,
            &home_mounts,
            Path::new("/unrelated"),
            false,
        );
        assert_eq!(mounts.len(), 2);
        assert!(
            mounts
                .iter()
                .all(|mount| matches!(mount, Mount::RoBind { .. }))
        );
        config.private_home = None;
        config.agent_state = None;
        config.lockdown = Some(true);
        assert!(
            discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );
        config.lockdown = None;
        config.browser_profile = Some("soft".into());
        assert!(
            discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );

        let _ = std::fs::remove_dir_all(&root);
        config.browser_profile = None;
        assert!(
            discover_devin_state_mounts(
                &config,
                &[],
                Path::new("/unrelated"),
                false
            )
            .is_empty()
        );
        assert!(!state.exists(), "missing state must not be created");
        assert!(
            !config_home.join("devin").exists(),
            "missing config must not be created"
        );
    }

    #[test]
    fn devin_state_skips_writable_data_root_when_versions_is_symlink() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-devin-versions-symlink-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let data_home = root.join("xdg-data");
        let config_home = root.join("xdg-config");
        let data_state = data_home.join("devin");
        let config_state = config_home.join("devin");
        let cli = data_state.join("cli");
        let installation = cli.join("_versions");
        let external_versions = root.join("versions");
        std::fs::create_dir_all(&cli).unwrap();
        std::fs::create_dir_all(&config_state).unwrap();
        std::fs::create_dir_all(external_versions.join("3000.11.3")).unwrap();
        std::os::unix::fs::symlink(&external_versions, &installation).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &data_home);
        let _config = EnvVarGuard::set("XDG_CONFIG_HOME", &config_home);
        let mut config = minimal_test_config();
        config.command = vec!["devin".into()];
        config.private_home = Some(false);

        let mounts = discover_devin_state_mounts(
            &config,
            &[],
            Path::new("/unrelated"),
            false,
        );
        assert_eq!(mounts.len(), 2);
        assert!(matches!(
            &mounts[1],
            Mount::Bind { src, dest }
                if src == &config_state && dest == &config_state
        ));
        assert!(!mounts.iter().any(|mount| matches!(
            mount,
            Mount::Bind { src, .. } if src == &data_state
        )));
        assert!(!mounts.iter().any(|mount| matches!(
            mount,
            Mount::RoBind { src, .. } if src == &installation
        )));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn devin_state_inside_project_stays_after_project_and_before_masks() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "ai-jail-devin-project-state-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = root.join("project");
        let data_home = project.join("xdg-data");
        let data_state = data_home.join("devin");
        let installation = data_state.join("cli/_versions");
        std::fs::create_dir_all(installation.join("3000.11.3")).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &data_home);
        let missing_config = root.join("missing-config");
        let _config_home =
            EnvVarGuard::set("XDG_CONFIG_HOME", missing_config.as_os_str());
        let mut config = minimal_test_config();
        config.command = vec!["devin".into()];
        config.mask = vec![data_state.clone()];

        let guard = SandboxGuard::test_with_hosts(root.join("hosts"));
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let project_text = project.display().to_string();
        let state_text = data_state.display().to_string();
        let installation_text = installation.display().to_string();
        let project_index = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[1] == project_text && w[2] == project_text
            })
            .expect("project should be bound");
        let state_index = args
            .windows(3)
            .position(|w| {
                w[0] == "--bind" && w[1] == state_text && w[2] == state_text
            })
            .expect("Devin state should be rebound after project");
        let installation_index = args
            .windows(3)
            .position(|w| {
                w[0] == "--ro-bind"
                    && w[1] == installation_text
                    && w[2] == installation_text
            })
            .expect("installation should remain read-only");
        let mask_index = args
            .windows(2)
            .position(|w| w[0] == "--tmpfs" && w[1] == state_text)
            .expect("mask should still cover the Devin state path");
        assert!(project_index < state_index);
        assert!(state_index < installation_index);
        assert!(installation_index < mask_index);
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── Sandbox environment filtering ───────────────────────────

    #[test]
    fn capability_env_survives_clearenv() {
        // Regression for #122. bwrap applies argv in sequence, so
        // --clearenv discards every --setenv before it. display_env and
        // systemd_env were emitted ahead of env_args (which is what carries
        // --clearenv), so --display bound the Wayland socket while
        // WAYLAND_DISPLAY never arrived and the client fell back to
        // wayland-0, and --systemd-user lost DBUS_SESSION_BUS_ADDRESS the
        // same way. XDG_RUNTIME_DIR hid the breakage by being rescued
        // independently through the XDG_ allowlist prefix.
        let set = MountSet {
            display_env: vec![
                ("XDG_RUNTIME_DIR".into(), "/run/user/1000".into()),
                ("WAYLAND_DISPLAY".into(), "wayland-1".into()),
                ("DISPLAY".into(), ":0".into()),
                ("XAUTHORITY".into(), "/home/u/.Xauthority".into()),
            ],
            systemd_env: vec![(
                "DBUS_SESSION_BUS_ADDRESS".into(),
                "unix:path=/run/user/1000/bus".into(),
            )],
            docker_env: vec![
                (
                    "DOCKER_HOST".into(),
                    "unix:///run/user/1000/podman/podman.sock".into(),
                ),
                (
                    "CONTAINER_HOST".into(),
                    "unix:///run/user/1000/podman/podman.sock".into(),
                ),
            ],
            ssh_env: vec![(
                "SSH_AUTH_SOCK".into(),
                "/run/user/1000/ssh".into(),
            )],
            claude_env: vec![("CLAUDE_CONFIG_DIR".into(), "/home/u/.c".into())],
            ..MountSet::default()
        };

        let args = set.isolation_args(
            Path::new("/home/u/project"),
            false,
            true,
            false,
            &[],
        );
        let clearenv = args
            .iter()
            .position(|a| a == "--clearenv")
            .expect("non-inherit mode must clear the environment");

        for name in [
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DISPLAY",
            "XAUTHORITY",
            "DBUS_SESSION_BUS_ADDRESS",
            "DOCKER_HOST",
            "CONTAINER_HOST",
            "SSH_AUTH_SOCK",
            "CLAUDE_CONFIG_DIR",
            "PS1",
        ] {
            // Match the `--setenv NAME` pair, not the bare name: the
            // hardening block above emits `--unsetenv SSH_AUTH_SOCK`
            // first, and that earlier occurrence is not the one that
            // has to survive.
            let at = args
                .iter()
                .enumerate()
                .position(|(i, a)| {
                    a == name && i > 0 && args[i - 1] == "--setenv"
                })
                .unwrap_or_else(|| panic!("{name} must be set at all"));
            assert!(
                at > clearenv,
                "{name} is emitted at {at}, before --clearenv at {clearenv}, \
                 so bwrap discards it"
            );
        }

        // The invariant rather than the enumeration: nothing this function
        // emits may sit on the losing side of --clearenv, including groups
        // added later.
        let stranded: Vec<&String> = args[..clearenv]
            .iter()
            .enumerate()
            .filter(|(i, _)| i > &0 && args[i - 1] == "--setenv")
            .map(|(_, name)| name)
            .collect();
        assert!(
            stranded.is_empty(),
            "these --setenv values precede --clearenv and are discarded: \
             {stranded:?}"
        );
    }

    #[test]
    fn env_args_filters_credentials_by_default() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _api_key = EnvVarGuard::set("ANTHROPIC_API_KEY", "sk-ant-secret");
        let _aws = EnvVarGuard::set("AWS_SECRET_ACCESS_KEY", "aws-secret");

        let args = env_args(false, &[]);
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(
            !args
                .windows(3)
                .any(|w| { w[0] == "--setenv" && w[1] == "ANTHROPIC_API_KEY" }),
            "API keys must be dropped by default"
        );
        assert!(
            !args.windows(3).any(|w| {
                w[0] == "--setenv" && w[1] == "AWS_SECRET_ACCESS_KEY"
            }),
            "AWS credentials must be dropped by default"
        );
        // PATH is allowlisted and re-set after the clear.
        assert!(
            args.windows(3)
                .any(|w| w[0] == "--setenv" && w[1] == "PATH")
        );
    }

    #[test]
    fn env_args_sets_login_name_from_passwd_by_default() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _user = EnvVarGuard::set("USER", "not-the-passwd-name");
        let _logname = EnvVarGuard::remove("LOGNAME");
        let name = nix::unistd::User::from_uid(nix::unistd::getuid())
            .unwrap()
            .unwrap()
            .name;

        let args = env_args(false, &[]);
        assert!(sets_env(&args, "USER", &name));
        assert!(sets_env(&args, "LOGNAME", &name));
        assert!(!sets_env(&args, "USER", "not-the-passwd-name"));
    }

    #[test]
    fn env_args_login_name_yields_to_env_pass_and_inherit() {
        let _lock = ENV_LOCK.lock().unwrap();
        let args = env_args(false, &["USER=chosen".to_string()]);
        let users: Vec<&String> = args
            .windows(3)
            .filter(|w| w[0] == "--setenv" && w[1] == "USER")
            .map(|w| &w[2])
            .collect();
        assert_eq!(users, ["chosen"]);
        assert!(
            args.windows(3)
                .any(|w| w[0] == "--setenv" && w[1] == "LOGNAME")
        );

        // --inherit-env recreates the host's own values explicitly because
        // the outer bwrap process is launched with an empty environment.
        let _user = EnvVarGuard::set("USER", "host-user");
        let args = env_args(true, &[]);
        assert!(sets_env(&args, "USER", "host-user"));
    }

    #[test]
    fn env_args_keeps_credentials_with_env_pass_and_inherit() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _api_key = EnvVarGuard::set("ANTHROPIC_API_KEY", "sk-ant-secret");
        let _token = EnvVarGuard::set("GITHUB_TOKEN", "gh-token");

        // --env ANTHROPIC_API_KEY passes the host value through the
        // default filter.
        let args = env_args(false, &["ANTHROPIC_API_KEY".to_string()]);
        assert!(args.contains(&"--clearenv".to_string()));
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv"
                && w[1] == "ANTHROPIC_API_KEY"
                && w[2] == "sk-ant-secret"
        }));
        assert!(
            !args
                .windows(3)
                .any(|w| w[0] == "--setenv" && w[1] == "GITHUB_TOKEN"),
            "unlisted variables stay dropped"
        );

        // --inherit-env keeps the whole host environment; no clearenv.
        let args = env_args(true, &["GITHUB_TOKEN=explicit".to_string()]);
        assert!(!args.contains(&"--clearenv".to_string()));
        assert!(args.windows(3).any(|w| {
            w[0] == "--setenv" && w[1] == "GITHUB_TOKEN" && w[2] == "explicit"
        }));
    }

    #[test]
    fn home_gitignore_is_mounted_read_only() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-gitignore-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let gitignore = home.join(".gitignore");
        std::fs::write(&gitignore, b"target\n").unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(mounts.iter().any(|m| matches!(
            m,
            Mount::RoBind { src, dest } if src == &gitignore && dest == &gitignore
        )));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn home_xdg_git_dir_is_mounted_read_only() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-xdg-git-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let xdg_git = home.join(".config").join("git");
        std::fs::create_dir_all(&xdg_git).unwrap();
        std::fs::write(xdg_git.join("ignore"), b"target\n").unwrap();
        std::fs::write(xdg_git.join("config"), b"[user]\n").unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _xdg = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(
            mounts.iter().any(|m| matches!(
                m,
                Mount::RoBind { src, dest } if src == &xdg_git && dest == &xdg_git
            )),
            "expected RoBind of ~/.config/git, got: {mounts:#?}"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn xdg_config_home_env_overrides_dot_config_location() {
        // XDG spec: $XDG_CONFIG_HOME wins when set. A user with
        // XDG_CONFIG_HOME=/opt/cfg keeps their git config at
        // /opt/cfg/git — ai-jail must follow the env var, not the
        // hardcoded ~/.config fallback.
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-xdg-env-home-{}", std::process::id()));
        let xdg = std::env::temp_dir()
            .join(format!("ai-jail-xdg-env-cfg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&xdg);
        std::fs::create_dir_all(&home).unwrap();
        let xdg_git = xdg.join("git");
        std::fs::create_dir_all(&xdg_git).unwrap();
        std::fs::write(xdg_git.join("config"), b"[user]\n").unwrap();
        // Decoy: a fallback path that should NOT be picked because
        // XDG_CONFIG_HOME is set.
        let decoy = home.join(".config").join("git");
        std::fs::create_dir_all(&decoy).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _xdg_env = EnvVarGuard::set("XDG_CONFIG_HOME", &xdg);
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        assert!(
            mounts.iter().any(|m| matches!(
                m, Mount::RoBind { src, .. } if src == &xdg_git
            )),
            "expected RoBind of {}, got: {mounts:#?}",
            xdg_git.display()
        );
        assert!(
            !mounts.iter().any(|m| matches!(
                m, Mount::RoBind { src, .. } if src == &decoy
            )),
            "must not mount ~/.config/git fallback when XDG_CONFIG_HOME is set"
        );

        let _ = std::fs::remove_dir_all(&home);
        let _ = std::fs::remove_dir_all(&xdg);
    }

    #[test]
    fn home_xdg_git_dir_skipped_when_absent() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-xdg-git-absent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _xdg = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let mounts = discover_home_dotfiles(false, &[], &[], false);

        let xdg_git = home.join(".config").join("git");
        assert!(
            !mounts.iter().any(|m| matches!(
                m, Mount::RoBind { src, .. } if src == &xdg_git
            )),
            "must not mount nonexistent ~/.config/git"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn lockdown_skips_host_home_dotfiles() {
        let mounts = discover_home_dotfiles(true, &[], &[], false);
        assert_eq!(mounts.len(), 1, "lockdown should only mount tmpfs home");
        match &mounts[0] {
            Mount::Tmpfs { .. } => {}
            _ => panic!("first lockdown home mount must be tmpfs"),
        }
    }

    #[test]
    fn prepare_creates_private_hosts_file() {
        let guard = prepare().unwrap();
        let meta = std::fs::metadata(guard.hosts_path()).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn prepare_names_the_jail_in_hostname_and_removes_the_file() {
        let guard = prepare().unwrap();
        let host = Path::new("/etc/hostname");
        let Some((src, dest)) = guard.hostname_mount() else {
            assert!(!host.symlink_metadata().is_ok_and(|meta| meta.is_file()));
            return;
        };
        assert_eq!(std::fs::read_to_string(src).unwrap(), "ai-sandbox\n");
        assert_eq!(dest, host);
        let mode = std::fs::metadata(src).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "owner-only, like the hosts file");
        let src = src.to_path_buf();
        drop(guard);
        assert!(!src.exists(), "the guard removes it");
    }

    #[test]
    fn hostname_mount_skips_missing_files_and_symlinks() {
        let (path, _file) =
            new_private_file("hostname-test", "hostname fixture").unwrap();
        let link = path.with_extension("link");
        assert!(new_hostname_file(&link).unwrap().is_none());
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(new_hostname_file(&link).unwrap().is_none());
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn new_session_when_not_interactive() {
        // --new-session is only used when stdin is not a terminal.
        // In CI/test environments, stdin is typically NOT a terminal,
        // so --new-session should be used.
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            assert!(should_use_new_session());
        }
        // When stdin IS a terminal (interactive use), --new-session
        // is skipped so the child receives SIGWINCH.
    }

    #[test]
    fn trusted_bwrap_metadata_requires_root_or_nix_store_nonwritable_executable()
     {
        assert!(trusted_binary_metadata(true, 0, 0o755, false));
        assert!(trusted_binary_metadata(true, 1000, 0o555, true));
        assert!(!trusted_binary_metadata(true, 1000, 0o755, true));
        assert!(!trusted_binary_metadata(true, 1000, 0o555, false));
        assert!(!trusted_binary_metadata(true, 0, 0o775, false));
        assert!(!trusted_binary_metadata(true, 0, 0o644, false));
    }

    #[test]
    fn trusted_system_binary_only_resolves_system_dirs() {
        // Ownership is environment-dependent (rootless containers and the
        // Nix build sandbox see root as the overflow uid), so only check
        // what holds everywhere; the trust rule itself is covered by the
        // trusted_binary_metadata tests.
        if let Some(sh) = trusted_system_binary("sh") {
            assert!(sh.is_absolute());
        }
        assert!(trusted_system_binary("ai-jail-no-such-binary").is_none());
        // A name is never a path: no escaping the trusted directories.
        assert!(trusted_system_binary("../bin/sh").is_none());
    }

    #[test]
    fn multi_user_nix_store_layout_is_trusted() {
        // Regression for #114. A standard multi-user store is root:nixbld
        // mode 1775 — group-writable — and Nix builds run as a nixbld
        // member. A "can I write this directory?" probe therefore answers
        // yes and rejects every legitimate NixOS install, which is why
        // nix_store_is_protected checks ownership and mode only. The sticky
        // bit is what makes group write safe: a member may add store paths
        // but not replace someone else's, and the bwrap binary itself is
        // separately required to carry no write bits.
        //
        // The end-to-end case cannot be built here: a directory that passes
        // the metadata check while still being writable by this user has to
        // be owned by root or the overflow uid, which needs CAP_CHOWN. The
        // ownership/mode matrix below is the enforceable part.
        assert!(nix_store_metadata_is_protected(0, 0o1775));
        assert!(nix_store_metadata_is_protected(65534, 0o1775));

        // Group-writable without the sticky bit is refused (e.g. 0775).
        assert!(!nix_store_metadata_is_protected(0, 0o0775));
        assert!(!nix_store_metadata_is_protected(65534, 0o0775));

        // World-writable is still refused, sticky bit or not.
        assert!(!nix_store_metadata_is_protected(0, 0o1777));
        assert!(!nix_store_metadata_is_protected(65534, 0o1777));
    }

    #[test]
    fn nix_store_metadata_must_be_unwritable_by_this_user() {
        // Multi-user store: root-owned, group-writable for nixbld.
        assert!(nix_store_metadata_is_protected(0, 0o1775));
        assert!(nix_store_metadata_is_protected(65534, 0o1775));
        assert!(nix_store_metadata_is_protected(0, 0o755));
        // World-writable stores are rejected even under root / overflowuid.
        assert!(!nix_store_metadata_is_protected(0, 0o1777));
        assert!(!nix_store_metadata_is_protected(65534, 0o1777));
        assert!(!nix_store_metadata_is_protected(65534, 0o777));
        // Non-root ownership is refused even when the current mode is
        // read-only: the owner can chmod it and replace a trusted binary.
        assert!(!nix_store_metadata_is_protected(1000, 0o555));
        assert!(!nix_store_metadata_is_protected(1000, 0o755));
        assert!(!nix_store_metadata_is_protected(1000, 0o775));
    }

    #[test]
    fn needs_nix_mount_triggers_for_nix_hosts_dest() {
        let nix = Path::new("/nix");
        let hosts_in_nix = Path::new("/nix/store/1234-hosts/hosts");
        assert!(needs_nix_mount(hosts_in_nix, nix));

        let root = std::env::temp_dir()
            .join(format!("ai-jail-nix-mount-test-{}", std::process::id()));
        let nix_dir = root.join("nix/store/pkg");
        let symlink = root.join("symlink-to-nix");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&nix_dir).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&nix_dir, &symlink).unwrap();

        assert!(path_resolves_under(&symlink, &root.join("nix")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_dry_run_uses_absolute_bwrap_path() {
        let config = minimal_test_config();
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        assert!(
            args.first().is_some_and(|s| s.starts_with('/')),
            "dry-run must show absolute bwrap path"
        );
    }

    #[test]
    fn landlock_wrapper_in_dry_run() {
        let config = minimal_test_config();
        assert!(config.landlock_enabled());
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        // Should contain the wrapper dest path
        assert!(
            args.contains(&LANDLOCK_WRAPPER_DEST.to_string()),
            "dry-run must include Landlock wrapper path"
        );
        assert!(
            args.contains(&"--landlock-exec".to_string()),
            "dry-run must include --landlock-exec"
        );

        // Two -- separators: one for bwrap, one for wrapper
        let seps: Vec<_> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--")
            .collect();
        assert!(
            seps.len() >= 2,
            "expected at least 2 -- separators, got {}",
            seps.len()
        );
    }

    #[test]
    fn wrapper_remains_when_landlock_disabled_for_seccomp_and_rlimits() {
        let mut config = minimal_test_config();
        config.no_landlock = Some(true);
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");
        let args = build_dry_run_args(
            &config,
            &project,
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();

        assert!(
            args.contains(&"--landlock-exec".to_string()),
            "wrapper must retain seccomp and rlimits when Landlock is disabled"
        );
    }

    #[test]
    fn resolv_bind_after_run_tmpfs() {
        let mounts = discover_base(
            (Path::new("/tmp/test-hosts"), Path::new("/etc/hosts")),
            Some((
                Path::new("/tmp/test-resolv"),
                Path::new("/run/resolvconf/resolv.conf"),
            )),
            None,
            false,
        );

        let mut run_tmpfs_idx = None;
        let mut resolv_idx = None;
        for (i, m) in mounts.iter().enumerate() {
            match m {
                Mount::Tmpfs { dest } if dest == Path::new("/run") => {
                    run_tmpfs_idx = Some(i);
                }
                Mount::FileRoBind { dest, .. }
                    if dest == Path::new("/run/resolvconf/resolv.conf") =>
                {
                    resolv_idx = Some(i);
                }
                _ => {}
            }
        }

        assert!(run_tmpfs_idx.is_some(), "expected tmpfs /run mount");
        assert!(resolv_idx.is_some(), "expected resolv file bind mount");
        assert!(
            run_tmpfs_idx.unwrap() < resolv_idx.unwrap(),
            "resolv bind must come after /run tmpfs"
        );
    }

    #[test]
    fn resolv_intermediate_tmpfs_hop_is_mounted() {
        // Fedora toolbox chains symlinks:
        //   /etc/resolv.conf -> /run/host/etc/resolv.conf -> .../stub-resolv.conf
        // The canonical target is mounted, but the inherited /etc/resolv.conf
        // symlink still dangles at the intermediate /run/host/etc hop. We must
        // also bind the generated file at that intermediate path.
        let mounts = discover_base(
            (Path::new("/tmp/test-hosts"), Path::new("/etc/hosts")),
            Some((
                Path::new("/tmp/test-resolv"),
                Path::new("/run/host/run/systemd/resolve/stub-resolv.conf"),
            )),
            Some((
                Path::new("/tmp/test-resolv"),
                Path::new("/run/host/etc/resolv.conf"),
            )),
            false,
        );

        let canonical = mounts.iter().any(|m| matches!(
            m,
            Mount::FileRoBind { dest, .. }
                if dest == Path::new("/run/host/run/systemd/resolve/stub-resolv.conf")
        ));
        let intermediate = mounts.iter().any(|m| {
            matches!(
                m,
                Mount::FileRoBind { dest, .. }
                    if dest == Path::new("/run/host/etc/resolv.conf")
            )
        });

        assert!(canonical, "expected bind at canonical resolv target");
        assert!(
            intermediate,
            "expected bind at intermediate /run hop for dangling symlink cases"
        );
    }

    #[test]
    fn resolv_regular_file_does_not_double_mount() {
        // When /etc/resolv.conf is a regular file, dest is /etc/resolv.conf
        // itself; we should not emit a duplicate mount.
        let mounts = discover_base(
            (Path::new("/tmp/test-hosts"), Path::new("/etc/hosts")),
            Some((
                Path::new("/tmp/test-resolv"),
                Path::new("/etc/resolv.conf"),
            )),
            None,
            false,
        );

        let resolv_binds: Vec<_> = mounts
            .iter()
            .filter(|m| {
                matches!(
                    m,
                    Mount::FileRoBind { dest, .. }
                        if dest == Path::new("/etc/resolv.conf")
                )
            })
            .collect();
        assert_eq!(
            resolv_binds.len(),
            1,
            "regular /etc/resolv.conf should produce exactly one bind"
        );
    }

    #[test]
    fn nix_hosts_dest_mounts_nix_before_hosts_bind() {
        let root = std::env::temp_dir()
            .join(format!("ai-jail-nix-hosts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let nix = root.join("nix");
        let hosts_dest = nix.join("store/abcd-hosts/hosts");
        let hosts_src = root.join("private-hosts");
        std::fs::create_dir_all(hosts_dest.parent().unwrap()).unwrap();
        std::fs::write(&hosts_dest, "host hosts").unwrap();
        std::fs::write(&hosts_src, "private hosts").unwrap();

        let mounts = discover_base_with_nix_root(
            (&hosts_src, &hosts_dest),
            None,
            None,
            &nix,
            false,
        );

        let nix_idx = mounts.iter().position(|m| {
            matches!(m, Mount::RoBind { src, dest } if src == &nix && dest == &nix)
        });
        let hosts_idx = mounts.iter().position(|m| {
            matches!(
                m,
                Mount::FileRoBind { src, dest }
                    if src == &hosts_src && dest == &hosts_dest
            )
        });

        assert!(nix_idx.is_some(), "expected early /nix-style mount");
        assert!(hosts_idx.is_some(), "expected private hosts bind");
        assert!(
            nix_idx.unwrap() < hosts_idx.unwrap(),
            "/nix-style mount must come before hosts bind"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_real_nameservers_no_stub() {
        let input = b"nameserver 8.8.8.8\nnameserver 8.8.4.4\n";
        let result = resolve_real_nameservers(input.to_vec());
        assert_eq!(result, input.to_vec());
    }

    #[test]
    fn resolve_real_nameservers_detects_stub() {
        let input = b"nameserver 127.0.0.53\noptions edns0 trust-ad\n";
        let result = resolve_real_nameservers(input.to_vec());
        // If /run/systemd/resolve/resolv.conf exists, we either get
        // its contents (no split-DNS markers) or the original stub
        // back (split-DNS markers present, e.g. tailscale). Otherwise
        // we always fall back to the original.
        let real = Path::new("/run/systemd/resolve/resolv.conf");
        if real.exists() {
            let real_contents = std::fs::read(real).unwrap();
            let expected = pick_resolv_contents(input.to_vec(), real_contents);
            assert_eq!(result, expected);
        } else {
            assert_eq!(result, input.to_vec());
        }
    }

    // ── split-DNS detection (issue #49) ────────────────────────

    #[test]
    fn pick_resolv_swaps_in_uplink_when_clean() {
        let original = b"nameserver 127.0.0.53\n".to_vec();
        let uplink = b"nameserver 1.1.1.1\nnameserver 8.8.8.8\n".to_vec();
        let out = pick_resolv_contents(original, uplink.clone());
        assert_eq!(out, uplink);
    }

    #[test]
    fn pick_resolv_keeps_stub_when_uplink_has_cgnat() {
        let original = b"nameserver 127.0.0.53\n".to_vec();
        // Tailscale's MagicDNS at 100.100.100.100 is the canonical
        // case. Even with a "real" upstream listed alongside, glibc's
        // resolver hits the CGNAT one first and gives up on NXDOMAIN,
        // so the only safe answer is to fall back to the stub.
        let uplink = b"\
nameserver 100.100.100.100
nameserver 1.1.1.1
"
        .to_vec();
        let out = pick_resolv_contents(original.clone(), uplink);
        assert_eq!(out, original);
    }

    #[test]
    fn pick_resolv_keeps_stub_when_uplink_has_link_local() {
        let original = b"nameserver 127.0.0.53\n".to_vec();
        let uplink = b"nameserver 169.254.10.42\n".to_vec();
        let out = pick_resolv_contents(original.clone(), uplink);
        assert_eq!(out, original);
    }

    #[test]
    fn pick_resolv_swaps_in_uplink_for_rfc1918() {
        // RFC1918 ranges are normal home/office LAN DNS, not a
        // split-DNS marker — let the substitution happen.
        let original = b"nameserver 127.0.0.53\n".to_vec();
        let lan = b"nameserver 192.168.1.1\n".to_vec();
        let out = pick_resolv_contents(original, lan.clone());
        assert_eq!(out, lan);

        let original = b"nameserver 127.0.0.53\n".to_vec();
        let lan = b"nameserver 10.0.0.1\n".to_vec();
        let out = pick_resolv_contents(original, lan.clone());
        assert_eq!(out, lan);

        let original = b"nameserver 127.0.0.53\n".to_vec();
        let lan = b"nameserver 172.20.0.1\n".to_vec();
        let out = pick_resolv_contents(original, lan.clone());
        assert_eq!(out, lan);
    }

    #[test]
    fn pick_resolv_keeps_stub_for_tailscale_search_domain() {
        let original =
            b"nameserver 127.0.0.53\nsearch tailnet.ts.net\n".to_vec();
        let uplink = b"nameserver 192.168.1.1\n".to_vec();
        let out = pick_resolv_contents(original.clone(), uplink);
        assert_eq!(out, original);
    }

    #[test]
    fn pick_resolv_keeps_stub_for_tailscale_domain_in_uplink() {
        let original = b"nameserver 127.0.0.53\n".to_vec();
        let uplink = b"nameserver 192.168.1.1\ndomain ts.net\n".to_vec();
        let out = pick_resolv_contents(original.clone(), uplink);
        assert_eq!(out, original);
    }

    #[test]
    fn tailscale_magicdns_domain_detection() {
        assert!(resolv_has_tailscale_magicdns_domain(b"search ts.net\n"));
        assert!(resolv_has_tailscale_magicdns_domain(
            b"search corp.example tailnet.ts.net\n"
        ));
        assert!(!resolv_has_tailscale_magicdns_domain(
            b"search notts.net example.com\n"
        ));
    }

    #[test]
    fn split_dns_marker_classification() {
        // CGNAT
        assert!(is_split_dns_marker_ip("100.64.0.1"));
        assert!(is_split_dns_marker_ip("100.100.100.100"));
        assert!(is_split_dns_marker_ip("100.127.255.254"));
        // CGNAT boundary — first octet only matches when second
        // octet is in [64, 127].
        assert!(!is_split_dns_marker_ip("100.63.255.254"));
        assert!(!is_split_dns_marker_ip("100.128.0.1"));
        // Link-local
        assert!(is_split_dns_marker_ip("169.254.10.42"));
        assert!(!is_split_dns_marker_ip("169.253.10.42"));
        // Public
        assert!(!is_split_dns_marker_ip("8.8.8.8"));
        assert!(!is_split_dns_marker_ip("1.1.1.1"));
        // RFC1918 (deliberately NOT flagged)
        assert!(!is_split_dns_marker_ip("10.0.0.1"));
        assert!(!is_split_dns_marker_ip("172.20.0.1"));
        assert!(!is_split_dns_marker_ip("192.168.1.1"));
        // Loopback
        assert!(!is_split_dns_marker_ip("127.0.0.53"));
        // Garbage
        assert!(!is_split_dns_marker_ip(""));
        assert!(!is_split_dns_marker_ip("notanip"));
        assert!(!is_split_dns_marker_ip("100.100.100"));
    }

    #[test]
    fn uplink_split_dns_picks_up_extra_whitespace_and_comments() {
        // systemd-resolved sometimes prepends a # banner. The detector
        // should not be fooled by indentation or comment lines.
        let uplink = b"\
# Generated by systemd-resolved
    nameserver   100.100.100.100   # tailscale
nameserver 8.8.8.8
"
        .to_vec();
        assert!(uplink_has_split_dns_markers(&uplink));

        let clean = b"\
# Generated by systemd-resolved
nameserver 1.1.1.1
nameserver 8.8.8.8
"
        .to_vec();
        assert!(!uplink_has_split_dns_markers(&clean));
    }

    #[test]
    fn contents_have_stub_detects_127_0_0_53() {
        assert!(contents_have_stub(b"nameserver 127.0.0.53\n"));
        assert!(contents_have_stub(
            b"# header\nnameserver 127.0.0.53\noptions edns0\n"
        ));
        assert!(!contents_have_stub(b"nameserver 1.1.1.1\n"));
        assert!(!contents_have_stub(b""));
    }

    #[test]
    fn bwrap_bin_env_project_executable_is_rejected() {
        let _env = ENV_LOCK.lock().unwrap();
        let tmp = std::env::temp_dir()
            .join(format!("ai-jail-bwrap.{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let bwrap = tmp.join("bwrap");
        std::fs::write(&bwrap, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            &bwrap,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let _bwrap_bin = EnvVarGuard::set(BWRAP_ENV_VAR, bwrap.as_os_str());
        assert_ne!(bwrap_binary_path().ok().as_ref(), Some(&bwrap));
        let _ = std::fs::remove_file(&bwrap);
        let _ = std::fs::remove_dir(&tmp);
    }

    #[test]
    fn bwrap_version_is_read_from_its_own_output() {
        for (output, expected) in [
            ("bubblewrap 0.11.2\n", Some([0, 11, 2])),
            ("bubblewrap 0.12.0", Some([0, 12, 0])),
            ("bubblewrap 0.13\n", Some([0, 13, 0])),
            ("bubblewrap 0.12.1-rc1\n", Some([0, 12, 1])),
            ("bubblewrap 1.0.0\n", Some([1, 0, 0])),
            ("bubblewrap unknown\n", None),
            ("bwrap: unknown option\n", None),
            ("", None),
        ] {
            assert_eq!(parse_bwrap_version(output), expected, "{output:?}");
        }
    }

    #[test]
    fn only_a_bwrap_older_than_the_fix_gets_a_note() {
        for old in ["0.4.0", "0.8.0", "0.11.2", "0.11.99"] {
            let note = old_bwrap_note(&format!("bubblewrap {old}\n"))
                .unwrap_or_else(|| panic!("no note for {old}"));
            assert!(note.contains(old), "{note}");
            assert!(note.contains("CVE-2026-87766"), "{note}");
        }
        for fixed in ["0.12.0", "0.12.1", "0.13.1", "1.0.0"] {
            assert_eq!(old_bwrap_note(&format!("bubblewrap {fixed}\n")), None);
        }
        // Not a version we can read: no claim either way.
        assert_eq!(old_bwrap_note("something else\n"), None);
    }

    #[test]
    fn missing_bwrap_still_says_install_it() {
        let msg = bwrap_lookup_error(&[], None);
        assert!(msg.starts_with("bwrap (bubblewrap) not found"), "{msg}");
        assert!(msg.contains("Install it"), "{msg}");
    }

    #[test]
    fn untrusted_binary_reason_names_the_failed_rule() {
        assert_eq!(
            untrusted_binary_reason(false, 0, 0o755, false, Some(65534)),
            "not a regular file"
        );
        assert_eq!(
            untrusted_binary_reason(true, 0, 0o644, false, Some(65534)),
            "not executable (mode 0644)"
        );
        assert_eq!(
            untrusted_binary_reason(true, 0, 0o775, false, Some(65534)),
            "writable by group or others (mode 0775)"
        );
        assert_eq!(
            untrusted_binary_reason(true, 1000, 0o755, true, Some(65534)),
            "writable by group or others (mode 0755)"
        );
        assert_eq!(
            untrusted_binary_reason(true, 1000, 0o755, false, Some(65534)),
            "owned by uid 1000, not root"
        );
        let overflow =
            untrusted_binary_reason(true, 65534, 0o755, false, Some(65534));
        assert!(overflow.starts_with("owned by uid 65534 (the overflow uid)"));
        assert!(overflow.contains("user namespace"));
    }

    #[test]
    fn rejected_bwrap_is_reported_as_found() {
        let tmp = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-found.{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp);
        let bwrap = tmp.join("bwrap");
        std::fs::write(&bwrap, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            &bwrap,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();

        let mut rejected = Vec::new();
        assert!(trusted_bwrap_candidate(&bwrap, &mut rejected).is_none());
        // Seen twice (BWRAP_BIN and PATH), listed once.
        assert!(trusted_bwrap_candidate(&bwrap, &mut rejected).is_none());
        assert_eq!(rejected.len(), 1);
        let line = &rejected[0].1;
        assert!(
            line.starts_with(&format!("{}: owned by uid", bwrap.display()))
        );

        let msg = bwrap_lookup_error(&rejected, None);
        assert!(msg.contains("was found but failed"), "{msg}");
        assert!(!msg.contains("Install it"), "{msg}");
        assert!(msg.contains(line.as_str()), "{msg}");
        let _ = std::fs::remove_file(&bwrap);
        let _ = std::fs::remove_dir(&tmp);
    }

    #[test]
    fn bwrap_bin_env_override_invalid_path_is_not_selected() {
        let _env = ENV_LOCK.lock().unwrap();
        let _bwrap_bin =
            EnvVarGuard::set(BWRAP_ENV_VAR, "/definitely/not/a/real/bwrap");
        assert_ne!(
            bwrap_binary_path().ok().as_ref(),
            Some(&PathBuf::from("/definitely/not/a/real/bwrap"))
        );
    }

    #[test]
    fn claude_dir_produces_bind_mount_and_setenv() {
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-claude-{}", std::process::id()));
        let claude_dir = tmp_root.join(".claude-example");
        let _ = std::fs::create_dir_all(&claude_dir);

        let config = Config {
            command: vec!["claude".into()],
            claude_dir: Some(claude_dir.clone()),
            no_gpu: Some(true),
            no_docker: Some(true),
            no_display: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/project");

        let args = build_dry_run_args(
            &config,
            &project,
            (Path::new("/tmp/hosts"), Path::new("/etc/hosts")),
            None,
            Path::new("/tmp/empty"),
            false,
        )
        .unwrap();

        let bind_pos = args.windows(3).position(|w| {
            w[0] == "--bind"
                && w[1] == claude_dir.display().to_string()
                && w[2] == claude_dir.display().to_string()
        });
        assert!(
            bind_pos.is_some(),
            "--bind for claude_dir not found in argv"
        );

        let setenv_pos = args.windows(3).position(|w| {
            w[0] == "--setenv"
                && w[1] == "CLAUDE_CONFIG_DIR"
                && w[2] == claude_dir.display().to_string()
        });
        assert!(
            setenv_pos.is_some(),
            "--setenv CLAUDE_CONFIG_DIR not found in argv"
        );

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn no_claude_dir_no_setenv() {
        let config = Config {
            command: vec!["claude".into()],
            claude_dir: None,
            no_gpu: Some(true),
            no_docker: Some(true),
            no_display: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/project");
        let args = build_dry_run_args(
            &config,
            &project,
            (Path::new("/tmp/hosts"), Path::new("/etc/hosts")),
            None,
            Path::new("/tmp/empty"),
            false,
        )
        .unwrap();

        assert!(
            !args.iter().any(|a| a == "CLAUDE_CONFIG_DIR"),
            "CLAUDE_CONFIG_DIR must not appear when \
             claude_dir is None"
        );
    }

    #[test]
    fn mise_wrappers_lock_is_bound_writable_after_the_read_only_data_map() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-bwrap-mise-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = root.join("mise");
        std::fs::create_dir_all(data.join("command-wrappers/bin")).unwrap();
        let lock = data.join("command-wrappers/bin.lock");
        std::fs::write(&lock, "").unwrap();
        let _data = EnvVarGuard::set("MISE_DATA_DIR", &data);
        let _xdg = EnvVarGuard::set("XDG_DATA_HOME", root.join("share"));
        let own = root.join("share/ai-jail/cache/mise/command-wrappers.lock");
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let project = PathBuf::from("/home/user/project");
        let args_for = |config: &Config| {
            build_dry_run_args(
                config,
                &project,
                guard.hosts_mount(),
                guard.resolv_mount(),
                guard.empty_path(),
                false,
            )
            .unwrap()
        };
        let position = |args: &[String], flag: &str, a: &Path, b: &Path| {
            let (a, b) = (a.display().to_string(), b.display().to_string());
            args.windows(3)
                .position(|w| w[0] == flag && w[1] == a && w[2] == b)
        };

        let mut config = minimal_test_config();
        config.ro_maps = vec![data.clone()];
        let args = args_for(&config);
        let ro = position(&args, "--ro-bind", &data, &data)
            .expect("the data dir is mapped read-only");
        let rw = position(&args, "--bind", &own, &lock)
            .expect("the lock is bound writable");
        assert!(rw > ro, "the lock bind must follow the data map: {args:?}");
        assert!(
            args.windows(2).any(|w| w[0] == "--landlock-rw-path"
                && w[1] == lock.display().to_string()),
            "Landlock must let mise write the lock: {args:?}"
        );

        // Without a read-only map over it (mise not mapped), no bind.
        config.ro_maps.clear();
        assert_eq!(position(&args_for(&config), "--bind", &own, &lock), None);
        // Without the host lock (no wrappers configured), no bind.
        config.ro_maps = vec![data.clone()];
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(position(&args_for(&config), "--bind", &own, &lock), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}

// The limits the supervisor computes are the limits the in-sandbox
// wrapper re-computes from its forwarded arguments.
//
// The wrapper builds its config as
// `config::merge(&cli, Config::default())` from the arguments after
// `--landlock-exec` (as `run_landlock_exec` does today), so feeding those
// arguments back through `cli::parse_from` must give the same
// `rlimits::effective()` (name, soft, hard) as the supervisor's config.
#[cfg(test)]
mod roundtrip_rlimits_tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use super::*;
    use crate::sandbox::rlimits;

    fn base_config(pairs: &[(&str, &str)], no_rlimits: bool) -> Config {
        Config {
            command: vec!["bash".into()],
            no_gpu: Some(true),
            no_docker: Some(true),
            no_display: Some(true),
            no_mise: Some(true),
            no_rlimits: no_rlimits.then_some(true),
            rlimit: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>(),
            ..Config::default()
        }
    }

    /// The arguments the wrapper receives, between `--landlock-exec` and
    /// the `--` that precedes the command.
    fn wrapper_args(config: &Config) -> Vec<String> {
        let guard =
            SandboxGuard::test_with_hosts(PathBuf::from("/tmp/test-hosts"));
        let args = build_dry_run_args(
            config,
            &PathBuf::from("/home/user/project"),
            guard.hosts_mount(),
            guard.resolv_mount(),
            guard.empty_path(),
            false,
        )
        .unwrap();
        let start = args
            .iter()
            .position(|a| a == "--landlock-exec")
            .expect("wrapper present");
        let end = args[start..]
            .iter()
            .position(|a| a == "--")
            .map(|i| start + i)
            .expect("separator after wrapper args");
        args[start..end].to_vec()
    }

    fn triples(config: &Config) -> Vec<(String, u64, u64)> {
        let mut v: Vec<(String, u64, u64)> = rlimits::effective(config)
            .unwrap()
            .iter()
            .map(|l| (l.name.as_str().to_string(), l.soft, l.hard))
            .collect();
        v.sort();
        v
    }

    fn reparsed(config: &Config) -> Config {
        let mut args = wrapper_args(config);
        args.push("true".into());
        let cli = crate::cli::parse_from(lexopt::Parser::from_args(args))
            .expect("wrapper args parse");
        crate::config::merge(&cli, Config::default())
    }

    #[test]
    fn roundtrip_wrapper_rlimit_args_give_the_same_effective_limits() {
        let outer = base_config(
            &[
                ("nproc", "300"),
                ("nofile", "512"),
                ("cpu", "120"),
                ("fsize", "64M"),
                ("data", "8G"),
                ("as", "unlimited"),
                ("core", "0"),
            ],
            false,
        );
        assert_eq!(triples(&reparsed(&outer)), triples(&outer));
    }

    #[test]
    fn roundtrip_no_rlimits_with_explicit_values_survives_forwarding() {
        let outer = base_config(&[("nofile", "1024")], true);
        let inner = reparsed(&outer);
        assert_eq!(triples(&inner), triples(&outer));
        assert_eq!(triples(&inner).len(), 1, "no default may reappear");
    }

    #[test]
    fn roundtrip_lockdown_defaults_survive_forwarding() {
        let mut outer = base_config(&[("nofile", "1024")], false);
        outer.lockdown = Some(true);
        assert_eq!(triples(&reparsed(&outer)), triples(&outer));
    }
}

// Explicit limits and `cpus` keep the in-sandbox wrapper.
//
// Explicit limits and the CPU set are applied only by the wrapper, so it
// must run while any is set, even with Landlock, seccomp, the default
// limits and the network all off; otherwise they are applied nowhere
// while `--dry-run` and the audit record report them.
#[cfg(test)]
mod wrapper_explicit_limit_tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Every control that keeps the wrapper on its own, turned off.
    fn all_off() -> Config {
        Config {
            no_landlock: Some(true),
            no_seccomp: Some(true),
            no_rlimits: Some(true),
            network: Some(false),
            ..Config::default()
        }
    }

    #[test]
    fn wrapper_still_skipped_when_nothing_needs_it() {
        // Hostile half first: the fix must not keep the wrapper for a
        // launch that has nothing for it to do.
        let wrapper = resolve_landlock_wrapper(&all_off(), false).unwrap();
        assert!(wrapper.is_none(), "{wrapper:?}");
    }

    #[test]
    fn wrapper_kept_for_an_explicit_limit_with_every_control_off() {
        let config = Config {
            rlimit: BTreeMap::from([("nofile".to_string(), "64".to_string())]),
            ..all_off()
        };
        let wrapper = resolve_landlock_wrapper(&config, false).unwrap();
        assert!(
            wrapper.is_some(),
            "--rlimit nofile=64 with every control off must keep the wrapper"
        );
        let args = landlock_wrapper_args(&config, &[], false, None);
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--rlimit" && w[1] == "nofile=64"),
            "the wrapper receives the limit: {args:?}"
        );
    }

    #[test]
    fn wrapper_kept_for_cpus_with_every_control_off() {
        let config = Config {
            cpus: Some("0".into()),
            ..all_off()
        };
        let wrapper = resolve_landlock_wrapper(&config, false).unwrap();
        assert!(wrapper.is_some(), "--cpus 0 must keep the wrapper");
    }

    #[test]
    fn parse_ecryptfs_mounts_handles_plain_fnek_and_escapes() {
        let mountinfo = "\
22 1 0:20 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
55 22 0:42 / /home/alice rw,relatime - ecryptfs /home/.ecryptfs/alice/.Private rw,ecryptfs_sig=0123456789abcdef,ecryptfs_cipher=aes
56 55 0:43 / /home/alice/my\\040vault rw,relatime - ecryptfs /backing/my\\040vault rw,ecryptfs_sig=0123456789abcdef,ecryptfs_fnek_sig=fedcba9876543210
";
        let mounts = parse_ecryptfs_mounts(mountinfo);
        assert_eq!(mounts.len(), 2);
        // Longest mount point first.
        assert_eq!(
            mounts[0].mount_point,
            PathBuf::from("/home/alice/my vault")
        );
        assert_eq!(mounts[0].lower_root, PathBuf::from("/backing/my vault"));
        assert!(mounts[0].fnek_enabled);
        assert_eq!(mounts[1].mount_point, PathBuf::from("/home/alice"));
        assert_eq!(
            mounts[1].lower_root,
            PathBuf::from("/home/.ecryptfs/alice/.Private")
        );
        assert!(!mounts[1].fnek_enabled);
    }

    #[test]
    fn open_ecryptfs_lower_dir_scopes_plain_and_rejects_symlinks() {
        use std::os::fd::AsRawFd;

        let base = std::env::temp_dir().join(format!(
            "ai-jail-ecryptfs-lower-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let lower = base.join("lower");
        let mapped = lower.join("mapped").join("sub");
        let outside = base.join("outside");
        std::fs::create_dir_all(&mapped).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, lower.join("escape")).unwrap();

        let plain_mount = EcryptfsMount {
            mount_point: PathBuf::from("/home/fixture"),
            lower_root: lower.clone(),
            fnek_enabled: false,
        };
        let fd = open_ecryptfs_lower_dir(
            &plain_mount,
            Path::new("/home/fixture/mapped/sub"),
        )
        .expect("plain lower subdir should open");
        let expected_meta = std::fs::metadata(&mapped).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fd_dev_ino(fd.as_raw_fd()),
            Some((expected_meta.dev(), expected_meta.ino()))
        );

        // Symlink inside lower_root must be rejected (O_NOFOLLOW).
        assert!(
            open_ecryptfs_lower_dir(
                &plain_mount,
                Path::new("/home/fixture/escape")
            )
            .is_none()
        );

        // FNEK mount opens lower_root directly even when plaintext relative
        // name does not exist in lower_root.
        let fnek_mount = EcryptfsMount {
            mount_point: PathBuf::from("/home/fnek"),
            lower_root: lower.clone(),
            fnek_enabled: true,
        };
        let fnek_fd = open_ecryptfs_lower_dir(
            &fnek_mount,
            Path::new("/home/fnek/encrypted-name-missing-in-lower"),
        )
        .expect("fnek mount should open lower_root");
        let lower_meta = std::fs::metadata(&lower).unwrap();
        assert_eq!(
            fd_dev_ino(fnek_fd.as_raw_fd()),
            Some((lower_meta.dev(), lower_meta.ino()))
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn landlock_wrapper_args_passes_ecryptfs_lower_fds_before_separator() {
        let args = landlock_wrapper_args_with_ecryptfs(
            &all_off(),
            &[],
            false,
            None,
            &[7, 9],
        );
        let sep = args.iter().position(|a| a == "--").unwrap();
        let fd7 = args
            .windows(2)
            .position(|w| w[0] == "--landlock-ecryptfs-lower-fd" && w[1] == "7")
            .unwrap();
        let fd9 = args
            .windows(2)
            .position(|w| w[0] == "--landlock-ecryptfs-lower-fd" && w[1] == "9")
            .unwrap();
        assert!(fd7 < sep && fd9 < sep);
    }
}
