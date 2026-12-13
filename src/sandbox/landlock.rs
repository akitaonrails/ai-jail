// Landlock LSM filesystem and network restrictions for Linux.
//
// Applied before seccomp (but after bwrap sets up the mount
// namespace) to restrict which paths the sandboxed process can
// read, write, and execute — even if bwrap's bind mounts expose
// them.
//
// THREAT MODEL
//
// bwrap provides mount-namespace isolation: only explicitly bound
// paths are visible inside the sandbox. Landlock adds a second,
// independent filesystem restriction layer that:
//
//  1. Survives mount-namespace escapes — if an attacker finds a
//     way to remount or move_mount (blocked by seccomp, but
//     defense-in-depth), Landlock still prevents access to paths
//     outside the allowed set.
//  2. Enforces read-only where bwrap uses ro-bind — Landlock's
//     VFS-level checks catch writes even through /proc/self/fd
//     or mmap(PROT_WRITE) on a read-only bind mount.
//  3. Restricts network (V4, kernel ≥ 6.7) — in lockdown mode,
//     denies all TCP bind/connect as defense-in-depth alongside
//     bwrap's --unshare-net.
//  4. Scopes abstract Unix sockets and signals (V6, kernel ≥ 6.12,
//     best-effort) — blocks connecting to abstract sockets created
//     outside the sandbox (e.g. the host's abstract X11 socket) and
//     signalling host processes. Below V6 this layer is absent, so the
//     backstop for those two classes then relies on bwrap's namespaces
//     (the private netns fences abstract sockets whenever network is
//     off); the pathname user bus is always a mount-namespace concern,
//     not a Landlock one.
//
// Path selection philosophy:
//  - System dirs (/usr, /etc, /opt, …) are read-only: agents
//    need compilers and libraries but must not modify them.
//  - /proc is read-write: bwrap writes /proc/self/uid_map
//    during namespace setup. Individual /proc files are further
//    restricted by the kernel's own permission checks.
//  - /dev is read-write: bwrap creates a minimal private /dev
//    (null, zero, random, urandom, tty). GPU passthrough needs
//    write access to /dev/nvidia*, /dev/dri/*, and /dev/dxg on WSL2.
//  - /tmp is read-write: language runtimes and build tools
//    create temporary files here.
//  - $HOME is a tmpfs: Landlock allows writes because the real
//    home is hidden; individual dotdirs are bind-mounted ro/rw
//    by bwrap (Landlock defers to the stricter of the two).
//  - Project dir is read-write (normal) or read-only (lockdown):
//    the primary work directory for the AI agent.
//  - In lockdown mode, the allowed set is minimal: system ro,
//    /proc + /dev + /tmp rw, project ro. No $HOME, no dotdirs,
//    no Docker, no GPU, no display.

use crate::config::Config;
#[cfg(test)]
use crate::config::MapSpec;
use crate::output;
use landlock::{
    ABI, Access, AccessFs, AccessNet, NetPort, PathBeneath, Ruleset,
    RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, path_beneath_rules,
};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

const ABI_VERSION: ABI = ABI::V3;
const ABI_NET: ABI = ABI::V4;

pub fn apply(
    config: &Config,
    project_dir: &Path,
    mounted_ro_paths: &[PathBuf],
    mounted_rw_paths: &[PathBuf],
    ecryptfs_lower_fds: &[OwnedFd],
    verbose: bool,
) -> Result<(), String> {
    if !config.landlock_enabled() {
        if config.lockdown_enabled() {
            return Err("Landlock cannot be disabled in lockdown mode".into());
        }
        if verbose {
            output::verbose("Landlock: disabled by config/flag");
        }
        return Ok(());
    }

    let (ro_paths, rw_paths) = collect_landlock_paths(
        config,
        project_dir,
        mounted_ro_paths,
        mounted_rw_paths,
        verbose,
    );

    let fs_result = match do_apply(&ro_paths, &rw_paths, ecryptfs_lower_fds) {
        Ok(status) => match status {
            RulesetStatus::FullyEnforced => {
                output::info("Landlock: fully enforced");
                Ok(())
            }
            RulesetStatus::PartiallyEnforced => {
                if config.lockdown_enabled() {
                    Err("Landlock: partially enforced \
                         in lockdown mode"
                        .into())
                } else {
                    output::info(
                        "Landlock: partially enforced \
                         (kernel lacks some features)",
                    );
                    Ok(())
                }
            }
            RulesetStatus::NotEnforced => {
                if config.lockdown_enabled() {
                    Err("Landlock: not enforced in \
                         lockdown mode \
                         (kernel too old, bwrap-only)"
                        .into())
                } else {
                    output::warn(
                        "Landlock: not enforced \
                         (kernel too old, bwrap-only)",
                    );
                    Ok(())
                }
            }
        },
        Err(e) => {
            if config.lockdown_enabled() {
                Err(format!(
                    "Landlock: failed to apply in \
                     lockdown mode ({e})"
                ))
            } else {
                output::warn(&format!(
                    "Landlock: failed to apply ({e}), \
                     falling back to bwrap-only"
                ));
                Ok(())
            }
        }
    };
    fs_result?;

    // V4 network rules are stacked as a separate ruleset so
    // filesystem enforcement is preserved on kernels without
    // V4 support.
    apply_net_rules(config, &rw_paths, verbose)?;

    // V6 scope rules (abstract Unix sockets + signals) are stacked as a
    // third best-effort ruleset so the fs (V3) and net (V4) layers are
    // preserved on kernels without V6.
    apply_scope_rules(&rw_paths, verbose)
}

/// Stack the Landlock V6 scope ruleset: restrict connecting to abstract Unix
/// sockets created outside the sandbox, and sending signals to processes
/// outside it (advisory GHSA-frgp-q3qc-g78p). This is the layer that makes the
/// documented "backstop that survives mount-namespace escapes" claim true for
/// the abstract-socket and signal classes — without it, `--x11`/`--network`
/// left the host's abstract X11 socket reachable and `--systemd-user` left host
/// signalling open.
///
/// Best-effort and non-fatal, unlike the fs ruleset: ABI V6 is very new
/// (kernel ≥ 6.12), and `--lockdown` must keep working on the far more common
/// older kernels where fs (V3) and net (V4) still enforce and the private
/// netns already fences abstract sockets. So a kernel without V6 logs and
/// continues even in lockdown. Intra-sandbox sockets and signals are
/// unaffected; only crossing the sandbox boundary is scoped.
fn apply_scope_rules(
    rw_paths: &[PathBuf],
    verbose: bool,
) -> Result<(), String> {
    // This is a separate stacked ruleset, and a Landlock layer that does not
    // handle LANDLOCK_ACCESS_FS_REFER forbids every cross-directory rename/link
    // for the restricted process (EXDEV) — even when another layer allows it.
    // So this scope layer must also handle Refer and grant it on the same
    // writable paths the fs ruleset does, or it would re-break reparenting
    // (rustc's temp→deps rename, rustup, atomic saves). Refer is granted only
    // on rw_paths, never on read-only paths, so reparenting into or out of a
    // read-only/denied tree stays blocked. Best-effort: on kernels without
    // Refer (< ABI v2) it is dropped, matching the pre-v2 "reparent denied"
    // behavior; on kernels without scope (< V6) the scope part is dropped.
    let result = Ruleset::default()
        .handle_access(AccessFs::Refer)
        .and_then(|r| r.scope(Scope::AbstractUnixSocket | Scope::Signal))
        .and_then(landlock::Ruleset::create)
        .and_then(|created| {
            created
                .add_rules(path_beneath_rules(rw_paths, AccessFs::Refer))?
                .restrict_self()
        });

    match result {
        Ok(status) => {
            if verbose {
                let enforced = match status.ruleset {
                    RulesetStatus::FullyEnforced => "fully enforced",
                    RulesetStatus::PartiallyEnforced => "partially enforced",
                    RulesetStatus::NotEnforced => "not enforced (kernel < V6)",
                };
                output::verbose(&format!("Landlock V6 scope: {enforced}"));
            }
            Ok(())
        }
        // Never fatal, even in lockdown: see the function doc.
        Err(e) => {
            if verbose {
                output::verbose(&format!("Landlock V6 scope: skipped ({e})"));
            }
            Ok(())
        }
    }
}

/// Resolve the read-only and read-write path sets for the active mode,
/// computed once in `apply` so that the fs, net, and scope rulesets all grant
/// `AccessFs::Refer` on the same writable paths.
fn collect_landlock_paths(
    config: &Config,
    project_dir: &Path,
    mounted_ro_paths: &[PathBuf],
    mounted_rw_paths: &[PathBuf],
    verbose: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    if config.lockdown_enabled() {
        collect_lockdown_paths(config, project_dir, verbose)
    } else {
        collect_normal_paths_with_mounted_paths(
            config,
            project_dir,
            mounted_ro_paths,
            mounted_rw_paths,
            verbose,
        )
    }
}

/// Build and apply the filesystem (V3) ruleset: read-only rules on `ro_paths`,
/// read-write (all access, including `Refer`) on `rw_paths`. `handle_access`
/// covers every filesystem right, so any operation not granted by a rule is
/// denied — an allowlist, not a blocklist. The net (V4) and scope (V6) layers
/// are stacked separately by `apply` so a V3-only kernel still enforces this.
fn do_apply(
    ro_paths: &[PathBuf],
    rw_paths: &[PathBuf],
    ecryptfs_lower_fds: &[OwnedFd],
) -> Result<RulesetStatus, landlock::RulesetError> {
    let access_all = AccessFs::from_all(ABI_VERSION);
    let access_read = AccessFs::from_read(ABI_VERSION);

    let mut created = Ruleset::default()
        .handle_access(access_all)?
        .create()?
        .add_rules(path_beneath_rules(ro_paths, access_read))?
        .add_rules(path_beneath_rules(rw_paths, access_all))?;
    // #243: eCryptfs opens the lower directory under the caller's credentials
    // during readdir. Grant ReadDir only on the host-opened lower directory
    // descriptors (which stay unmounted in the sandbox and are closed before
    // exec).
    for fd in ecryptfs_lower_fds {
        created = created.add_rule(PathBeneath::new(fd, AccessFs::ReadDir))?;
    }
    let status = created.restrict_self()?;

    Ok(status.ruleset)
}

/// Apply Landlock V4 (kernel ≥ 6.7) network restrictions.
///
/// In lockdown mode with no allowed ports: handle BindTcp +
/// ConnectTcp but add NO port rules → all TCP is denied. This
/// is defense-in-depth alongside bwrap's --unshare-net. The one
/// exception is filtered egress (`--allow-host`): the ruleset then
/// allows ConnectTcp to the in-sandbox proxy bridge's fixed port, or
/// the child could not reach its only endpoint (the port is safe to
/// name -- inside the private netns it exists only on loopback).
///
/// In lockdown mode with allowed ports: handle BindTcp +
/// ConnectTcp and add NetPort rules for each allowed port
/// (ConnectTcp only). Unlisted ports are denied. bwrap's
/// --unshare-net is skipped so the sandbox shares the host
/// network stack (otherwise allowed ports would be unreachable).
///
/// In normal mode: no network restrictions via Landlock.
///
/// Best-effort when no user ports are configured: silently skipped if
/// the kernel lacks V4 support (--unshare-net provides the isolation).
/// The filtered-mode bridge port does not change this: its rule is
/// best-effort too, because the private netns stays up as the fence.
///
/// Hard-fail when allowed ports are configured but V4 is
/// unavailable: --unshare-net was already skipped so there
/// would be no network restriction at all, violating lockdown's
/// security guarantee.
///
/// LIMITATION: Landlock V4 only covers TCP. When allowed ports
/// are configured, --unshare-net is skipped and UDP/ICMP traffic
/// is unrestricted. Seccomp blocks raw/packet sockets (the netlink route
/// exception for getifaddrs() never applies in lockdown) but
/// regular UDP datagrams can still be sent and received.
fn apply_net_rules(
    config: &Config,
    rw_paths: &[PathBuf],
    verbose: bool,
) -> Result<(), String> {
    if !config.lockdown_enabled() {
        return Ok(());
    }

    let net_access = AccessNet::from_all(ABI_NET);
    if net_access.is_empty() {
        return Ok(());
    }

    let user_ports = config.allow_tcp_ports();
    // Filtered egress adds the in-sandbox proxy bridge's fixed port to
    // the ConnectTcp allow set, or lockdown would deny the child its
    // only reachable endpoint. Port-scoped and safe: inside the private
    // netns that port exists only on loopback, where the bridge
    // listens, and every other TCP operation stays denied.
    let allowed = allowed_connect_ports(config);

    // This stacked layer must also handle+grant Refer on the writable paths,
    // or it forbids every cross-directory rename/link under lockdown (EXDEV):
    // a Landlock layer that omits Refer blocks reparenting even when the fs
    // layer allows it. Granted only on rw_paths (never read-only), so moving
    // into/out of a read-only tree stays denied.
    let result = Ruleset::default()
        .handle_access(net_access)
        .and_then(|r| r.handle_access(AccessFs::Refer))
        .and_then(landlock::Ruleset::create)
        .and_then(|r| {
            let mut created =
                r.add_rules(path_beneath_rules(rw_paths, AccessFs::Refer))?;
            for &port in &allowed {
                created = created
                    .add_rule(NetPort::new(port, AccessNet::ConnectTcp))?;
            }
            for &port in allowed_bind_ports(config) {
                created =
                    created.add_rule(NetPort::new(port, AccessNet::BindTcp))?;
            }
            created.restrict_self()
        });

    match result {
        Ok(status) => {
            let enforced = match status.ruleset {
                RulesetStatus::FullyEnforced => "fully enforced",
                RulesetStatus::PartiallyEnforced => "partially enforced",
                RulesetStatus::NotEnforced => "not enforced",
            };

            // Only the user's own --allow-tcp-port entries make V4
            // mandatory: those skip --unshare-net, so without V4 there
            // would be no network restriction at all. The filtered-mode
            // bridge port does not -- the private netns stays up and is
            // the real fence, so its rule rides along best-effort.
            if !user_ports.is_empty() {
                match status.ruleset {
                    RulesetStatus::FullyEnforced => {}
                    _ => {
                        return Err(format!(
                            "Landlock V4 net: {enforced} \
                             — cannot guarantee port \
                             allowlist (--unshare-net \
                             was skipped)"
                        ));
                    }
                }
            }

            if verbose {
                if allowed.is_empty() {
                    output::verbose(&format!(
                        "Landlock V4 net: {enforced} \
                         (lockdown, all TCP denied)"
                    ));
                } else {
                    output::verbose(&format!(
                        "Landlock V4 net: {enforced} \
                         (lockdown, allowed ports: \
                         {allowed:?})"
                    ));
                }
            }
            Ok(())
        }
        Err(e) => {
            if !user_ports.is_empty() {
                Err(format!(
                    "Landlock V4 required for \
                     --allow-tcp-port but unavailable \
                     ({e}). Cannot enforce port \
                     allowlist without network \
                     namespace — refusing to start"
                ))
            } else {
                if verbose {
                    output::verbose(
                        "Landlock V4 net: unavailable \
                         (kernel < 6.7, using \
                         --unshare-net only)",
                    );
                }
                Ok(())
            }
        }
    }
}

/// TCP ports the lockdown net ruleset allows ConnectTcp to: the user's
/// `--allow-tcp-port` entries plus, in filtered-egress mode, the
/// in-sandbox proxy bridge port (see apply_net_rules), plus every
/// `--forward-port` -- each has a bridge on in-sandbox loopback, and
/// like the proxy bridge port it names nothing else inside the netns --
/// plus every `--publish-port`, so the agent can reach its own service.
fn allowed_connect_ports(config: &Config) -> Vec<u16> {
    let mut ports = config.allow_tcp_ports().to_vec();
    if config.network_mode() == crate::config::NetworkMode::Filtered {
        ports.push(crate::proxy::BRIDGE_PORT);
    }
    ports.extend_from_slice(config.forward_ports());
    ports.extend_from_slice(config.publish_ports());
    ports
}

/// TCP ports the lockdown net ruleset allows BindTcp to: every
/// `--publish-port`, where the jailed service must listen for the
/// publish bridge to reach it. Inside the private netns the port is only
/// reachable on loopback and through that bridge.
fn allowed_bind_ports(config: &Config) -> &[u16] {
    config.publish_ports()
}

/// Lockdown paths: minimal set for a read-only sandbox.
///
/// Only system libraries (ro), /proc + /dev + /tmp (rw), and the
/// project directory (ro) are accessible. This prevents the agent
/// from writing anywhere except /tmp, so it cannot persist
/// backdoors, modify configs, or exfiltrate data to disk.
fn collect_lockdown_paths(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut ro = Vec::new();
    let mut rw = Vec::new();

    // Root filesystem: read-only (bwrap needs "/" to set up mount
    // namespaces via `mount --make-rslave /`).  This covers all
    // subdirectories, so individual system paths below are technically
    // redundant but kept for documentation.
    ro.push(PathBuf::from("/"));

    // System paths: read-only
    for p in &[
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/sys",
        "/run",
    ] {
        ro.push(PathBuf::from(p));
    }
    if verbose {
        output::verbose("Landlock lockdown: system ro");
    }

    // /proc: read-write — bwrap writes /proc/self/uid_map
    // during user-namespace setup. The kernel's own permission
    // model further restricts what /proc files are accessible
    // (e.g. /proc/kcore, /proc/sysrq-trigger are root-only).
    rw.push(PathBuf::from("/proc"));
    // /dev: read-write — bwrap creates a minimal private /dev
    // with null, zero, random, urandom, tty. Write access is
    // needed for PTY allocation and /dev/null output.
    rw.push(PathBuf::from("/dev"));

    // /tmp: read-write — the only user-writable location in
    // lockdown. Build tools, language runtimes, and package
    // managers all need scratch space for temp files.
    rw.push(PathBuf::from("/tmp"));
    if verbose {
        output::verbose("Landlock lockdown: /proc, /dev, /tmp rw");
    }

    // Project: read-only — the agent can read source code but
    // cannot modify it, write backdoors, or alter build configs.
    ro.push(project_dir.to_path_buf());
    if verbose {
        output::verbose(&format!(
            "Landlock lockdown: {} ro",
            project_dir.display()
        ));
    }

    if let Some(paths) =
        super::discover_git_worktree_paths(config, project_dir, verbose)
    {
        for path in paths.unique_paths() {
            if verbose {
                output::verbose(&format!(
                    "Landlock lockdown: git worktree {} ro",
                    path.display()
                ));
            }
            ro.push(path);
        }
    }

    (ro, rw)
}

/// Normal-mode paths: broader access for day-to-day development.
///
/// The agent can read system libraries, write to /tmp and the
/// project directory, and access home dotdirs needed by dev tools
/// (mise, npm, cargo, etc.). Optional passthrough for Docker,
/// GPU, and display sockets is controlled by config flags.
///
/// Extra user maps arrive as `mounted_ro_paths` / `mounted_rw_paths`:
/// destinations already mounted by bwrap, forwarded through opaque
/// internal flags. They must never be reparsed as public map specs.
///
/// Security invariant: even with broad Landlock access, bwrap's
/// mount namespace hides paths not explicitly bind-mounted. The
/// two layers are complementary — Landlock prevents writes to
/// ro-bind-mounted paths, bwrap prevents access to unmounted
/// paths.
fn collect_normal_paths_with_mounted_paths(
    config: &Config,
    project_dir: &Path,
    mounted_ro_paths: &[PathBuf],
    mounted_rw_paths: &[PathBuf],
    verbose: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let home = super::home_dir();
    let browser_mode = config.browser_profile().is_some();
    let private_home = browser_mode || config.private_home_enabled();
    let mut ro = Vec::new();
    let mut rw = Vec::new();

    // Root filesystem: read-only (bwrap needs "/" to set up mount
    // namespaces via `mount --make-rslave /`).  This covers all
    // subdirectories, so individual system paths below are technically
    // redundant but kept for documentation.
    ro.push(PathBuf::from("/"));

    // System paths: read-only
    for p in &[
        "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/sys",
        "/run",
    ] {
        ro.push(PathBuf::from(p));
    }
    if verbose {
        output::verbose("Landlock: system paths ro");
    }

    // Writable system paths
    // /proc must be rw: bwrap writes /proc/self/uid_map for
    // namespace setup; /proc/self/fd is used for fd passing.
    // /tmp must be rw: compilers, language runtimes, and
    // package managers create temp files and sockets here.
    // /dev must be rw: PTY allocation, /dev/null output, and
    // optional GPU device access.
    rw.push(PathBuf::from("/proc"));
    rw.push(PathBuf::from("/tmp"));
    rw.push(PathBuf::from("/dev"));
    if verbose {
        output::verbose("Landlock: /proc, /tmp, /dev rw");
    }

    // /dev/shm: shared memory for IPC. Some runtimes (Chrome/
    // Electron, Node.js workers) need this for shared memory
    // segments. Only added if it exists on the host.
    let shm = PathBuf::from("/dev/shm");
    if shm.is_dir() {
        rw.push(shm);
    }

    // Project directory: browsers only need read access. Normal
    // agent sessions keep write access so they can edit source.
    if browser_mode {
        ro.push(project_dir.to_path_buf());
    } else {
        rw.push(project_dir.to_path_buf());
    }
    if verbose {
        output::verbose(&format!(
            "Landlock: {} {}",
            project_dir.display(),
            if browser_mode { "ro" } else { "rw" }
        ));
    }

    // $HOME: read-write.  Inside the sandbox $HOME is a tmpfs,
    // so this allows tools (mise, gem, etc.) to create dirs.
    // bwrap ro-bind mounts for individual dotdirs still prevent
    // writes to those — filesystem permissions override Landlock.
    rw.push(home.clone());
    if verbose {
        output::verbose("Landlock: $HOME rw");
    }

    // Home dotdirs: classified as ro or rw based on DOTDIR_RW /
    // DOTDIR_DENY lists in sandbox/mod.rs. Dirs like .cargo,
    // .npm, .local/share are rw (caches, tool state). Dirs like
    // .ssh, .gnupg are denied entirely (never bind-mounted by
    // bwrap, so Landlock allowing them is moot — but we still
    // skip them for defense-in-depth). Everything else is ro.
    if !private_home {
        let exempt = super::dotdir_exemptions(config);
        collect_home_paths(
            &home,
            &config.hide_dotdirs,
            &exempt,
            &mut ro,
            &mut rw,
            verbose,
        );
    }

    if let Some(path) = super::browser_state_dir(config) {
        if verbose {
            output::verbose(&format!(
                "Landlock: browser profile {} rw",
                path.display()
            ));
        }
        rw.push(path);
    }

    // Pictures: read-only when enabled
    if !browser_mode && config.pictures_enabled() {
        let pics = home.join("Pictures");
        if pics.is_dir() {
            if verbose {
                output::verbose("Landlock: ~/Pictures ro");
            }
            ro.push(pics);
        }
    }

    // SSH agent socket: read-write when --ssh is enabled
    if !browser_mode
        && config.ssh_enabled()
        && let Ok(sock) = std::env::var("SSH_AUTH_SOCK")
    {
        let sock_path = PathBuf::from(&sock);
        if sock_path.exists() {
            if verbose {
                output::verbose(&format!(
                    "Landlock: SSH_AUTH_SOCK {} rw",
                    sock_path.display()
                ));
            }
            if let Some(parent) = sock_path.parent() {
                rw.push(parent.to_path_buf());
            }
        }
    }
    if private_home && !browser_mode && config.ssh_enabled() {
        let ssh_dir = home.join(".ssh");
        if ssh_dir.is_dir() {
            if verbose {
                output::verbose("Landlock: ~/.ssh ro");
            }
            ro.push(ssh_dir);
        }
    }

    // $HOME/.local: read-write — mise, pipx, and other tools
    // store binaries and state here.
    let dot_local = home.join(".local");
    if !private_home && dot_local.is_dir() {
        if verbose {
            output::verbose("Landlock: ~/.local rw");
        }
        rw.push(dot_local);
    }

    // File-shaped harness state needs an explicit Landlock write allowance;
    // directory state is already covered by the normal home rules.
    if !private_home && config.agent_state_enabled() {
        for state in
            config
                .effective_harnesses()
                .into_iter()
                .flat_map(|harness| {
                    crate::authority_inventory::resolve_harness_state(
                        harness,
                        crate::authority_inventory::LocationBasis::Home,
                        crate::authority_inventory::Platform::Linux,
                        &home,
                    )
                })
        {
            if !matches!(
                state.authority.exposure,
                crate::authority_inventory::ExposureMode::HarnessState {
                    kind: crate::authority_inventory::StateKind::File,
                    ..
                }
            ) || super::is_dotdir_denied(
                crate::authority_inventory::state_hide_scope(state.authority),
                &config.hide_dotdirs,
                &[],
            ) || !state.path.is_file()
            {
                continue;
            }
            if verbose {
                output::verbose(&format!(
                    "Landlock: {} rw",
                    state.path.display()
                ));
            }
            rw.push(state.path);
        }
    }

    // claude_dir: read-write — custom directory for Claude Code
    // configuration (CLAUDE.md, settings, etc.). Specified via
    // --claude-dir flag or config. Must be writable so the
    // agent can read/write its configuration files.
    if let Some(dir) = &config.claude_dir
        && super::path_exists(dir)
    {
        if verbose {
            output::verbose(&format!(
                "Landlock: claude-dir {} rw",
                dir.display()
            ));
        }
        rw.push(dir.clone());
    }

    // $HOME/.gitconfig and $HOME/.gitignore: read-only — git needs user.name,
    // user.email, and ignore settings for commits, but the agent must not
    // modify the user's git identity, credential helpers, or ignore defaults.
    for filename in [".gitconfig", ".gitignore"] {
        let git_file = home.join(filename);
        if !private_home && git_file.is_file() {
            if verbose {
                output::verbose(&format!("Landlock: ~/{filename} ro"));
            }
            ro.push(git_file);
        }
    }
    // XDG-style global git settings dir: $XDG_CONFIG_HOME/git/{config,ignore,...}
    // (defaults to $HOME/.config/git when XDG_CONFIG_HOME is unset).
    // Single read-only hierarchy covers all the files Git looks for there.
    let xdg_git = super::xdg_config_home().join("git");
    if !private_home && xdg_git.is_dir() {
        if verbose {
            output::verbose(&format!("Landlock: {} ro", xdg_git.display()));
        }
        ro.push(xdg_git);
    }

    if !browser_mode
        && let Some(paths) =
            super::discover_git_worktree_paths(config, project_dir, verbose)
    {
        ro.push(paths.common_dir);
        rw.push(paths.git_dir);
    }

    // Extra user mounts: --rw-map and --ro-map from CLI/config.
    // These extend the sandbox with user-specified destinations.
    // Missing paths are skipped with a warning (never crash on missing).
    if !browser_mode {
        for destination in mounted_rw_paths {
            if super::path_exists(destination) {
                rw.push(destination.clone());
            } else {
                output::warn(&format!(
                    "Landlock: rw map {} not found, skipping",
                    destination.display()
                ));
            }
        }
        // NOTE: a read-only map destination inside the project dir cannot
        // be enforced by Landlock — access rights are unioned across rules
        // with no deny semantics, so the project's read-write rule always
        // wins for its subtree. The bwrap read-only bind enforces it; this
        // rule still covers destinations outside the project.
        for destination in mounted_ro_paths {
            if super::path_exists(destination) {
                ro.push(destination.clone());
            } else {
                output::warn(&format!(
                    "Landlock: ro map {} not found, skipping",
                    destination.display()
                ));
            }
        }
        // Overlay maps need read-write here: Landlock runs INSIDE the
        // bwrap sandbox (via --landlock-exec), where the destination is
        // already an overlayfs mount. Writing there lands in the upper
        // layer, never the original — so granting rw is both required
        // for the feature to work and safe for the source directory.
        for p in &config.overlay_maps {
            if super::path_exists(p) {
                rw.push(p.clone());
            } else {
                output::warn(&format!(
                    "Landlock: overlay map {} not found, skipping",
                    p.display()
                ));
            }
        }
        if verbose
            && (!mounted_rw_paths.is_empty() || !mounted_ro_paths.is_empty())
        {
            output::verbose("Landlock: extra maps");
        }
    }

    // Docker socket: read-write — allows the agent to build and
    // run containers. This is a deliberate trust extension: the
    // Docker socket grants effective root on the host. Opt-in only
    // (issue #88): exposed solely via --docker / `no_docker = false`,
    // never by default.
    if config.docker_enabled()
        && let Some(sock) = super::docker_socket()
    {
        if verbose {
            output::verbose("Landlock: docker socket rw");
        }
        rw.push(sock);
    }

    // Tailscale socket: read-write — Landlock runs INSIDE the bwrap
    // sandbox, which bind-mounts the socket when --tailscale is set;
    // without a matching FS rule here every access to the (visible)
    // socket is denied and the feature silently breaks. Mirrors the
    // Docker socket rule above.
    if config.tailscale_enabled() {
        collect_tailscale_path(
            &mut rw,
            Path::new(super::bwrap::TAILSCALE_SOCKET),
            verbose,
        );
    }

    // GPU devices: read-write — needed for CUDA/OpenCL/Vulkan
    // workloads, including /dev/dxg on WSL2.
    // Controlled by --no-gpu config flag.
    if config.gpu_enabled() {
        collect_gpu_paths(&mut rw, verbose);
    }

    // KVM: read-write — bwrap binds /dev/kvm when --kvm is set, and
    // landlock_wrapper_args forwards the flag here. The /dev rule above
    // already covers the node; this one keeps KVM usable if that rule is
    // ever narrowed.
    if config.kvm_enabled() {
        let kvm = PathBuf::from("/dev/kvm");
        if super::path_exists(&kvm) {
            if verbose {
                output::verbose("Landlock: kvm /dev/kvm rw");
            }
            rw.push(kvm);
        }
    }

    // Display runtime: only the selected Wayland socket is exposed.
    if config.display_enabled()
        && let Ok(xdg_dir) = std::env::var("XDG_RUNTIME_DIR")
    {
        let xdg_path = PathBuf::from(&xdg_dir);
        if super::bwrap::is_safe_xdg_runtime(&xdg_path)
            && let Ok(wayland) = std::env::var("WAYLAND_DISPLAY")
            && let Ok(runtime) = xdg_path.canonicalize()
            && Path::new(&wayland).components().count() == 1
        {
            let socket = runtime.join(wayland);
            use std::os::unix::fs::FileTypeExt;
            if socket
                .symlink_metadata()
                .map(|metadata| metadata.file_type().is_socket())
                .unwrap_or(false)
            {
                if verbose {
                    output::verbose(&format!(
                        "Landlock: Wayland socket {} rw",
                        socket.display()
                    ));
                }
                rw.push(socket);
            }
        }
    }

    // Audio: read-write — Landlock runs INSIDE the bwrap sandbox, which
    // bind-mounts the PipeWire/PulseAudio sockets when --audio is set;
    // without matching rules here every access to the (visible) sockets
    // is denied and audio silently breaks. Mirrors the Wayland socket
    // rule above; /dev/snd covers pure-ALSA setups. Parent directories
    // need no explicit grant: the root read-only rule already permits
    // traversal down to these paths.
    if config.audio_enabled() {
        for socket in super::bwrap::audio_socket_paths() {
            if verbose {
                output::verbose(&format!(
                    "Landlock: audio socket {} rw",
                    socket.display()
                ));
            }
            rw.push(socket);
        }
        let snd = PathBuf::from("/dev/snd");
        if super::path_exists(&snd) {
            if verbose {
                output::verbose("Landlock: audio /dev/snd rw");
            }
            rw.push(snd);
        }
    }

    // systemd --user bus: dangerous opt-in. When display passthrough is off,
    // bwrap only exposes the narrow user-bus sockets; Landlock must allow the
    // sockets and their parents so `systemd-run --user` can connect. Display
    // mode already grants the whole XDG runtime dir above. Never added in
    // lockdown because collect_lockdown_paths does not call this function.
    if config.systemd_user_enabled() && !browser_mode {
        for path in systemd_user_paths() {
            if super::path_exists(&path) {
                if verbose {
                    output::verbose(&format!(
                        "Landlock: systemd-user {} rw",
                        path.display()
                    ));
                }
                rw.push(path.clone());
                if let Some(parent) = path.parent() {
                    rw.push(parent.to_path_buf());
                }
            }
        }
    }

    // bwrap binary: read+execute — Landlock's from_read()
    // includes execute permission. Without this, the initial
    // bwrap exec would fail after Landlock restricts the
    // process.
    if let Ok(bwrap) = super::bwrap::bwrap_binary_path() {
        if verbose {
            output::verbose(&format!("Landlock: bwrap {} ro", bwrap.display()));
        }
        ro.push(bwrap);
    }

    (ro, rw)
}

fn systemd_user_paths() -> Vec<PathBuf> {
    let Ok(xdg_dir) = std::env::var("XDG_RUNTIME_DIR") else {
        return vec![];
    };
    let xdg_path = PathBuf::from(xdg_dir);
    super::bwrap::SYSTEMD_USER_SUBPATHS
        .iter()
        .map(|sub| xdg_path.join(sub))
        .collect()
}

/// Classify home dotdirs into read-only or read-write.
///
/// Sensitive dirs (DOTDIR_DENY: .ssh, .gnupg, etc.) and user-specified
/// hide_dotdirs are skipped entirely — bwrap never bind-mounts them, so
/// they are invisible inside the sandbox. Writable dirs (DOTDIR_RW: .cargo,
/// .npm, .cache, etc.) are tool caches that agents legitimately modify.
/// Everything else defaults to read-only (safe to read config
/// from but not modify).
fn collect_home_paths(
    home: &Path,
    hide_dotdirs: &[String],
    exempt: &[&str],
    ro: &mut Vec<PathBuf>,
    rw: &mut Vec<PathBuf>,
    verbose: bool,
) {
    let entries = match std::fs::read_dir(home) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with('.') || name_str == "." || name_str == ".." {
            continue;
        }

        let path = entry.path();
        if !path.is_dir() {
            continue;
        }

        if super::is_dotdir_denied(&name_str, hide_dotdirs, exempt) {
            continue;
        }

        if super::DOTDIR_RW.contains(&name_str.as_ref()) {
            if verbose {
                output::verbose(&format!("Landlock: ~/{name_str} rw"));
            }
            rw.push(path);
        } else {
            if verbose {
                output::verbose(&format!("Landlock: ~/{name_str} ro"));
            }
            ro.push(path);
        }
    }
}

/// Grant rw access to the Tailscale control socket when it exists.
/// Split out with the socket path as a parameter so tests can
/// exercise it with a temp file (the real socket rarely exists on
/// build machines). Missing socket → skip silently, matching the
/// bwrap mount discovery.
fn collect_tailscale_path(rw: &mut Vec<PathBuf>, sock: &Path, verbose: bool) {
    if super::path_exists(sock) {
        if verbose {
            output::verbose("Landlock: tailscale socket rw");
        }
        rw.push(sock.to_path_buf());
    }
}

/// Grant rw access to GPU device nodes.
///
/// Covers NVIDIA (/dev/nvidia0, /dev/nvidiactl, /dev/nvidia-uvm,
/// etc.), DRI (/dev/dri/card*, /dev/dri/renderD*), and WSL2 (/dev/dxg). These are
/// needed for CUDA, OpenCL, and Vulkan workloads that some AI
/// agents run (e.g. local model inference). Note: AMD RDNA GPUs
/// are accessed through DRI, not separate device nodes.
fn collect_gpu_paths(rw: &mut Vec<PathBuf>, verbose: bool) {
    if let Ok(entries) = std::fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("nvidia") {
                let p = entry.path();
                if verbose {
                    output::verbose(&format!(
                        "Landlock: gpu {} rw",
                        p.display()
                    ));
                }
                rw.push(p);
            }
        }
    }

    let dri = PathBuf::from("/dev/dri");
    if super::path_exists(&dri) {
        if verbose {
            output::verbose("Landlock: gpu /dev/dri rw");
        }
        rw.push(dri);
    }

    let dxg = PathBuf::from(super::WSL_GPU_DEVICE);
    if super::is_wsl_gpu_device(&dxg) {
        if verbose {
            output::verbose("Landlock: gpu /dev/dxg rw");
        }
        rw.push(dxg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::test_support::linked_worktree_fixture;
    use crate::test_utils::{ENV_LOCK, EnvVarGuard};
    use std::io::Write;

    fn create_linked_worktree_fixture()
    -> crate::sandbox::test_support::LinkedWorktreeFixture {
        linked_worktree_fixture("landlock-worktree")
    }

    /// Test convenience: derive mounted map destinations from the
    /// config the way the outer bwrap process would, then collect.
    /// Production code receives destinations via opaque internal
    /// flags instead (see `collect_normal_paths_with_mounted_paths`).
    fn collect_normal_paths(
        config: &Config,
        project_dir: &Path,
        verbose: bool,
    ) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let (mounted_ro, mounted_rw): (Vec<PathBuf>, Vec<PathBuf>) =
            if config.browser_profile().is_some() {
                (Vec::new(), Vec::new())
            } else {
                (
                    config
                        .ro_maps
                        .iter()
                        .filter_map(|p| MapSpec::parse_validated(p, "ro"))
                        .map(|spec| spec.destination)
                        .collect(),
                    config
                        .rw_maps
                        .iter()
                        .filter_map(|p| MapSpec::parse_validated(p, "rw"))
                        .map(|spec| spec.destination)
                        .collect(),
                )
            };
        collect_normal_paths_with_mounted_paths(
            config,
            project_dir,
            &mounted_ro,
            &mounted_rw,
            verbose,
        )
    }

    #[test]
    fn apply_disabled_is_noop() {
        let config = Config {
            no_landlock: Some(true),
            ..Config::default()
        };
        // Should return without error or panic
        assert!(
            apply(&config, Path::new("/tmp"), &[], &[], &[], false).is_ok()
        );
    }

    #[test]
    fn apply_enabled_does_not_panic() {
        let config = Config::default();
        assert!(config.landlock_enabled());
        // On kernels without landlock this prints a warning;
        // on kernels with landlock it enforces rules.
        // Either way it must not panic.
        assert!(
            apply(&config, Path::new("/tmp"), &[], &[], &[], false).is_ok()
        );
    }

    #[test]
    fn apply_lockdown_does_not_panic() {
        let config = Config {
            lockdown: Some(true),
            ..Config::default()
        };
        let _ = apply(&config, Path::new("/tmp"), &[], &[], &[], false);
    }

    #[test]
    fn lockdown_rejects_disabled_landlock() {
        let config = Config {
            lockdown: Some(true),
            no_landlock: Some(true),
            ..Config::default()
        };
        assert!(
            apply(&config, Path::new("/tmp"), &[], &[], &[], false).is_err()
        );
    }

    #[test]
    fn lockdown_paths_project_is_readonly() {
        let project = PathBuf::from("/home/user/project");
        let (ro, rw) =
            collect_lockdown_paths(&Config::default(), &project, false);
        assert!(ro.contains(&project), "project must be in ro list");
        assert!(!rw.contains(&project), "project must not be in rw list");
    }

    #[test]
    fn lockdown_paths_tmp_is_writable() {
        let (_, rw) = collect_lockdown_paths(
            &Config::default(),
            Path::new("/tmp/proj"),
            false,
        );
        assert!(rw.contains(&PathBuf::from("/tmp")));
    }

    #[test]
    fn lockdown_paths_dev_is_writable() {
        let (ro, rw) = collect_lockdown_paths(
            &Config::default(),
            Path::new("/tmp/proj"),
            false,
        );
        assert!(rw.contains(&PathBuf::from("/dev")));
        assert!(!ro.contains(&PathBuf::from("/dev")));
    }

    #[test]
    fn normal_paths_project_is_writable() {
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-proj");
        let (_, rw) = collect_normal_paths(&config, &project, false);
        assert!(rw.contains(&project), "project must be in rw list");
    }

    #[test]
    fn browser_paths_project_is_readonly() {
        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("hard".into()),
            no_gpu: Some(true),
            no_docker: Some(true),
            ..Config::default()
        };
        let project = PathBuf::from("/tmp/test-proj");
        let (ro, rw) = collect_normal_paths(&config, &project, false);
        assert!(ro.contains(&project), "browser project must be ro");
        assert!(!rw.contains(&project), "browser project must not be rw");
    }

    #[test]
    fn browser_soft_paths_include_persistent_state_rw() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-landlock-browser-home-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&home);
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("soft".into()),
            no_gpu: Some(true),
            no_docker: Some(true),
            ..Config::default()
        };
        let state = super::super::browser_state_dir(&config).unwrap();
        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(rw.contains(&state));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn normal_paths_root_is_readable() {
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let (ro, _) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(
            ro.contains(&PathBuf::from("/")),
            "/ must be in ro list so bwrap can set up mount namespaces"
        );
    }

    #[test]
    fn inventory_file_state_receives_landlock_write_permission() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-landlock-inventory-file-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let file_state = crate::authority_inventory::resolve_harness_state(
            "claude",
            crate::authority_inventory::LocationBasis::Home,
            crate::authority_inventory::Platform::Linux,
            &home,
        )
        .into_iter()
        .find(|state| {
            matches!(
                state.authority.exposure,
                crate::authority_inventory::ExposureMode::HarnessState {
                    kind: crate::authority_inventory::StateKind::File,
                    ..
                }
            )
        })
        .unwrap();
        std::fs::write(&file_state.path, b"{}").unwrap();
        let config = Config {
            command: vec!["claude".into()],
            private_home: Some(false),
            agent_state: Some(true),
            no_gpu: Some(true),
            no_docker: Some(true),
            ..Config::default()
        };
        let (_, writable) =
            collect_normal_paths(&config, Path::new("/tmp/project"), false);
        assert!(writable.contains(&file_state.path));
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn lockdown_paths_root_is_readable() {
        let (ro, _) = collect_lockdown_paths(
            &Config::default(),
            Path::new("/tmp/proj"),
            false,
        );
        assert!(
            ro.contains(&PathBuf::from("/")),
            "/ must be in ro list so bwrap can set up mount namespaces"
        );
    }

    #[test]
    fn tailscale_socket_granted_rw_when_present() {
        // Regression: bwrap bind-mounts the tailscale socket, but
        // Landlock (running inside the sandbox) also needs an FS
        // rule for it — without one, --tailscale is silently broken
        // whenever Landlock enforces.
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-ll-ts-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_root);
        let sock = tmp_root.join("tailscaled.sock");
        let mut f = std::fs::File::create(&sock).unwrap();
        let _ = f.write_all(b"x");

        let mut rw = Vec::new();
        collect_tailscale_path(&mut rw, &sock, false);
        assert_eq!(rw, vec![sock.clone()]);

        // Missing socket → skipped silently, never pushed.
        let mut rw = Vec::new();
        collect_tailscale_path(&mut rw, &tmp_root.join("absent"), false);
        assert!(rw.is_empty());

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn normal_paths_skip_tailscale_when_disabled() {
        // Default config (tailscale unset) must not grant the socket
        // even if it exists on the host.
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let (_ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(!rw.iter().any(|p| {
            p == Path::new(crate::sandbox::bwrap::TAILSCALE_SOCKET)
        }));
    }

    #[test]
    fn normal_paths_grant_dev_kvm_only_when_enabled() {
        let dev_kvm = Path::new("/dev/kvm");
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let (_ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(!rw.iter().any(|p| p == dev_kvm));

        let config = Config {
            kvm: Some(true),
            ..config
        };
        let (_ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert_eq!(rw.iter().any(|p| p == dev_kvm), dev_kvm.exists());
    }

    #[test]
    fn normal_paths_extra_maps_included() {
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-landlock-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_root);
        let rw_extra = tmp_root.join("extra-rw");
        let ro_extra = tmp_root.join("extra-ro");
        let _ = std::fs::create_dir_all(&rw_extra);
        let mut f = std::fs::File::create(&ro_extra).unwrap();
        let _ = f.write_all(b"x");

        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            rw_maps: vec![rw_extra.clone()],
            ro_maps: vec![ro_extra.clone()],
            ..Config::default()
        };
        let (ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(rw.contains(&rw_extra));
        assert!(ro.contains(&ro_extra));

        let _ = std::fs::remove_file(&ro_extra);
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn normal_paths_extra_maps_use_jail_destination() {
        let destination = std::env::temp_dir().join(format!(
            "ai-jail-landlock-map-destination-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&destination);
        std::fs::create_dir_all(&destination).unwrap();
        let source = PathBuf::from("/host/source-not-visible");
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            rw_maps: vec![
                crate::config::MapSpec {
                    source: source.clone(),
                    destination: destination.clone(),
                }
                .encode(),
            ],
            ..Config::default()
        };

        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);

        assert!(rw.contains(&destination));
        assert!(!rw.contains(&source));

        let _ = std::fs::remove_dir_all(&destination);
    }

    #[test]
    fn normal_paths_exact_mounted_destination_keeps_colon_opaque() {
        let root = std::env::temp_dir().join(format!(
            "ai-jail-landlock-colon-destination-{}",
            std::process::id()
        ));
        let destination = root.join("name:/etc");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&destination).unwrap();
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };

        let (_, rw) = collect_normal_paths_with_mounted_paths(
            &config,
            Path::new("/tmp"),
            &[],
            std::slice::from_ref(&destination),
            false,
        );

        assert!(rw.contains(&destination));
        assert!(!rw.contains(&PathBuf::from("/etc")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn private_home_skips_host_dotdirs_but_keeps_project_and_extra_maps() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-landlock-private-home-{}",
            std::process::id()
        ));
        let project = home.join("project");
        let extra = home.join("extra");
        let _ = std::fs::create_dir_all(home.join(".config"));
        let _ = std::fs::create_dir_all(home.join(".local"));
        let _ = std::fs::create_dir_all(&project);
        let _ = std::fs::create_dir_all(&extra);
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            private_home: Some(true),
            no_gpu: Some(true),
            no_docker: Some(true),
            rw_maps: vec![extra.clone()],
            ..Config::default()
        };
        let (ro, rw) = collect_normal_paths(&config, &project, false);

        assert!(rw.contains(&project), "project stays writable");
        assert!(rw.contains(&extra), "explicit rw maps still apply");
        assert!(
            !rw.contains(&home.join(".config"))
                && !ro.contains(&home.join(".config")),
            "host .config must not be allowed"
        );
        assert!(
            !rw.contains(&home.join(".local"))
                && !ro.contains(&home.join(".local")),
            "host .local must not be allowed"
        );

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn normal_paths_include_home_gitignore_read_only() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-landlock-gitignore-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let gitignore = home.join(".gitignore");
        std::fs::write(&gitignore, b"target\n").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());

        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let (ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);

        assert!(ro.contains(&gitignore));
        assert!(!rw.contains(&gitignore));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn normal_paths_include_xdg_git_dir_read_only() {
        let _env = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir().join(format!(
            "ai-jail-landlock-xdg-git-home-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&home);
        let xdg_git = home.join(".config").join("git");
        std::fs::create_dir_all(&xdg_git).unwrap();
        std::fs::write(xdg_git.join("ignore"), b"target\n").unwrap();
        let _home = EnvVarGuard::set("HOME", home.as_os_str());
        let _xdg = EnvVarGuard::remove("XDG_CONFIG_HOME");

        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            private_home: Some(false),
            ..Config::default()
        };
        let (ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);

        assert!(ro.contains(&xdg_git));
        assert!(!rw.contains(&xdg_git));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn normal_paths_missing_extra_maps_are_skipped() {
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            rw_maps: vec![PathBuf::from("/definitely/missing/rw")],
            ro_maps: vec![PathBuf::from("/definitely/missing/ro")],
            ..Config::default()
        };
        let (ro, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(!rw.contains(&PathBuf::from("/definitely/missing/rw")));
        assert!(!ro.contains(&PathBuf::from("/definitely/missing/ro")));
    }

    #[test]
    fn normal_paths_display_does_not_grant_whole_runtime_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-landlock-xdg-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&tmp_root);
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", tmp_root.as_os_str());

        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            no_display: Some(false),
            ..Config::default()
        };
        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(!rw.contains(&tmp_root));

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn normal_paths_audio_grants_nothing_without_validated_runtime_dir() {
        let _env = ENV_LOCK.lock().unwrap();
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-landlock-audio-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_root);
        std::fs::create_dir_all(tmp_root.join("pulse")).unwrap();
        let _listener =
            std::os::unix::net::UnixListener::bind(tmp_root.join("pipewire-0"))
                .unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", tmp_root.as_os_str());

        let config = Config {
            audio: Some(true),
            ..Config::default()
        };
        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        // The bwrap side rejects this runtime dir, so Landlock must not
        // grant anything under it either — the two stay in lockstep.
        for sub in crate::sandbox::bwrap::AUDIO_SOCKET_SUBPATHS {
            assert!(!rw.contains(&tmp_root.join(sub)));
        }

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn systemd_user_paths_absent_by_default_and_in_lockdown() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir().join(format!(
            "ai-jail-landlock-systemd-default-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(runtime.join("systemd")).unwrap();
        let bus = runtime.join("bus");
        let private = runtime.join("systemd/private");
        std::fs::write(&bus, "").unwrap();
        std::fs::write(&private, "").unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());

        let default_config = Config {
            no_display: Some(true),
            ..Config::default()
        };
        let (_, rw_default) =
            collect_normal_paths(&default_config, Path::new("/tmp"), false);
        assert!(!rw_default.contains(&bus));
        assert!(!rw_default.contains(&private));

        let lockdown_config = Config {
            systemd_user: Some(true),
            lockdown: Some(true),
            no_display: Some(true),
            ..Config::default()
        };
        let (_, rw_lockdown) =
            collect_lockdown_paths(&lockdown_config, Path::new("/tmp"), false);
        assert!(!rw_lockdown.contains(&bus));
        assert!(!rw_lockdown.contains(&private));

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn systemd_user_normal_paths_include_socket_paths_when_enabled() {
        let _env = ENV_LOCK.lock().unwrap();
        let runtime = std::env::temp_dir()
            .join(format!("ai-jail-landlock-systemd-{}", std::process::id()));
        let systemd_dir = runtime.join("systemd");
        std::fs::create_dir_all(&systemd_dir).unwrap();
        let bus = runtime.join("bus");
        let private = systemd_dir.join("private");
        std::fs::write(&bus, "").unwrap();
        std::fs::write(&private, "").unwrap();
        let _xdg = EnvVarGuard::set("XDG_RUNTIME_DIR", runtime.as_os_str());

        let config = Config {
            systemd_user: Some(true),
            no_display: Some(true),
            ..Config::default()
        };
        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(rw.contains(&bus));
        assert!(rw.contains(&runtime));
        assert!(rw.contains(&private));
        assert!(rw.contains(&systemd_dir));

        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn abi_net_returns_nonempty_access() {
        // Verify that our ABI_NET constant produces valid
        // AccessNet flags (BindTcp + ConnectTcp).
        let access = AccessNet::from_all(ABI_NET);
        assert!(!access.is_empty());
        assert!(access.contains(AccessNet::BindTcp));
        assert!(access.contains(AccessNet::ConnectTcp));
    }

    #[test]
    fn abi_v3_returns_empty_net_access() {
        // Confirm that V3 has no network access, justifying
        // the separate ABI_NET constant for stacked rulesets.
        let access = AccessNet::from_all(ABI::V3);
        assert!(access.is_empty());
    }

    #[test]
    fn apply_net_rules_normal_is_noop() {
        let config = Config::default();
        assert!(!config.lockdown_enabled());
        assert!(apply_net_rules(&config, &[], true).is_ok());
    }

    #[test]
    fn apply_scope_rules_does_not_panic() {
        // Kernel-independent smoke test: the V6 scope ruleset builds and
        // applies (or degrades) without panicking on any kernel, and is
        // non-fatal by contract. (advisory GHSA-frgp-q3qc-g78p)
        let _ = apply_scope_rules(&[], false);
    }

    #[test]
    fn apply_net_rules_lockdown_does_not_panic() {
        let config = Config {
            lockdown: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };
        // On macOS / kernels without V4: Ok (ABI_NET is empty).
        // On Linux with V4: Ok (deny-all TCP).
        let _ = apply_net_rules(&config, &[], true);
    }

    #[test]
    fn apply_net_rules_lockdown_with_ports() {
        let config = Config {
            lockdown: Some(true),
            allow_tcp_ports: vec![32000, 8080],
            ..Config::default()
        };
        // On macOS / kernels without V4 ABI: Ok (early return,
        //   net_access is empty).
        // On Linux with V4: Ok (NetPort rules applied).
        // On Linux without V4 but with net ABI: Err (hard-fail
        //   because --unshare-net was skipped).
        let _ = apply_net_rules(&config, &[], true);
    }

    /// Documents the failure-mode contract for the V4-unavailable +
    /// lockdown + --allow-tcp-port combination.
    ///
    /// We can't synthetically trigger "V4 unavailable" on a host
    /// where V4 *is* available without bypassing the Landlock crate
    /// entirely, so this test only fires its assertion when the
    /// runtime happens to return Err. On modern kernels with V4
    /// support that's never; on older kernels it's the documented
    /// hard-fail. Either way the wording is pinned: a future
    /// refactor that loses the "refusing to start" hint or the
    /// reference to `--unshare-net` would fail this test on the
    /// CI matrix entry that hits the Err branch.
    #[test]
    fn apply_net_rules_v4_unavailable_hard_fails_with_documented_wording() {
        let config = Config {
            lockdown: Some(true),
            allow_tcp_ports: vec![32000],
            ..Config::default()
        };
        if let Err(msg) = apply_net_rules(&config, &[], false) {
            assert!(
                msg.contains("Landlock V4")
                    && msg.contains("refusing to start"),
                "Hard-fail error message lost its anchor phrases: {msg}"
            );
        }
    }

    #[test]
    fn apply_net_rules_lockdown_empty_ports() {
        let config = Config {
            lockdown: Some(true),
            allow_tcp_ports: vec![],
            ..Config::default()
        };
        // Empty ports → same as no ports → best-effort V4 or
        // fallback to --unshare-net only.
        let _ = apply_net_rules(&config, &[], true);
    }

    #[test]
    fn lockdown_allows_forwarded_ports() {
        // Each forward has a bridge on in-sandbox loopback; lockdown's
        // net ruleset must let the child connect to it.
        let config = Config {
            lockdown: Some(true),
            forward_ports: vec![49374],
            ..Config::default()
        };
        assert_eq!(allowed_connect_ports(&config), vec![49374]);
        let config = Config {
            allow_hosts: vec!["api.anthropic.com".into()],
            ..config
        };
        assert_eq!(
            allowed_connect_ports(&config),
            vec![crate::proxy::BRIDGE_PORT, 49374]
        );
    }

    #[test]
    fn lockdown_lets_the_service_bind_and_reach_published_ports() {
        let config = Config {
            lockdown: Some(true),
            forward_ports: vec![49374],
            publish_ports: vec![4096],
            ..Config::default()
        };
        assert_eq!(allowed_connect_ports(&config), vec![49374, 4096]);
        assert_eq!(allowed_bind_ports(&config), &[4096]);
        let forward_only = Config {
            publish_ports: vec![],
            ..config
        };
        assert!(allowed_bind_ports(&forward_only).is_empty());
    }

    #[test]
    fn filtered_lockdown_allows_the_bridge_port() {
        // Ruleset construction, kernel-independent: filtered egress
        // under lockdown must allow ConnectTcp to the bridge port or
        // the child cannot reach its only endpoint.
        let config = Config {
            lockdown: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        assert_eq!(
            allowed_connect_ports(&config),
            vec![crate::proxy::BRIDGE_PORT]
        );
        // User ports compose with it.
        let config = Config {
            allow_tcp_ports: vec![32000],
            ..config
        };
        assert_eq!(
            allowed_connect_ports(&config),
            vec![32000, crate::proxy::BRIDGE_PORT]
        );
        // Without lockdown the net ruleset never applies, and the port
        // list only matters there; non-filtered lockdown stays
        // deny-all.
        let plain = Config {
            lockdown: Some(true),
            ..Config::default()
        };
        assert!(allowed_connect_ports(&plain).is_empty());
        // Filtered + lockdown must not hard-fail on kernels without V4:
        // the bridge rule is best-effort (the netns is the fence), only
        // user ports make V4 mandatory. On this kernel (≥ 6.7) the call
        // succeeds; on older ones it returns Ok after skipping.
        let filtered_only = Config {
            lockdown: Some(true),
            allow_hosts: vec!["api.anthropic.com".into()],
            ..Config::default()
        };
        assert!(apply_net_rules(&filtered_only, &[], false).is_ok());
    }

    #[test]
    fn normal_paths_include_linked_worktree_git_dirs() {
        let fixture = create_linked_worktree_fixture();
        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };

        let (_, rw) =
            collect_normal_paths(&config, &fixture.project_dir, false);
        assert!(rw.iter().any(|path| super::super::paths_equivalent(
            path,
            &fixture.git_dir
        )));
        assert!(!rw.iter().any(|path| {
            super::super::paths_equivalent(path, &fixture.common_dir)
        }));
    }

    #[test]
    fn lockdown_paths_include_linked_worktree_git_dirs_read_only() {
        let fixture = create_linked_worktree_fixture();
        let config = Config {
            lockdown: Some(true),
            no_worktree: Some(false),
            ..Config::default()
        };

        let (ro, rw) =
            collect_lockdown_paths(&config, &fixture.project_dir, false);
        assert!(ro.iter().any(|path| super::super::paths_equivalent(
            path,
            &fixture.git_dir
        )));
        assert!(ro.iter().any(|path| {
            super::super::paths_equivalent(path, &fixture.common_dir)
        }));
        assert!(!rw.iter().any(|path| super::super::paths_equivalent(
            path,
            &fixture.git_dir
        )));
    }

    #[test]
    fn disabled_worktree_passthrough_skips_landlock_paths() {
        let fixture = create_linked_worktree_fixture();
        let config = Config {
            no_worktree: Some(true),
            ..Config::default()
        };

        let (_, rw) =
            collect_normal_paths(&config, &fixture.project_dir, false);
        assert!(!rw.iter().any(|path| super::super::paths_equivalent(
            path,
            &fixture.git_dir
        )));
        assert!(!rw.iter().any(|path| super::super::paths_equivalent(
            path,
            &fixture.common_dir
        )));
    }

    #[test]
    fn normal_paths_claude_dir_is_writable() {
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-landlock-claude-{}", std::process::id()));
        let claude_dir = tmp_root.join(".claude-example");
        let _ = std::fs::create_dir_all(&claude_dir);

        let config = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            claude_dir: Some(claude_dir.clone()),
            ..Config::default()
        };
        let (_, rw) = collect_normal_paths(&config, Path::new("/tmp"), false);
        assert!(
            rw.contains(&claude_dir),
            "claude_dir must be in Landlock rw paths"
        );

        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn normal_paths_no_claude_dir_unchanged() {
        let tmp_root = std::env::temp_dir()
            .join(format!("ai-jail-landlock-neg-{}", std::process::id()));
        let claude_dir = tmp_root.join(".claude-neg");
        let _ = std::fs::create_dir_all(&claude_dir);

        let without = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            claude_dir: None,
            ..Config::default()
        };
        let (_, rw_without) =
            collect_normal_paths(&without, Path::new("/tmp"), false);
        assert!(
            !rw_without.contains(&claude_dir),
            "claude_dir must not appear when None"
        );

        let with = Config {
            no_gpu: Some(true),
            no_docker: Some(true),
            claude_dir: Some(claude_dir.clone()),
            ..Config::default()
        };
        let (_, rw_with) =
            collect_normal_paths(&with, Path::new("/tmp"), false);
        assert!(
            rw_with.contains(&claude_dir),
            "claude_dir must appear when set"
        );

        let _ = std::fs::remove_dir_all(&tmp_root);
    }
}
