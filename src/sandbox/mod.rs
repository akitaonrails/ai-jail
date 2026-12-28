use crate::config::Config;
#[cfg(any(target_os = "macos", test))]
use crate::config::MapSpec;
use crate::output;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(test)]
fn project_config_dangerous_opt_ins(
    config: &Config,
    project_dir: &Path,
) -> Vec<String> {
    let mut items = Vec::new();
    for (enabled, name) in [
        (config.docker_enabled(), "Docker socket"),
        (config.tailscale_enabled(), "Tailscale socket"),
        (config.ssh_enabled(), "SSH keys/agent"),
        (config.pictures_enabled(), "Pictures directory"),
        (config.systemd_user_enabled(), "systemd user bus"),
        (config.audio_enabled(), "Host audio"),
        (config.github_enabled(), "GitHub credentials"),
        (config.aws_enabled(), "AWS credentials"),
        (config.kube_enabled(), "Kube credentials"),
        (config.gcloud_enabled(), "gcloud credentials"),
        (config.docker_config_enabled(), "Docker config"),
        (config.kvm_enabled(), "KVM device"),
        (config.prompt_hosts_enabled(), "Interactive host prompt"),
    ] {
        if enabled {
            items.push(name.into());
        }
    }
    for encoded in &config.rw_maps {
        if let Ok(spec) = MapSpec::parse(encoded)
            && !crate::config::resolves_inside_project(
                &spec.source,
                project_dir,
            )
        {
            items.push(format!("rw-map {}", spec.source.display()));
        }
    }
    for encoded in &config.ro_maps {
        if let Ok(spec) = MapSpec::parse(encoded)
            && !crate::config::resolves_inside_project(
                &spec.source,
                project_dir,
            )
        {
            items.push(format!("ro-map {}", spec.source.display()));
        }
    }
    for path in &config.overlay_maps {
        if !crate::config::resolves_inside_project(path, project_dir) {
            items.push(format!("overlay-map {}", path.display()));
        }
    }
    items
}

#[cfg(target_os = "linux")]
pub(crate) mod bwrap;
#[cfg(target_os = "linux")]
mod landlock;
#[cfg(target_os = "macos")]
mod seatbelt;
#[cfg(target_os = "linux")]
mod seccomp;

pub(crate) mod affinity;
pub(crate) mod cache_redirect;
pub(crate) mod rlimits;

#[cfg(test)]
pub(crate) mod test_support;

#[cfg(target_os = "linux")]
pub use bwrap::SandboxGuard;
#[cfg(target_os = "macos")]
pub use seatbelt::SandboxGuard;

pub(crate) const LOCKDOWN_PATH: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
#[cfg_attr(target_os = "macos", allow(dead_code))] // bwrap-only (Linux)
pub(crate) const TERM_ENV_VARS: &[&str] =
    &["TERM", "COLORTERM", "TERM_PROGRAM", "TERM_PROGRAM_VERSION"];
pub(crate) const JAIL_PS1: &str = "(jail) \\w \\$ ";

// Dotdirs never mounted (sensitive data)
const DOTDIR_DENY: &[&str] = &[
    ".gnupg",
    ".aws",
    ".ssh",
    ".mozilla",
    ".thunderbird",
    ".basilisk-dev",
    ".sparrow",
    ".docker",
    ".kimi",
    ".kimi-code",
];

/// Returns true if the dotdir name requires read-write access.
/// `name` should be the dotdir name with or without leading dot (e.g., ".cargo" or "cargo").
#[cfg(test)]
fn is_dotdir_rw(name: &str) -> bool {
    let normalized = name.strip_prefix('.').unwrap_or(name);
    DOTDIR_RW
        .iter()
        .any(|&d| d.strip_prefix('.').unwrap_or(d) == normalized)
}

/// Returns true if the dotdir name is in the deny list.
/// Checks both built-in DOTDIR_DENY and user-specified extras.
/// `name` should be the dotdir name with or without leading dot (e.g., ".aws" or "aws").
/// If user tries to deny a built-in RW directory, warns and returns false.
/// `exempt` lists dotdir names explicitly allowed by the user (e.g. ".ssh" via --ssh).
#[allow(dead_code)] // unused on macOS where seatbelt uses denied_dotdirs instead
pub fn is_dotdir_denied(name: &str, extra: &[String], exempt: &[&str]) -> bool {
    let normalized = name.strip_prefix('.').unwrap_or(name);
    // Check exemptions first
    if exempt
        .iter()
        .any(|&e| e.strip_prefix('.').unwrap_or(e) == normalized)
    {
        return false;
    }
    // Check built-in list
    if DOTDIR_DENY
        .iter()
        .any(|&d| d.strip_prefix('.').unwrap_or(d) == normalized)
    {
        return true;
    }
    // User-selected hides always win, including tool state directories.
    for e in extra {
        let e_normalized = e.strip_prefix('.').unwrap_or(e);
        if e_normalized == normalized {
            return true;
        }
    }
    false
}

/// Returns an iterator over all denied dotdir names (without leading dot).
/// Includes both built-in DOTDIR_DENY and user-specified extras,
/// minus any names in `exempt`.
#[allow(dead_code)] // unused on Linux where bwrap/landlock use is_dotdir_denied instead
pub fn denied_dotdirs<'a>(
    extra: &'a [String],
    exempt: &'a [&'a str],
) -> impl Iterator<Item = String> + 'a {
    DOTDIR_DENY
        .iter()
        .map(|s| s.strip_prefix('.').unwrap_or(s).to_string())
        .chain(
            extra
                .iter()
                .map(|s| s.strip_prefix('.').unwrap_or(s).to_string()),
        )
        .filter(move |name| {
            !exempt
                .iter()
                .any(|&e| e.strip_prefix('.').unwrap_or(e) == name)
        })
}

// Dotdirs requiring read-write access
const DOTDIR_RW: &[&str] = &[
    ".gemini",
    ".claude",
    ".jcode",
    ".crush",
    ".codex",
    ".aider",
    ".kiro",
    ".soulforge",
    ".grok",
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
];

#[derive(Debug, Clone)]
pub struct LaunchCommand {
    pub program: String,
    pub args: Vec<String>,
}

pub(crate) fn canonicalize_existing_prefix(p: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(p) {
        return canonical;
    }
    // Resolve the deepest existing ancestor and re-attach the absent tail
    // so rules naming not-yet-created paths under symlinked parents (such
    // as /tmp -> /private/tmp on macOS) match kernel-resolved paths. If
    // the absent tail contains `..`, `Path::file_name()` yields `None` and
    // we fall back without unsoundly collapsing `..`.
    let mut tail = Vec::new();
    let mut cur = p;
    while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        if parent.as_os_str().is_empty() {
            break;
        }
        tail.push(name);
        if let Ok(mut base) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                base.push(part);
            }
            return base;
        }
        cur = parent;
    }
    p.to_path_buf()
}

const BROWSER_COMMANDS: &[&str] = &[
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "brave",
    "brave-browser",
    "firefox",
    "librewolf",
];

pub(crate) fn is_browser_command_name(name: &str) -> bool {
    BROWSER_COMMANDS.contains(&name)
}

fn has_glob_meta(path: &Path) -> bool {
    path.as_os_str()
        .to_string_lossy()
        .chars()
        .any(|c| matches!(c, '*' | '?' | '['))
}

fn component_has_glob_meta(component: &OsStr) -> bool {
    component
        .to_string_lossy()
        .chars()
        .any(|c| matches!(c, '*' | '?' | '['))
}

fn glob_base_and_pattern(
    pattern: &Path,
    project_dir: &Path,
) -> (PathBuf, Vec<String>) {
    let absolute =
        crate::config::to_absolute(pattern.to_path_buf(), project_dir);
    let mut base = PathBuf::new();
    let mut pattern_components = Vec::new();
    let mut seen_glob = false;

    for component in absolute.components() {
        let os = component.as_os_str();
        if !seen_glob && !component_has_glob_meta(os) {
            base.push(os);
        } else {
            seen_glob = true;
            pattern_components.push(os.to_string_lossy().into_owned());
        }
    }

    if base.as_os_str().is_empty() {
        base.push(project_dir);
    }

    (base, pattern_components)
}

/// Match a single character against a glob `[...]` class body
/// (literals and `a-z` ranges).
///
/// Deliberately minimal — this hand-rolled glob avoids a crate
/// dependency. Unsupported syntax, by design:
///   - negation (`[!...]` / `[^...]`) — `!`/`^` are treated as
///     literal characters;
///   - an unclosed `[` is treated as a literal bracket by the
///     caller, not a class.
fn matches_char_class(class: &[char], ch: char) -> bool {
    let mut i = 0;
    let mut matched = false;
    while i < class.len() {
        if i + 2 < class.len() && class[i + 1] == '-' {
            if class[i] <= ch && ch <= class[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if class[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    matched
}

fn glob_component_matches(pattern: &str, text: &str) -> bool {
    fn inner(pattern: &[char], text: &[char]) -> bool {
        if pattern.is_empty() {
            return text.is_empty();
        }

        match pattern[0] {
            '*' => {
                inner(&pattern[1..], text)
                    || (!text.is_empty() && inner(pattern, &text[1..]))
            }
            '?' => !text.is_empty() && inner(&pattern[1..], &text[1..]),
            '[' => {
                let Some(end) = pattern.iter().position(|c| *c == ']') else {
                    return !text.is_empty()
                        && pattern[0] == text[0]
                        && inner(&pattern[1..], &text[1..]);
                };
                !text.is_empty()
                    && matches_char_class(&pattern[1..end], text[0])
                    && inner(&pattern[end + 1..], &text[1..])
            }
            c => {
                !text.is_empty()
                    && c == text[0]
                    && inner(&pattern[1..], &text[1..])
            }
        }
    }

    inner(
        &pattern.chars().collect::<Vec<_>>(),
        &text.chars().collect::<Vec<_>>(),
    )
}

fn glob_path_matches(pattern: &[String], components: &[String]) -> bool {
    if pattern.is_empty() {
        return components.is_empty();
    }

    if pattern[0] == "**" {
        glob_path_matches(&pattern[1..], components)
            || (!components.is_empty()
                && glob_path_matches(pattern, &components[1..]))
    } else {
        !components.is_empty()
            && glob_component_matches(&pattern[0], &components[0])
            && glob_path_matches(&pattern[1..], &components[1..])
    }
}

fn collect_glob_candidates(
    base: &Path,
    current: &Path,
    out: &mut Vec<PathBuf>,
) {
    out.push(current.to_path_buf());

    let Ok(meta) = std::fs::symlink_metadata(current) else {
        return;
    };
    if !meta.file_type().is_dir() || meta.file_type().is_symlink() {
        return;
    }

    let Ok(entries) = std::fs::read_dir(current) else {
        output::warn(&format!(
            "Mask glob: cannot read {}, skipping nested entries",
            current.display()
        ));
        return;
    };

    let mut paths = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect::<Vec<_>>();
    paths.sort();

    for path in paths {
        if path.starts_with(base) {
            collect_glob_candidates(base, &path, out);
        }
    }
}

fn path_components_relative_to(path: &Path, base: &Path) -> Vec<String> {
    path.strip_prefix(base)
        .unwrap_or(path)
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect()
}

/// Expand include patterns, then subtract matching exceptions. Literal paths
/// keep their project-relative semantics, including paths beginning with `!`;
/// exceptions are always supplied explicitly rather than through gitignore
/// syntax. Globs are expanded at sandbox-policy time so config files can keep
/// portable patterns.
pub(crate) fn expand_mask_patterns(
    includes: &[PathBuf],
    exceptions: &[PathBuf],
    project_dir: &Path,
) -> Vec<PathBuf> {
    let mut out = Vec::new();

    for entry in includes {
        if !has_glob_meta(entry) {
            out.push(if entry.is_absolute() {
                entry.clone()
            } else {
                project_dir.join(entry)
            });
            continue;
        }

        let (base, pattern) = glob_base_and_pattern(entry, project_dir);
        let mut candidates = Vec::new();
        collect_glob_candidates(&base, &base, &mut candidates);
        let before = out.len();
        for candidate in candidates {
            let rel = path_components_relative_to(&candidate, &base);
            if glob_path_matches(&pattern, &rel) && !out.contains(&candidate) {
                out.push(candidate);
            }
        }

        if out.len() == before {
            output::warn(&format!(
                "Mask glob: {} matched nothing, skipping",
                entry.display()
            ));
        }
    }

    for entry in exceptions {
        if !has_glob_meta(entry) {
            let path = if entry.is_absolute() {
                entry.clone()
            } else {
                project_dir.join(entry)
            };
            let path = crate::config::normalize_path(&path);
            out.retain(|candidate| {
                let candidate = crate::config::normalize_path(candidate);
                candidate != path && !candidate.starts_with(&path)
            });
            continue;
        }

        let (base, pattern) = glob_base_and_pattern(entry, project_dir);
        let base = crate::config::normalize_path(&base);
        out.retain(|candidate| {
            let candidate = crate::config::normalize_path(candidate);
            !candidate.starts_with(&base)
                || !glob_path_matches(
                    &pattern,
                    &path_components_relative_to(&candidate, &base),
                )
        });
    }

    out
}

/// User masks with exceptions applied, followed by the mandatory project
/// policy mask. Exceptions must never expose `.ai-jail`; only
/// `--no-hide-config` may do that.
pub(crate) fn effective_mask_patterns(
    config: &Config,
    project_dir: &Path,
) -> Vec<PathBuf> {
    let mut masks = expand_mask_patterns(
        &config.mask,
        &config.mask_exceptions,
        project_dir,
    );
    let local_config = project_dir.join(".ai-jail");
    if (config.hide_config_enabled()
        || crate::config_store::project_has_external_policy(project_dir))
        && !masks.contains(&local_config)
    {
        masks.push(local_config);
    }
    // Trusted policy must never enter a jail, including with
    // --no-hide-config or a user mask exception.
    if let Some(store) = crate::config_store::trusted_store_root()
        && !masks.contains(&store)
    {
        masks.push(store);
    }
    if let Some(target) = &config.linked_global_policy
        && !masks.contains(target)
    {
        masks.push(target.clone());
    }
    masks
}

fn browser_basename(program: &str) -> Option<&str> {
    let name = Path::new(program).file_name()?.to_str()?;
    if is_browser_command_name(name) {
        Some(name)
    } else {
        None
    }
}

pub(crate) fn browser_state_dir(config: &Config) -> Option<PathBuf> {
    let profile = config.browser_profile()?;
    let browser = browser_basename(config.command.first()?)?;
    match profile {
        crate::config::BrowserProfile::Hard => None,
        crate::config::BrowserProfile::Soft => Some(
            home_dir()
                .join(".local/share/ai-jail/browsers")
                .join(browser),
        ),
    }
}

pub(crate) fn hard_browser_state_dir(browser: &str) -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Some(session) = seatbelt::macos_session_tmpdir_path() {
        return session.join(format!("ai-jail-browser-{browser}"));
    }

    PathBuf::from(format!("/tmp/ai-jail-browser-{browser}"))
}

pub(crate) struct BrowserProfileGuard {
    #[cfg(target_os = "macos")]
    hard_state: Option<PathBuf>,
}

impl Drop for BrowserProfileGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(path) = &self.hard_state
            && let Err(error) = std::fs::remove_dir_all(path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            output::warn(&format!(
                "cannot remove ephemeral browser profile {}: {error}",
                path.display()
            ));
        }
    }
}

pub(crate) fn browser_profile_guard(config: &Config) -> BrowserProfileGuard {
    #[cfg(target_os = "macos")]
    {
        let hard_state = if config.browser_profile()
            == Some(crate::config::BrowserProfile::Hard)
        {
            config
                .command
                .first()
                .and_then(|program| browser_basename(program))
                .map(hard_browser_state_dir)
        } else {
            None
        };
        BrowserProfileGuard { hard_state }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = config;
        BrowserProfileGuard {}
    }
}

/// Build the list of dotdir names exempted from the deny list by
/// explicit full-directory user opt-ins (e.g. --ssh exempts ".ssh").
/// Narrow file-only grants such as --docker-config (~/.docker/config.json)
/// must NOT exempt the parent dotdir here or --no-private-home would
/// mount the entire ~/.docker directory (TLS keys, contexts, etc.).
pub fn dotdir_exemptions(config: &Config) -> Vec<&'static str> {
    let mut exempt = Vec::new();
    if config.ssh_enabled() {
        exempt.push(".ssh");
    }
    exempt
}

fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()))
}

/// Read-only credential passthrough paths (opt-in, off by default): for
/// each enabled capability whose host path exists, the path to mount
/// read-only into the sandbox. Never used for `rw_maps`, and skipped
/// entirely under `--lockdown`.
pub(crate) fn credential_ro_paths(config: &Config) -> Vec<PathBuf> {
    credential_ro_paths_from(config, &home_dir(), |p| p.exists())
}

fn credential_ro_paths_from(
    config: &Config,
    home: &Path,
    exists: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for (enabled, path) in [
        (config.aws_enabled(), home.join(".aws")),
        (config.kube_enabled(), home.join(".kube")),
        (config.gcloud_enabled(), home.join(".config").join("gcloud")),
        (
            config.docker_config_enabled(),
            home.join(".docker").join("config.json"),
        ),
    ] {
        if enabled && exists(&path) {
            paths.push(path);
        }
    }
    paths
}

/// Paths below `root` that must stay visible for the sandboxed command
/// itself to start (issue #81).
///
/// Resolves the command the way exec will (child `PATH` search), then walks
/// the symlink chain: every hop below `root` is collected, and for the final
/// regular-file target its parent directory is collected so version payloads
/// and launcher siblings resolve. Tools with needs beyond their install
/// directory stay on the `--map` escape hatch.
///
/// `root` is what each backend hides. Linux passes `$HOME`, whose tmpfs
/// takes the agent binary with it — the official Claude installer symlinks
/// `~/.local/bin/claude` to `~/.local/share/claude/versions/<v>` — and
/// `/run`, which is always private and holds the NixOS system profile
/// (#117). macOS denies by default everywhere, so it passes `/` (#120).
pub(crate) fn command_paths_under(
    config: &Config,
    root: &Path,
) -> Vec<PathBuf> {
    let path_env = child_path_env(config);
    let mut paths = Vec::new();
    for executable in crate::command::executable_candidates(&config.command) {
        for path in command_paths_under_impl(executable, root, &path_env) {
            if !paths.contains(&path) {
                paths.push(path);
            }
        }
    }
    paths
}

/// The `PATH` the sandboxed command is looked up on: the lockdown `PATH`
/// under `--lockdown`, else the host's after the child's own overrides.
pub(crate) fn child_path_env(config: &Config) -> String {
    if config.lockdown_enabled() {
        LOCKDOWN_PATH.to_string()
    } else {
        // PATH is allowlisted even without --inherit-env. Apply the same
        // explicit overrides as the child before choosing its executable.
        let host: Vec<_> = std::env::vars().collect();
        crate::config::filtered_child_env(config.env_pass(), &host)
            .into_iter()
            .find(|(key, _)| key == "PATH")
            .map(|(_, value)| value)
            .unwrap_or_default()
    }
}

/// `cmd` as exec would find it: as given when it holds a `/`, else the first
/// executable file named `cmd` in `path_env`.
fn find_executable(cmd: &str, path_env: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let is_executable_file = |p: &Path| {
        p.metadata()
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    };

    if cmd.contains('/') {
        Some(PathBuf::from(cmd))
    } else {
        path_env
            .split(':')
            .map(|d| Path::new(d).join(cmd))
            .find(|c| is_executable_file(c))
    }
}

fn command_paths_under_impl(
    cmd: &str,
    root: &Path,
    path_env: &str,
) -> Vec<PathBuf> {
    let Some(start) = find_executable(cmd, path_env) else {
        return vec![];
    };

    let mut paths: Vec<PathBuf> = Vec::new();
    let push_unique = |paths: &mut Vec<PathBuf>, p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };

    // Relative commands and relative (including empty) PATH entries resolve
    // against the project cwd. The entry may be mounted with the project,
    // but a symlink can point to an otherwise hidden installation directory.
    let mut cur = if start.is_absolute() {
        start
    } else {
        let Ok(cwd) = std::env::current_dir() else {
            return vec![];
        };
        crate::config::normalize_path(&cwd.join(start))
    };
    // Cap the walk so a symlink loop can't hang sandbox setup.
    for _ in 0..16 {
        match std::fs::read_link(&cur) {
            Ok(target) => {
                // A symlink hop; the chain may leave and re-enter `root`, so
                // collect per hop rather than bailing early.
                if cur.starts_with(root) {
                    push_unique(&mut paths, cur.clone());
                }
                cur = if target.is_absolute() {
                    target
                } else {
                    match cur.parent() {
                        Some(parent) => parent.join(target),
                        None => break,
                    }
                };
                // A relative target may traverse with `..`; keep each
                // hop lexically normalized so collected paths (mount
                // destinations, containment checks, seatbelt rules)
                // never carry `..` components.
                cur = crate::config::normalize_path(&cur);
            }
            Err(_) => {
                // Terminal: a regular file (or a broken link target —
                // warn-and-skip philosophy, exec will report it).
                if cur.starts_with(root)
                    && cur.is_file()
                    && let Some(parent) = cur.parent()
                {
                    push_unique(&mut paths, parent.to_path_buf());
                }
                break;
            }
        }
    }

    paths
}

/// Resolve `$XDG_CONFIG_HOME` per the XDG Base Directory spec:
/// return its value if set and non-empty, otherwise fall back to
/// `$HOME/.config`. Used by sandbox setup to find tools that store
/// state under the XDG config dir (e.g. global git config/ignore).
fn xdg_config_home() -> PathBuf {
    match std::env::var("XDG_CONFIG_HOME") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => home_dir().join(".config"),
    }
}

/// Devin uses XDG roots for both state and configuration. Resolve the
/// explicit environment overrides as well as the host value so discovery
/// agrees with the environment passed to the child.
fn devin_env_value(config: &Config, key: &str) -> Option<String> {
    // HOME and XDG_* are always in the default allowlist, so their values
    // agree with full inheritance too. Reuse the child's override policy.
    let host: Vec<_> = std::env::vars().collect();
    crate::config::filtered_child_env(config.env_pass(), &host)
        .into_iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn devin_xdg_base(config: &Config, key: &str, fallback: &str) -> PathBuf {
    let effective_home = devin_env_value(config, "HOME")
        .filter(|v| !v.is_empty() && Path::new(v).is_absolute())
        .map(PathBuf::from)
        .unwrap_or_else(home_dir);
    devin_env_value(config, key)
        .filter(|v| !v.is_empty() && Path::new(v).is_absolute())
        .map(PathBuf::from)
        .unwrap_or_else(|| effective_home.join(fallback))
}

fn devin_xdg_home(
    config: &Config,
    key: &str,
    fallback: &str,
) -> Option<PathBuf> {
    // Never collapse .. lexically across a symlink. Only existing base
    // directories can be shared; backends skip missing state directories.
    std::fs::canonicalize(devin_xdg_base(config, key, fallback)).ok()
}

/// Discovery and child environment preparation may resolve a base repeatedly.
/// Report failures once per launch, from platform_notes, without global state.
fn devin_xdg_warnings(config: &Config) -> Vec<String> {
    if !config.has_harness("devin")
        || !config.agent_state_enabled()
        || config.browser_profile().is_some()
    {
        return Vec::new();
    }
    [("XDG_DATA_HOME", ".local/share"), ("XDG_CONFIG_HOME", ".config")]
        .into_iter()
        .filter_map(|(key, fallback)| {
            let path = devin_xdg_base(config, key, fallback);
            std::fs::canonicalize(&path).err().map(|error| format!(
                "Devin: cannot resolve {key} base {}: {error}; state sharing skipped",
                path.display()
            ))
        })
        .collect()
}

/// Forward physical base paths so a private home need not expose the
/// host's symlink aliases just to let Devin find its mounted state.
fn devin_child_env(config: &Config) -> Vec<(String, String)> {
    if !config.has_harness("devin")
        || config.lockdown_enabled()
        || config.browser_profile().is_some()
    {
        return Vec::new();
    }
    [
        ("XDG_DATA_HOME", ".local/share"),
        ("XDG_CONFIG_HOME", ".config"),
    ]
    .into_iter()
    .filter_map(|(key, fallback)| {
        let path = devin_xdg_home(config, key, fallback)?;
        path.is_dir()
            .then(|| (key.into(), path.display().to_string()))
    })
    .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DevinInstallation {
    /// An externally installed CLI has no self-managed launcher tree here.
    Absent,
    Managed,
    Invalid,
}

fn devin_installation(data: &Path) -> DevinInstallation {
    match data.join("cli").symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            DevinInstallation::Absent
        }
        Ok(metadata)
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && data.join("cli/_versions").symlink_metadata().is_ok_and(
                    |m| m.is_dir() && !m.file_type().is_symlink(),
                ) =>
        {
            DevinInstallation::Managed
        }
        _ => DevinInstallation::Invalid,
    }
}

fn devin_installation_dir(config: &Config) -> Option<PathBuf> {
    devin_xdg_home(config, "XDG_DATA_HOME", ".local/share")
        .map(|path| path.join("devin/cli/_versions"))
}

/// Candidates only: each backend preserves its own existing validation of
/// missing paths and symlinks. Never create directories on the host.
fn devin_state_paths(config: &Config) -> Vec<PathBuf> {
    if !config.has_harness("devin")
        || !config.agent_state_enabled()
        || config.browser_profile().is_some()
    {
        return Vec::new();
    }
    devin_candidate_paths(config)
}

fn devin_candidate_paths(config: &Config) -> Vec<PathBuf> {
    let home = home_dir();
    let mut paths = Vec::new();
    for (basis, key, fallback, logical_top) in [
        (
            crate::authority_inventory::LocationBasis::XdgData,
            "XDG_DATA_HOME",
            ".local/share",
            ".local",
        ),
        (
            crate::authority_inventory::LocationBasis::XdgConfig,
            "XDG_CONFIG_HOME",
            ".config",
            ".config",
        ),
    ] {
        let Some(base) = devin_xdg_home(config, key, fallback) else {
            continue;
        };
        let Some(state) = crate::authority_inventory::resolve_harness_state(
            "devin",
            basis,
            if cfg!(target_os = "linux") {
                crate::authority_inventory::Platform::Linux
            } else {
                crate::authority_inventory::Platform::Macos
            },
            &base,
        )
        .into_iter()
        .next() else {
            continue;
        };
        let path = state.path;
        let actual_top = path
            .strip_prefix(&home)
            .ok()
            .and_then(|rel| rel.components().next())
            .and_then(|part| part.as_os_str().to_str());
        let hidden = config.hide_dotdirs.iter().any(|hide| {
            let hide = hide.strip_prefix('.').unwrap_or(hide);
            hide == logical_top.strip_prefix('.').unwrap_or(logical_top)
                || actual_top.is_some_and(|top| {
                    top.strip_prefix('.').unwrap_or(top) == hide
                })
        });
        if !hidden && !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

fn path_exists(p: &Path) -> bool {
    p.exists() || p.symlink_metadata().is_ok()
}

/// Host path of the Docker/Podman socket to expose, if any: the
/// first candidate we can actually reach.
///
/// `$DOCKER_HOST` leads because it outranks every other Docker endpoint.
/// `$CONTAINER_HOST` follows for native Podman. Rootless engines keep their
/// socket under `$XDG_RUNTIME_DIR`, while the `podman-docker` compat
/// package symlinks `/var/run/docker.sock` to the *rootful* socket
/// under root-only `/run/podman` — the wrong daemon, and unreachable.
///
/// Docker contexts (`~/.docker/config.json`) are not consulted. That
/// misses setups that register a context without exporting
/// `$DOCKER_HOST` and whose socket is not one of the paths below
/// (Colima's `~/.colima/<profile>/docker.sock`, for one); add context
/// parsing if that turns up in practice.
pub(crate) fn docker_socket() -> Option<PathBuf> {
    let docker_host = std::env::var("DOCKER_HOST").ok();
    let container_host = std::env::var("CONTAINER_HOST").ok();
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let home = home_dir();
    let uid = unsafe { nix::libc::geteuid() };
    let user_runtime = PathBuf::from(format!("/run/user/{uid}"));
    let candidates = [
        docker_host.as_deref().and_then(docker_host_socket_path),
        container_host.as_deref().and_then(docker_host_socket_path),
        runtime.as_ref().map(|path| path.join("docker.sock")),
        runtime.as_ref().map(|path| path.join("podman/podman.sock")),
        Some(home.join(".docker/run/docker.sock")),
        Some(home.join(".colima/default/docker.sock")),
        Some(user_runtime.join("docker.sock")),
        Some(user_runtime.join("podman/podman.sock")),
        Some(PathBuf::from("/run/podman/podman.sock")),
        Some(PathBuf::from("/var/run/docker.sock")),
    ];
    candidates
        .into_iter()
        .flatten()
        .find(|p| docker_socket_usable(p))
}

/// `$DOCKER_HOST` as a bindable socket path, if it names one.
/// `tcp://` and `ssh://` reach the daemon over the network and
/// `npipe://` is a Windows named pipe; none of them is a path we can
/// bind, so they drop out of the candidate list.
fn docker_host_socket_path(value: &str) -> Option<PathBuf> {
    let path = PathBuf::from(value.strip_prefix("unix://")?);
    path.is_absolute().then_some(path)
}

#[cfg(target_os = "linux")]
const WSL_GPU_DEVICE: &str = "/dev/dxg";

#[cfg(target_os = "linux")]
fn is_wsl_gpu_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    path.symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_char_device())
}

/// Unlike [`path_exists`], this rejects a symlink whose target cannot
/// be stat'd. bwrap resolves the link itself and aborts the entire
/// launch with `Can't find source path ...: Permission denied`, so an
/// optional socket we cannot reach must be skipped, not mounted.
pub(crate) fn docker_socket_usable(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    p.metadata()
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GitWorktreePaths {
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

impl GitWorktreePaths {
    pub(crate) fn unique_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = Vec::new();
        for path in [self.git_dir.clone(), self.common_dir.clone()] {
            if !paths
                .iter()
                .any(|existing| paths_equivalent(existing, &path))
            {
                paths.push(path);
            }
        }
        paths
    }
}

pub(crate) fn discover_git_worktree_paths(
    config: &Config,
    project_dir: &Path,
    verbose: bool,
) -> Option<GitWorktreePaths> {
    if !config.worktree_enabled() {
        if verbose {
            crate::output::verbose("Git worktree: disabled");
        }
        return None;
    }

    match validate_linked_git_worktree(project_dir) {
        Ok(Some(paths)) => {
            if verbose {
                crate::output::verbose(&format!(
                    "Git worktree: exposing {}",
                    paths
                        .unique_paths()
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            Some(paths)
        }
        Ok(None) => {
            if verbose {
                crate::output::verbose(
                    "Git worktree: not a linked worktree root",
                );
            }
            None
        }
        Err(reason) => {
            if verbose {
                crate::output::verbose(&format!(
                    "Git worktree: skipped ({reason})"
                ));
            }
            None
        }
    }
}

/// Discover submodule git directories under `<git_dir>/modules/**` and sibling
/// linked-worktree directories under `<git_dir>/worktrees/*` without following
/// symlinks. Returns deduplicated, sorted real directory paths.
pub(crate) fn discover_git_sub_dirs(git_dir: &Path) -> Vec<PathBuf> {
    const MAX_DEPTH: usize = 16;
    const MAX_ENTRIES: usize = 512;

    let mut dirs = Vec::new();
    let mut visited = 0usize;
    collect_git_sub_dirs(
        git_dir,
        0,
        MAX_DEPTH,
        MAX_ENTRIES,
        &mut visited,
        &mut dirs,
    );
    dirs.sort();
    dirs.dedup();
    dirs
}

fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.file_type().is_dir() && !meta.file_type().is_symlink()
    })
}

fn looks_like_git_dir(dir: &Path) -> bool {
    ["HEAD", "config", "hooks", "objects"]
        .iter()
        .any(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
}

fn collect_git_sub_dirs(
    git_dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth >= max_depth || *visited >= max_entries {
        return;
    }
    let modules = git_dir.join("modules");
    if is_real_dir(&modules) {
        collect_modules_tree(
            &modules,
            depth + 1,
            max_depth,
            max_entries,
            visited,
            out,
        );
    }
    let worktrees = git_dir.join("worktrees");
    if is_real_dir(&worktrees)
        && let Ok(entries) = std::fs::read_dir(&worktrees)
    {
        let mut children: Vec<PathBuf> =
            entries.flatten().map(|entry| entry.path()).collect();
        children.sort();
        for child in children {
            if *visited >= max_entries {
                break;
            }
            if !is_real_dir(&child) {
                continue;
            }
            *visited += 1;
            out.push(child.clone());
            collect_git_sub_dirs(
                &child,
                depth + 1,
                max_depth,
                max_entries,
                visited,
                out,
            );
        }
    }
}

fn collect_modules_tree(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_entries: usize,
    visited: &mut usize,
    out: &mut Vec<PathBuf>,
) {
    if depth >= max_depth || *visited >= max_entries {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> =
        entries.flatten().map(|entry| entry.path()).collect();
    children.sort();
    for child in children {
        if *visited >= max_entries {
            break;
        }
        if !is_real_dir(&child) {
            continue;
        }
        *visited += 1;
        if looks_like_git_dir(&child) {
            out.push(child.clone());
            collect_git_sub_dirs(
                &child,
                depth + 1,
                max_depth,
                max_entries,
                visited,
                out,
            );
        } else {
            collect_modules_tree(
                &child,
                depth + 1,
                max_depth,
                max_entries,
                visited,
                out,
            );
        }
    }
}

/// Discover existing nested `<subdir>/.git` entries (both submodule pointer
/// files and nested repository `.git` directories) inside `project_dir`
/// without following symlinks. Combines `.gitmodules` `path = ...` entries
/// with a bounded directory walk.
pub(crate) fn discover_nested_project_git_entries(
    project_dir: &Path,
) -> Vec<PathBuf> {
    const MAX_GITMODULES_BYTES: u64 = 256 * 1024;
    const MAX_WALK_DEPTH: usize = 6;
    const MAX_WALK_DIRS: usize = 2048;

    let mut entries = Vec::new();

    // 1. Submodule paths declared in `<project>/.gitmodules`, verified
    //    component-by-component with no `..` and no symlink hops.
    let gitmodules = project_dir.join(".gitmodules");
    if let Ok(meta) = std::fs::symlink_metadata(&gitmodules)
        && meta.file_type().is_file()
        && !meta.file_type().is_symlink()
        && meta.len() <= MAX_GITMODULES_BYTES
        && let Ok(contents) = std::fs::read_to_string(&gitmodules)
    {
        for rel in parse_gitmodules_paths(&contents) {
            if let Some(sub_dir) =
                resolve_real_subpath_in_root(project_dir, &rel)
            {
                let sub_git = sub_dir.join(".git");
                if std::fs::symlink_metadata(&sub_git).is_ok() {
                    entries.push(sub_git);
                }
            }
        }
    }

    // 2. Bounded walk for existing nested repositories and unregistered
    //    submodules inside `project_dir`.
    let mut visited = 0usize;
    let mut queue = std::collections::VecDeque::new();
    queue.push_back((project_dir.to_path_buf(), 0usize));
    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= MAX_WALK_DEPTH || visited >= MAX_WALK_DIRS {
            break;
        }
        let Ok(read_dir) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> =
            read_dir.flatten().map(|entry| entry.path()).collect();
        children.sort();
        for child in children {
            if visited >= MAX_WALK_DIRS {
                break;
            }
            if child.file_name() == Some(OsStr::new(".git")) {
                if dir != project_dir {
                    entries.push(child);
                }
                continue;
            }
            if !is_real_dir(&child) {
                continue;
            }
            visited += 1;
            let nested_git = child.join(".git");
            if std::fs::symlink_metadata(&nested_git).is_ok() {
                entries.push(nested_git);
            }
            if depth + 1 < MAX_WALK_DEPTH {
                queue.push_back((child, depth + 1));
            }
        }
    }

    entries.sort();
    entries.dedup();
    entries
}

fn parse_gitmodules_paths(contents: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with('[')
        {
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("path") {
            continue;
        }
        let value = raw_value.trim();
        let unquoted = if value.len() >= 2
            && value.starts_with('"')
            && value.ends_with('"')
        {
            value[1..value.len() - 1]
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
        } else {
            value.to_string()
        };
        if !unquoted.is_empty() {
            paths.push(PathBuf::from(unquoted));
        }
    }
    paths
}

fn resolve_real_subpath_in_root(root: &Path, rel: &Path) -> Option<PathBuf> {
    use std::path::Component;

    let mut current = root.to_path_buf();
    let mut has_normal = false;
    for comp in rel.components() {
        match comp {
            Component::Normal(part) => {
                has_normal = true;
                current.push(part);
                if !is_real_dir(&current) {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::RootDir
            | Component::ParentDir
            | Component::Prefix(_) => {
                return None;
            }
        }
    }
    has_normal.then_some(current)
}

/// Collect every real non-symlink directory strictly below `root` down to and
/// including `target`, in parent-before-child order, deduplicated into `out`.
pub(crate) fn collect_ancestor_dirs_between(
    root: &Path,
    target: &Path,
    out: &mut Vec<PathBuf>,
) {
    let Ok(rel) = target.strip_prefix(root) else {
        return;
    };
    let mut current = root.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            return;
        };
        current.push(part);
        if !is_real_dir(&current) {
            return;
        }
        if !out.contains(&current) {
            out.push(current.clone());
        }
    }
}

/// Main repository root of a linked worktree rooted at `project_dir`.
///
/// Builds on `validate_linked_git_worktree`, so every structural check
/// (GHSA-w976-gw52-hvx2) still applies. `Ok(None)` means `project_dir` is
/// not a linked worktree root, or its common dir is not a `.git` directory
/// (bare repository). `Err` means worktree metadata exists but is refused or
/// dangling (for instance the main checkout was removed).
pub(crate) fn main_repo_root(
    project_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let Some(paths) = validate_linked_git_worktree(project_dir)? else {
        return Ok(None);
    };
    let common_dir = paths.common_dir;
    if common_dir.file_name() != Some(OsStr::new(".git")) {
        return Ok(None);
    }
    let Some(root) = common_dir.parent() else {
        return Ok(None);
    };
    if !root.is_dir() {
        return Ok(None);
    }
    match std::fs::canonicalize(root.join(".git")) {
        Ok(canon) if canon == common_dir => Ok(Some(root.to_path_buf())),
        _ => Ok(None),
    }
}

fn validate_linked_git_worktree(
    project_dir: &Path,
) -> Result<Option<GitWorktreePaths>, String> {
    let project_git = project_dir.join(".git");
    if project_git.is_dir() {
        return Ok(None);
    }
    if !project_git.is_file() {
        return Ok(None);
    }

    let git_dir = parse_gitfile_target(&project_git)?;
    if !git_dir.is_dir() {
        return Err(format!(
            "gitdir target {} is not a directory",
            git_dir.display()
        ));
    }

    let reverse_gitdir = read_resolved_path_file(&git_dir.join("gitdir"))?;
    if !paths_equivalent(&reverse_gitdir, &project_git) {
        return Err(format!(
            "{} does not point back to {}",
            git_dir.join("gitdir").display(),
            project_git.display()
        ));
    }

    let common_dir = read_resolved_path_file(&git_dir.join("commondir"))?;
    if !common_dir.is_dir() {
        return Err(format!(
            "commondir target {} is not a directory",
            common_dir.display()
        ));
    }

    // Structural check (advisory GHSA-w976-gw52-hvx2 #1): every value above is
    // authored by the repository being validated, so the reverse-gitdir link
    // alone is circular. In a genuine linked worktree git lays the per-worktree
    // dir out as `<common>/worktrees/<name>`, so the common dir is not free —
    // it is exactly the grandparent of the worktree dir. Without this, a
    // hostile `commondir` file names an arbitrary existing host directory and
    // it gets bind-mounted read-write. Canonicalize both sides (fail closed if
    // either cannot be resolved) and require that exact relationship.
    let git_dir_canon = std::fs::canonicalize(&git_dir).map_err(|e| {
        format!("cannot resolve worktree git dir {}: {e}", git_dir.display())
    })?;
    let common_dir_canon = std::fs::canonicalize(&common_dir).map_err(|e| {
        format!("cannot resolve commondir {}: {e}", common_dir.display())
    })?;
    let project_dir_canon =
        std::fs::canonicalize(project_dir).map_err(|e| {
            format!("cannot resolve project dir {}: {e}", project_dir.display())
        })?;
    let under_worktrees = git_dir_canon
        .parent()
        .filter(|worktrees| {
            worktrees.file_name() == Some(OsStr::new("worktrees"))
        })
        .and_then(Path::parent)
        .is_some_and(|grandparent| grandparent == common_dir_canon);
    if !under_worktrees {
        return Err(format!(
            "worktree git dir {} is not <commondir>/worktrees/<name> of {}; \
             refusing to trust repository-authored worktree metadata",
            git_dir_canon.display(),
            common_dir_canon.display()
        ));
    }

    // A real linked worktree stores its administrative directories outside
    // the checkout. If either side contains the other, the repository can
    // manufacture the entire circular layout itself and trick us into
    // exposing a project ancestor (or more of the project) as host metadata.
    // Refuse every overlap, not only the known `<project>/worktrees/...`
    // spelling, so alternate nesting and symlink spellings fail closed.
    let overlaps_project = |path: &Path| {
        path.starts_with(&project_dir_canon)
            || project_dir_canon.starts_with(path)
    };
    if overlaps_project(&git_dir_canon) || overlaps_project(&common_dir_canon) {
        return Err(format!(
            "worktree metadata overlaps project directory {}; refusing to \
             trust repository-authored worktree metadata",
            project_dir_canon.display()
        ));
    }

    Ok(Some(GitWorktreePaths {
        git_dir: git_dir_canon,
        common_dir: common_dir_canon,
    }))
}

fn parse_gitfile_target(gitfile: &Path) -> Result<PathBuf, String> {
    let contents = std::fs::read_to_string(gitfile)
        .map_err(|e| format!("cannot read {}: {e}", gitfile.display()))?;
    let line = contents.trim();
    let raw = line
        .strip_prefix("gitdir:")
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            format!("{} is not a valid gitfile", gitfile.display())
        })?;
    Ok(resolve_path_from_file(gitfile, Path::new(raw)))
}

fn read_resolved_path_file(path: &Path) -> Result<PathBuf, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let raw = contents.trim();
    if raw.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(resolve_path_from_file(path, Path::new(raw)))
}

fn resolve_path_from_file(file: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        file.parent().unwrap_or_else(|| Path::new(".")).join(path)
    }
}

fn paths_equivalent(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => left == right,
    }
}

pub(crate) fn quote_shell_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg.contains(|c: char| {
            c.is_whitespace() || "'\"\\$`(){}[]|&;<>*!?".contains(c)
        })
    {
        return format!("'{}'", arg.replace('\'', "'\\''"));
    }
    arg.to_string()
}

fn mise_bin() -> Option<PathBuf> {
    mise_bin_from(std::env::var_os("PATH").as_deref())
}

fn mise_bin_from(path_env: Option<&OsStr>) -> Option<PathBuf> {
    let paths = path_env?;
    std::env::split_paths(paths).find_map(|dir| {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            return None;
        }
        let p = dir.join("mise");
        if p.is_file() { Some(p) } else { None }
    })
}

/// Read-only host paths that mise's own in-sandbox activation needs.
///
/// mise is a developer-tool manager that ai-jail enables by default (and
/// activates via `MISE_TRUSTED_CONFIG_PATHS`/`activate`/`env` before the command). But the
/// default private home mounts only dotdirs, so mise's data dir
/// (`~/.local/share/mise`, which holds every installed tool's binary), its
/// config dir, and the `mise` binary under `~/.local/bin` were never visible
/// inside the sandbox. Activation then found nothing, and `PATH` pruning
/// dropped the host's now-missing `installs/...` entries, so every
/// mise-managed tool — the agent executable included — vanished (issue #113).
///
/// Mapping these read-only when mise is enabled makes the existing activation
/// actually resolve tools. `--no-mise` and `--lockdown` opt out (they already
/// disable mise activation), and only existing directories are returned, so a
/// host without mise contributes nothing and the launch is unchanged.
pub(crate) fn mise_auto_map_dirs() -> Vec<PathBuf> {
    mise_auto_map_dirs_from(
        &home_dir(),
        std::env::var_os("MISE_DATA_DIR").map(PathBuf::from),
        std::env::var_os("MISE_CONFIG_DIR").map(PathBuf::from),
        mise_bin(),
        |p| p.is_dir(),
    )
}

/// Inner, injectable implementation of [`mise_auto_map_dirs`] so the path
/// logic is unit-testable without mutating process env or touching a real
/// home directory.
fn mise_auto_map_dirs_from(
    home: &Path,
    data_override: Option<PathBuf>,
    config_override: Option<PathBuf>,
    mise_bin: Option<PathBuf>,
    is_dir: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push = |p: PathBuf| {
        if is_dir(&p) && !dirs.contains(&p) {
            dirs.push(p);
        }
    };

    push(mise_data_dir(home, data_override));
    push(config_override.unwrap_or_else(|| home.join(".config/mise")));

    // The mise binary must be executable inside the sandbox for activation to
    // run at all. Map its directory only when it lives under the home tree
    // (e.g. `~/.local/bin`); a system location like `/usr/bin` is already
    // mounted, so adding it would be a redundant (and potentially conflicting)
    // map.
    if let Some(bin) = mise_bin
        && let Some(parent) = bin.parent()
        && parent.starts_with(home)
    {
        push(parent.to_path_buf());
    }

    dirs
}

/// mise's data dir: `MISE_DATA_DIR`, else `~/.local/share/mise` (the same
/// default [`mise_auto_map_dirs`] maps).
fn mise_data_dir(home: &Path, data_override: Option<PathBuf>) -> PathBuf {
    data_override.unwrap_or_else(|| home.join(".local/share/mise"))
}

/// The jail-owned file to bind over mise's command-wrapper lock, and the
/// lock's path: `(source, destination)`.
///
/// With command wrappers configured (`[wrappers.<name>]` in mise config;
/// Omarchy 4.5 declares `claude`, `codex` and `grok` that way, to run them as
/// the selected subscription account), mise creates and locks
/// `<data dir>/command-wrappers/bin.lock` every time any shim or command
/// wrapper runs, and writes nothing else there. [`mise_auto_map_dirs`] maps
/// the data dir read-only, so that lock fails (`Read-only file system`, from
/// mise's `lock_file.rs`) and every mise shim and wrapper exits 1: `ai-jail
/// claude` never starts the agent, and `python3` or `node` from mise fails
/// inside the sandbox.
///
/// A jail-owned empty file bound over the lock lets mise take it while the
/// data dir stays read-only. The lock only serialises mise's own rewrites of
/// the wrapper links, which the sandbox cannot make anyway, so a lock apart
/// from the host's loses nothing. `None` unless the host's lock file exists
/// (mise makes it on its first run with wrappers configured), since bwrap
/// needs it as the mount point. `create` makes the jail-owned file (a launch,
/// not a dry run).
#[cfg(target_os = "linux")]
pub(crate) fn mise_wrappers_lock(create: bool) -> Option<(PathBuf, PathBuf)> {
    mise_wrappers_lock_from(
        &mise_data_dir(
            &home_dir(),
            std::env::var_os("MISE_DATA_DIR").map(PathBuf::from),
        ),
        &toolchain_cache_root(),
        create,
    )
}

#[cfg(any(target_os = "linux", test))]
fn mise_wrappers_lock_from(
    data_dir: &Path,
    cache_root: &Path,
    create: bool,
) -> Option<(PathBuf, PathBuf)> {
    use std::os::unix::fs::OpenOptionsExt;

    let dest = data_dir.join("command-wrappers/bin.lock");
    let is_file = dest
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_file());
    if !is_file {
        return None;
    }
    let src = cache_root.join("mise/command-wrappers.lock");
    if create {
        std::fs::create_dir_all(src.parent()?).ok()?;
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&src)
            .ok()?;
    }
    Some((src, dest))
}

/// Whether `config`'s command, as exec will find it, is a mise command
/// wrapper: a symlink in a `command-wrappers/bin` directory whose target is a
/// file named `mise`. mise reads its `argv[0]` and runs the wrapper's
/// configured command, so it needs mise's dirs in the sandbox.
pub(crate) fn command_is_mise_wrapper(config: &Config) -> bool {
    config
        .command
        .first()
        .and_then(|cmd| find_executable(cmd, &child_path_env(config)))
        .is_some_and(|path| is_mise_command_wrapper(&path))
}

fn is_mise_command_wrapper(path: &Path) -> bool {
    let is_link = path
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink());
    let in_wrappers = path.parent().is_some_and(|dir| {
        dir.file_name() == Some(OsStr::new("bin"))
            && dir
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "command-wrappers")
    });
    is_link
        && in_wrappers
        && path.file_name() != Some(OsStr::new("mise"))
        && path.canonicalize().is_ok_and(|target| {
            target.is_file() && target.file_name() == Some(OsStr::new("mise"))
        })
}

/// Encoded map specs for dev-toolchain cache persistence (issue: Part A).
/// `ro` holds read-only host paths (`src==dest`): toolchain binaries that must
/// resolve inside the jail. `rw` holds `src:dest` entries binding a persistent,
/// jail-owned cache directory at the tool's cache path, so dependency fetches
/// survive across sessions without touching the host's real cache or exposing
/// credential/config files under the toolchain home.
pub(crate) struct ToolchainMaps {
    pub ro: Vec<String>,
    pub rw: Vec<String>,
}

/// Package registries reached by default (filtered egress) when toolchain
/// support is on, so dependency fetches work out of the box without the user
/// passing `--allow-host`. Deny-by-default still holds: only these hosts (and
/// their subdomains) are reachable, nothing else. `--no-network` keeps the
/// sandbox fully offline; `--network` gives unrestricted access instead.
pub(crate) const TOOLCHAIN_REGISTRY_HOSTS: &[&str] = &[
    "crates.io",                     // rust
    "registry.npmjs.org",            // npm / node
    "registry.yarnpkg.com",          // yarn
    "pypi.org",                      // python
    "files.pythonhosted.org",        // python wheels
    "proxy.golang.org",              // go modules
    "sum.golang.org",                // go checksum db
    "repo1.maven.org",               // maven central (java/clojure/scala)
    "repo.maven.apache.org",         // maven central mirror
    "repo.clojars.org",              // clojure
    "repo.packagist.org",            // php / composer
    "github.com",                    // git-based deps (go, crystal, cargo git)
    "codeload.github.com",           // github tarballs
    "objects.githubusercontent.com", // github release assets
];

/// Whether toolchain support opens [`TOOLCHAIN_REGISTRY_HOSTS`] on this
/// platform. Onboarding names the hosts only where it does.
pub(crate) const REGISTRY_EGRESS: bool = cfg!(target_os = "linux");

/// Whether an unprivileged network namespace can be created, cached for the
/// process. Filtered egress fences the sandbox in a private netns
/// (`bwrap --unshare-net`) and fails closed if it cannot, so the auto-injected
/// default registry egress is gated on this: where netns is unavailable
/// (hardened kernels, some nested containers, restricted CI) the default simply
/// stays offline instead of breaking every launch. An *explicit* `--allow-host`
/// is never gated by this — it keeps its fail-closed guarantee.
#[cfg(target_os = "linux")]
pub(crate) fn unprivileged_netns_available() -> bool {
    use std::sync::OnceLock;
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        let Ok(bwrap) = bwrap::bwrap_binary_path() else {
            return false;
        };
        std::process::Command::new(bwrap)
            .args([
                "--ro-bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--unshare-net",
                "--",
                "true",
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// macOS filtered egress is a seatbelt loopback rule, not a network namespace,
/// so there is nothing to probe.
#[cfg(not(target_os = "linux"))]
pub(crate) fn unprivileged_netns_available() -> bool {
    true
}

/// The persistent, jail-owned cache store root on the host.
pub(crate) fn toolchain_cache_root() -> PathBuf {
    std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".local/share"))
        .join("ai-jail/cache")
}

/// Whether this launch gets toolchain binaries and dependency caches. On
/// macOS only the private home needs them: `--no-private-home` shares the
/// host's own toolchains and caches there. A browser needs neither.
pub(crate) fn toolchains_apply(config: &Config) -> bool {
    config.toolchains_enabled()
        && !config.lockdown_enabled()
        && (cfg!(target_os = "linux")
            || (config.private_home_enabled()
                && config.browser_profile().is_none()))
}

/// Build the toolchain cache maps for the tools present on this host.
pub(crate) fn toolchain_maps() -> ToolchainMaps {
    let home = home_dir();
    let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let rustup_home = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    // Cache maps are Linux only (issue #148). They bind a jail-owned store at
    // the tool's path with SOURCE != DESTINATION, which macOS seatbelt cannot
    // express ("alternate map destinations are not supported"); emitting them
    // on macOS broke every default launch in v2.5.0. `cache_redirect` gives
    // macOS its caches, so only the Rust binaries are mapped here.
    if !cfg!(target_os = "linux") {
        return ToolchainMaps {
            ro: rust_toolchain_dirs(&home, cargo_home, rustup_home, |p| {
                p.is_absolute() && p.is_dir()
            }),
            rw: Vec::new(),
        };
    }
    toolchain_maps_from(
        &home,
        &toolchain_cache_root(),
        cargo_home,
        rustup_home,
        |p| p.is_dir(),
        |p| std::fs::create_dir_all(p),
    )
}

/// The host's Rust binaries: `CARGO_HOME/bin` and `RUSTUP_HOME`, where they
/// exist. Both are mapped read-only.
fn rust_toolchain_dirs(
    home: &Path,
    cargo_home: Option<PathBuf>,
    rustup_home: Option<PathBuf>,
    is_dir: impl Fn(&Path) -> bool,
) -> Vec<String> {
    [
        cargo_home
            .unwrap_or_else(|| home.join(".cargo"))
            .join("bin"),
        rustup_home.unwrap_or_else(|| home.join(".rustup")),
    ]
    .iter()
    .filter(|dir| is_dir(dir))
    .map(|dir| dir.to_string_lossy().into_owned())
    .collect()
}

/// Inner, injectable implementation so the mapping logic is unit-testable
/// without mutating process env or touching real home/cache directories.
fn toolchain_maps_from(
    home: &Path,
    cache_root: &Path,
    cargo_home: Option<PathBuf>,
    rustup_home: Option<PathBuf>,
    is_dir: impl Fn(&Path) -> bool,
    make_dir: impl Fn(&Path) -> std::io::Result<()>,
) -> ToolchainMaps {
    let mut rw = Vec::new();

    // Rust (cargo/rustup). Read-only map the real toolchain binaries so
    // `cargo`/`rustc` resolve (they live under CARGO_HOME/bin and RUSTUP_HOME,
    // which the private home does not otherwise mount). Read-write map a
    // persistent jail-owned cache at CARGO_HOME/{registry,git} so crate fetches
    // work and survive across sessions. The toolchain home's `config.toml` and
    // `credentials*` are never mapped (safe by omission on the tmpfs home), and
    // the host's own registry/git caches are never bound, so a jailed build
    // cannot poison what the host's non-jailed builds compile from. `bin` stays
    // read-only because it is on the host PATH; `cargo install` to the global
    // bin is therefore unsupported in-jail (use `cargo install --root`).
    let cargo = cargo_home.clone().unwrap_or_else(|| home.join(".cargo"));
    let ro = rust_toolchain_dirs(home, cargo_home, rustup_home, &is_dir);
    let have_rust = is_dir(&cargo.join("bin"));
    if have_rust {
        for sub in ["registry", "git"] {
            let src = cache_root.join("cargo").join(sub);
            if make_dir(&src).is_ok() {
                rw.push(format!(
                    "{}:{}",
                    src.display(),
                    cargo.join(sub).display()
                ));
            }
        }
    }

    // Other ecosystems. Each binds a persistent, jail-owned cache directory at
    // the tool's *default* cache path, so dependency fetches survive across
    // sessions without any env plumbing and without touching the host's own
    // cache. The store is always jail-owned (never the host dir), so there is no
    // credential or host-cache exposure; an absent tool just gets an empty cache
    // dir. `~/.cache` (XDG) covers pip/uv, go-build, yarn-v1, deno, coursier
    // (clojure/scala), crystal, zig, composer and others in one bind. `~/.m2`
    // serves maven/clojure/scala; the rest are per-tool package stores.
    // Each entry maps only when the tool's home dir exists on the host (so a
    // launch gets a cache only for ecosystems the user actually uses).
    // (store subdir, destination relative to home, host indicator dir)
    let caches = [
        ("xdg", ".cache", ".cache"),
        ("go/pkg-mod", "go/pkg/mod", "go"),
        ("npm", ".npm", ".npm"),
        ("maven", ".m2/repository", ".m2"),
        ("gradle", ".gradle/caches", ".gradle"),
        ("bun", ".bun/install/cache", ".bun"),
        ("pnpm", ".local/share/pnpm/store", ".local/share/pnpm"),
    ];
    for (store_sub, dest_rel, indicator) in caches {
        if !is_dir(&home.join(indicator)) {
            continue;
        }
        let src = cache_root.join(store_sub);
        if make_dir(&src).is_ok() {
            rw.push(format!(
                "{}:{}",
                src.display(),
                home.join(dest_rel).display()
            ));
        }
    }

    ToolchainMaps { ro, rw }
}

fn default_launch_command(config: &Config) -> LaunchCommand {
    if config.command.is_empty() {
        return LaunchCommand {
            program: "bash".into(),
            args: vec![],
        };
    }

    let mut iter = config.command.iter();
    let program = iter.next().cloned().unwrap_or_else(|| "bash".to_string());
    let args = iter.cloned().collect::<Vec<_>>();
    LaunchCommand { program, args }
}

/// Whether the mise wrapper shell should be a login shell. A login bash
/// sources `~/.bash_profile`; under private home on macOS the seatbelt
/// profile denies that read instead of hiding the file (Linux mounts an
/// empty tmpfs home), so bash prints
/// `ai-jail-mise: ~/.bash_profile: Operation not permitted` at every
/// launch. There is nothing to source there anyway.
fn mise_wrapper_login_shell(config: &Config) -> bool {
    !(cfg!(target_os = "macos") && config.private_home_enabled())
}

fn mise_wrapper_command(
    mise_path: &Path,
    user_cmd: LaunchCommand,
    login_shell: bool,
) -> LaunchCommand {
    // Command argv is passed via "$@" to avoid shell interpretation of user
    // arguments.
    //
    // Activation is best-effort and `exec "$@"` is unconditional. Chaining
    // the command onto the activation with `&&` meant a mise that is not
    // reachable inside the sandbox — the binary lives under ~/.local/bin,
    // which private home does not mount — aborted the whole launch, so the
    // agent never started at all (issue #109).
    //
    // Activation is also skipped when mise has neither its config nor its
    // installs inside the sandbox. Under private home it has neither, and
    // running it anyway makes mise resolve every declared tool over the
    // network, costing a multi-second timeout each before the agent starts,
    // then failing on shims that cannot resolve (issue #113).
    let activation = concat!(
        "MISE=\"$1\"; shift; ",
        "if [ -x \"$MISE\" ] && { ",
        "[ -d \"${MISE_DATA_DIR:-$HOME/.local/share/mise}\" ] || ",
        "[ -d \"${MISE_CONFIG_DIR:-$HOME/.config/mise}\" ]; }; then ",
        "case \"$PWD\" in *:*) ;; *) ",
        "export MISE_TRUSTED_CONFIG_PATHS=\"${MISE_TRUSTED_CONFIG_PATHS:+$MISE_TRUSTED_CONFIG_PATHS:}$PWD\" ;; ",
        "esac; ",
        "eval \"$(\"$MISE\" activate bash)\" && ",
        "eval \"$(\"$MISE\" env)\"; ",
        "fi; ",
    );
    // Non-interactive Bash discards an inherited PS1. Restore our marker
    // after activation so managed launchers can still recognize the jail.
    let script = format!(
        "{activation}export PS1={}; exec \"$@\"",
        quote_shell_arg(JAIL_PS1)
    );
    let mut args = vec![
        if login_shell { "-lc" } else { "-c" }.into(),
        script,
        "ai-jail-mise".into(),
        mise_path.display().to_string(),
        user_cmd.program,
    ];
    args.extend(user_cmd.args);

    LaunchCommand {
        program: "bash".into(),
        args,
    }
}

fn browser_profile_launch_command(
    config: &Config,
    mut user_cmd: LaunchCommand,
) -> LaunchCommand {
    let Some(profile) = config.browser_profile() else {
        return user_cmd;
    };
    let Some(browser) = browser_basename(&user_cmd.program) else {
        return user_cmd;
    };

    match browser {
        "firefox" | "librewolf" => {
            let profile_dir = match profile {
                crate::config::BrowserProfile::Hard => {
                    hard_browser_state_dir(browser).display().to_string()
                }
                crate::config::BrowserProfile::Soft => {
                    browser_state_dir(config)
                        .unwrap_or_else(|| {
                            home_dir()
                                .join(".local/share/ai-jail/browsers")
                                .join(browser)
                        })
                        .display()
                        .to_string()
                }
            };
            user_cmd.args.extend([
                "--no-remote".into(),
                "--profile".into(),
                profile_dir,
            ]);
        }
        _ => {
            let data_dir = match profile {
                crate::config::BrowserProfile::Hard => {
                    hard_browser_state_dir(browser)
                        .join("data")
                        .display()
                        .to_string()
                }
                crate::config::BrowserProfile::Soft => {
                    browser_state_dir(config)
                        .unwrap_or_else(|| {
                            home_dir()
                                .join(".local/share/ai-jail/browsers")
                                .join(browser)
                        })
                        .join("data")
                        .display()
                        .to_string()
                }
            };
            let cache_dir = match profile {
                crate::config::BrowserProfile::Hard => {
                    hard_browser_state_dir(browser)
                        .join("cache")
                        .display()
                        .to_string()
                }
                crate::config::BrowserProfile::Soft => {
                    browser_state_dir(config)
                        .unwrap_or_else(|| {
                            home_dir()
                                .join(".local/share/ai-jail/browsers")
                                .join(browser)
                        })
                        .join("cache")
                        .display()
                        .to_string()
                }
            };
            user_cmd.args.extend([
                // The outer ai-jail sandbox provides process/filesystem
                // isolation. Chromium's own zygote/setuid sandbox does not
                // survive this bwrap/userns setup reliably, so browser
                // profiles run Chromium without its internal sandbox.
                "--no-sandbox".into(),
                // Suppresses Chromium's unsupported-flag infobar for the
                // intentional --no-sandbox flag above.
                "--test-type".into(),
                "--disable-crash-reporter".into(),
                "--disable-breakpad".into(),
                "--no-first-run".into(),
                "--no-default-browser-check".into(),
                "--disable-background-networking".into(),
                "--disable-sync".into(),
                "--password-store=basic".into(),
                format!("--user-data-dir={data_dir}"),
                format!("--disk-cache-dir={cache_dir}"),
            ]);
            if !config.gpu_enabled() {
                user_cmd.args.extend([
                    "--disable-gpu".into(),
                    "--disable-gpu-compositing".into(),
                    "--disable-accelerated-video-decode".into(),
                    "--disable-accelerated-video-encode".into(),
                ]);
            }
        }
    }

    user_cmd
}

pub fn build_launch_command(config: &Config) -> LaunchCommand {
    let user_cmd =
        browser_profile_launch_command(config, default_launch_command(config));
    if config.lockdown_enabled() || !config.mise_enabled() {
        return user_cmd;
    }

    if let Some(mise) = mise_bin() {
        return mise_wrapper_command(
            &mise,
            user_cmd,
            mise_wrapper_login_shell(config),
        );
    }

    user_cmd
}

pub fn apply_landlock(
    config: &Config,
    project_dir: &Path,
    mounted_ro_paths: &[PathBuf],
    mounted_rw_paths: &[PathBuf],
    #[cfg(target_os = "linux")] ecryptfs_lower_fds: &[std::os::fd::OwnedFd],
    verbose: bool,
) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        landlock::apply(
            config,
            project_dir,
            mounted_ro_paths,
            mounted_rw_paths,
            ecryptfs_lower_fds,
            verbose,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            config,
            project_dir,
            mounted_ro_paths,
            mounted_rw_paths,
            verbose,
        );
        Ok(())
    }
}

pub fn apply_seccomp(config: &Config, verbose: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        seccomp::apply(config, verbose)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, verbose);
        Ok(())
    }
}

pub fn check() -> Result<Option<String>, String> {
    #[cfg(target_os = "linux")]
    {
        bwrap::check()
    }
    #[cfg(target_os = "macos")]
    {
        seatbelt::check().map(|()| None)
    }
}

/// macOS only: refuse to nest Seatbelt (no-op on Linux).
pub fn check_not_nested(dry_run: bool) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    if let Some(warning) = seatbelt::check_not_nested(dry_run)? {
        output::warn(warning);
    }
    let _ = dry_run;
    Ok(())
}

pub fn prepare() -> Result<SandboxGuard, String> {
    #[cfg(target_os = "linux")]
    {
        bwrap::prepare()
    }
    #[cfg(target_os = "macos")]
    {
        Ok(seatbelt::SandboxGuard)
    }
}

pub fn platform_notes(config: &Config) {
    if config.lockdown_enabled() {
        crate::output::info(
            "Lockdown mode enabled: read-only project, no host write mounts, no mise.",
        );
    }
    warn_docker_passthrough(config);
    for warning in devin_xdg_warnings(config) {
        output::warn(&warning);
    }
    #[cfg(target_os = "linux")]
    if config.allow_loopback_connect == Some(true) {
        output::info(
            "--allow-loopback-connect has no effect on Linux; use --forward-port PORT for a host service.",
        );
    }
    #[cfg(target_os = "macos")]
    {
        seatbelt::platform_notes(config);
    }
}

/// True when the raw host Docker socket will be exposed inside the
/// sandbox. Passthrough is opt-in (issue #88): the socket grants
/// effective root on the host, bypassing masks, deny-paths, and
/// Landlock. Lockdown and browser profiles never expose it.
fn docker_passthrough_active(config: &Config, socket_present: bool) -> bool {
    socket_present
        && config.docker_enabled()
        && !config.lockdown_enabled()
        && config.browser_profile().is_none()
}

fn warn_docker_passthrough(config: &Config) {
    let socket_present = docker_socket().is_some();
    if docker_passthrough_active(config, socket_present) {
        output::security_warn(
            "Docker socket passthrough is enabled: the sandboxed process \
             gets effective root on the host through the Docker daemon, \
             bypassing --mask, --deny-path, and Landlock. \
             Disable with --no-docker.",
        );
    }
}

#[cfg(any(target_os = "macos", test))]
fn prepare_seatbelt_maps(
    paths: &[PathBuf],
    access: &str,
) -> Result<Vec<PathBuf>, String> {
    let mut prepared = Vec::new();
    for encoded in paths {
        let Some(spec) = MapSpec::parse_validated(encoded, access) else {
            continue;
        };
        if spec.is_alternate() {
            return Err(format!(
                "alternate map destinations are not supported on macOS: {}; \
                 use Linux/bubblewrap or map the path at its host location",
                encoded.display()
            ));
        }
        // Unlike bubblewrap's bind mounts, a Seatbelt `(literal ...)` /
        // `(subpath ...)` rule does not require the path to exist when the
        // profile is compiled. Emit the rule even for a source that is
        // absent at launch (issue #208): tools that create, lock and unlink
        // a fixed-path file on every run were otherwise unmappable, since
        // the file is gone again after the first run and a literal map was
        // skipped on the next launch.
        prepared.push(spec.encode());
    }
    Ok(prepared)
}

#[cfg(any(target_os = "macos", test))]
fn prepare_seatbelt_config(config: &Config) -> Result<Config, String> {
    let mut prepared = config.clone();
    prepared.rw_maps = prepare_seatbelt_maps(&config.rw_maps, "read-write")?;
    prepared.ro_maps = prepare_seatbelt_maps(&config.ro_maps, "read-only")?;
    Ok(prepared)
}

/// Host-side Unix sockets of the port bridges (Linux), by port: one per
/// `--forward-port` and one per `--publish-port`. Empty elsewhere.
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct BridgeSockets {
    pub forward: Vec<(u16, PathBuf)>,
    pub publish: Vec<(u16, PathBuf)>,
}

/// Build the sandbox command.
///
/// `sandbox_tty` is the device the child will use as its terminal, when
/// ai-jail is proxying a PTY. macOS scopes its terminal `file-ioctl` grant to
/// that exact device; Linux does not need it, because seccomp denies TIOCSTI
/// outright there.
///
/// `proxy` is the running filtered-egress proxy, when the launch is in
/// filtered mode. Linux bind-mounts its Unix socket into the sandbox;
/// macOS points its seatbelt endpoint rule and the child env at its
/// loopback TCP port.
///
/// `teardown_report_fd` is the descriptor the supervisor makes
/// inheritable right before the spawn. Linux forces the
/// in-sandbox wrapper and tells it the number; macOS ignores it.
#[allow(
    clippy::too_many_arguments,
    reason = "one value per launch input; a bundle struct would be built \
              at this single call site only"
)]
pub fn build(
    guard: &SandboxGuard,
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    legacy_mask_mountable: bool,
    sandbox_tty: Option<&Path>,
    proxy: Option<&crate::proxy::Proxy>,
    bridge_sockets: &BridgeSockets,
    teardown_report_fd: Option<std::os::fd::RawFd>,
    #[cfg(target_os = "linux")] ecryptfs_lower_fds: &mut Vec<
        std::os::fd::OwnedFd,
    >,
) -> Result<Command, String> {
    #[cfg(target_os = "linux")]
    {
        let _ = sandbox_tty;
        bwrap::build(
            guard,
            config,
            project_dir,
            verbose,
            legacy_mask_mountable,
            proxy.and_then(|p| p.unix_path()),
            bridge_sockets,
            teardown_report_fd,
            ecryptfs_lower_fds,
        )
    }
    #[cfg(target_os = "macos")]
    {
        // No teardown report on macOS.
        let _ = (guard, bridge_sockets, teardown_report_fd);
        let _ = legacy_mask_mountable;
        let prepared = prepare_seatbelt_config(config)?;
        seatbelt::build(
            &prepared,
            project_dir,
            verbose,
            sandbox_tty,
            proxy.map(|p| p.port()),
        )
    }
}

pub fn dry_run(
    guard: &SandboxGuard,
    config: &Config,
    project_dir: &Path,
    verbose: bool,
    proxy: Option<&crate::proxy::Proxy>,
    bridge_sockets: &BridgeSockets,
    teardown_report: bool,
) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        bwrap::dry_run(
            guard,
            config,
            project_dir,
            verbose,
            proxy.and_then(|p| p.unix_path()),
            bridge_sockets,
            teardown_report,
        )
    }
    #[cfg(target_os = "macos")]
    {
        // No wrapper on macOS: the teardown report is not supported there.
        let _ = (guard, bridge_sockets, teardown_report);
        let prepared = prepare_seatbelt_config(config)?;
        seatbelt::dry_run(
            &prepared,
            project_dir,
            verbose,
            proxy.map(|p| p.port()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::test_support::linked_worktree_fixture;
    use crate::test_utils::{ENV_LOCK, EnvVarGuard};

    fn temp_test_dir(prefix: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir()
            .join(format!("ai-jail-{prefix}-{}-{nonce}", std::process::id()))
    }

    #[test]
    fn devin_paths_follow_effective_xdg_and_preserve_gates() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = temp_test_dir("devin-paths");
        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::remove("XDG_DATA_HOME");
        let _config = EnvVarGuard::remove("XDG_CONFIG_HOME");
        let mut config = Config {
            command: vec!["devin".into()],
            ..Config::default()
        };
        assert!(devin_state_paths(&config).is_empty());
        assert!(!home.exists(), "discovery must not create directories");
        std::fs::create_dir_all(home.join(".local/share")).unwrap();
        std::fs::create_dir_all(home.join(".config")).unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        assert_eq!(
            devin_state_paths(&config),
            vec![home.join(".local/share/devin"), home.join(".config/devin")]
        );
        let data = home.join("data");
        let cfg = home.join("config");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&cfg).unwrap();
        config.env_pass = vec![
            format!("XDG_DATA_HOME={}", data.display()),
            format!("XDG_CONFIG_HOME={}", cfg.display()),
        ];
        assert_eq!(
            devin_state_paths(&config),
            vec![data.join("devin"), cfg.join("devin")]
        );
        assert_eq!(
            devin_installation_dir(&config),
            Some(data.join("devin/cli/_versions"))
        );
        config.hide_dotdirs = vec!["local".into()];
        assert_eq!(devin_state_paths(&config), vec![cfg.join("devin")]);
        config.hide_dotdirs.clear();
        config.agent_state = Some(false);
        assert!(devin_state_paths(&config).is_empty());
        config.agent_state = None;
        config.lockdown = Some(true);
        assert!(devin_state_paths(&config).is_empty());
        config.lockdown = None;
        config.command = vec!["claude".into()];
        assert!(devin_state_paths(&config).is_empty());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn devin_installation_distinguishes_absent_tree_from_invalid_nodes() {
        let data = temp_test_dir("devin-installation-kind");
        std::fs::create_dir_all(&data).unwrap();
        let cli = data.join("cli");
        let versions = cli.join("_versions");
        assert_eq!(devin_installation(&data), DevinInstallation::Absent);
        assert!(!cli.exists());
        std::fs::create_dir_all(&cli).unwrap();
        assert_eq!(devin_installation(&data), DevinInstallation::Invalid);
        std::fs::create_dir_all(&versions).unwrap();
        assert_eq!(devin_installation(&data), DevinInstallation::Managed);
        std::fs::remove_dir(&versions).unwrap();
        std::os::unix::fs::symlink("missing", &versions).unwrap();
        assert_eq!(devin_installation(&data), DevinInstallation::Invalid);
        std::fs::remove_file(&versions).unwrap();
        std::fs::write(&versions, "not a directory").unwrap();
        assert_eq!(devin_installation(&data), DevinInstallation::Invalid);
        std::fs::remove_dir_all(&cli).unwrap();
        std::os::unix::fs::symlink("missing", &cli).unwrap();
        assert_eq!(devin_installation(&data), DevinInstallation::Invalid);
        std::fs::remove_dir_all(&data).unwrap();
    }

    #[test]
    fn devin_xdg_diagnostics_are_separate_from_discovery_and_respect_opt_out() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = temp_test_dir("devin-diagnostics");
        let mut config = Config {
            command: vec!["devin".into()],
            env_pass: vec![
                format!("XDG_DATA_HOME={}/data", root.display()),
                format!("XDG_CONFIG_HOME={}/config", root.display()),
            ],
            ..Config::default()
        };
        assert!(devin_installation_dir(&config).is_none());
        assert!(devin_state_paths(&config).is_empty());
        assert!(devin_child_env(&config).is_empty());
        let warnings = devin_xdg_warnings(&config);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("XDG_DATA_HOME"));
        assert!(warnings[1].contains("XDG_CONFIG_HOME"));
        config.agent_state = Some(false);
        assert!(devin_xdg_warnings(&config).is_empty());
        config.agent_state = None;
        config.lockdown = Some(true);
        assert!(devin_xdg_warnings(&config).is_empty());
        config.lockdown = None;
        config.browser_profile = Some("soft".into());
        assert!(devin_xdg_warnings(&config).is_empty());
        config.browser_profile = None;
        config.command = vec!["claude".into()];
        assert!(devin_xdg_warnings(&config).is_empty());
        assert!(!root.exists(), "diagnostics must not create host paths");
    }

    #[test]
    fn devin_xdg_empty_relative_bare_and_symlink_parent_entries() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = temp_test_dir("devin-env");
        std::fs::create_dir_all(home.join(".local/share")).unwrap();
        let home = std::fs::canonicalize(&home).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let host = home.join("host-data");
        std::fs::create_dir_all(&host).unwrap();
        let _data = EnvVarGuard::set("XDG_DATA_HOME", &host);
        let mut config = Config {
            command: vec!["devin".into()],
            env_pass: vec!["XDG_DATA_HOME=".into()],
            ..Config::default()
        };
        let fallback = Some(home.join(".local/share/devin/cli/_versions"));
        assert_eq!(devin_installation_dir(&config), fallback);
        config.env_pass.push("XDG_DATA_HOME".into());
        assert_eq!(
            devin_installation_dir(&config),
            Some(host.join("devin/cli/_versions"))
        );
        config.env_pass = vec!["XDG_DATA_HOME=relative-data".into()];
        assert_eq!(devin_installation_dir(&config), fallback);
        assert!(devin_child_env(&config).contains(&(
            "XDG_DATA_HOME".into(),
            home.join(".local/share").display().to_string()
        )));
        let custom_home = home.join("custom-home");
        std::fs::create_dir_all(custom_home.join(".local/share")).unwrap();
        config.env_pass = vec![
            "XDG_DATA_HOME=".into(),
            format!("HOME={}", custom_home.display()),
        ];
        assert_eq!(
            devin_installation_dir(&config),
            Some(custom_home.join(".local/share/devin/cli/_versions"))
        );
        std::fs::create_dir_all(home.join("physical/nested")).unwrap();
        std::fs::create_dir_all(home.join("physical/data")).unwrap();
        std::os::unix::fs::symlink(
            home.join("physical/nested"),
            home.join("alias"),
        )
        .unwrap();
        config.env_pass =
            vec![format!("XDG_DATA_HOME={}/alias/../data", home.display())];
        assert_eq!(
            devin_installation_dir(&config),
            Some(home.join("physical/data/devin/cli/_versions"))
        );
        config.env_pass =
            vec![format!("XDG_DATA_HOME={}/missing", home.display())];
        assert!(devin_installation_dir(&config).is_none());
        assert!(!home.join("missing").exists());
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn project_config_dangerous_opt_ins_lists_enabled_features() {
        let project = temp_test_dir("dangerous-optins");
        std::fs::create_dir_all(&project).unwrap();

        let default = Config::default();
        assert!(
            project_config_dangerous_opt_ins(&default, &project).is_empty()
        );

        let all_on = Config {
            no_docker: Some(false),
            tailscale: Some(true),
            ssh: Some(true),
            pictures: Some(true),
            systemd_user: Some(true),
            ..Config::default()
        };
        let items = project_config_dangerous_opt_ins(&all_on, &project);
        assert!(items.iter().any(|i| i.contains("Docker")));
        assert!(items.iter().any(|i| i.contains("Tailscale")));
        assert!(items.iter().any(|i| i.contains("SSH")));
        assert!(items.iter().any(|i| i.contains("Pictures")));
        assert!(items.iter().any(|i| i.contains("systemd")));
    }

    #[test]
    fn credential_ro_paths_returns_enabled_existing_paths() {
        let home = PathBuf::from("/home/u");
        let config = Config {
            github: Some(true),
            aws: Some(true),
            kube: Some(true),
            gcloud: Some(true),
            docker_config: Some(true),
            ..Config::default()
        };
        let paths = credential_ro_paths_from(&config, &home, |_| true);
        assert_eq!(
            paths,
            vec![
                home.join(".aws"),
                home.join(".kube"),
                home.join(".config").join("gcloud"),
                home.join(".docker").join("config.json"),
            ]
        );
    }

    #[test]
    fn generic_credential_mounts_do_not_add_a_second_github_config_path() {
        let home = PathBuf::from("/home/u");
        let config = Config {
            github: Some(true),
            ..Config::default()
        };
        assert!(credential_ro_paths_from(&config, &home, |_| true).is_empty());
    }

    #[test]
    fn credential_ro_paths_empty_when_all_disabled() {
        let home = PathBuf::from("/home/u");
        let config = Config::default();
        assert!(credential_ro_paths_from(&config, &home, |_| true).is_empty());
    }

    #[test]
    fn credential_ro_paths_skips_nonexistent_paths() {
        let home = PathBuf::from("/home/u");
        let config = Config {
            github: Some(true),
            aws: Some(true),
            ..Config::default()
        };
        assert!(credential_ro_paths_from(&config, &home, |_| false).is_empty());
    }

    #[test]
    fn project_config_dangerous_opt_ins_lists_outside_maps() {
        let project = temp_test_dir("outside-maps");
        std::fs::create_dir_all(&project).unwrap();
        let outside = PathBuf::from("/tmp/ai-jail-audit-outside");

        let cfg = Config {
            rw_maps: vec![outside.clone()],
            ro_maps: vec![outside.clone()],
            overlay_maps: vec![outside.clone()],
            ..Config::default()
        };
        let items = project_config_dangerous_opt_ins(&cfg, &project);
        assert!(items.iter().any(|i| i.starts_with("rw-map ")));
        assert!(items.iter().any(|i| i.starts_with("ro-map ")));
        assert!(items.iter().any(|i| i.starts_with("overlay-map ")));

        let inside = project.join("src");
        let cfg = Config {
            rw_maps: vec![inside.clone()],
            ..Config::default()
        };
        assert!(project_config_dangerous_opt_ins(&cfg, &project).is_empty());

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn warn_project_config_opt_ins_diffs_against_baseline() {
        let project = temp_test_dir("warn-diff");
        std::fs::create_dir_all(&project).unwrap();
        let outside = PathBuf::from("/tmp/ai-jail-warn-outside");

        let project_cfg = Config {
            ssh: Some(true),
            pictures: Some(true),
            rw_maps: vec![outside.clone()],
            ..Config::default()
        };
        let baseline = Config::default();
        let project_items =
            project_config_dangerous_opt_ins(&project_cfg, &project);
        let baseline_items =
            project_config_dangerous_opt_ins(&baseline, &project);
        let new_items: Vec<_> = project_items
            .into_iter()
            .filter(|item| !baseline_items.contains(item))
            .collect();

        assert!(new_items.iter().any(|i| i.contains("SSH")));
        assert!(new_items.iter().any(|i| i.contains("Pictures")));
        assert!(new_items.iter().any(|i| i.starts_with("rw-map ")));

        // If the baseline already has the capability, it is not flagged.
        let baseline_with_ssh = Config {
            ssh: Some(true),
            ..Config::default()
        };
        let baseline_items =
            project_config_dangerous_opt_ins(&baseline_with_ssh, &project);
        let new_items: Vec<_> = project_config_dangerous_opt_ins(
            &Config {
                ssh: Some(true),
                ..Config::default()
            },
            &project,
        )
        .into_iter()
        .filter(|item| !baseline_items.contains(item))
        .collect();
        assert!(!new_items.iter().any(|i| i.contains("SSH")));

        let _ = std::fs::remove_dir_all(&project);
    }

    #[test]
    fn docker_passthrough_requires_explicit_opt_in() {
        // Issue #88: unset no_docker must not expose the socket even
        // when it exists on the host.
        let default_config = Config::default();
        assert!(!docker_passthrough_active(&default_config, true));

        let opted_in = Config {
            no_docker: Some(false),
            ..Config::default()
        };
        assert!(docker_passthrough_active(&opted_in, true));
        assert!(!docker_passthrough_active(&opted_in, false));
    }

    #[test]
    fn docker_passthrough_stays_off_in_lockdown_and_browser_modes() {
        let lockdown = Config {
            no_docker: Some(false),
            lockdown: Some(true),
            ..Config::default()
        };
        assert!(!docker_passthrough_active(&lockdown, true));

        let browser = Config {
            no_docker: Some(false),
            browser_profile: Some("hard".into()),
            ..Config::default()
        };
        assert!(!docker_passthrough_active(&browser, true));
    }

    #[test]
    fn seatbelt_config_rejects_alternate_map_destinations() {
        let config = Config {
            ro_maps: vec![PathBuf::from("/host/data:/jail/data")],
            ..Config::default()
        };

        let error = prepare_seatbelt_config(&config).unwrap_err();

        assert!(error.contains("alternate map destinations"));
        assert!(error.contains("Linux/bubblewrap"));
    }

    #[test]
    fn seatbelt_config_keeps_existing_same_path_maps() {
        let path = temp_test_dir("seatbelt-map-existing");
        std::fs::create_dir_all(&path).unwrap();
        let config = Config {
            rw_maps: vec![path.clone()],
            ..Config::default()
        };

        let prepared = prepare_seatbelt_config(&config).unwrap();

        assert_eq!(prepared.rw_maps, vec![path.clone()]);
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn seatbelt_config_skips_invalid_but_keeps_missing_same_path_maps() {
        let config = Config {
            ro_maps: vec![
                PathBuf::from("/"),
                PathBuf::from(":/invalid"),
                PathBuf::from("/definitely/missing/ai-jail-map"),
            ],
            ..Config::default()
        };

        let prepared = prepare_seatbelt_config(&config).unwrap();

        // The two malformed entries are dropped, but the well-formed path
        // that is simply not present at launch is kept so a Seatbelt rule
        // is still emitted for it (issue #208).
        assert_eq!(
            prepared.ro_maps,
            vec![PathBuf::from("/definitely/missing/ai-jail-map")]
        );
    }

    #[test]
    fn regression_208_seatbelt_keeps_map_whose_target_is_missing() {
        // A fixed-path lock file a tool creates and unlinks on every run is
        // absent when the jail starts. The map must still produce a rule
        // rather than being skipped as it was before #208.
        let missing =
            temp_test_dir("seatbelt-208-missing").join(".example-lock");
        assert!(!path_exists(&missing));
        let config = Config {
            rw_maps: vec![missing.clone()],
            ..Config::default()
        };

        let prepared = prepare_seatbelt_config(&config).unwrap();

        assert_eq!(prepared.rw_maps, vec![missing]);
    }

    #[test]
    fn expand_mask_patterns_keeps_literal_project_relative() {
        let project = PathBuf::from("/tmp/project");
        let expanded =
            expand_mask_patterns(&[PathBuf::from(".env")], &[], &project);

        assert_eq!(expanded, vec![PathBuf::from("/tmp/project/.env")]);
    }

    #[test]
    fn expand_mask_patterns_supports_recursive_globs() {
        let root = temp_test_dir("mask-glob-recursive");
        let project = root.join("project");
        std::fs::create_dir_all(project.join("a/b")).unwrap();
        std::fs::create_dir_all(project.join("node_modules/pkg")).unwrap();
        std::fs::write(project.join(".env"), "root").unwrap();
        std::fs::write(project.join("a/.env"), "nested").unwrap();
        std::fs::write(project.join("a/b/app.env"), "deep").unwrap();
        std::fs::write(project.join("a/b/app.txt"), "nope").unwrap();
        std::fs::write(project.join("node_modules/pkg/.env"), "vendor")
            .unwrap();

        let expanded =
            expand_mask_patterns(&[PathBuf::from("**/*.env")], &[], &project);

        assert_eq!(
            expanded,
            vec![
                project.join(".env"),
                project.join("a/.env"),
                project.join("a/b/app.env"),
                project.join("node_modules/pkg/.env"),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expand_mask_patterns_supports_question_and_bracket_classes() {
        let root = temp_test_dir("mask-glob-classes");
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(project.join("app1.env"), "one").unwrap();
        std::fs::write(project.join("app2.env"), "two").unwrap();
        std::fs::write(project.join("app9.env"), "nine").unwrap();
        std::fs::write(project.join("app10.env"), "ten").unwrap();

        let expanded = expand_mask_patterns(
            &[PathBuf::from("app[1-2].env")],
            &[],
            &project,
        );
        assert_eq!(
            expanded,
            vec![project.join("app1.env"), project.join("app2.env")]
        );

        let expanded =
            expand_mask_patterns(&[PathBuf::from("app?.env")], &[], &project);
        assert_eq!(
            expanded,
            vec![
                project.join("app1.env"),
                project.join("app2.env"),
                project.join("app9.env"),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expand_mask_patterns_supports_parent_relative_glob() {
        let root = temp_test_dir("mask-glob-parent");
        let project = root.join("repo/app");
        let shared = root.join("repo/shared");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("secret.env"), "secret").unwrap();
        std::fs::write(shared.join("public.txt"), "public").unwrap();

        let expanded = expand_mask_patterns(
            &[PathBuf::from("../shared/*.env")],
            &[],
            &project,
        );

        assert_eq!(expanded, vec![shared.join("secret.env")]);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn expand_mask_patterns_applies_scoped_exceptions_and_keeps_bangs_positive()
    {
        let root = temp_test_dir("mask-exceptions");
        let project = root.join("project");
        std::fs::create_dir_all(project.join("target")).unwrap();
        std::fs::create_dir_all(project.join("other/target")).unwrap();
        std::fs::write(project.join("app.key"), "key").unwrap();
        std::fs::write(project.join("target/generated.key"), "key").unwrap();
        std::fs::write(project.join("other/target/kept.key"), "key").unwrap();
        std::fs::write(project.join("!secret.txt"), "key").unwrap();
        std::fs::write(project.join("!glob.key"), "key").unwrap();

        let expanded = expand_mask_patterns(
            &[PathBuf::from("**/*.key"), PathBuf::from("!secret.txt")],
            &[PathBuf::from("target/**")],
            &project,
        );

        assert_eq!(
            expanded,
            vec![
                project.join("!glob.key"),
                project.join("app.key"),
                project.join("other/target/kept.key"),
                project.join("!secret.txt"),
            ]
        );

        let issue_pattern = expand_mask_patterns(
            &[PathBuf::from("**/*.key")],
            &[PathBuf::from("**/target/**")],
            &project,
        );
        assert_eq!(
            issue_pattern,
            vec![project.join("!glob.key"), project.join("app.key")]
        );

        let scoped = expand_mask_patterns(
            &[PathBuf::from("**/*.key")],
            &[PathBuf::from("target/**/*.key")],
            &project,
        );
        assert!(!scoped.contains(&project.join("target/generated.key")));
        assert!(scoped.contains(&project.join("other/target/kept.key")));

        let literal = expand_mask_patterns(
            &[PathBuf::from("target/generated.key")],
            &[PathBuf::from("target")],
            &project,
        );
        assert!(literal.is_empty());

        let bang_glob =
            expand_mask_patterns(&[PathBuf::from("!*.key")], &[], &project);
        assert_eq!(bang_glob, vec![project.join("!glob.key")]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn exception_bases_are_scoped_for_absolute_parent_and_missing_paths() {
        let root = temp_test_dir("exception-bases");
        let project = root.join("repo/project");
        let shared = root.join("repo/shared");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(project.join("local.key"), "key").unwrap();
        std::fs::write(shared.join("shared.key"), "key").unwrap();
        let includes =
            vec![project.join("local.key"), shared.join("shared.key")];

        let parent = expand_mask_patterns(
            &includes,
            &[PathBuf::from("../shared/**")],
            &project,
        );
        assert_eq!(parent, vec![project.join("local.key")]);

        let absolute =
            expand_mask_patterns(&includes, &[shared.join("**")], &project);
        assert_eq!(absolute, vec![project.join("local.key")]);

        let missing = expand_mask_patterns(
            &includes,
            &[PathBuf::from("typo/**")],
            &project,
        );
        assert_eq!(missing, includes);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn default_launch_is_bash() {
        let cfg = Config::default();
        let cmd = default_launch_command(&cfg);
        assert_eq!(cmd.program, "bash");
        assert!(cmd.args.is_empty());
    }

    #[test]
    fn default_launch_uses_first_token_as_program() {
        let cfg = Config {
            command: vec!["claude".into(), "--model".into(), "opus".into()],
            ..Config::default()
        };
        let cmd = default_launch_command(&cfg);
        assert_eq!(cmd.program, "claude");
        assert_eq!(cmd.args, vec!["--model", "opus"]);
    }

    #[test]
    fn build_launch_respects_no_mise() {
        let cfg = Config {
            command: vec!["claude".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        assert_eq!(cmd.program, "claude");
        assert!(cmd.args.is_empty());
    }

    #[test]
    fn build_launch_disables_mise_in_lockdown() {
        let cfg = Config {
            command: vec!["claude".into()],
            lockdown: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        assert_eq!(cmd.program, "claude");
        assert!(cmd.args.is_empty());
    }

    #[test]
    fn mise_auto_map_dirs_returns_existing_data_and_config_dirs() {
        let home = Path::new("/home/dev");
        let present =
            [home.join(".local/share/mise"), home.join(".config/mise")];
        let dirs = mise_auto_map_dirs_from(home, None, None, None, |p| {
            present.iter().any(|e| e == p)
        });
        assert_eq!(
            dirs,
            vec![home.join(".local/share/mise"), home.join(".config/mise")]
        );
    }

    #[test]
    fn mise_auto_map_dirs_skips_missing_dirs() {
        let home = Path::new("/home/dev");
        let dirs = mise_auto_map_dirs_from(home, None, None, None, |_| false);
        assert!(dirs.is_empty());
    }

    #[test]
    fn toolchain_maps_rust_ro_bins_and_rw_cache() {
        let home = Path::new("/home/u");
        let cache = Path::new("/cache");
        let present: std::collections::HashSet<PathBuf> =
            [home.join(".cargo/bin"), home.join(".rustup")]
                .into_iter()
                .collect();
        let maps = toolchain_maps_from(
            home,
            cache,
            None,
            None,
            |p| present.contains(p),
            |_| Ok(()),
        );
        assert_eq!(
            maps.ro,
            vec![
                "/home/u/.cargo/bin".to_string(),
                "/home/u/.rustup".to_string(),
            ]
        );
        assert_eq!(
            maps.rw,
            vec![
                "/cache/cargo/registry:/home/u/.cargo/registry".to_string(),
                "/cache/cargo/git:/home/u/.cargo/git".to_string(),
            ]
        );
        // Credentials and config are never mapped (safe by omission).
        assert!(!maps.ro.iter().chain(maps.rw.iter()).any(|s| {
            s.contains("credentials") || s.contains("config.toml")
        }));
    }

    #[test]
    fn toolchain_maps_absent_rust_is_empty() {
        let maps = toolchain_maps_from(
            Path::new("/home/u"),
            Path::new("/cache"),
            None,
            None,
            |_| false,
            |_| Ok(()),
        );
        assert!(maps.ro.is_empty());
        assert!(maps.rw.is_empty());
    }

    #[test]
    fn toolchain_maps_honor_cargo_home_and_rustup_home() {
        let cargo = PathBuf::from("/opt/cargo");
        let rustup = PathBuf::from("/opt/rustup");
        let present: std::collections::HashSet<PathBuf> =
            [cargo.join("bin"), rustup.clone()].into_iter().collect();
        let maps = toolchain_maps_from(
            Path::new("/home/u"),
            Path::new("/cache"),
            Some(cargo),
            Some(rustup),
            |p| present.contains(p),
            |_| Ok(()),
        );
        assert!(maps.ro.contains(&"/opt/cargo/bin".to_string()));
        assert!(maps.ro.contains(&"/opt/rustup".to_string()));
        assert!(
            maps.rw
                .iter()
                .any(|s| s == "/cache/cargo/registry:/opt/cargo/registry")
        );
    }

    #[test]
    fn toolchain_maps_skip_cache_when_store_cannot_be_created() {
        let home = Path::new("/home/u");
        let present: std::collections::HashSet<PathBuf> =
            [home.join(".cargo/bin")].into_iter().collect();
        let maps = toolchain_maps_from(
            home,
            Path::new("/cache"),
            None,
            None,
            |p| present.contains(p),
            |_| Err(std::io::Error::other("read-only")),
        );
        // The binary is still read-only mapped, but no rw cache map is emitted
        // when the jail store cannot be created.
        assert_eq!(maps.ro, vec!["/home/u/.cargo/bin".to_string()]);
        assert!(maps.rw.is_empty());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn toolchain_maps_have_no_alternate_destination_off_linux() {
        // Issue #148: the SOURCE:DEST cache maps are Linux-only; macOS seatbelt
        // cannot express alternate destinations. The Rust binaries map in
        // place, so they are fine.
        let _lock = ENV_LOCK.lock().unwrap();
        let root = std::env::temp_dir()
            .join(format!("ai-jail-toolchain-maps-{}", std::process::id()));
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        std::fs::create_dir_all(home.join(".npm")).unwrap();
        let _home = EnvVarGuard::set("HOME", &home);
        let _data = EnvVarGuard::remove("XDG_DATA_HOME");
        let _cargo = EnvVarGuard::remove("CARGO_HOME");
        // A relative location would map a directory of the project.
        let _rustup = EnvVarGuard::set("RUSTUP_HOME", "src");
        let maps = toolchain_maps();
        let bin = home.join(".cargo/bin").to_string_lossy().into_owned();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(maps.ro, vec![bin]);
        assert!(maps.rw.is_empty());
    }

    #[test]
    fn toolchain_maps_generic_caches_only_for_present_tools() {
        let home = Path::new("/home/u");
        let present: std::collections::HashSet<PathBuf> =
            [home.join("go"), home.join(".npm"), home.join(".cache")]
                .into_iter()
                .collect();
        let maps = toolchain_maps_from(
            home,
            Path::new("/cache"),
            None,
            None,
            |p| present.contains(p),
            |_| Ok(()),
        );
        assert!(
            maps.rw
                .iter()
                .any(|s| s == "/cache/go/pkg-mod:/home/u/go/pkg/mod")
        );
        assert!(maps.rw.iter().any(|s| s == "/cache/npm:/home/u/.npm"));
        assert!(maps.rw.iter().any(|s| s == "/cache/xdg:/home/u/.cache"));
        // Tools whose home dir is absent get no cache map.
        assert!(!maps.rw.iter().any(|s| s.contains(".gradle")));
        assert!(!maps.rw.iter().any(|s| s.contains(".m2")));
        assert!(!maps.rw.iter().any(|s| s.contains(".bun")));
    }

    #[test]
    fn mise_auto_map_dirs_adds_mise_binary_dir_only_under_home() {
        let home = Path::new("/home/dev");
        let data = home.join(".local/share/mise");
        let local_bin = home.join(".local/bin");

        let under_home = mise_auto_map_dirs_from(
            home,
            None,
            None,
            Some(local_bin.join("mise")),
            |p| p == data || p == local_bin,
        );
        assert!(under_home.contains(&local_bin));

        // A system mise binary is already mounted; its dir is not added.
        let system = mise_auto_map_dirs_from(
            home,
            None,
            None,
            Some(PathBuf::from("/usr/bin/mise")),
            |p| p == data || p == Path::new("/usr/bin"),
        );
        assert!(!system.contains(&PathBuf::from("/usr/bin")));
    }

    #[test]
    fn mise_auto_map_dirs_honors_xdg_overrides() {
        let home = Path::new("/home/dev");
        let data = PathBuf::from("/opt/mise-data");
        let conf = PathBuf::from("/opt/mise-config");
        let dirs = mise_auto_map_dirs_from(
            home,
            Some(data.clone()),
            Some(conf.clone()),
            None,
            |p| p == data || p == conf,
        );
        assert_eq!(dirs, vec![data, conf]);
    }

    #[test]
    fn browser_hard_profile_adds_chromium_ephemeral_args() {
        let cfg = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("hard".into()),
            no_mise: Some(true),
            no_gpu: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        assert_eq!(cmd.program, "chromium");
        assert!(cmd.args.contains(&"--no-sandbox".into()));
        assert!(cmd.args.contains(&"--test-type".into()));
        assert!(cmd.args.contains(&"--disable-breakpad".into()));
        assert!(cmd.args.contains(&"--disable-gpu".into()));
        assert!(cmd.args.contains(&"--no-first-run".into()));
        assert!(cmd.args.contains(&"--disable-sync".into()));
        assert!(cmd.args.contains(&"--password-store=basic".into()));
        let state = hard_browser_state_dir("chromium");
        assert!(cmd.args.iter().any(|arg| {
            arg == &format!("--user-data-dir={}", state.join("data").display())
        }));
        assert!(cmd.args.iter().any(|arg| {
            arg == &format!(
                "--disk-cache-dir={}",
                state.join("cache").display()
            )
        }));
    }

    #[test]
    fn browser_soft_profile_uses_ai_jail_state_dir() {
        let _lock = ENV_LOCK.lock().unwrap();
        let cfg = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("soft".into()),
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        let state = browser_state_dir(&cfg).unwrap();

        assert!(state.ends_with(".local/share/ai-jail/browsers/chromium"));
        assert!(cmd.args.iter().any(|arg| {
            arg == &format!("--user-data-dir={}", state.join("data").display())
        }));
        assert!(cmd.args.iter().any(|arg| {
            arg == &format!(
                "--disk-cache-dir={}",
                state.join("cache").display()
            )
        }));
    }

    #[test]
    fn browser_chromium_profile_respects_explicit_gpu() {
        let cfg = Config {
            command: vec!["chromium".into()],
            browser_profile: Some("hard".into()),
            no_mise: Some(true),
            no_gpu: Some(false),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);

        assert!(!cmd.args.contains(&"--disable-gpu".into()));
        assert!(!cmd.args.contains(&"--disable-gpu-compositing".into()));
    }

    #[test]
    fn browser_firefox_profile_adds_isolated_profile_args() {
        let cfg = Config {
            command: vec!["firefox".into()],
            browser_profile: Some("hard".into()),
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        assert_eq!(cmd.program, "firefox");
        assert!(cmd.args.contains(&"--no-remote".into()));
        assert!(cmd.args.contains(&"--profile".into()));
        assert!(cmd.args.contains(
            &hard_browser_state_dir("firefox").display().to_string()
        ));
    }

    #[test]
    fn regression_user_args_are_not_shell_interpreted() {
        let cfg = Config {
            command: vec!["echo".into(), "$(id)".into(), ";rm".into()],
            no_mise: Some(true),
            ..Config::default()
        };
        let cmd = build_launch_command(&cfg);
        assert_eq!(cmd.program, "echo");
        assert_eq!(cmd.args, vec!["$(id)", ";rm"]);
    }

    #[test]
    fn mise_wrapper_preserves_jail_marker_for_managed_launchers() {
        let _lock = ENV_LOCK.lock().unwrap();
        // Non-interactive Bash unsets an inherited PS1. Exercise the real
        // wrapper shell, including missing and failing mise activation.
        let resolve = |name: &str| {
            std::env::split_paths(
                &std::env::var_os("PATH").expect("test PATH must be set"),
            )
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("test command {name:?} not found"))
        };
        let bash = resolve("bash");
        let printenv = resolve("printenv");
        let mise_paths = [
            resolve("true"),
            resolve("false"),
            PathBuf::from("/missing/mise"),
        ];
        for mise in &mise_paths {
            for login in [false, true] {
                let mut wrapped = mise_wrapper_command(
                    mise,
                    LaunchCommand {
                        program: printenv.display().to_string(),
                        args: vec!["PS1".into()],
                    },
                    login,
                );
                // The production command intentionally relies on the jail's
                // PATH. The test uses the already-resolved host Bash so a
                // concurrent environment fixture cannot make it flaky.
                wrapped.program = bash.display().to_string();
                let output = std::process::Command::new(&wrapped.program)
                    .args(["--noprofile", "--norc"])
                    .args(&wrapped.args)
                    .env("PS1", JAIL_PS1)
                    .env("MISE_DATA_DIR", std::env::temp_dir())
                    .output()
                    .expect("run the mise wrapper through Bash");
                assert!(
                    output.status.success(),
                    "marker missing with mise={}, login={login}",
                    mise.display()
                );
                assert_eq!(
                    String::from_utf8(output.stdout)
                        .unwrap()
                        .trim_end_matches('\n'),
                    JAIL_PS1,
                    "mise={}, login={login}",
                    mise.display()
                );
            }
        }
    }

    #[test]
    fn regression_mise_wrapper_forwards_user_argv_verbatim() {
        let user_cmd = LaunchCommand {
            program: "echo".into(),
            args: vec!["$(id)".into(), "a b".into()],
        };
        let wrapped =
            mise_wrapper_command(Path::new("/usr/bin/mise"), user_cmd, true);
        assert_eq!(wrapped.program, "bash");
        assert!(
            wrapped.args.iter().any(|a| a.contains("exec \"$@\"")),
            "mise wrapper should forward command argv via exec \"$@\""
        );
        assert_eq!(wrapped.args.last(), Some(&"a b".to_string()));
    }

    #[test]
    fn mise_wrapper_skips_login_shell_when_profile_is_unreadable() {
        // macOS private home: seatbelt denies ~/.bash_profile, so a login
        // shell prints "Operation not permitted" at every launch.
        let cmd = || LaunchCommand {
            program: "claude".into(),
            args: vec![],
        };
        let login =
            mise_wrapper_command(Path::new("/usr/bin/mise"), cmd(), true);
        assert_eq!(login.args[0], "-lc");
        let plain =
            mise_wrapper_command(Path::new("/usr/bin/mise"), cmd(), false);
        assert_eq!(plain.args[0], "-c");
        assert_eq!(plain.args[1..], login.args[1..]);

        let private = Config {
            private_home: Some(true),
            ..Config::default()
        };
        let shared = Config {
            private_home: Some(false),
            ..Config::default()
        };
        assert!(mise_wrapper_login_shell(&shared));
        assert_eq!(
            mise_wrapper_login_shell(&private),
            !cfg!(target_os = "macos")
        );
    }

    #[test]
    fn mise_activation_never_blocks_the_launch() {
        // Issue #109: the wrapper chained the user command onto activation
        // with `&&`, so a mise that is not reachable inside the sandbox
        // aborted the launch and the agent never started. Issue #113: with
        // mise reachable but its config and installs absent, activation
        // resolves every tool over the network and then fails on shims.
        let wrapped = mise_wrapper_command(
            Path::new("/usr/bin/mise"),
            LaunchCommand {
                program: "claude".into(),
                args: vec![],
            },
            true,
        );
        let script = wrapped
            .args
            .iter()
            .find(|a| a.contains("exec \"$@\""))
            .expect("wrapper script");

        // exec must not hang off the activation chain.
        assert!(
            !script.contains("&& exec \"$@\""),
            "activation must not gate the user command: {script}"
        );
        assert!(script.contains("fi; export PS1="));
        // Activation only when mise has something to activate against.
        assert!(script.contains("MISE_DATA_DIR"));
        assert!(script.contains("MISE_CONFIG_DIR"));
        assert!(script.contains("[ -x \"$MISE\" ]"));
        assert!(
            !script.contains("trust"),
            "wrapper must scope trust via MISE_TRUSTED_CONFIG_PATHS instead of mutating host trusted-configs: {script}"
        );
        assert!(script.contains("MISE_TRUSTED_CONFIG_PATHS"));
    }

    #[test]
    fn regression_mise_bin_skips_empty_and_relative_path_entries() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir()
            .join(format!("ai-jail-mise-bin-rel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rel_bin = root.join("bin");
        let abs_bin = root.join("abs-bin");
        std::fs::create_dir_all(&rel_bin).unwrap();
        std::fs::create_dir_all(&abs_bin).unwrap();
        for dir in [&root, &rel_bin, &abs_bin] {
            let bin = dir.join("mise");
            std::fs::write(&bin, "#!/bin/sh\n").unwrap();
            std::fs::set_permissions(
                &bin,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }

        assert_eq!(mise_bin_from(Some(OsStr::new(":.:./bin:bin"))), None);
        let mixed = format!(":.:./bin:{}", abs_bin.display());
        assert_eq!(
            mise_bin_from(Some(OsStr::new(&mixed))),
            Some(abs_bin.join("mise"))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn regression_mise_wrapper_scopes_trust_via_env_without_calling_mise_trust()
    {
        use std::os::unix::fs::PermissionsExt;

        let _lock = ENV_LOCK.lock().unwrap();
        let bash = std::env::split_paths(
            &std::env::var_os("PATH").expect("test PATH must be set"),
        )
        .map(|dir| dir.join("bash"))
        .find(|path| path.is_file())
        .expect("bash must exist");

        let root = std::env::temp_dir()
            .join(format!("ai-jail-mise-trust-env-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        let data_dir = root.join("mise-data");
        let state_dir = root.join("mise-state");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let calls_log = root.join("calls.log");
        let spy_mise = root.join("mise");
        std::fs::write(
            &spy_mise,
            format!(
                "#!/bin/sh\nprintf '%s|%s\\n' \"$*\" \"$MISE_TRUSTED_CONFIG_PATHS\" >> '{}'\n\
                 if [ \"$1\" = trust ]; then mkdir -p \"$MISE_STATE_DIR/trusted-configs\"; exit 99; fi\n\
                 if [ \"$1\" = env ]; then printf 'export SPY_MISE_ACTIVE=1\\n'; fi\n",
                calls_log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(
            &spy_mise,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let mut wrapped = mise_wrapper_command(
            &spy_mise,
            LaunchCommand {
                program: bash.display().to_string(),
                args: vec![
                    "-c".into(),
                    "printf '%s|%s' \"$SPY_MISE_ACTIVE\" \"$MISE_TRUSTED_CONFIG_PATHS\""
                        .into(),
                ],
            },
            false,
        );
        wrapped.program = bash.display().to_string();

        let output = std::process::Command::new(&wrapped.program)
            .args(["--noprofile", "--norc"])
            .args(&wrapped.args)
            .current_dir(&project)
            .env("MISE_DATA_DIR", &data_dir)
            .env("MISE_STATE_DIR", &state_dir)
            .env("MISE_TRUSTED_CONFIG_PATHS", "/prior/trusted")
            .output()
            .expect("run mise wrapper");

        assert!(output.status.success());
        let canonical_project = project.canonicalize().unwrap();
        let expected_trust =
            format!("/prior/trusted:{}", canonical_project.display());
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("1|{expected_trust}")
        );

        let calls = std::fs::read_to_string(&calls_log).unwrap();
        assert!(!calls.contains("trust|"), "unexpected mise trust: {calls}");
        assert!(calls.contains(&format!("activate bash|{expected_trust}")));
        assert!(calls.contains(&format!("env|{expected_trust}")));
        assert!(!state_dir.join("trusted-configs").exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deny_list_contains_sensitive_dirs() {
        for name in &[
            ".gnupg",
            ".aws",
            ".ssh",
            ".mozilla",
            ".thunderbird",
            ".basilisk-dev",
            ".sparrow",
        ] {
            assert!(
                DOTDIR_DENY.contains(name),
                "{name} should be in deny list"
            );
        }
    }

    #[test]
    fn rw_list_contains_ai_tool_dirs() {
        for name in &[
            ".gemini",
            ".claude",
            ".crush",
            ".codex",
            ".aider",
            ".kiro",
            ".soulforge",
            ".grok",
            ".agents",
            ".omp",
            ".pi",
            ".pi-lens",
            ".jcode",
        ] {
            assert!(DOTDIR_RW.contains(name), "{name} should be in rw list");
        }
    }

    #[test]
    fn rw_list_excludes_docker() {
        for name in &[".config", ".cargo", ".cache"] {
            assert!(DOTDIR_RW.contains(name), "{name} should be in rw list");
        }
        assert!(!DOTDIR_RW.contains(&".docker"));
    }

    #[test]
    fn deny_and_rw_lists_do_not_overlap() {
        for name in DOTDIR_DENY {
            assert!(
                !DOTDIR_RW.contains(name),
                "{name} is in both deny and rw lists"
            );
        }
    }

    #[test]
    fn is_dotdir_denied_builtin() {
        assert!(is_dotdir_denied(".gnupg", &[], &[]));
        assert!(is_dotdir_denied("gnupg", &[], &[])); // Without dot
        assert!(is_dotdir_denied(".aws", &[], &[]));
        assert!(is_dotdir_denied(".ssh", &[], &[]));
        assert!(is_dotdir_denied(".mozilla", &[], &[]));
        assert!(is_dotdir_denied(".thunderbird", &[], &[]));
        assert!(is_dotdir_denied(".basilisk-dev", &[], &[]));
        assert!(is_dotdir_denied(".sparrow", &[], &[]));
    }

    #[test]
    fn is_dotdir_denied_extra() {
        let extra = vec![".my_secrets".into(), ".proton".into()];
        assert!(is_dotdir_denied(".my_secrets", &extra, &[]));
        assert!(is_dotdir_denied("my_secrets", &extra, &[])); // Without dot
        assert!(is_dotdir_denied(".proton", &extra, &[]));
        assert!(is_dotdir_denied("proton", &extra, &[]));
    }

    #[test]
    fn is_dotdir_denied_not_in_list() {
        assert!(!is_dotdir_denied(".cargo", &[], &[]));
        assert!(!is_dotdir_denied(".config", &[], &[]));
        assert!(!is_dotdir_denied(".my_custom", &[], &[]));
    }

    #[test]
    fn is_dotdir_denied_combined() {
        let extra = vec![".my_secrets".into()];
        // Built-in
        assert!(is_dotdir_denied(".aws", &extra, &[]));
        // Extra
        assert!(is_dotdir_denied(".my_secrets", &extra, &[]));
        // Not denied
        assert!(!is_dotdir_denied(".cargo", &extra, &[]));
    }

    #[test]
    fn ssh_exempt_removes_from_deny() {
        assert!(is_dotdir_denied(".ssh", &[], &[]));
        assert!(!is_dotdir_denied(".ssh", &[], &[".ssh"]));
        // Other denied dirs unaffected
        assert!(is_dotdir_denied(".gnupg", &[], &[".ssh"]));
    }

    #[test]
    fn docker_config_opt_in_keeps_docker_dotdir_denied() {
        let defaults = Config::default();
        assert!(is_dotdir_denied(
            ".docker",
            &[],
            &dotdir_exemptions(&defaults)
        ));

        let enabled = Config {
            docker_config: Some(true),
            ..Config::default()
        };
        assert!(
            is_dotdir_denied(".docker", &[], &dotdir_exemptions(&enabled)),
            "--docker-config grants only ~/.docker/config.json and must not \
             expose the whole ~/.docker directory under --no-private-home"
        );
        assert!(is_dotdir_denied(
            ".gnupg",
            &[],
            &dotdir_exemptions(&enabled)
        ));
    }

    #[test]
    fn tool_dotdirs_can_be_denied_under_private_home() {
        let extra = vec![".omp".to_string()];
        assert!(is_dotdir_denied(".omp", &extra, &[]));
    }

    #[test]
    fn is_dotdir_rw_check() {
        assert!(is_dotdir_rw(".cargo"));
        assert!(is_dotdir_rw("cargo"));
        assert!(is_dotdir_rw(".config"));
        assert!(is_dotdir_rw(".cache"));
        assert!(is_dotdir_rw(".omp"));
        assert!(is_dotdir_rw("omp"));
        assert!(is_dotdir_rw(".kiro"));
        assert!(is_dotdir_rw("kiro"));
        assert!(is_dotdir_rw(".pi"));
        assert!(is_dotdir_rw("pi"));
        assert!(is_dotdir_rw(".pi-lens"));
        assert!(is_dotdir_rw("pi-lens"));
        assert!(!is_dotdir_rw(".kimi"));
        assert!(!is_dotdir_rw(".kimi-code"));
        assert!(!is_dotdir_rw(".docker"));
        assert!(is_dotdir_denied(".kimi", &[], &[]));
        assert!(is_dotdir_denied(".kimi-code", &[], &[]));
        assert!(is_dotdir_denied(".docker", &[], &[]));
        assert!(!is_dotdir_rw(".aws"));
        assert!(!is_dotdir_rw(".my_secrets"));
    }

    #[test]
    fn denied_dotdirs_iter() {
        let extra: Vec<String> = vec![".my_secrets".into(), ".proton".into()];
        let denied: Vec<String> = denied_dotdirs(&extra, &[]).collect();
        assert!(denied.contains(&"gnupg".to_string()));
        assert!(denied.contains(&"aws".to_string()));
        assert!(denied.contains(&"my_secrets".to_string()));
        assert!(denied.contains(&"proton".to_string()));
    }

    #[test]
    fn validate_linked_git_worktree_skips_normal_repo_root() {
        let root = temp_test_dir("normal-repo");
        let project_dir = root.join("project");
        std::fs::create_dir_all(project_dir.join(".git")).unwrap();

        assert!(
            validate_linked_git_worktree(&project_dir)
                .unwrap()
                .is_none()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_linked_git_worktree_discovers_valid_layout() {
        let fixture = linked_worktree_fixture("worktree");

        let paths = validate_linked_git_worktree(&fixture.project_dir)
            .unwrap()
            .unwrap();

        assert!(paths_equivalent(&paths.git_dir, &fixture.git_dir));
        assert!(paths_equivalent(&paths.common_dir, &fixture.common_dir));
        assert_eq!(paths.unique_paths().len(), 2);
    }

    #[test]
    fn validate_linked_git_worktree_rejects_malformed_gitfile() {
        let root = temp_test_dir("bad-gitfile");
        let project_dir = root.join("project");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(project_dir.join(".git"), "definitely not a gitfile\n")
            .unwrap();

        let err = validate_linked_git_worktree(&project_dir).unwrap_err();
        assert!(err.contains("valid gitfile"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_linked_git_worktree_rejects_mismatched_reverse_link() {
        let fixture = linked_worktree_fixture("worktree");
        std::fs::write(
            fixture.git_dir.join("gitdir"),
            "../../../../other/.git\n",
        )
        .unwrap();

        let err =
            validate_linked_git_worktree(&fixture.project_dir).unwrap_err();
        assert!(err.contains("does not point back"));
    }

    #[test]
    fn worktree_commondir_pointing_outside_is_rejected() {
        // Advisory GHSA-w976-gw52-hvx2 #1: a hostile repo authors a `.git`
        // gitfile, a reverse `gitdir`, and a `commondir` that names an
        // arbitrary existing host directory. The reverse-gitdir link is
        // satisfied, but the commondir must not be trusted to point anywhere.
        let root = std::env::temp_dir().join(format!(
            "ai-jail-wt-evil-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        let fake_git = project.join("fake");
        let outside = root.join("OUTSIDE_TARGET");
        std::fs::create_dir_all(&fake_git).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        // project/.git -> project/fake ; fake/gitdir -> ../.git (points back)
        std::fs::write(project.join(".git"), "gitdir: ./fake\n").unwrap();
        std::fs::write(fake_git.join("gitdir"), "../.git\n").unwrap();
        // The lie: commondir names a directory outside the worktree layout.
        std::fs::write(
            fake_git.join("commondir"),
            format!("{}\n", outside.display()),
        )
        .unwrap();

        let err = validate_linked_git_worktree(&project).unwrap_err();
        assert!(
            err.contains("worktrees"),
            "expected structural rejection, got: {err}"
        );
        // The outside directory must not appear in any discovered path.
        let config = Config {
            no_worktree: Some(false),
            ..Config::default()
        };
        assert!(
            discover_git_worktree_paths(&config, &project, false).is_none()
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn worktree_metadata_nested_in_project_is_rejected() {
        // A project can satisfy the structural `<common>/worktrees/<name>`
        // check with directories it owns. That circular proof must never turn
        // a project ancestor into a host-side worktree metadata mount.
        let root = temp_test_dir("nested-worktree-metadata");
        let common = root.join("project");
        let project = common.join("worktrees/checkout");
        let git_dir = common.join("worktrees/admin");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            project.join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();
        std::fs::write(
            git_dir.join("gitdir"),
            format!("{}\n", project.join(".git").display()),
        )
        .unwrap();
        std::fs::write(git_dir.join("commondir"), "../..\n").unwrap();

        let err = validate_linked_git_worktree(&project).unwrap_err();
        assert!(err.contains("overlaps project"), "unexpected error: {err}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_git_worktree_paths_respects_disabled_config() {
        let fixture = linked_worktree_fixture("worktree");
        let config = Config {
            no_worktree: Some(true),
            ..Config::default()
        };

        assert!(
            discover_git_worktree_paths(&config, &fixture.project_dir, false)
                .is_none()
        );
    }

    #[test]
    fn xdg_config_home_falls_back_to_home_dot_config() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _home = EnvVarGuard::set("HOME", "/home/test-user");
        let _xdg = EnvVarGuard::remove("XDG_CONFIG_HOME");
        assert_eq!(xdg_config_home(), PathBuf::from("/home/test-user/.config"));
    }

    #[test]
    fn xdg_config_home_falls_back_when_env_is_empty() {
        // XDG spec: treat empty value the same as unset.
        let _lock = ENV_LOCK.lock().unwrap();
        let _home = EnvVarGuard::set("HOME", "/home/test-user");
        let _xdg = EnvVarGuard::set("XDG_CONFIG_HOME", "");
        assert_eq!(xdg_config_home(), PathBuf::from("/home/test-user/.config"));
    }

    #[test]
    fn xdg_config_home_honors_env_var() {
        let _lock = ENV_LOCK.lock().unwrap();
        let _home = EnvVarGuard::set("HOME", "/home/test-user");
        let _xdg = EnvVarGuard::set("XDG_CONFIG_HOME", "/opt/custom-config");
        assert_eq!(xdg_config_home(), PathBuf::from("/opt/custom-config"));
    }

    /// Fixture mirroring the official Claude installer layout:
    /// `<home>/.local/bin/agent` → `<home>/.local/share/agent/versions/1.0`.
    fn command_home_fixture(tag: &str) -> PathBuf {
        let home = std::env::temp_dir()
            .join(format!("ai-jail-cmd-home-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let versions = home.join(".local/share/agent/versions");
        std::fs::create_dir_all(home.join(".local/bin")).unwrap();
        std::fs::create_dir_all(&versions).unwrap();
        let target = versions.join("1.0");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                &target,
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        std::os::unix::fs::symlink(&target, home.join(".local/bin/agent"))
            .unwrap();
        home
    }

    #[test]
    fn command_discovery_keeps_the_lockdown_path() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = command_home_fixture("lockdown-path");
        let bin = home.join(".local/bin");
        let _path = EnvVarGuard::set("PATH", &bin);
        let config = Config {
            command: vec!["agent".into()],
            env_pass: vec![format!("PATH={}", bin.display())],
            lockdown: Some(true),
            ..Config::default()
        };
        assert!(command_paths_under(&config, &home).is_empty());
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn command_paths_under_follows_installer_symlink_chain() {
        // Regression for #81: PATH entry + final target's parent dir
        // must both surface so private-home mode can exec the agent.
        let home = command_home_fixture("chain");
        let path_env =
            format!("/usr/bin:{}", home.join(".local/bin").display());

        let paths = command_paths_under_impl("agent", &home, &path_env);

        assert_eq!(
            paths,
            vec![
                home.join(".local/bin/agent"),
                home.join(".local/share/agent/versions"),
            ]
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn command_paths_under_keeps_nixos_profile_entry() {
        // Regression for #117: bwrap replaces /run with a tmpfs, so the
        // selected entry from /run/current-system/sw/bin must be mounted back
        // even though its final target lives in the already-mounted Nix store.
        let _lock = ENV_LOCK.lock().unwrap();
        let fixture = std::env::temp_dir()
            .join(format!("ai-jail-nixos-command-{}", std::process::id()));
        let run = fixture.join("run");
        let bin = run.join("current-system/sw/bin");
        let store = fixture.join("nix/store/bash/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&store).unwrap();
        let target = store.join("bash");
        std::fs::write(&target, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let entry = bin.join("bash");
        std::os::unix::fs::symlink(&target, &entry).unwrap();
        let _path = EnvVarGuard::set("PATH", bin.as_os_str());

        let named = Config {
            command: vec!["bash".into()],
            ..Config::default()
        };
        assert_eq!(command_paths_under(&named, &run), vec![entry.clone()]);

        let absolute = Config {
            command: vec![entry.display().to_string()],
            ..Config::default()
        };
        assert_eq!(command_paths_under(&absolute, &run), vec![entry]);

        let _ = std::fs::remove_dir_all(fixture);
    }

    #[test]
    fn command_paths_under_include_managed_outer_and_inner_executables() {
        let _lock = ENV_LOCK.lock().unwrap();
        let home = std::env::temp_dir()
            .join(format!("ai-jail-managed-cmd-home-{}", std::process::id()));
        let outer_dir = home.join(".local/bin");
        let inner_dir = home.join("tools/codex");
        std::fs::create_dir_all(&outer_dir).unwrap();
        std::fs::create_dir_all(&inner_dir).unwrap();
        let outer = outer_dir.join("ai-memory");
        let inner = inner_dir.join("codex-custom");
        std::fs::write(&outer, "#!/bin/sh\n").unwrap();
        std::fs::write(&inner, "#!/bin/sh\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &outer,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(
            &inner,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();

        let _home = EnvVarGuard::set("HOME", &home);
        let _path = EnvVarGuard::set("PATH", outer_dir.as_os_str());
        let config = Config {
            command: vec![
                "ai-memory".into(),
                "run".into(),
                "--executable".into(),
                inner.display().to_string(),
                "codex".into(),
            ],
            ..Config::default()
        };

        assert_eq!(
            command_paths_under(&config, &home_dir()),
            vec![outer_dir, inner_dir]
        );
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn command_paths_under_resolves_absolute_command() {
        let home = command_home_fixture("abs");
        let cmd = home.join(".local/bin/agent");

        let paths =
            command_paths_under_impl(cmd.to_str().unwrap(), &home, "/usr/bin");

        assert_eq!(
            paths,
            vec![
                home.join(".local/bin/agent"),
                home.join(".local/share/agent/versions"),
            ]
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn command_paths_under_ignores_system_binaries() {
        // A command outside $HOME needs no extra mounts.
        let home = PathBuf::from("/home/definitely-not-this-user");
        assert!(
            command_paths_under_impl("sh", &home, "/usr/bin:/bin").is_empty()
        );
        assert!(
            command_paths_under_impl("/bin/sh", &home, "/usr/bin").is_empty()
        );
    }

    #[test]
    fn command_paths_under_ignores_missing_commands() {
        let home = command_home_fixture("miss");
        let path_env = home.join(".local/bin").display().to_string();

        // Not on PATH at all.
        assert!(
            command_paths_under_impl("no-such-agent", &home, &path_env)
                .is_empty()
        );
        // An absent relative-with-slash command does not search PATH.
        assert!(
            command_paths_under_impl("./agent", &home, &path_env).is_empty()
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    fn docker_socket_fixture(tag: &str) -> PathBuf {
        let root = std::env::temp_dir()
            .join(format!("ajd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn docker_socket_prefers_reachable_docker_host() {
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let root = docker_socket_fixture("host");
        let sock = root.join("podman.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        let _guard = crate::test_utils::EnvVarGuard::set(
            "DOCKER_HOST",
            format!("unix://{}", sock.display()),
        );

        // Wins over the well-known paths whether or not they exist.
        assert_eq!(docker_socket(), Some(sock));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_socket_skips_unreachable_docker_host() {
        // Backward compat: a stale or unreachable $DOCKER_HOST must
        // not suppress the candidates behind it.
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let root = docker_socket_fixture("stale");
        let missing = root.join("gone.sock");
        let _guard = crate::test_utils::EnvVarGuard::set(
            "DOCKER_HOST",
            format!("unix://{}", missing.display()),
        );

        let resolved = docker_socket();

        assert_ne!(resolved, Some(missing));
        // Whatever is left is one of the well-known paths, or nothing
        // — this runs on hosts with and without a Docker socket.
        if let Some(p) = resolved {
            let uid = unsafe { nix::libc::geteuid() };
            let mut well_known = vec![
                home_dir().join(".docker/run/docker.sock"),
                home_dir().join(".colima/default/docker.sock"),
                PathBuf::from(format!("/run/user/{uid}/docker.sock")),
                PathBuf::from(format!("/run/user/{uid}/podman/podman.sock")),
                PathBuf::from("/run/podman/podman.sock"),
                PathBuf::from("/var/run/docker.sock"),
            ];
            if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
                well_known.push(PathBuf::from(&runtime).join("docker.sock"));
                well_known
                    .push(PathBuf::from(runtime).join("podman/podman.sock"));
            }
            assert!(
                well_known.iter().any(|candidate| candidate == &p),
                "unexpected fallback: {}",
                p.display()
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_socket_supports_container_host_and_rootless_runtime_discovery() {
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let root = docker_socket_fixture("podman-native");
        let runtime = root.join("runtime");
        std::fs::create_dir_all(runtime.join("podman")).unwrap();
        let container_sock = root.join("container.sock");
        let runtime_sock = runtime.join("podman/podman.sock");
        let _container_listener =
            std::os::unix::net::UnixListener::bind(&container_sock).unwrap();
        let _runtime_listener =
            std::os::unix::net::UnixListener::bind(&runtime_sock).unwrap();
        let _docker = crate::test_utils::EnvVarGuard::remove("DOCKER_HOST");
        let _container_clear =
            crate::test_utils::EnvVarGuard::remove("CONTAINER_HOST");
        let _container = crate::test_utils::EnvVarGuard::set(
            "CONTAINER_HOST",
            format!("unix://{}", container_sock.display()),
        );
        let _runtime = crate::test_utils::EnvVarGuard::set(
            "XDG_RUNTIME_DIR",
            runtime.display().to_string(),
        );

        assert_eq!(docker_socket(), Some(container_sock.clone()));
        drop(_container);
        assert_eq!(docker_socket(), Some(runtime_sock));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn docker_host_socket_path_accepts_only_absolute_unix_paths() {
        assert_eq!(
            docker_host_socket_path("unix:///run/user/1000/podman/podman.sock"),
            Some(PathBuf::from("/run/user/1000/podman/podman.sock"))
        );

        // No socket path to bind for these: tcp/ssh reach the daemon
        // over the network, npipe is Windows-only.
        for value in [
            "tcp://localhost:2375",
            "ssh://user@host",
            "npipe:////./pipe/docker_engine",
            "/run/user/1000/podman/podman.sock",
            // Relative path — not something we can bind.
            "unix://run/user/1000/podman/podman.sock",
        ] {
            assert_eq!(docker_host_socket_path(value), None, "for {value}");
        }
    }

    #[test]
    fn docker_socket_ignores_non_unix_docker_host() {
        // A tcp:// endpoint must resolve exactly as an unset
        // $DOCKER_HOST does: to the well-known paths only.
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();

        let guard = crate::test_utils::EnvVarGuard::remove("DOCKER_HOST");
        let unset = docker_socket();
        drop(guard);

        let _guard = crate::test_utils::EnvVarGuard::set(
            "DOCKER_HOST",
            "tcp://localhost:2375",
        );
        assert_eq!(docker_socket(), unset);
    }

    #[test]
    fn docker_socket_rejects_unfollowable_symlink() {
        // Regression: /var/run/docker.sock -> /run/podman/podman.sock
        // with /run/podman mode 0700 root. path_exists() accepts the
        // dangling link, and bwrap then aborts the whole launch with
        // "Can't find source path: Permission denied".
        let _lock = crate::test_utils::ENV_LOCK.lock().unwrap();
        let root = docker_socket_fixture("symlink");
        let hidden = root.join("hidden");
        std::fs::create_dir_all(&hidden).unwrap();
        let target = hidden.join("podman.sock");
        std::fs::File::create(&target).unwrap();
        let link = root.join("docker.sock");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        std::fs::set_permissions(
            &hidden,
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .unwrap();

        // Root traverses mode-000 directories; nothing to assert.
        if std::fs::metadata(&target).is_ok() {
            let _ = std::fs::set_permissions(
                &hidden,
                std::os::unix::fs::PermissionsExt::from_mode(0o700),
            );
            let _ = std::fs::remove_dir_all(&root);
            return;
        }

        assert!(path_exists(&link), "lstat still succeeds on the link");
        assert!(!docker_socket_usable(&link));

        let _guard = crate::test_utils::EnvVarGuard::set(
            "DOCKER_HOST",
            format!("unix://{}", link.display()),
        );
        assert_ne!(docker_socket(), Some(link));

        let _ = std::fs::set_permissions(
            &hidden,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn docker_socket_requires_a_unix_socket() {
        let root = docker_socket_fixture("file-type");
        let regular = root.join("docker.sock");
        std::fs::write(&regular, "not a socket").unwrap();
        assert!(!docker_socket_usable(&regular));

        let socket = root.join("real.sock");
        let _listener =
            std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(docker_socket_usable(&socket));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn command_paths_under_survives_symlink_loops() {
        // The chain walk is capped; a loop must not hang or panic.
        let home = std::env::temp_dir()
            .join(format!("ai-jail-cmd-home-loop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let bin = home.join(".local/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bin.join("b"), bin.join("a")).unwrap();
        std::os::unix::fs::symlink(bin.join("a"), bin.join("b")).unwrap();

        let cmd = bin.join("a");
        let paths = command_paths_under_impl(cmd.to_str().unwrap(), &home, "");

        // Only the symlink hops are collected; no final dir exists.
        assert!(paths.iter().all(|p| p.starts_with(&home)));
        let _ = std::fs::remove_dir_all(&home);
    }

    fn bare_common_fixture(prefix: &str) -> PathBuf {
        let root = temp_test_dir(prefix);
        let project = root.join("project");
        let git_dir = root.join("common/repo.git/worktrees/wt1");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            project.join(".git"),
            "gitdir: ../common/repo.git/worktrees/wt1\n",
        )
        .unwrap();
        std::fs::write(git_dir.join("gitdir"), "../../../../project/.git\n")
            .unwrap();
        std::fs::write(git_dir.join("commondir"), "../..\n").unwrap();
        root
    }

    #[test]
    fn main_repo_root_resolves_linked_worktree_to_common_dir_parent() {
        let fixture = linked_worktree_fixture("mrr-ok");
        let expected =
            std::fs::canonicalize(fixture.root.join("common")).unwrap();
        assert_eq!(main_repo_root(&fixture.project_dir), Ok(Some(expected)));
    }

    #[test]
    fn main_repo_root_is_none_for_main_checkout() {
        let dir = temp_test_dir("mrr-main");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        assert_eq!(main_repo_root(&dir), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn main_repo_root_is_none_for_plain_directory() {
        let dir = temp_test_dir("mrr-plain");
        assert_eq!(main_repo_root(&dir), Ok(None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn main_repo_root_is_none_for_bare_common_dir() {
        let root = bare_common_fixture("mrr-bare");
        assert_eq!(main_repo_root(&root.join("project")), Ok(None));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn main_repo_root_reports_missing_main_checkout() {
        let fixture = linked_worktree_fixture("mrr-gone");
        std::fs::remove_dir_all(&fixture.common_dir).unwrap();
        assert!(main_repo_root(&fixture.project_dir).is_err());
    }

    #[test]
    fn main_repo_root_reports_refused_metadata() {
        let fixture = linked_worktree_fixture("mrr-forged");
        let elsewhere = fixture.root.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(
            fixture.git_dir.join("commondir"),
            format!("{}\n", elsewhere.display()),
        )
        .unwrap();
        assert!(main_repo_root(&fixture.project_dir).is_err());
    }

    /// A mise data dir with a command wrapper `claude` linked to a `mise`
    /// file, and that wrapper dir's `bin.lock`, as mise leaves them once
    /// wrappers are configured. Returns the fixture root (data dir under
    /// `data/`, `mise` under `bin/`).
    fn mise_wrappers_fixture(tag: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "ai-jail-mise-wrappers-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let wrappers = root.join("data/command-wrappers/bin");
        std::fs::create_dir_all(&wrappers).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let mise = root.join("bin/mise");
        std::fs::write(&mise, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&mise, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::os::unix::fs::symlink(&mise, wrappers.join("claude")).unwrap();
        std::fs::write(root.join("data/command-wrappers/bin.lock"), "")
            .unwrap();
        root
    }

    #[test]
    fn mise_wrappers_lock_binds_a_jail_owned_file_over_the_lock() {
        use std::os::unix::fs::PermissionsExt;
        let root = mise_wrappers_fixture("lock");
        let (data, cache) = (root.join("data"), root.join("cache"));
        let lock = data.join("command-wrappers/bin.lock");
        let own = cache.join("mise/command-wrappers.lock");

        // A dry run names the bind and creates nothing.
        assert_eq!(
            mise_wrappers_lock_from(&data, &cache, false),
            Some((own.clone(), lock.clone()))
        );
        assert!(!own.exists());
        // A launch creates the jail-owned file, private to the user.
        assert_eq!(
            mise_wrappers_lock_from(&data, &cache, true),
            Some((own.clone(), lock.clone()))
        );
        let mode = own.metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // No lock file (no wrappers configured): nothing to bind.
        std::fs::remove_file(&lock).unwrap();
        assert_eq!(mise_wrappers_lock_from(&data, &cache, true), None);
        // A lock that is a symlink is not mise's file: left alone.
        std::os::unix::fs::symlink(&own, &lock).unwrap();
        assert_eq!(mise_wrappers_lock_from(&data, &cache, true), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mise_command_wrapper_is_a_link_to_mise_in_command_wrappers() {
        let root = mise_wrappers_fixture("wrapper");
        let wrappers = root.join("data/command-wrappers/bin");
        assert!(is_mise_command_wrapper(&wrappers.join("claude")));
        // The same link elsewhere, a link there to another program, and a
        // plain file there are not.
        std::os::unix::fs::symlink(root.join("bin/mise"), root.join("claude"))
            .unwrap();
        assert!(!is_mise_command_wrapper(&root.join("claude")));
        std::os::unix::fs::symlink("/bin/sh", wrappers.join("other")).unwrap();
        assert!(!is_mise_command_wrapper(&wrappers.join("other")));
        std::fs::write(wrappers.join("plain"), "").unwrap();
        assert!(!is_mise_command_wrapper(&wrappers.join("plain")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn command_is_mise_wrapper_looks_the_command_up_on_the_child_path() {
        let _lock = ENV_LOCK.lock().unwrap();
        let root = mise_wrappers_fixture("path");
        let wrappers = root.join("data/command-wrappers/bin");
        let _path = EnvVarGuard::set(
            "PATH",
            format!("{}:/usr/bin:/bin", wrappers.display()),
        );
        let config = |cmd: &str| Config {
            command: vec![cmd.into()],
            ..Config::default()
        };
        assert!(command_is_mise_wrapper(&config("claude")));
        assert!(command_is_mise_wrapper(&config(
            &wrappers.join("claude").display().to_string()
        )));
        assert!(!command_is_mise_wrapper(&config("sh")));
        assert!(!command_is_mise_wrapper(&Config::default()));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn canonicalize_existing_prefix_resolves_symlinked_ancestors_for_absent_tails()
     {
        let root = std::env::temp_dir().join(format!(
            "ai-jail-canon-prefix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let real = root.join("real");
        let link = root.join("link");
        std::fs::create_dir_all(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let canonical_real = std::fs::canonicalize(&real).unwrap();

        // Single absent leaf under symlinked parent.
        assert_eq!(
            canonicalize_existing_prefix(&link.join("blocked")),
            canonical_real.join("blocked")
        );
        // Multi-segment absent tail (including interior `.`).
        assert_eq!(
            canonicalize_existing_prefix(&link.join("a/./b/c")),
            canonical_real.join("a/b/c")
        );
        // `..` after an existing symlink resolves through the symlink target.
        assert_eq!(
            canonicalize_existing_prefix(&link.join("../sibling")),
            canonical_real.parent().unwrap().join("sibling")
        );
        // `..` after an absent segment is never lexically collapsed.
        let unresolvable = link.join("absent/../x");
        assert_eq!(canonicalize_existing_prefix(&unresolvable), unresolvable);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_git_sub_dirs_and_nested_entries_cover_submodules_and_reject_escapes()
     {
        let root = std::env::temp_dir().join(format!(
            "ai-jail-git-sub-dirs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let project = root.join("project");
        let outside = root.join("outside");
        std::fs::create_dir_all(outside.join(".git")).unwrap();

        // Nested submodule git dirs and sibling worktree dir under `.git`.
        let outer_mod = project.join(".git/modules/vendor/outer");
        let inner_mod = outer_mod.join("modules/inner");
        let wt_dir = project.join(".git/worktrees/other");
        std::fs::create_dir_all(outer_mod.join("objects")).unwrap();
        std::fs::create_dir_all(inner_mod.join("hooks")).unwrap();
        std::fs::create_dir_all(&wt_dir).unwrap();
        std::os::unix::fs::symlink(
            &outside,
            project.join(".git/modules/escaped-link"),
        )
        .unwrap();

        let discovered_subs = discover_git_sub_dirs(&project.join(".git"));
        assert_eq!(discovered_subs, vec![outer_mod, inner_mod, wt_dir]);

        // Nested project `.git` entries: legitimate submodule + nested repo,
        // while hostile `.gitmodules` entries (`../outside`, `/etc`, symlinked
        // parent) are rejected.
        std::fs::create_dir_all(project.join("vendor/outer/inner")).unwrap();
        std::fs::write(
            project.join("vendor/outer/.git"),
            "gitdir: ../../.git/modules/vendor/outer\n",
        )
        .unwrap();
        std::fs::write(
            project.join("vendor/outer/inner/.git"),
            "gitdir: ../../../.git/modules/vendor/outer/modules/inner\n",
        )
        .unwrap();
        std::fs::create_dir_all(project.join("nested/.git")).unwrap();
        std::os::unix::fs::symlink(&outside, project.join("link-sub")).unwrap();
        std::fs::write(
            project.join(".gitmodules"),
            "[submodule \"escape\"]\n\
             \tpath = ../outside\n\
             [submodule \"abs\"]\n\
             \tpath = /etc\n\
             [submodule \"link\"]\n\
             \tpath = link-sub\n\
             [submodule \"ok\"]\n\
             \tpath = \"vendor/outer\"\n",
        )
        .unwrap();

        let nested = discover_nested_project_git_entries(&project);
        assert_eq!(
            nested,
            vec![
                project.join("nested/.git"),
                project.join("vendor/outer/.git"),
                project.join("vendor/outer/inner/.git"),
            ]
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
