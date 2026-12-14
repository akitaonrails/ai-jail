//! Command inspection helpers.
//!
//! ai-jail normally treats the first argv element as the active tool. Some
//! launchers, however, select an AI harness later in their argv. Keep that
//! distinction explicit: the invoked command is still executed unchanged,
//! while policy and terminal behavior may use the effective harness.

use std::path::Path;

const AI_MEMORY_GLOBAL_VALUE_OPTIONS: &[&str] = &["--data-dir", "--config"];

const AI_MEMORY_RUN_VALUE_OPTIONS: &[&str] = &[
    "--workspace",
    "--project",
    "--workstream",
    "--new",
    "--executable",
    // Wrapper value options that may precede the harness (#151). Missing
    // ones made effective_name() fall back to "ai-memory", so the harness
    // started without its agent-state mounts.
    "--env",
    "--env-file",
    "--profile",
];

/// ai-memory `run` boolean/toggle options that take no value and may
/// precede the harness. `--jail` is special: it is valid both bare and as
/// `--jail=TOGGLES` (e.g. `--jail=ssh,github`), handled in the `=` branch
/// below. Parsed so these pre-harness flags do not hide the real harness
/// (#151); unknown pre-harness tokens still fail closed to the outer
/// command.
const AI_MEMORY_RUN_BOOL_OPTIONS: &[&str] = &[
    "--yolo",
    "--true-yolo",
    "--jail",
    "--no-jail",
    "--fresh",
    "--no-autowire",
    "--force-unlock",
];

/// A harness selected by `ai-memory run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ManagedHarness<'a> {
    /// Canonical ai-jail command/config name.
    pub name: &'static str,
    /// Explicit `--executable` value, when supplied to ai-memory.
    executable: Option<&'a str>,
}

impl<'a> ManagedHarness<'a> {
    /// Executable ai-memory will resolve for the selected harness.
    pub(crate) fn executable(self) -> &'a str {
        self.executable
            .unwrap_or_else(|| default_executable(self.name))
    }
}

/// Default binary name `ai-memory run` resolves on `PATH` for a canonical
/// harness when `--executable` is not supplied.
fn default_executable(canonical_name: &str) -> &str {
    match canonical_name {
        "antigravity" => "agy",
        other => other,
    }
}

/// Basename of the process ai-jail was asked to invoke.
pub(crate) fn basename(command: &[String]) -> Option<&str> {
    command.first().and_then(|cmd| {
        Path::new(cmd).file_name().and_then(|name| name.to_str())
    })
}

/// Canonical harness selected by an `ai-memory run` command.
///
/// Wrapper options are deliberately parsed narrowly from ai-memory's
/// published interface. Unknown options fail closed to the outer command
/// instead of guessing that a later token is a harness.
pub(crate) fn managed_harness(
    command: &[String],
) -> Option<ManagedHarness<'_>> {
    if basename(command) != Some("ai-memory") {
        return None;
    }

    let mut index = 1;
    loop {
        let argument = command.get(index)?.as_str();
        if argument == "run" {
            index += 1;
            break;
        }
        index =
            skip_value_option(command, index, AI_MEMORY_GLOBAL_VALUE_OPTIONS)?;
    }

    let mut executable = None;
    let mut options_ended = false;
    while let Some(argument) = command.get(index).map(String::as_str) {
        if !options_ended && argument == "--" {
            options_ended = true;
            index += 1;
            continue;
        }

        if !options_ended
            && let Some((option, value)) = argument.split_once('=')
        {
            // Attached-value form (--opt=value). Boolean toggles such as
            // --jail=ssh,github may carry a value; value options require a
            // non-empty one. Anything else fails closed.
            if is_run_bool_option(option) {
                index += 1;
                continue;
            }
            if !is_run_value_option(option) || value.is_empty() {
                return None;
            }
            if option == "--executable" {
                executable = Some(value);
            }
            index += 1;
            continue;
        }

        if !options_ended && is_run_bool_option(argument) {
            index += 1;
            continue;
        }

        if !options_ended && is_run_value_option(argument) {
            let value = command.get(index + 1)?.as_str();
            if argument == "--executable" {
                executable = Some(value);
            }
            index += 2;
            continue;
        }

        if argument.starts_with('-') {
            return None;
        }

        let name = canonical_harness_name(argument)?;
        return Some(ManagedHarness { name, executable });
    }

    None
}

fn skip_value_option(
    command: &[String],
    index: usize,
    options: &[&str],
) -> Option<usize> {
    let argument = command.get(index)?.as_str();
    if let Some((option, value)) = argument.split_once('=') {
        return (options.contains(&option) && !value.is_empty())
            .then_some(index + 1);
    }
    if !options.contains(&argument) {
        return None;
    }
    command.get(index + 1)?;
    Some(index + 2)
}

fn is_run_value_option(argument: &str) -> bool {
    AI_MEMORY_GLOBAL_VALUE_OPTIONS.contains(&argument)
        || AI_MEMORY_RUN_VALUE_OPTIONS.contains(&argument)
}

fn is_run_bool_option(argument: &str) -> bool {
    AI_MEMORY_RUN_BOOL_OPTIONS.contains(&argument)
}

/// Command name used for terminal and automatic-profile behavior.
pub(crate) fn effective_name(command: &[String]) -> Option<&str> {
    managed_harness(command)
        .map(|harness| harness.name)
        .or_else(|| {
            let name = basename(command)?;
            Some(canonical_harness_name(name).unwrap_or(name))
        })
}

/// Validate trusted wrapper declarations against any harness identity that
/// can be established from the executable. Unknown wrapper flags do not take
/// part in inference: that is the reason the explicit contract exists.
pub(crate) fn resolve_harnesses(
    command: &[String],
    declared: &[String],
) -> Result<Vec<String>, String> {
    if declared.is_empty() {
        return Ok(effective_name(command)
            .filter(|name| is_known_api_agent(name))
            .map(|name| vec![name.to_string()])
            .unwrap_or_default());
    }
    let normalized: Vec<String> = declared
        .iter()
        .map(|name| {
            normalize_harness_name(name)
                .map(str::to_string)
                .ok_or_else(|| format!("unknown harness {name:?}"))
        })
        .collect::<Result<_, _>>()?;
    let direct = basename(command)
        .and_then(canonical_harness_name)
        .filter(|name| is_known_api_agent(name));
    let inferred = managed_harness(command).map(|harness| {
        Path::new(harness.executable())
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(normalize_harness_name)
            .unwrap_or(harness.name)
    });
    if let Some(actual) = direct.or(inferred)
        && !normalized.iter().any(|name| name == actual)
    {
        return Err(format!(
            "--harness declaration contradicts executable harness {actual:?}"
        ));
    }
    Ok(normalized)
}

pub(crate) fn default_egress_hosts_for(
    harnesses: &[String],
    command: &[String],
) -> Vec<&'static str> {
    let mut hosts = Vec::new();
    let names: Vec<&str> = if harnesses.is_empty() {
        effective_name(command).into_iter().collect()
    } else {
        harnesses.iter().map(String::as_str).collect()
    };
    for name in names {
        for host in api_hosts(name) {
            if !hosts.contains(host) {
                hosts.push(host);
            }
        }
    }
    hosts
}

/// Agents known to be network API clients. Harness-state authority lives in
/// `authority_inventory`; this list only describes automatic API behavior.
const KNOWN_API_AGENTS: &[&str] = &[
    "claude",
    "codex",
    "gemini",
    "antigravity",
    "opencode",
    "crush",
    "grok",
    "jcode",
    "devin",
    "pi",
    "aider",
    "soulforge",
    "omp",
    "kiro-cli",
];

pub(crate) fn is_known_api_agent(name: &str) -> bool {
    KNOWN_API_AGENTS.contains(&name)
        || HARNESS_NAME_PREFIXES.iter().any(|p| name.starts_with(p))
}

pub(crate) fn normalize_harness_name(value: &str) -> Option<&str> {
    canonical_harness_name(value)
        .or_else(|| is_known_api_agent(value).then_some(value))
}

/// Functional hosted-API hostnames an agent needs in filtered-egress mode.
/// Codex also needs chatgpt.com for ChatGPT OAuth workspace routing;
/// api.openai.com alone only covers API-key traffic. Antigravity (`agy` /
/// `antigravity-cli`) uses Cloud Code Assist and AICode endpoints plus Google
/// OAuth token refresh and userinfo eligibility checks. Telemetry hosts
/// (such as `play.googleapis.com`) and cosmetic assets are deliberately
/// excluded. Agents not listed have no canonical host we can name.
pub(crate) fn api_hosts(name: &str) -> &'static [&'static str] {
    match name {
        "claude" => &["api.anthropic.com"],
        "codex" => &["api.openai.com", "chatgpt.com"],
        "gemini" => &["generativelanguage.googleapis.com"],
        "antigravity" => &[
            "daily-cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "aicode.googleapis.com",
            "www.googleapis.com",
            "oauth2.googleapis.com",
        ],
        "grok" => &["api.x.ai"],
        "devin" => &["server.codeium.com"],
        _ => &[],
    }
}

/// Primary hosted-API hostname for the precise "your allowlist doesn't cover
/// it" capability-gap warning.
fn api_host(name: &str) -> Option<&'static str> {
    api_hosts(name).first().copied()
}

/// The functional hosts to default-allow (filtered egress) for a bare launch
/// of a known API agent. Telemetry hosts are deliberately not default-allowed.
pub(crate) fn default_egress_hosts(command: &[String]) -> Vec<&'static str> {
    let Some(name) = effective_name(command) else {
        return Vec::new();
    };
    api_hosts(name).to_vec()
}

/// The well-known API-key environment variable(s) a harness reads, so that a
/// harness authenticated via an API key (rather than an OAuth file) also starts
/// pre-authenticated. Only unambiguous, single-purpose variables are listed;
/// the value is copied from the host environment only when actually set, and
/// only alongside agent-state (on by default, off under `--lockdown`). Harnesses
/// not listed rely on their OAuth/credential file mount instead.
pub(crate) fn harness_api_key_env(name: &str) -> &'static [&'static str] {
    match name {
        "claude" => &["ANTHROPIC_API_KEY"],
        "codex" => &["OPENAI_API_KEY"],
        "gemini" | "antigravity" => &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "grok" => &["XAI_API_KEY"],
        _ if name.starts_with("kimi") => &["MOONSHOT_API_KEY"],
        _ => &[],
    }
}

/// Launch-time warnings for a known API-client agent whose effective
/// config denies a capability it needs (issue #131): `network` to reach
/// the model API and `agent_state` for its login/session data. Warning
/// only -- the launch is never blocked, and unknown commands are silent.
/// Under `--lockdown` the network warning is suppressed: lockdown blocks
/// network regardless of config, and it is an explicit hardening choice,
/// so pointing at `network = true` would mislead. Filtered egress
/// (`allow_hosts`) counts as network-satisfied, with a precise warning
/// when the agent's known API host is not covered by the allowlist.
pub(crate) fn capability_gap_warnings(
    config: &crate::config::Config,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let filtered =
        matches!(config.network_mode(), crate::config::NetworkMode::Filtered);
    for name in config.effective_harnesses() {
        if !is_known_api_agent(name) {
            continue;
        }
        if !config.lockdown_enabled() && !config.network_enabled() && !filtered
        {
            warnings.push(format!(
                "ai-jail: `{name}` is a network API client but network is off \
                 (default since v1.18.0) — set `network = true` or pass \
                 --network; see `ai-jail status`"
            ));
        }
        if filtered
            && let Some(host) = api_host(name)
            && !config.host_is_allowlisted(host)
        {
            warnings.push(format!(
                "ai-jail: filtered egress is on but `{name}`'s API host \
                 {host} is not in allow_hosts — add it there or pass \
                 --allow-host {host}; see `ai-jail status`"
            ));
        }
        // Agent state is ON by default now, so no gap warning is needed: a plain
        // `ai-jail <harness>` already mounts the harness's login/session data.
        // `--no-agent-state` and `--lockdown` disable it deliberately, so nudging
        // toward `--agent-state` there would just contradict the user's choice.
        let opencode_service = config
            .command
            .windows(2)
            .any(|args| args[0] == "serve" && args[1] == "--service");
        if name == "opencode"
            && !config.command.iter().any(|arg| arg == "--standalone")
            && !opencode_service
        {
            warnings.push(
                "ai-jail: opencode 2.x needs `--standalone` or a shared service; \
                 for pair/web, keep `ai-jail opencode serve --service` running in \
                 another terminal, then run the client in a second jail (issues \
                 #137, #176)"
                    .to_string(),
            );
        }
    }
    warnings
}

/// Executables that private-home mode must keep visible.
///
/// A managed run needs both the outer ai-memory launcher and the selected
/// native harness. The argv itself remains untouched.
pub(crate) fn executable_candidates(command: &[String]) -> Vec<&str> {
    let mut candidates = Vec::new();
    if let Some(outer) = command.first() {
        candidates.push(outer.as_str());
    }
    if let Some(harness) = managed_harness(command) {
        let executable = harness.executable();
        if !candidates.contains(&executable) {
            candidates.push(executable);
        }
    }
    candidates
}

/// Single source of truth for managed harness names: canonical name and the
/// aliases that normalize to it. `capabilities --json` advertises this table.
pub(crate) const HARNESS_ALIASES: &[(&str, &[&str])] = &[
    ("claude", &["claude-code"]),
    ("codex", &[]),
    ("opencode", &["open-code"]),
    ("pi", &[]),
    ("omp", &["oh-my-pi"]),
    ("antigravity", &["agy", "antigravity-cli"]),
];

/// Open-ended name prefixes recognized as API agents (not managed harnesses).
pub(crate) const HARNESS_NAME_PREFIXES: &[&str] = &["kimi"];

/// Every name `--harness` accepts verbatim as its own canonical name:
/// managed harnesses first, then the remaining known API agents.
pub(crate) fn harness_inventory() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut out: Vec<(&'static str, Vec<&'static str>)> = HARNESS_ALIASES
        .iter()
        .map(|(name, aliases)| (*name, aliases.to_vec()))
        .collect();
    for name in KNOWN_API_AGENTS {
        if canonical_harness_name(name).is_none() {
            out.push((name, Vec::new()));
        }
    }
    out
}

fn canonical_harness_name(value: &str) -> Option<&'static str> {
    HARNESS_ALIASES
        .iter()
        .find(|(name, aliases)| *name == value || aliases.contains(&value))
        .map(|(name, _)| *name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn direct_command_uses_its_basename() {
        let command = args(&["/usr/bin/codex", "--yolo"]);
        assert_eq!(basename(&command), Some("codex"));
        assert_eq!(effective_name(&command), Some("codex"));
        assert_eq!(managed_harness(&command), None);
    }

    #[test]
    fn direct_command_canonicalizes_supported_aliases() {
        for (value, expected) in [
            ("claude-code", "claude"),
            ("open-code", "opencode"),
            ("oh-my-pi", "omp"),
            ("agy", "antigravity"),
            ("antigravity-cli", "antigravity"),
        ] {
            let command = args(&[value]);
            assert_eq!(effective_name(&command), Some(expected));
            assert_eq!(managed_harness(&command), None);
        }
    }

    #[test]
    fn ai_memory_run_detects_supported_harnesses_and_aliases() {
        for (value, expected) in [
            ("claude", "claude"),
            ("claude-code", "claude"),
            ("codex", "codex"),
            ("opencode", "opencode"),
            ("open-code", "opencode"),
            ("pi", "pi"),
            ("omp", "omp"),
            ("oh-my-pi", "omp"),
            ("agy", "antigravity"),
            ("antigravity", "antigravity"),
            ("antigravity-cli", "antigravity"),
        ] {
            let command = args(&["/home/u/bin/ai-memory", "run", value]);
            assert_eq!(effective_name(&command), Some(expected));
        }
    }

    #[test]
    fn ai_memory_run_skips_wrapper_options_but_not_native_args() {
        let command = args(&[
            "ai-memory",
            "--config=/etc/ai-memory.toml",
            "--data-dir",
            "/tmp/memory",
            "run",
            "--workspace",
            "team",
            "--project=demo",
            "--workstream",
            "codex",
            "--new=next",
            "claude",
            "--model",
            "opus",
            "codex",
        ]);
        let harness = managed_harness(&command).unwrap();
        assert_eq!(harness.name, "claude");
        assert_eq!(harness.executable(), "claude");
    }

    #[test]
    fn ai_memory_run_detects_harness_behind_pre_harness_wrapper_flags() {
        // Regression for #151: pre-harness wrapper flags (notably
        // --jail=TOGGLES) must not hide the harness, or agent-state mounts
        // are suppressed and the harness re-authenticates.
        let cases: &[&[&str]] = &[
            &[
                "ai-memory",
                "run",
                "--jail=ssh,github,toolchains,mise",
                "claude",
                "--yolo",
                "--true-yolo",
            ],
            &["ai-memory", "run", "--jail", "claude"],
            &[
                "ai-memory",
                "run",
                "--fresh",
                "--no-autowire",
                "--jail=ssh",
                "claude",
            ],
            &["ai-memory", "run", "--yolo", "--true-yolo", "claude"],
            &["ai-memory", "run", "--no-jail", "--force-unlock", "claude"],
        ];
        for case in cases {
            let command = args(case);
            assert_eq!(
                effective_name(&command),
                Some("claude"),
                "harness hidden by wrapper flags in {case:?}"
            );
        }

        // Pre-harness value options (--env/--env-file/--profile) too.
        let command = args(&[
            "ai-memory",
            "run",
            "--env",
            "FOO=bar",
            "--env-file",
            "/tmp/e",
            "--profile=work",
            "codex",
        ]);
        assert_eq!(effective_name(&command), Some("codex"));
    }

    #[test]
    fn ai_memory_run_pre_harness_flags_still_fail_closed_on_unknowns() {
        // The allowlist is extended, not opened: unknown or incomplete
        // pre-harness tokens still resolve to the outer command.
        for command in [
            args(&["ai-memory", "run", "--jail=ssh", "--unknown", "claude"]),
            args(&["ai-memory", "run", "--env"]), // missing value
            args(&["ai-memory", "run", "--jail=ssh"]), // no harness follows
            args(&["ai-memory", "run", "--yolo", "not-a-harness"]),
        ] {
            assert_eq!(effective_name(&command), Some("ai-memory"));
            assert_eq!(managed_harness(&command), None);
        }
    }

    #[test]
    fn ai_memory_run_observes_explicit_executable() {
        let command = args(&[
            "ai-memory",
            "run",
            "--executable=/home/u/bin/custom-codex",
            "codex",
        ]);
        let harness = managed_harness(&command).unwrap();
        assert_eq!(harness.name, "codex");
        assert_eq!(harness.executable(), "/home/u/bin/custom-codex");
        assert_eq!(
            executable_candidates(&command),
            vec!["ai-memory", "/home/u/bin/custom-codex"]
        );
    }

    #[test]
    fn unknown_or_incomplete_wrapper_syntax_stays_outer_scoped() {
        for command in [
            args(&["ai-memory", "status"]),
            args(&["ai-memory", "--unknown", "run", "codex"]),
            args(&["ai-memory", "--config", "run", "codex"]),
            args(&["ai-memory", "run", "--unknown", "codex"]),
            args(&["ai-memory", "run", "--project"]),
            args(&["ai-memory", "run", "not-a-harness"]),
        ] {
            assert_eq!(effective_name(&command), Some("ai-memory"));
            assert_eq!(managed_harness(&command), None);
        }
    }

    fn gap_config(
        command: &str,
        network: Option<bool>,
        agent_state: Option<bool>,
    ) -> crate::config::Config {
        crate::config::Config {
            command: args(&[command]),
            network,
            agent_state,
            ..crate::config::Config::default()
        }
    }

    #[test]
    fn capability_gap_warns_for_claude_with_network_off() {
        let warnings =
            capability_gap_warnings(&gap_config("claude", None, Some(true)));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("`claude`"));
        assert!(warnings[0].contains("network is off"));
        assert!(warnings[0].contains("--network"));
        assert!(warnings[0].contains("ai-jail status"));
    }

    #[test]
    fn harness_api_key_env_maps_known_harnesses() {
        assert_eq!(harness_api_key_env("claude"), &["ANTHROPIC_API_KEY"]);
        assert_eq!(harness_api_key_env("codex"), &["OPENAI_API_KEY"]);
        assert_eq!(
            harness_api_key_env("gemini"),
            &["GEMINI_API_KEY", "GOOGLE_API_KEY"]
        );
        assert_eq!(
            harness_api_key_env("antigravity"),
            &["GEMINI_API_KEY", "GOOGLE_API_KEY"]
        );
        assert_eq!(harness_api_key_env("grok"), &["XAI_API_KEY"]);
        assert_eq!(harness_api_key_env("kimi-code"), &["MOONSHOT_API_KEY"]);
        assert!(harness_api_key_env("bash").is_empty());
    }

    #[test]
    fn capability_gap_no_agent_state_warning_now_default_on() {
        // agent_state is ON by default (pre-authentication), so there is no
        // capability-gap warning even when it is left unset.
        let warnings =
            capability_gap_warnings(&gap_config("claude", Some(true), None));
        assert!(
            warnings.is_empty(),
            "no agent_state gap warning expected: {warnings:?}"
        );
    }

    #[test]
    fn capability_gap_silent_when_capabilities_on() {
        let warnings = capability_gap_warnings(&gap_config(
            "claude",
            Some(true),
            Some(true),
        ));
        assert!(warnings.is_empty());
    }

    #[test]
    fn capability_gap_silent_for_unknown_command() {
        let warnings = capability_gap_warnings(&gap_config("bash", None, None));
        assert!(warnings.is_empty());
    }

    #[test]
    fn capability_gap_warns_opencode_without_standalone() {
        // Issues #137 and #176: standalone is simplest, while pair/web uses a
        // long-running service in another jail through shared agent state.
        let mut config = gap_config("opencode", Some(true), Some(true));
        let warnings = capability_gap_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("--standalone"));
        assert!(warnings[0].contains("#176"));

        config.command = args(&["opencode", "--standalone"]);
        assert!(capability_gap_warnings(&config).is_empty());

        config.command = args(&["opencode", "serve", "--service"]);
        assert!(capability_gap_warnings(&config).is_empty());
    }

    #[test]
    fn capability_gap_covers_kimi_prefix_and_managed_harness() {
        // kimi-code is recognized via the kimi prefix: with network off it
        // gets the network-off warning.
        let warnings =
            capability_gap_warnings(&gap_config("kimi-code", None, None));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("network is off"));

        // A managed `ai-memory run ... codex` is detected as codex.
        let mut config = gap_config("ai-memory", None, None);
        config.command =
            args(&["ai-memory", "run", "--project", "demo", "codex"]);
        let warnings = capability_gap_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("`codex`"));
        assert!(warnings[0].contains("network is off"));
    }

    #[test]
    fn capability_gap_suppresses_network_warning_under_lockdown() {
        // Lockdown blocks network regardless of config, and it is an
        // explicit hardening choice -- pointing at `network = true` would
        // mislead. Agent state is also off under lockdown (by design), and its
        // gap warning was removed, so lockdown yields no gap warnings at all.
        let mut config = gap_config("claude", None, None);
        config.lockdown = Some(true);
        let warnings = capability_gap_warnings(&config);
        assert!(
            warnings.is_empty(),
            "lockdown should emit no capability-gap warnings: {warnings:?}"
        );
    }

    #[test]
    fn capability_gap_filtered_mode_satisfies_network() {
        let mut config = gap_config("claude", None, Some(true));
        config.allow_hosts = vec!["api.anthropic.com".into()];
        assert!(capability_gap_warnings(&config).is_empty());
        // Subdomain entries cover the bare host's subdomains too.
        let mut config = gap_config("claude", None, Some(true));
        config.allow_hosts = vec!["anthropic.com".into()];
        assert!(capability_gap_warnings(&config).is_empty());
    }

    #[test]
    fn capability_gap_filtered_mode_names_missing_api_host() {
        let mut config = gap_config("claude", None, Some(true));
        config.allow_hosts = vec!["github.com".into()];
        let warnings = capability_gap_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("api.anthropic.com"));
        assert!(warnings[0].contains("--allow-host"));
        assert!(!warnings[0].contains("network is off"));
    }

    #[test]
    fn devin_uses_existing_api_warning_policy() {
        let mut config = gap_config("devin", None, None);
        assert!(capability_gap_warnings(&config)[0].contains("network is off"));
        config.allow_hosts = vec!["github.com".into()];
        let warnings = capability_gap_warnings(&config);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("server.codeium.com"));
        config.allow_hosts = vec!["server.codeium.com".into()];
        assert!(capability_gap_warnings(&config).is_empty());
        assert!(!config.network_enabled());
        assert!(harness_api_key_env("devin").is_empty());
    }

    #[test]
    fn capability_gap_filtered_mode_silent_without_known_api_host() {
        // Agents with no canonical API host in the table get no
        // host-coverage warning in filtered mode.
        let mut config = gap_config("kimi", None, Some(true));
        config.allow_hosts = vec!["example.com".into()];
        assert!(capability_gap_warnings(&config).is_empty());
    }

    #[test]
    fn default_egress_host_matches_api_host_table() {
        assert_eq!(
            default_egress_hosts(&["devin".into()]),
            vec!["server.codeium.com"]
        );
        // Each agent's default egress host is exactly its api_host entry, so
        // injecting it (issue #156) silences the filtered-mode gap warning.
        assert_eq!(
            default_egress_hosts(&["claude".into()]),
            vec!["api.anthropic.com"]
        );
        assert_eq!(
            default_egress_hosts(&["codex".into()]),
            vec!["api.openai.com", "chatgpt.com"]
        );
        assert_eq!(default_egress_hosts(&["grok".into()]), vec!["api.x.ai"]);
        // Resolved through the same harness/basename logic as warnings.
        assert_eq!(
            default_egress_hosts(&["/usr/bin/claude".into()]),
            vec!["api.anthropic.com"]
        );
        // Agents without a canonical host, and non-agents, get nothing — no
        // half-working default allowlist is injected.
        assert!(default_egress_hosts(&["opencode".into()]).is_empty());
        assert!(default_egress_hosts(&["kimi".into()]).is_empty());
        assert!(default_egress_hosts(&["bash".into()]).is_empty());
    }

    #[test]
    fn explicit_harness_survives_unknown_wrapper_flags() {
        let command =
            args(&["ai-memory", "run", "--some-future-flag", "x", "claude"]);
        assert_eq!(managed_harness(&command), None);
        assert_eq!(
            resolve_harnesses(&command, &["claude".into()]).unwrap(),
            vec!["claude"]
        );
    }

    #[test]
    fn explicit_harness_rejects_known_contradiction() {
        let command = args(&["codex"]);
        let error =
            resolve_harnesses(&command, &["claude".into()]).unwrap_err();
        assert!(error.contains("contradicts"));
    }

    #[test]
    fn explicit_harness_checks_wrapper_executable_override() {
        let command = args(&[
            "ai-memory",
            "run",
            "--executable",
            "/usr/bin/codex",
            "claude",
        ]);
        let error =
            resolve_harnesses(&command, &["claude".into()]).unwrap_err();
        assert!(error.contains("codex"));
    }

    #[test]
    fn multiple_explicit_harnesses_union_api_hosts() {
        assert_eq!(
            default_egress_hosts_for(
                &["claude".into(), "codex".into()],
                &["ai-memory".into()]
            ),
            vec!["api.anthropic.com", "api.openai.com", "chatgpt.com"]
        );
    }

    #[test]
    fn antigravity_default_egress_hosts_cover_functional_endpoints() {
        let expected = vec![
            "daily-cloudcode-pa.googleapis.com",
            "cloudcode-pa.googleapis.com",
            "aicode.googleapis.com",
            "www.googleapis.com",
            "oauth2.googleapis.com",
        ];
        for cmd in [
            args(&["antigravity"]),
            args(&["agy"]),
            args(&["antigravity-cli"]),
            args(&["ai-memory", "run", "agy"]),
        ] {
            let hosts = default_egress_hosts(&cmd);
            assert_eq!(hosts, expected, "unexpected hosts for {cmd:?}");
            assert!(!hosts.contains(&"play.googleapis.com"));
            assert!(!hosts.contains(&"lh3.googleusercontent.com"));
        }
        assert_eq!(
            default_egress_hosts_for(
                &["antigravity".into()],
                &["ai-memory".into()],
            ),
            expected
        );
    }

    #[test]
    fn antigravity_uses_known_api_agent_policy() {
        assert!(is_known_api_agent("antigravity"));
        assert_eq!(
            resolve_harnesses(&args(&["agy"]), &[]).unwrap(),
            vec!["antigravity"]
        );
        assert!(
            resolve_harnesses(&args(&["agy"]), &["claude".into()]).is_err()
        );

        let mut config = gap_config("agy", None, None);
        let offline = capability_gap_warnings(&config);
        assert_eq!(offline.len(), 1);
        assert!(offline[0].contains("network is off"));

        config.allow_hosts = vec!["github.com".into()];
        let filtered = capability_gap_warnings(&config);
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].contains("daily-cloudcode-pa.googleapis.com"));

        config.allow_hosts = vec!["daily-cloudcode-pa.googleapis.com".into()];
        assert!(capability_gap_warnings(&config).is_empty());
    }

    #[test]
    fn managed_antigravity_resolves_agy_executable_candidate() {
        for command in [
            args(&["ai-memory", "run", "agy"]),
            args(&["ai-memory", "run", "antigravity"]),
            args(&["ai-memory", "run", "antigravity-cli"]),
            args(&["ai-memory", "run", "--yolo", "--jail", "agy"]),
        ] {
            let harness = managed_harness(&command).unwrap();
            assert_eq!(harness.name, "antigravity");
            assert_eq!(harness.executable(), "agy");
            assert_eq!(
                executable_candidates(&command),
                vec!["ai-memory", "agy"],
                "expected agy candidate for {command:?}"
            );
            assert_eq!(
                resolve_harnesses(&command, &["antigravity".into()]).unwrap(),
                vec!["antigravity"]
            );
            assert!(resolve_harnesses(&command, &["claude".into()]).is_err());
        }

        let explicit = args(&[
            "ai-memory",
            "run",
            "--executable=/home/u/bin/custom-agy",
            "antigravity",
        ]);
        let harness = managed_harness(&explicit).unwrap();
        assert_eq!(harness.name, "antigravity");
        assert_eq!(harness.executable(), "/home/u/bin/custom-agy");
        assert_eq!(
            executable_candidates(&explicit),
            vec!["ai-memory", "/home/u/bin/custom-agy"]
        );
    }

    #[test]
    fn advertised_harness_inventory_resolves_to_canonical_names() {
        for (name, aliases) in harness_inventory() {
            assert_eq!(normalize_harness_name(name), Some(name), "{name}");
            for alias in aliases {
                assert_eq!(
                    normalize_harness_name(alias),
                    Some(name),
                    "alias {alias}"
                );
            }
        }
        for p in HARNESS_NAME_PREFIXES {
            let suffixed = format!("{p}-code");
            assert_eq!(normalize_harness_name(p), Some(*p));
            assert_eq!(
                normalize_harness_name(&suffixed),
                Some(suffixed.as_str())
            );
        }
        for (name, aliases) in HARNESS_ALIASES {
            assert_eq!(canonical_harness_name(name), Some(*name));
            for alias in *aliases {
                assert_eq!(canonical_harness_name(alias), Some(*name));
            }
        }
    }
}
