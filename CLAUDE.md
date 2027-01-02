# ai-jail — Development Guidelines

## What This Project Is

A Rust CLI tool that wraps bubblewrap (`bwrap`) to sandbox AI coding agents (Claude Code, GPT Codex, OpenCode, Crush). Trusted policy is stored under `$XDG_CONFIG_HOME/ai-jail`, outside the checkout; legacy `.ai-jail` TOML files are migration inputs.

ai-jail is a developer-friendly accident guard, not a hard-security or malware/invasion boundary. It defends against a trusted-but-fallible agent's mistakes (a mistyped command that deletes files outside the project, a wayward script) so the project directory is a confident blast radius for "YOLO mode" auto-accept harnesses. It does not defend against a motivated attacker trying to escape. Fresh project profiles review dev tools, harness credentials, and network access before saving grants. For hostile code or untrusted workloads, use a disposable VM.

## Project Structure

```
src/
  main.rs         -- entry point, orchestration, TempFile RAII guard
  cli.rs          -- argument parsing with lexopt
  config.rs       -- config schema, legacy parsing, and policy merge
  config_store.rs -- trusted external store and legacy migration
  onboarding/     -- persistent Ratatui onboarding screens and editors
  sandbox/
    mod.rs        -- shared sandbox logic, mount lists, launch wrapper
    cache_redirect.rs -- dependency caches by environment variable (macOS)
    bwrap.rs      -- bwrap command builder + mount discovery (Linux)
    landlock.rs   -- Landlock LSM path + network rules (Linux)
    seccomp.rs    -- seccomp-bpf syscall filter (Linux)
    rlimits.rs    -- resource limits (NPROC, NOFILE, CORE)
    seatbelt.rs   -- sandbox-exec SBPL profile generation (macOS)
  pty.rs          -- PTY proxy with vt100 virtual terminal (raw mode, IO loop, diff rendering)
  statusbar.rs    -- persistent terminal status bar overlay (redraw, update check)
  signals.rs      -- signal forwarding + child process reaping
  teardown/       -- in-sandbox reaper: stops what outlives the command, reports it (Linux)
  output.rs       -- colored terminal output helpers (raw ANSI, no deps)
  egress_log.rs   -- one JSON line per filtered-egress connection (--egress-log)
  exit_reason.rs  -- why a run ended: wait status + limits in force -> one stderr line
  bootstrap.rs    -- AI tool config generation (Claude, Codex, OpenCode)
  command.rs      -- harness/ai-memory wrapper detection, effective command names
  fsutil.rs       -- atomic file writes (0600), symlink-safe target checks
```

The onboarding UI contract is documented in `docs/TUI_DESIGN.md`. Keep its
wide/narrow layout, disclosure gating, plain-terminal fallback, terminal
restoration, and internal-only provenance-ID rules aligned with implementation
and tests.

### Interface synchronization contract

- Treat the CLI, Ratatui onboarding, saved configuration, effective-access
  review, user guide, and provenance annotations as one product surface.
- When adding, removing, renaming, or changing any security-relevant CLI flag,
  config field, default, capability, or constraint, audit every other surface
  in the same change. Never update the CLI while silently leaving onboarding
  or its complete-access review stale.
- Every broadly useful capability must have a discoverable onboarding control.
  An intentionally advanced or noninteractive-only CLI option may remain out
  of the TUI only when the omission is documented with its rationale and the
  final effective-access review still reports its effect.
- Update `docs/TUI_DESIGN.md`, `docs/USER_GUIDE.md`, and
  `docs/onboarding-provenance.toml` with the implementation. Add or update a
  drift test that fails when the relevant surfaces no longer agree.
- Reviews and releases must include a CLI/config/TUI capability-parity check;
  undocumented omissions block release.

## Critical Rule: Backward Compatibility

**Every new version MUST safely handle previously generated `.ai-jail` config files.**

This is the single most important invariant of the project. v3 migrates a safe
global legacy file intact and imports only monotonic restrictions from an
untrusted repository file. Grants and commands require reapproval. A migration
must durably verify its external destination before deleting the source.

### Config file rules

- **Never remove a config field.** If a field becomes obsolete, keep deserializing it but ignore its value. Use `#[serde(default)]` on all fields so missing fields get defaults.
- **Never rename a config field.** If a better name is needed, add the new name and keep the old one as an alias (`#[serde(alias = "old_name")]`).
- **Never change a field's type.** A `Vec<String>` must stay a `Vec<String>`. If richer types are needed, add a new field.
- **New fields must have defaults.** Always use `#[serde(default)]` so old config files without the field still parse.
- **Unknown fields must be silently ignored.** Never use `#[serde(deny_unknown_fields)]`. This allows old configs with removed fields to still load.
- When writing config files, only serialize fields that differ from defaults (keeps files clean for users who edit them by hand).

### CLI option rules

- **Never remove a CLI flag.** If a flag becomes obsolete, keep accepting it silently (with an optional deprecation warning to stderr).
- **Never change the meaning of an existing flag.** `--no-gpu` must always mean "disable GPU passthrough".
- **New flags must not break existing invocations.** Defaults for new flags must preserve the prior behavior.
- **Positional command behavior is sacred.** `ai-jail claude` must always mean "run claude inside the sandbox".

### Security defaults and config authority

- Private home is on by default. Command-specific state may be supplied by
  global config; broad home exposure requires explicit `--no-private-home`.
- Network, GPU, display, X11, host shared memory, terminal passthrough, macOS
  host IPC, and worktree metadata are opt-in. Do not weaken these defaults.
- Network is the one default with two built-in filtered-egress exceptions,
  both of which only ever _add named hosts to a deny-by-default allowlist_,
  never open unrestricted access:
  - Registry egress: when dev-toolchain support is enabled (the default) and
    neither `--network` nor `--no-network` is set, ai-jail default-allows a
    fixed list of package-registry hosts (`TOOLCHAIN_REGISTRY_HOSTS` in
    `sandbox/mod.rs`) so dependency fetches work out of the box. Linux-only.
  - Agent API egress (issue #156): when the invoked command is a known API
    agent with canonical hosts in `command::api_hosts`
    (`command::default_egress_hosts` exposes them —
    claude/codex/gemini/antigravity/grok/devin) and
    the posture is unset (no `--network`/`--no-network`, not `--lockdown`, not
    a browser launch), ai-jail default-allows those hosts so `ai-jail claude` or
    `ai-jail agy` reaches its model API. Only the functional API hosts are
    added, never telemetry hosts, and `onboarding::api_hosts` delegates to
    `command::api_hosts` so CLI, onboarding, and the capability-gap warning
    stay in lockstep. Not
    Linux-only: macOS filtered egress is a seatbelt loopback rule, so it
    applies there too.

    Both defaults are gated on an unprivileged network-namespace probe
    (`unprivileged_netns_available`) that falls back to fully offline when
    unavailable, never to unrestricted access. Both are **unioned with** any
    explicit `--allow-host` list, not suppressed by it — neither predicate
    checks `allow_hosts`, only the asserted posture — so `--allow-host X claude`
    keeps `api.anthropic.com` reachable alongside `X`. The verbatim "only this
    list" mode is `--no-network --allow-host …`: `--no-network` sets `network`,
    which disables both automatic defaults, while a non-empty `allow_hosts`
    keeps `network_mode` filtered rather than fully offline. `--no-network`
    with no filtered host list forces strict offline regardless.

  - `--allow-private-host` / `allow_private_hosts` is a trusted-only, named-host
    exception for private, unique-local, and carrier-grade NAT addresses. It
    must never permit loopback, link-local, metadata, multicast, or unspecified
    addresses, and an untrusted project config must never grant or extend it.

  - `--prompt-hosts` / `prompt_hosts` is a trusted-only, Linux-only interactive
    exception for filtered egress. Project config must never enable it and
    `--lockdown` must disable it. Resolve before prompting and dial only that
    answer set; never prompt for or dial loopback, link-local, metadata,
    multicast, or unspecified addresses. Private, unique-local, and
    carrier-grade NAT answers must be identified as internal in the prompt.
    Notification lookup must not use untrusted `PATH`, and timeout, dismissal,
    missing helpers, malformed answers, and helper errors must fail closed.

- `project_strategy` (`basename` default, `repo-root`) is global-only: a
  per-invocation flag or a project file must never select it, because it
  decides which saved approval applies. Under `repo-root` only a validated
  linked worktree root resolves to its main repository; the repository-authored
  gitfile/commondir metadata goes through the GHSA-w976-gw52-hvx2 structural
  validation. A refusal or a missing main checkout falls back to the launch
  directory's own policy with a warning, and a bare repository keeps that
  policy silently; no fallback ever widens access. Under `repo-root`, saving
  constraints merges them into the shared document and never replaces it, and
  a launch that ignores an existing per-directory document warns. Disclosure
  (`AJ-PROJ-001`, the onboarding `Policy` line) and `status --json`
  `project.policy_path` must stay in sync with this behavior.

- Dev-toolchain cache persistence (`--toolchains`/`no_toolchains`) and the
  opt-in read-only credential flags (`--github`, `--aws`,
  `--kube`, `--gcloud`, `--docker-config`) are monotonic capabilities: a
  repository policy may only disable them, never enable them, and all are
  disabled under `--lockdown`. The raw credential defaults remain off. Fresh
  known-harness profiles visibly apply `For developers`: agent state,
  dependency tooling, filtered model access, and GitHub. The OPEN GitHub grant
  requires a Cancel-first confirmation before the first save.
- Current per-project policy is an owner-only external document with separate
  grants and constraints. Legacy project `.ai-jail` is untrusted monotonic
  migration input. It may tighten the sandbox but cannot import capabilities,
  commands, outside maps, ports, `claude_dir`, or exceptions as authority.
  `trust_project_config` exists only for the legacy compatibility read before
  migration; trust must originate in the trusted global layer.
- Existing malformed config, bootstrap/wrapper setup, and overlay setup must
  fail closed. Bootstrap files must remain mode `0600`.

### Testing backward compatibility

There are regression tests in `src/config.rs` that parse old config file formats. **When changing config.rs, always add a new regression test with the old format before making changes.** Never delete existing regression tests.

## Coding Conventions

- **No async, no tokio.** This is a synchronous CLI tool.
- **Minimal dependencies.** Current deps: `lexopt`, `serde`, `toml`, `serde_json`, `vt100`, `nix`, `landlock`, `seccompiler` (Linux). Do not add new crates without a strong justification.
- **No clap.** We use `lexopt` for argument parsing to keep the binary small.
- **Raw ANSI for colors.** No color crate — `output.rs` handles this with raw escape codes.
- **Warn and skip, never crash.** Missing paths, unreadable dirs, and non-critical errors produce a warning and continue. Existing trusted policy or legacy migration input that cannot be read or parsed is fatal because silently dropping policy would fail open. Other fatal errors include no bwrap and an unavailable current directory.
- **Signal safety.** The signal handler (`signals.rs`) must only use async-signal-safe operations. The current handler just calls `libc::kill` on the stored child PID.
- **RAII for cleanup.** Temp files use a `Drop` guard, not manual cleanup.

## Mount Order Matters

The bwrap command mounts are order-dependent. The sequence in `sandbox/bwrap.rs` must be:

1. Base mounts (`/usr`, `/etc`, `/opt`, `/sys`, `/dev`, `/proc`, `/tmp`, `/run`)
2. Sensitive /sys masks (tmpfs over `/sys/firmware`, `/sys/kernel/security`, etc.)
3. GPU devices, then KVM device (`--kvm`, `/dev/kvm`)
4. Docker socket
5. Tailscale socket
6. Shared memory (`/dev/shm`)
7. Display mounts (validated Wayland socket and optional X11; never the whole runtime directory)
8. Audio mounts (`--audio`: validated PipeWire/PulseAudio sockets in the runtime dir, plus `/dev/snd`)
9. systemd user bus mounts (`--systemd-user`, narrow explicit runtime sockets)
10. Home directory (tmpfs `$HOME` first, then command-specific state/dotfiles; Devin's existing XDG data/config roots are writable, followed by a self-bind of `cli` to prevent rename and a read-only bind of `cli/_versions`; a present but invalid/incomplete CLI tree falls back to a read-only data root, while an absent `cli` keeps externally installed Devin state writable)
11. Config hide (tmpfs over sensitive `~/.config/*` subdirs)
12. Cache hide (tmpfs over sensitive `~/.cache/*` subdirs)
13. Local overrides (`~/.local/state`, `~/.local/share/*` rw subdirs)
14. Command binary exemption (paths the sandbox would otherwise hide: under private home the command's own directory beneath `$HOME`, and always the NixOS system profile under the private `/run`; under private home, symlink hops of the command chain are recreated with `--symlink` using the verbatim host target text so symlink-following heuristics keep working — bun locates its app root via `package.json` in the dirname of the invoked executable, which a flattened `--ro-bind` broke (prime-agent ENOENT `package.json`) — and only the terminal real path is `--ro-bind`ed)
15. Linked Git worktree metadata (validated, opt-in; common dir mounted first, then the nested per-worktree git dir — both writable outside lockdown, both read-only under it)
16. SSH agent socket and `~/.ssh` exemption mounts
17. Pictures mount
18. Browser profile state mount
19. Extra user mounts (`--map`, `--rw-map`), then the mise command-wrapper lock (a jail-owned empty file bound writable over `<mise data dir>/command-wrappers/bin.lock`, only when a read-only map holds that path; it is not a user map, so the rule that no RW map may sit under a RO one does not apply: it exposes no host data)
20. Overlay maps (`--overlay-map` — copy-on-write `--overlay-src`/`--overlay`)
21. Project directory (pwd, rw or ro depending on mode)
22. In-project agent-state mounts, then in-project user mounts (after the project bind; masks and deny overlays still follow both)
23. In-project overlay maps (after the project bind)
24. Mask overlays (`--mask` and the hidden legacy `.ai-jail` name)
25. Deny overlays (`--deny-path`, mode-000 file/dir placeholders)
26. Overlay storage hide (tmpfs over `<project>/.ai-jail-overlays`, last of the discovered groups)
27. Landlock wrapper self-mount and filtered-egress proxy socket (emitted after all discovered groups so the `/tmp` tmpfs already exists: ai-jail itself read-only at `/tmp/.ai-jail-landlock`, and in filtered mode a writable bind of the outer proxy's Unix socket to `/tmp/.ai-jail-proxy.sock` — only the socket file, never its temp dir — and one writable bind per `--forward-port` of its host-side Unix socket to `/tmp/.ai-jail-forward.<port>.sock`, then one per `--publish-port` to `/tmp/.ai-jail-publish.<port>.sock`)

Changing this order can break the sandbox. The tmpfs for `$HOME` must come before the individual dotfile bind mounts. Overlay maps come after the home/dotfile mounts (so an overlay on a home path sits on top). User mounts and overlay maps whose destination sits **inside** the project directory are emitted after the project mount — bwrap gives the later mount precedence, so emitting them earlier lets the project bind silently shadow them (issue #83: `--map .git` stayed writable and in-project overlay writes hit the real files). Mask and deny overlays come after those so they still win. Overlay storage hide comes last among the discovered groups, after the project mount, so it masks the upper/work layers the project mount would otherwise expose. Group 27 is emitted programmatically at the end of `build`/`dry_run`, not discovered with the rest: all its members must sit on top of the `/tmp` tmpfs from group 1.

## Before Committing

Always run `cargo fmt` before committing. CI enforces `cargo fmt --check` and will fail on unformatted code. The project uses `max_width = 80` via `rustfmt.toml`.

```
cargo fmt
cargo clippy -- -D warnings
cargo test
```

## Running Tests

```
cargo test
```

Tests are in `#[cfg(test)]` modules at the bottom of each source file. Config tests use `tempfile`-style patterns with `std::env::temp_dir()`.

## Building

```
cargo build --release    # 881K stripped binary
```

Install by copying `target/release/ai-jail` to `~/.local/bin/` or `/usr/local/bin/`.

## Releasing

Bump `version` in `Cargo.toml`, run `cargo update -p ai-jail`, add
`releases/vX.Y.Z.md`, commit as `chore(release): vX.Y.Z`, then tag and push:

```
git tag -m vX.Y.Z vX.Y.Z    # tag.gpgSign=true is set repo-local: -m is required
git push origin master vX.Y.Z
```

The repo sets `tag.gpgSign = true` and a local `user.signingkey`, so release
tags are annotated and GPG-signed. Always pass `-m`: without it git opens an
editor for the tag message, which hangs non-interactive shells.

Once the `Release` GitHub Actions workflow completes and the GitHub Release
assets exist (`crates.io` and Homebrew update automatically in CI, **AUR does
not**), immediately update and publish both AUR packages (`ai-jail` and
`ai-jail-bin`) from `packaging/aur/` before finishing the release:

1. Update `pkgver=X.Y.Z` (and `pkgrel=1`) and `sha256sums` in
   `packaging/aur/PKGBUILD` and `packaging/aur/PKGBUILD-bin` against the
   published `vX.Y.Z` source tarball, `ai-jail-linux-x86_64.tar.gz.sha256`,
   and tagged `LICENSE` / `README.md` (see `packaging/aur/README.md`).
2. Validate both builds in a temporary directory with `makepkg -Ccf`.
3. Publish both to `aur.archlinux.org` with `./packaging/aur/publish.sh --push`
   (and `ssh aur@aur.archlinux.org unflag ai-jail` / `unflag ai-jail-bin` if
   either was flagged out-of-date).
4. Commit `packaging/aur/PKGBUILD` and `packaging/aur/PKGBUILD-bin` as
   `chore(aur): bump to vX.Y.Z` and push to `origin master`.
