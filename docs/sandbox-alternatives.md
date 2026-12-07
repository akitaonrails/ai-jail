# Why bwrap, and what else we looked at

**Date**: March 2026
**Decision**: Stick with bubblewrap. Maybe add Landlock later as a second layer.

## What we need from the sandbox

ai-jail wraps AI coding agents (Claude Code, Codex, OpenCode, Crush) so they can only touch what you allow. That means:

- Unprivileged operation (no root, no sudo)
- PID, UTS, IPC, and optionally network namespaces
- Bind-mounting host paths (ro or rw) into the sandbox
- Custom hostname and /etc/hosts
- Environment variable control
- Linux first, macOS second (via sandbox-exec)

## Why bwrap wins

bwrap runs unprivileged via `CLONE_NEWUSER`. No setuid, no root. Flatpak uses it for sandboxed desktop apps on Linux, so it is heavily exercised in the real world. It's a single static binary (~50KB, ~4K lines of C), maintained by the GNOME/Flatpak team. It handles PID/UTS/IPC/net namespaces, bind mounts, tmpfs, symlinks, env control, and `--die-with-parent`. Every major distro packages it.

For this use case, nothing else fits as well.

## What else we looked at

### Rust libraries

**Landlock** (`landlock` crate v0.4) -- Linux Security Module, kernel 5.13+. Restricts filesystem access per-path and (since kernel 6.7, ABI V4) network TCP bind/connect per-port. Works unprivileged. But it can't create namespaces, can't do bind mounts, can't set a custom hostname. It restricts what syscalls can do, not the environment the process sees.

| Capability                        | Support            |
| --------------------------------- | ------------------ |
| Filesystem restriction (per-path) | Yes (kernel 5.13+) |
| Network restriction (per-port)    | Yes (kernel 6.7+)  |
| Unprivileged                      | Yes                |
| PID/UTS/IPC namespaces            | No                 |
| Bind mounts                       | No                 |
| Custom hostname / /etc/hosts      | No                 |
| macOS                             | No                 |

It cannot replace bwrap, but it makes a good second barrier. If bwrap's namespace setup ever has a bug, Landlock still gives kernel-level enforcement. About 50 lines of Rust to add, and it degrades cleanly on older kernels. Worth doing eventually.

**Birdcage** (`birdcage` crate, Phylum) -- wraps Landlock on Linux and sandbox-exec on macOS behind one API. The cross-platform part is appealing, but it's designed for restricting the calling process, not for launching a child in an isolated environment with custom mounts. Doesn't fit our execution model.

| Capability             | Support             |
| ---------------------- | ------------------- |
| Filesystem restriction | Yes                 |
| Network restriction    | Partial             |
| Unprivileged           | Yes                 |
| Namespaces             | No                  |
| Bind mounts            | No                  |
| Cross-platform         | Yes (Linux + macOS) |

**Extrasafe** (`extrasafe` crate) -- friendly Rust API over seccomp-bpf. Filters which syscalls a process can make. Complementary to namespaces, not a replacement. bwrap already drops capabilities and sets `PR_SET_NO_NEW_PRIVS`, so the marginal benefit is small for the added complexity.

**Pure Rust reimplementation via `nix`** -- we already depend on `nix`, which exposes `clone()`, `mount()`, `pivot_root()`, `sethostname()`, `unshare()`. So we could, in theory, reimplement bwrap in Rust.

Pros: no external binary, single-binary distribution, full control.

Cons: bwrap handles a lot of edge cases -- UID/GID mapping via `/proc/PID/uid_map`, capability bounding sets, `PR_SET_NO_NEW_PRIVS`, mount propagation flags, cleanup on signal. That's 500+ lines of security-sensitive code we'd have to maintain, test across kernel versions and distros, and patch ourselves. bwrap gets upstream security fixes; ours would not. The bwrap binary is ~50KB, so the dependency cost is basically nothing.

Not worth it unless we specifically need to ship a single static binary with zero external deps.

### External tools

**Firejail** -- has all the capabilities we need, but it's a setuid root binary. Bigger attack surface by design. Multiple CVEs are tied to that approach (CVE-2022-31214, etc.). bwrap's unprivileged `CLONE_NEWUSER` model is safer for this project. Rejected.

**nsjail** (Google) -- capable, but config-file driven (protobuf), designed for server workloads and CTF infrastructure. Overkill for wrapping a CLI process. Less widely packaged.

**minijail** (Google/ChromeOS) -- ChromeOS-focused, not in standard repos, designed for system services rather than user-facing tools.

**systemd-run / systemd-nspawn** -- requires systemd. Doesn't work in containers or on non-systemd systems. `--user` mode has limited namespace support. Not portable enough.

None of these beat bwrap for our use case.

## Agent-specific sandboxes (2026 survey)

The tools above are general-purpose. Since this document was written, a number of projects have appeared that target AI coding agents specifically. This section records what they use and what ai-jail could learn from them. It is a survey of each project's own README or docs, not a benchmark. Behavior changes quickly; check the linked sources before relying on a row.

| Project                           | Isolation mechanism                                                                      | Platforms                             | Network policy                                                                                         | Notable feature                                                                                                         | Licence    |
| --------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------- | ---------- |
| Anthropic sandbox-runtime (`srt`) | Seatbelt (`sandbox-exec`) on macOS; bubblewrap + seccomp (Unix-socket blocking) on Linux | macOS, Linux, Windows (alpha)         | Allow-only. Host HTTP/SOCKS5 proxy, `allowedDomains` / `deniedDomains`, resolved addresses checked     | Sandbox violations fed back to the model; always-blocked write paths (`.git/hooks`, `.git/config`, shell rc files, ...) | Apache-2.0 |
| OpenAI Codex CLI sandbox          | Seatbelt on macOS; bubblewrap + seccomp on Linux (Landlock kept as legacy path)          | macOS, Linux                          | Off by default in `workspace-write`; optional managed proxy with per-domain allow/deny                 | `.git`, `.codex`, `.agents` kept read-only inside writable roots; seccomp blocks `io_uring`                             | Apache-2.0 |
| nono                              | Landlock on Linux, Seatbelt on macOS                                                     | Linux, macOS, WSL2                    | Open by default; `--block-net`; optional CONNECT proxy with domain allowlist and resolved-IP deny list | Content-addressed snapshots with `rollback list/restore`; hash-chained audit log with optional signing                  | Apache-2.0 |
| sandvault                         | Separate standard macOS user account + `sandbox-exec`                                    | macOS                                 | Not described in the README                                                                            | Whole-account separation; writable area limited to a shared directory and the sandbox user's home                       | Apache-2.0 |
| Agent Safehouse                   | `sandbox-exec`, deny-first composable profiles                                           | macOS                                 | Not described in the README                                                                            | `--append-profile` loaded last so deny rules can narrow defaults; HOME is metadata-only                                 | Apache-2.0 |
| cplt                              | Seatbelt on macOS; Landlock + seccomp (optional bwrap) on Linux                          | macOS, Linux                          | CONNECT proxy with domain allow/block and audit log                                                    | Per-repo committed policy that must be accepted (`cplt trust accept`); `git push` / `gh` guard shims                    | MIT        |
| greywall                          | bubblewrap + Landlock + seccomp + eBPF monitoring on Linux                               | Linux, macOS                          | All traffic routed through greyproxy with allow/deny dashboard                                         | `--learning` traces file access and generates a profile                                                                 | Apache-2.0 |
| landrun                           | Landlock only                                                                            | Linux                                 | Per-port TCP bind/connect rules (needs a Landlock ABI with network support)                            | Thin single-purpose CLI; `--best-effort` degradation                                                                    | MIT        |
| container-use                     | Dagger container per agent, each on its own git branch                                   | Not stated                            | Not described in the README                                                                            | MCP server; review an agent's work with `git checkout`, discard by deleting the branch                                  | Apache-2.0 |
| Leash                             | Docker/Podman container plus a monitor container                                         | Not stated                            | Cedar policies over observed connections                                                               | Records every file access and connection; control UI on localhost                                                       | Apache-2.0 |
| microsandbox                      | One microVM per sandbox (KVM, Apple Silicon HVF, WHP)                                    | Linux, macOS (Apple silicon), Windows | Not summarized here                                                                                    | Secrets bound to one allowed host and never enter the VM; snapshots                                                     | Apache-2.0 |
| Apple `container`                 | One lightweight Linux VM per container (Virtualization.framework)                        | macOS 26+, Apple silicon              | vmnet networks; no egress policy documented                                                            | Hard VM boundary; only explicitly mounted data enters the VM                                                            | Apache-2.0 |

### Notes on the most relevant projects

**srt.** The closest design to ai-jail's own: Seatbelt on macOS, bubblewrap on Linux, a proxy for egress. Its proxy resolves an allowed hostname once, drops loopback, link-local, multicast and cloud-metadata addresses, and connects to a surviving IP; `allowedDomains` accepts an optional `:port`. ai-jail does the same in `src/proxy.rs` (`--allow-host HOST[:PORT]`, defaulting to 443/80 unless a port is named; resolve once, SSRF guard, dial the vetted address). srt also has a credential `mask` mode where the real value is swapped in by the proxy on egress; ai-jail's `--secret KEY=host` phantom secrets cover the same ground. What srt has by default and ai-jail leaves opt-in (`--protect-git-metadata` for git hooks/config/submodules, or explicit read-only maps) is a fixed list of config-persistence paths that stay read-only inside writable roots; srt also feeds sandbox violation reports back to the model.

**Codex CLI.** Same primitives on Linux (bubblewrap + seccomp) and macOS (Seatbelt). Network is off by default and a managed proxy is optional, which matches ai-jail's `--no-network` and filtered modes. ai-jail also blocks `io_uring` in its seccomp filter and applies Landlock on Linux. Codex protects `.git` as read-only inside every writable root automatically; ai-jail ships opt-in `--protect-git-metadata` (preserving commits while denying writes to `.git/hooks`, `.git/config`, `config.worktree` and `.gitmodules`) alongside explicit read-only maps (`docs/SECURITY.md`). Codex detects sandbox denials heuristically from exit codes and output keywords, since there is no deterministic signal.

**nono.** Landlock and Seatbelt in a single unprivileged binary, like ai-jail minus the namespaces. Its proxy checks resolved IPs against a deny list and always denies cloud metadata, as ai-jail does. Its audit log is hash-chained, as is ai-jail's `--audit-log` (`--audit-verify` checks the chain). The feature ai-jail has no equivalent for is snapshot and rollback of the project directory.

**sandvault.** Takes a different route on macOS: a dedicated user account plus `sandbox-exec`. This gives uid-level separation but is heavy to set up and macOS-only. It does not change the conclusion for ai-jail; the README does not describe network, secret or audit handling.

**Agent Safehouse.** A macOS-only Seatbelt hardening layer built from composable profile modules. Its README describes itself as not a perfect boundary. Useful mainly as a reference for profile composition. ai-jail generates a single `(deny default)` profile per run instead.

**Apple `container`.** Not a sandbox for host-native work: the agent would run in a Linux VM, so Xcode, the Keychain and host binaries are not available. It does give a VM boundary, which Seatbelt cannot. It requires Apple silicon and macOS 26 or later. On macOS 15 Apple documents it as not recommended, without network isolation between containers.

### Ideas worth considering

Neutral list; none of this is planned.

- **Violation feedback to the agent.** srt reports sandbox denials back to the model so it can adapt instead of retrying blindly. ai-jail's `--egress-log` and `--run-summary` record outcomes for the user, but nothing is returned to the agent.
- **Default-on git metadata and dotfile protection.** srt, Codex and cplt keep `.git/hooks`, `.git/config` and `.gitmodules` (and, in srt, shell rc files) read-only inside writable roots by default; ai-jail covers git metadata via opt-in `--protect-git-metadata` (`protect_git_metadata = true`) or explicit read-only maps, keeping the raw default unchanged for compatibility.
- **Optional microVM backend on macOS.** Apple `container` could back an opt-in `vm` mode. It needs macOS 26+ on Apple silicon, a Linux image with the agent installed, and loses access to macOS-native tools. Heavy; only worth it for users who want a hard boundary and accept those limits.
- **Snapshot and rollback.** nono snapshots the project directory before and after a run and can restore it. A cheaper variant would record a git tree hash before and after in the audit log.

## Decision

We use bwrap on Linux and sandbox-exec on macOS.

sandbox-exec is deprecated Apple API, but nothing better exists on macOS for an unprivileged process without kernel extensions. It works. The only stronger option found in the survey above is a per-container VM (Apple `container`, macOS 26+, Apple silicon), which cannot run macOS-native tools.

If we add anything, it should be Landlock as a second layer: apply restrictions after fork, before exec, limiting the child to only the paths bwrap bind-mounts. That gives a kernel-enforced barrier in ~50 lines of Rust and degrades cleanly on kernels < 5.13.

## References

- bubblewrap: https://github.com/containers/bubblewrap
- Landlock: https://landlock.io / https://docs.rs/landlock
- Birdcage: https://github.com/phylum-dev/birdcage
- Extrasafe: https://docs.rs/extrasafe
- nsjail: https://github.com/google/nsjail
- Firejail CVE-2022-31214: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-31214
- Anthropic sandbox-runtime: https://github.com/anthropics/sandbox-runtime
- OpenAI Codex CLI: https://github.com/openai/codex (`codex-rs/linux-sandbox`, `codex-rs/network-proxy`)
- nono: https://github.com/nolabs-ai/nono
- sandvault: https://github.com/webcoyote/sandvault
- Agent Safehouse: https://github.com/eugene1g/agent-safehouse
- cplt: https://github.com/navikt/cplt
- greywall: https://github.com/GreyhavenHQ/greywall
- landrun: https://github.com/Zouuup/landrun
- container-use: https://github.com/dagger/container-use
- Leash: https://github.com/strongdm/leash
- microsandbox: https://github.com/superradcompany/microsandbox
- Apple container: https://github.com/apple/container
