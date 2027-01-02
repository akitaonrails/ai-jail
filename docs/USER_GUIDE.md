# ai-jail onboarding guide

The first run of a known harness opens one persistent terminal application for
reviewing project access. It stays on the alternate screen while you inspect
capabilities, choose directories and environment variables, configure selected
SSH keys, and decide wrapper requests. It does not interleave full-screen pages
with printed prompts.

The saved policy lives under `$XDG_CONFIG_HOME/ai-jail/projects` (normally
`~/.config/ai-jail/projects`), outside the checkout. The implementation
contract and minimum terminal behavior are in
[TUI_DESIGN.md](TUI_DESIGN.md).

The examples below preserve the labels, states, and action keys checked by the
renderer tests. Their line wrapping changes with terminal width.

Repository-scoped GitHub, GitLab, Codeberg/Forgejo, and Gitea credentials use
the separate [`ai-jail forge` guide](FORGE_AUTH.md). They are not configured by
the onboarding capability list.

## What the screen shows

The main screen has six parts:

- The header shows a bold `AI-JAIL` title, a compact project path, and the exact
  external profile path.
- The primary pane contains the capability list or editor. Checkboxes always
  show state in text, so color is never the only signal.
- The `Always enforced` pane lists protections that cannot be disabled here,
  including the platform sandbox. Focus it to read each guarantee in the
  context pane.
- The context pane describes the focused item: resource, access, process,
  duration, scope, limits, default, consequence, and, where applicable, remote
  service or authority.
- The read-only `CLI from defaults` pane shows the shortest shell-safe command
  for the current choices relative to ai-jail's built-in defaults. Press `y`
  anywhere on the main screen to copy it through the platform clipboard helper.
- The footer lists only keys that work on the current screen. Confirmation and
  validation messages appear there without leaving the application.

## Access presets

The first incomplete onboarding starts with `For developers` applied. It
enables the common access most developers need: the known harness's filtered
model API destination, host harness login/state, filtered dependency tooling,
and the active host GitHub token. Harness state also passes any detected,
well-known API-key variable for that harness; the details name the variable,
and its value is never displayed or saved. GitHub is explicitly marked OPEN:
the jail gets every permission carried by the active `gh` token, not only
access to the current repository. This preset does not enable unrestricted
network, SSH, loopback, arbitrary environment variables, or extra directories.
Saving this first-run preset opens a short Cancel-first dialog for the OPEN
GitHub grant. It names the token's full authority; confirming it saves directly
without adding a separate review page.

The top row provides three starting points:

- `Fully closed` removes every optional grant, including granular selections
  and wrapper approvals.
- `For developers` applies the first-run baseline described above. Its full
  GitHub-token grant is visibly marked OPEN in the access list.
- `Mostly open` enables unrestricted network, the full host GitHub token, the
  ambient SSH agent, and host loopback access. It is red, carries a warning,
  and requires an explicit in-TUI confirmation with Cancel focused by default.
  Its unrestricted network already reaches the model API, so no filtered host
  is saved alongside it.

`Tab` and `Shift-Tab` move focus between the access list, `Always enforced`
pane, and preset row. They skip the read-only CLI preview and never change a setting or start a
preview. In the preset row, Left/Right selects a preset and changes the
checklist to a clearly labeled `PREVIEW — not applied`. Press `Enter` or
`Space` to apply it; press `Tab`, `Down`, or `Esc` to leave without applying
it. Changing any granular option makes the active label `Custom`. Arbitrary
environment variables and extra directories are never guessed by a preset.
The sole environment exception is a detected, well-known harness API key
bundled with the explicitly visible harness-state grant.

Reopening a completed profile starts from its saved choices and does not
reapply the developer baseline. Noninteractive execution also remains
restricted; these presets are an interactive onboarding convenience.

At 96 columns or wider, the access list and its details sit side by side:

```text
AI-JAIL
Project  ../src/demo
Config   ~/.config/ai-jail/projects/demo.toml

┌ Presets • ←/→ preview • Enter/Space apply ───────────────┐
│   Fully closed    ✓ ⚠ For developers    ⚠ Mostly open   │
└──────────────────────────────────────────────────────────┘
┌ Access choices ───────────────────────────┐┌ Details — Filtered model API access ─┐
│▶ 1 ✓ Filtered model API access            ││Allows                                 │
│  2 ✓ Host harness login/state             ││claude and its children can connect    │
│  3 ✓ Dependency tools and download hosts  ││only to api.anthropic.com.              │
│  4 ○ Full host SSH access       ✓ CLOSED  ││                                       │
│  k ○ Selected SSH keys (fresh agent)      ││Still blocked                          │
│  5 ✓ Full host GitHub token       ! OPEN  ││Other hosts, private IPs, and localhost│
│  c ○ Host container engine      ✓ CLOSED  ││Risk: API can receive readable data.   │
│  6 ○ Network: unrestricted      ✓ CLOSED  ││                                       │
│  a • Additional capabilities              ││                                       │
├ Always enforced • Tab to inspect ─────────┤│                                       │
│  ◆ Bubblewrap sandbox                     ││                                       │
│  ◆ Approvals stored outside project       ││                                       │
└───────────────────────────────────────────┘└───────────────────────────────────────┘
↑/↓ move  •  Space/Enter select  •  Tab next panel  •  Esc/q exit

┌ CLI from defaults • y copy anywhere • 2 lines ─────────┐
│ai-jail --github --env GH_TOKEN claude                  │
│Config file (advanced): ~/.config/ai-jail/projects/...  │
└────────────────────────────────────────────────────────┘
```

On a narrower supported terminal, the same information is stacked. Nothing is
removed; the detail pane moves below the list and becomes scrollable.

```text
┌ Access choices ──────────────────────────────────────────┐
│▶ 1 [✓] Filtered model API access                         │
│  2 [✓] Host harness login/state                          │
│  3 [✓] Dependency tools and download hosts               │
└──────────────────────────────────────────────────────────┘
┌ Details — Filtered model API access • lines 1–6/9 ───────┐
│Allows                                                     │
│claude and its child processes can connect only to        │
│api.anthropic.com and subdomains.                         │
│Still blocked: other hosts, private IPs, and localhost.   │
└──────────────────────────────────────────────────────────┘
```

The minimum TUI size is 64 columns by 30 rows. Below that size, ai-jail asks
you to resize and retains working Back and Cancel actions. `NO_COLOR` removes
color while preserving text labels, borders, focus, and checkbox state.

## Capability review

Arrow keys move the highlighted row. `Home`, `End`, `PageUp`, and `PageDown`
navigate long lists and disclosures. `Space` or `Enter` opens the focused
choice. An `ALLOWED` grant toggles immediately after its disclosure is visible.
A disabled broad grant says `CLOSED`; selecting it opens a confirmation dialog
with Cancel focused by default. No TUI action asks you to type `OPEN` or answer
y/n.

Main-screen details summarize every add/remove editor without opening it.
`Environment variables` lists approved names without reading or displaying
values. `Directory access` lists extra directories as `READ-ONLY` or
`READ/WRITE`. Selected-key SSH lists keys, destinations, and lifetime.
`Additional capabilities` lists each enabled item as `ALLOWED` or `OPEN`. You
open those editors only when you want to add, remove, or change an entry.

On WSL2, the GPU devices capability (or `--gpu`) exposes `/dev/dxg` when
present. Your WSL2 GPU driver and userspace libraries must already work in
the distribution. Use `--no-gpu` or set `no_gpu = true` to disable
passthrough. `--lockdown` disables it too.

On macOS, `Dependency tools and download hosts` is called
`Dependency tools and caches`, because it opens no hosts there. ai-jail points
each package manager at a jail-owned cache with its own variable, such as
`GOPATH` or `npm_config_cache`. Only downloaded dependencies are kept between
sessions there, not programs or build results. Downloading needs a
separate network choice, also with `--toolchains`. On both platforms, use
`--no-toolchains` or set `no_toolchains = true` to turn the choice off. See
[Dev toolchains](../README.md#dev-toolchains) for the tools covered.

Every configurable detail also includes `Use when`, with a concrete example of
why the authority may be needed. For example, Wayland display access is useful
when GUI applications must open so the harness can run, instrument, or debug
them. `Always enforced` details use `Why it matters` instead.

The CLI panel updates as choices change and is skipped by Tab navigation. It
omits options already equal to built-in defaults. Press `y` anywhere on the
main screen to copy it using `wl-copy`, `xclip`, or `xsel` on Linux and
`pbcopy` on macOS. It copies environment names, never their values. Existing
global or project policy can still affect the copied command. A note identifies
profile-only choices, such as selected-key SSH, that cannot be recreated
faithfully with launch flags. The full config path appears there as `Config
file (advanced)` for users who intentionally want to edit TOML directly;
`ai-jail configure HARNESS` remains the safer editor.

The broad compatibility choices remain clearly OPEN:

- Full host SSH shares `~/.ssh` and the ambient agent. On macOS, the agent
  grant uses the resolved Unix socket from `SSH_AUTH_SOCK` even with filtered
  or offline networking, and permits `com.apple.system.opendirectoryd.libinfo`
  so OpenSSH tools can resolve the current user (which also lets jailed
  processes read local and directory user and group records). Explicit path
  restrictions can suppress the socket grant, and lockdown or browser mode
  disables both.
- Full host GitHub access shares the active host `gh` token.
- Host container-engine access controls the selected Docker or Podman daemon.
  It can mount host paths and is effectively the daemon owner's full authority.
  On macOS, the grant uses the resolved Unix socket even with filtered or
  offline networking. Explicit path restrictions can suppress it.
- Unrestricted network removes hostname filtering and destination audit
  enforcement. Closing it does not necessarily mean offline: filtered model
  APIs, dependency registries on Linux, and manually approved hosts can remain
  reachable. `Fully closed` blocks every destination.
- On macOS, all-host-loopback access reaches every service and port on host
  loopback. Prefer `--forward-port PORT` when the port is known.

For repository-scoped GitHub App access, `ai-jail forge setup` offers separate
read-only permissions for check results and for workflow runs, logs, and
artifacts. Both choices default to No. The effective-access review lists the
saved scopes. See the [forge setup guide](FORGE_AUTH.md#github-app-one-time-account-setup).

Opening a detail page never enables a capability. Disabling an existing choice
updates the checkbox immediately. `Esc` returns one level; `q` cancels setup
when focus is not inside a text field.

`Additional capabilities` keeps uncommon choices off the main checklist. It
contains broad host-home access, lockdown, host services and devices, cloud and
registry credential stores, full environment inheritance, worktree metadata,
Pictures, local audit logging, and platform-specific compatibility grants.
Only controls relevant to the current operating system are shown. No preset
enables anything on this screen; every OPEN item uses the same confirmation
dialog and remains visibly marked OPEN in the access summary.

`Terminal appearance` is an ALLOWED, off-by-default Additional choice. When
enabled, interactive programs running through ai-jail's PTY can query your
terminal's background color with OSC 11 (including tmux-wrapped refreshes),
receive a DA1 terminal-identity reply to complete the probe, check Mode 2031
support (DECRQM), enable or disable that mode, and receive live theme-change
notifications. This reveals terminal color and identity to the program;
unrelated terminal queries, clipboard access, and raw passthrough remain separate.
Kitty's DA1 reply can end in `;`; ai-jail accepts it so later
theme-change queries are not held behind an unfinished probe.
Exec and non-TTY output are unaffected. The complete effective-access review
shows whether this permission is enabled or closed; a reviewed disabled choice
persists as a constraint. The equivalent flags are `--terminal-appearance`
and `--no-terminal-appearance`.

Pressing `Space` or `Enter` toggles an ALLOWED choice immediately. An OPEN
choice uses the same dialog everywhere:

```text
┌ Open this boundary? ─────────────────────────────────────┐
│ This removes an important isolation boundary.           │
│                                                         │
│  [ Cancel ]       [ Enable OPEN access ]                 │
│                                                         │
│ ←/→ or Tab choose  •  Enter select  •  Esc cancel       │
└─────────────────────────────────────────────────────────┘
```

The list then changes from green `✓ CLOSED` to red `! OPEN`. Color reinforces
the meaning; the symbol and text remain authoritative in monochrome terminals.

## One-run network override

`ai-jail --network claude` requests unrestricted network for one run.
Project restrictions still apply, and the saved profile stays unchanged.
When the CLI, global config, or a named profile enables unrestricted network,
ai-jail skips the saved model API hosts for the current harness. Explicit
hosts from the CLI or global config still conflict, even if they match a
model API hostname. Unrestricted network also conflicts with saved custom
hosts, private-host grants, proxy-only secrets, and forwarded or published
ports. Use `--no-network` to close unrestricted access while keeping any
filtered hosts allowed by the project policy.

## Connect to a private endpoint

For a self-hosted service on a custom port, include that port in the
private-host grant. You can pass it for one run:

```bash
ai-jail --allow-private-host llm.internal.example:8000 opencode
```

To use the same grant for future OpenCode runs, add the entry under
`[commands.opencode]` in your trusted global `config.toml`. If the key already
exists, append the host and port to its list.

```toml
[commands.opencode]
allow_private_hosts = ["llm.internal.example:8000"]
```

A hostname without a port allows ports 443 and 80. Naming a port allows
only that port for the entry, including for private addresses.
Both host lists reject wildcard entries such as `*` and `*.example.com`.
A parent hostname includes the parent itself and its subdomains.
`--prompt-hosts` cannot override a missing port. If you get a 403 on Linux,
use `--egress-log PATH` and look for `port-not-allowed` to confirm that the
host matched and the requested port was outside the grant.

## Directory browser

Choose `r` for read-only access or `w` for read/write access. The browser
starts at the canonical project parent (or the last directory visited), not at
a credential directory.

```text
Directory access  READ-ONLY
Location: /home/alice/Documents
Filter: ref  •  hidden: hidden

┌ Directories ───────────────────────┐┌ Security preview ───────────────────┐
│> dir  reference                    ││Selected path                        │
│  dir  reports                      ││/home/alice/Documents/reference      │
│  dir  research                     ││                                    │
│                                    ││Space reviews it for READ-ONLY access│
└────────────────────────────────────┘└─────────────────────────────────────┘
↑/↓ browse  •  Enter open  •  Space review  •  / filter  •  ↓ results
Type to refine  •  g go to path  •  . hidden  •  m mode  •  Esc back
```

On a narrow terminal, the directory list appears above the same scrollable
security preview:

```text
┌ Directories ─────────────────────────────────────────────┐
│> dir  reference                                         │
└──────────────────────────────────────────────────────────┘
┌ Security preview • lines 1–5/12 • PgUp/PgDn ─────────────┐
│Selected path                                             │
│/home/alice/Documents/reference                           │
└──────────────────────────────────────────────────────────┘
```

`m` changes the proposed mode before approval. The preview shows both the path
as entered and its resolved canonical destination. Press `Space` to add the
highlighted directory. Ordinary narrow grants need no additional y/n prompt.
A broad home or project-ancestor grant still requires reviewing the complete
disclosure and selecting the OPEN action in the shared dialog.

While filtering, press `Down` to move directly into the matching directories;
the first match is highlighted. If you start typing again while browsing those
results, focus returns to the filter and the new text is appended. `Enter` is
only needed to open the highlighted directory, not to leave the filter.

After the first selection, a `Selected directories` pane appears below the
browser. Press `Tab` to move between panes. In the lower pane, highlight a
grant and press `Space` to remove it immediately; when the final grant is
removed, the pane closes and focus returns to the browser. Press `m` on a
selected grant to toggle it between read-only and read/write. Expanding a broad
grant to read/write still requires the explicit OPEN dialog choice.

The chooser refuses filesystem root, credential roots such as `~/.ssh`, host
`gh` configuration, and the ai-jail policy store. It also refuses unsafe
symlinks, invalid UTF-8, and overlapping grants. Saved grants record filesystem
identity, so a moved, replaced, or missing target fails closed on the next
launch.

## Environment variables

The environment editor is a searchable multi-select list of names. Values are
never loaded for rendering, displayed, logged, or written to the project
profile.

The launch review marks a host-supplied token such as `GH_TOKEN` as OPEN.
A token injected by `ai-jail forge` is shown as repository-bound only when
ai-jail verifies its repository scope. The review hides both token values.

```text
Environment variables
Names only; values are hidden and never saved.
Search: CUSTOM█

┌ Variable names ───────────────────┐┌ Security details ────────────────────┐
│> ○ CUSTOM_MODE                    ││CUSTOM_MODE                           │
│  ✓ CUSTOM_CACHE                   ││Every jailed descendant can read and │
│                                   ││copy the current host value.          │
└───────────────────────────────────┘└──────────────────────────────────────┘
↑/↓ move  •  Space/Enter review or remove  •  / search  •  ↓ results
Esc clears search or returns  •  values never appear in this screen
```

Press `Down` from the search field to focus the matching names immediately.
Typing again while the results are focused returns to the search field and
continues the current query; `Enter` is not required to switch focus.

At narrow widths, the variable list is stacked above `Security details`. The
checked names and the complete scroll position remain visible; values still do
not enter the display model.

```text
┌ Variable names ──────────────────────────────────────────┐
│> ○ CUSTOM_MODE                                           │
│  ✓ CUSTOM_CACHE                                          │
└──────────────────────────────────────────────────────────┘
┌ Security details • lines 1–4/8 • PgUp/PgDn ──────────────┐
│CUSTOM_MODE                                               │
│Every jailed descendant can read and copy an approved     │
│value.                                                     │
└──────────────────────────────────────────────────────────┘
```

Approving a new non-baseline name shows its complete disclosure, then the
shared dialog because a variable's authority cannot be established from its
name. Existing approvals are checked;
pressing `Space` or `Enter` on one removes it from the draft. ai-jail stores
only an approved name and reads its current host value for each launch. If the
name is missing later, launch fails closed until you restore it or remove the
approval with `configure`.

## Selected-key SSH

Choose `k` to configure selected-key SSH. This uses a fresh agent for each
launch and does not share private key files or the ambient host agent. ai-jail
discovers regular, non-symlinked file-backed identities and displays only safe
metadata: public path, SHA-256 fingerprint, and comment.

Wide terminals use separate identity, selection, destination, and security
panes. Narrow terminals stack the same panes vertically.

```text
Selected SSH keys — fresh agent
READY — selected-key SSH is destination constrained

┌ Available public identities ─────┐┌ Selected • lifetime 3600s (+/-) ─────┐
│> [x] ~/.ssh/id_ed25519.pub        ││ [x] SHA256:EXAMPLE  alice@example     │
│    SHA256:EXAMPLE alice@example   │└───────────────────────────────────────┘
└───────────────────────────────────┘┌ Required destinations ────────────────┐
                                    │> git@github.com                       │
                                    └───────────────────────────────────────┘
┌ Security detail • lines 1–8/10 ───────────────────────────────────────────┐
│Private-key boundary: private keys never enter the jail                    │
│Destinations: enforced and host-key verified                              │
│Network prerequisite: unrestricted network is separately OPEN             │
└───────────────────────────────────────────────────────────────────────────┘
Tab changes pane  •  arrows move  •  Space selects/removes
p path  •  a add destination  •  e edit  •  Del remove  •  +/- lifetime
```

The narrow layout keeps the same four zones in order: available identities,
selected identities, required destinations, and security detail. `Tab` moves
between the first three panes; `PageUp` and `PageDown` scroll the disclosure.

```text
INCOMPLETE — launch and save are blocked

┌ Available public identities ─────────────────────────────┐
│> [ ] ~/.ssh/id_ed25519.pub                               │
│    SHA256:EXAMPLE  alice@example                         │
└──────────────────────────────────────────────────────────┘
┌ Selected • lifetime 3600s (+/-) ─────────────────────────┐
│                                                          │
└──────────────────────────────────────────────────────────┘
┌ Required destinations ───────────────────────────────────┐
│                                                          │
└──────────────────────────────────────────────────────────┘
┌ Security detail • lines 1–4/10 • PgUp/PgDn ──────────────┐
│Selected-key SSH access (ALLOWED)                          │
└──────────────────────────────────────────────────────────┘
```

`Space` selects or removes an identity immediately; there is no second y/n
prompt. Its authority remains visible in the security-detail pane. Destination
edits are validated in place. Save and launch remain unavailable
until at least one identity and one enforced destination are present. ai-jail
accepts a destination limit only when OpenSSH supports `ssh-add -h/-H` and a
matching verified host key exists. Missing support, a missing host key, an
unconstrained policy, or identity drift refuses the launch.

Native SSH does not pass through ai-jail's HTTP CONNECT proxy. Selected-key SSH
therefore also requires a separately reviewed Unrestricted network grant,
classified OPEN. This opens reachability without adding identities to the fresh
agent. Git uses the generated strict configuration. For direct SSH on Linux or
macOS, use the launch-scoped variables:

```sh
"$AI_JAIL_SSH" -F "$AI_JAIL_SSH_CONFIG" git@github.com
```

Plain `ssh` does not promise the selected-key restrictions. The temporary agent
is killed and its generated public files are removed on normal exit, launch
failure, and handled termination. `SIGKILL` cannot guarantee immediate
cleanup; the configured `ssh-add` lifetime bounds use of keys left in a
surviving temporary agent.

## Wrapper-staged requests

Wrappers such as ai-memory can stage access through the
[wrapper integration contract](WRAPPER_INTEGRATION.md). Wrapper requests enter
a separate review before the normal capability list. They are proposals, not
authority.

```text
Wrapper-staged access requests
APPROVE proposes the fully disclosed access; REJECT keeps it absent.

┌ Requests ───────────────────────────┐┌ Complete disclosure ───────────────┐
│>[UNDECIDED] host memory.example     ││Requested by: ai-memory             │
│ [REJECT   ] env AI_MEMORY_SERVER_URL││Resource: host memory.example       │
│ [APPROVE  ] agent_state true        ││Reason: memory capture and recall   │
└─────────────────────────────────────┘└────────────────────────────────────┘
a validate/approve  •  r reject  •  ↑/↓ move  •  PgUp/PgDn disclosure
```

At narrow widths, `Requests` is stacked above `Complete disclosure`. The
decision label remains attached to every request, and the disclosure title
keeps its visible line range.

Every request needs an explicit APPROVE or REJECT decision. Approval first
loads the complete disclosure. Both `ALLOWED` and `OPEN` approval use the
shared dialog, with Cancel focused by default. Previously approved wrapper-derived access is
removed from the draft and reviewed again when requested. Revealing a
disclosure or opening this screen approves nothing. If any request remains
undecided, Enter does not continue.

## Saving and leaving

Select `Save configuration` or press `s` to save the choices shown in the
access screen. During first-run onboarding, saving continues into the harness.
`ai-jail configure HARNESS` saves and exits without launching it. After the TUI
closes, ai-jail prints a short confirmation with the exact external config path
for later inspection.

### Leaving with unsaved changes

On the access overview, `Esc` and `q` both request exit. If the draft still
matches the loaded profile, setup closes without writing anything. If choices
changed—or a first-run preset has not been saved—a dialog keeps the consequence
explicit:

```text
┌ Unsaved changes ───────────────────────────────────────────────────────┐
│ Your access changes have not been saved.                              │
│ Save them, discard them, or keep editing.                             │
│                                                                       │
│ [ Keep editing ]  [ Discard & quit ]  [ Save changes ]                │
└───────────────────────────────────────────────────────────────────────┘
```

`Keep editing` is selected by default, and `Esc` in this dialog also keeps the
draft open. `Discard & quit` is the only choice that intentionally throws the
draft away. `Save changes` persists the profile directly and does not launch a
jail. While editing a nested picker, `Esc` first closes input or returns to the
access overview; it does not mistake ordinary navigation for an exit request.

## Suspending an interactive command

When the command stops itself and ai-jail leads a foreground shell job, the
PTY proxy returns the terminal to the shell. Run `fg` to resume the command.
A background resume waits for the shell to return the terminal.

If a waiting wrapper leads the shell job, ai-jail resumes the command so it
can keep taking input. To use `fg` through a wrapper, have it launch ai-jail
with `exec`. The proxy can see a stop only from its direct child. On Linux,
that child is Bubblewrap, so an application stop inside Bubblewrap may not
reach the proxy. Redirected stdin keeps its pipe or file.

## Plain-terminal and noninteractive behavior

`TERM=dumb` uses a sequential text fallback instead of the alternate-screen
TUI. It reviews its core access choices and prints no internal provenance
identifiers, but it has no Additional-capabilities picker. Pass
`--terminal-appearance` explicitly when using that fallback if an interactive
CLI needs theme discovery; check the complete effective-access review before
saving. The fallback is intended for real terminals that cannot support cursor
addressing; it is not mixed into a Ratatui session.

When no terminal is attached, a first run starts once with restricted defaults
and saves no profile. Noninteractive `ai-jail configure HARNESS` exits without
changing configuration. Automation should pass every intended grant and
restriction explicitly on each launch. Pending required wrapper requests fail
with their distinct noninteractive exit code instead of becoming authority.

## Running inside another macOS sandbox

Seatbelt cannot be nested. If ai-jail starts inside a process that is already
sandboxed (another ai-jail, or an agent's own sandbox), it exits with code 5
(`backend_unavailable`) and "already running inside a macOS sandbox" instead of
letting `sandbox-exec` fail with `sandbox_apply: Operation not permitted`. Run
ai-jail from an unsandboxed shell, or disable the outer sandbox. `--dry-run`
only warns and still prints the profile. Linux is unaffected.

## Starting directory

Start ai-jail from a project directory. Launching from `/`, `$HOME` (or an
ancestor of `$HOME`), or a system root such as `/proc`, `/dev`, `/tmp`, `/run`,
`/sys`, `/etc`, `/usr`, or `/var` is refused so the recursive project mount
cannot shadow the sandbox's isolated pseudo-filesystems, private `/tmp`, or
home-directory protections. Subdirectories inside `$HOME` or `/tmp` (for example
`~/Projects/app` or `/tmp/scratch-repo`) work normally.

## Protecting Git hooks and config

By default the writable project directory includes `.git/`, so an agent could
edit `.git/hooks/`, `.git/config`, or `.gitmodules`. Enable `Protect .git hooks
& config` in **Additional capabilities**, pass `--protect-git-metadata`, or set
`protect_git_metadata = true` in `~/.config/ai-jail/config.toml` (or in project
constraints) to deny writes to `.git/hooks`, `.git/config`, `config.worktree`,
`.git/commondir`, `.git/modules/**`, `.git/worktrees/*`, linked-worktree and
submodule `.git` pointer files, existing nested `<subdir>/.git` metadata, and
`.gitmodules` (plus linked-worktree metadata under `--worktree`) while keeping
`.git/objects`, `.git/refs`, `HEAD`, and `index` writable for normal commits.
Pass `--no-protect-git-metadata` on the CLI (or `protect_git_metadata = false`
in trusted config) to turn it off for a trusted maintenance session; untrusted
project policy can enable the restriction, never disable a global
`protect_git_metadata = true`. On macOS, Seatbelt regex rules also cover absent
paths, submodules, worktree `.git` files, and `.git` renames; on Linux,
read-only bind mounts (initializing absent `config.worktree` and `commondir`)
and mountpoint pins block in-place edits, file replacement, and renaming `.git`
or existing submodules/nested repositories (on Linux, bind mounts cannot block
creating a brand-new nested repository inside a writable checkout — use host
`git status --ignore-submodules=all`, `--map .git` / `--ro-map .git`, or
`--lockdown` when untrusted code must not create new repository metadata).

## Linked worktrees

By default the saved policy is keyed by the canonical path of the directory
where you launch, so every linked Git worktree of one repository is onboarded
separately. The trusted global setting `project_strategy = "repo-root"` makes a
linked worktree use its main repository's saved policy instead:

```toml
# ~/.config/ai-jail/config.toml
project_strategy = "repo-root"
```

When the setting applies, the header of the configure screen and of the
plain-terminal fallback adds a `Policy` line that names the shared root and
says it is shared with its linked worktrees. The line is absent when the policy
belongs to the launch directory itself. The mounted project stays the launch
directory; only the saved approval, identity, onboarding state, forge bindings,
and directory grants are shared.

- Only the root of a linked worktree resolves to the main repository.
  Subdirectories of a worktree or of the main checkout keep their own policy.
  The name matches ai-memory's marker setting, but the scope does not: under
  ai-memory, `repo-root` also collapses subdirectories onto one project, while
  ai-jail currently shares policy between worktree roots only. A launch from a
  package directory therefore still onboards on its own.
- ai-jail validates the worktree's repository metadata structurally. Metadata
  it refuses falls back to the launch directory's own policy with a warning.
- A main checkout that is missing on disk also falls back to the launch
  directory's own policy with a warning.
- A worktree of a bare repository keeps the launch directory's own policy
  silently, because that is a normal layout and prints no warning. No fallback
  widens access: each uses a policy that already belonged to that directory.
- A store that sits inside the launch directory or the main checkout is
  refused.
- When a launch directory also has a saved policy of its own, the one the
  default strategy would use, ai-jail prints one warning each time it runs
  there:
  `project_strategy = repo-root: using the policy of <root>; the saved policy
for <launch dir> is ignored`. Restrictions saved only in that per-directory
  policy no longer apply there.
- Every checkout adds to the shared document's restrictions. The automatic
  save at launch and `--init` merge the restrictions they capture into the
  document instead of replacing them, so a launch in one checkout cannot drop
  a restriction saved from another. The trade-off: under `repo-root`,
  re-running `--init` cannot remove a saved restriction. To remove one, edit
  the shared document under `$XDG_CONFIG_HOME/ai-jail/projects/`, or delete
  it and onboard again.
- Absolute paths in a restriction stay as saved and name the checkout they
  were saved from. A map such as `ro_maps = ["/src/repo/vendor"]` applies only
  in the launch directory that contains it; other checkouts skip it with a
  warning. Relative entries, such as masks and maps imported from a legacy
  file, resolve against each launch directory.
- A legacy repository `.ai-jail` found in a worktree contributes restrictions
  to the shared document. Its relative paths stay relative and resolve against
  each launch directory; only its absolute paths are tied to one checkout.
- Forge bindings and credentials are shared by every worktree of the
  repository, so authorizing one worktree authorizes all of them.
- Forge entries saved for a single worktree before you enable `repo-root` are
  no longer reachable from that worktree. Remove them with
  `ai-jail forge remove` in that worktree before you enable the setting, or
  delete them from the store.
- `status --json` reports the policy location as `project.policy_path`.

The setting is global only. A repository file cannot enable it.

## Resource limits and CPU set

Per-process resource limits and the CPU set are advanced CLI/config-only
controls: the onboarding screens do not offer them, because the right numbers
depend on the machine, not on the access you grant. Set them per launch or in
the trusted global config:

```toml
# ~/.config/ai-jail/config.toml
cpus = "0-3"

[rlimit]
nofile = 4096
data = "8G"
```

- `--rlimit NAME=VALUE` sets one limit for this launch; repeat it for more.
  In config, the `[rlimit]` table takes the same names and values. A project
  policy may only tighten a limit, never raise it.
- `--cpus LIST` pins the sandbox to a CPU list such as `0-3` or `8,24`; in
  config, `cpus`. It is Linux only and needs seccomp, which stops the sandbox
  from widening its own CPU set.
- Explicit limits are Linux only: elsewhere the launch is refused.
- Under `--lockdown`, a value above the lockdown limit runs at that limit,
  with a warning.
- A `--rlimit` or `--cpus` given on the command line applies to that launch
  only. It is never saved into the project policy.
- A limit or CPU set this host cannot apply is caught before anything is
  written or reported ready: `--init` and the launch are refused before any
  policy is saved, `status --json` lists it as the `limits_unavailable`
  blocker, and plain `status` warns that a launch would be refused.

The final `Complete effective access` review lists each explicit limit as
`rlimit NAME=SOFT/HARD (SOURCE)` and the CPU set as `cpus=LIST`. `--dry-run`
prints every effective limit, defaults included. The README section
[Resource limits without root](../README.md#resource-limits-without-root---rlimit-and---cpus)
covers each limit name and what it does to a process.

## Run observability

Onboarding has no control for `--egress-log PATH`, by design: it records a run,
it grants nothing, and it is never saved to a profile. Pass it on each launch
that should be observed. It needs filtered networking (`--allow-host`, or the
filtered default a known agent gets); with the network off or full, ai-jail
refuses to start rather than log nothing. Each connection through the egress
proxy becomes one JSON line in `PATH` (mode 0600, an existing file narrowed to
it, appended across runs) with its host, port, verdict, reason, byte counts and
duration, and never any request content. A file that cannot be opened (a
symlink, a non-regular file, a missing directory) refuses the launch, and the
flag is refused on macOS. The README's `Run observability` section and
`docs/SECURITY.md` describe every field and what a line can never contain.

ai-jail reports unexpected signals on stderr, including under `--exec`.
Linux diagnostics distinguish a signal inferred from an exit code from a
directly observed signal. For `SIGXFSZ`, the diagnostic includes the
`--lockdown` file-size limit when it set one and the sandbox uses that
default. The exit code is unchanged.

`--teardown-report` is a per-launch CLI flag, not a saved setting, so the
onboarding screens do not offer it. On Linux, when the command exits,
ai-jail uses Linux pidfds to stop children verified as belonging to its
in-jail supervisor. It sends SIGTERM (with SIGCONT for stopped children), then
SIGKILL to verified children still alive after 2000 ms. Children found only
on the final scan are left to PID namespace cleanup and mark the report
`survivors-respawned`. If any were stopped, one
stderr line gives their count and names (at most ten, then `+N more`), even
under `--exec`. A report that could not be completed prints one
`Teardown report incomplete: <reason>` line instead of passing for a clean
teardown. Survivors are named by their kernel command
name (`comm`) only; their command lines and environments are never read.
The exit code is the command's own. On macOS the flag is accepted and
changes nothing.

### Save a run summary

Choose a new file in a directory you own that the sandbox cannot write to.
For example, run these commands from the project directory:

```sh
report_dir=$(mktemp -d)
ai-jail --run-summary "$report_dir/run.json" -- sh -c 'exit 7'
cat "$report_dir/run.json"
```

The summary reports exit code 7. The launch's exit code stays 7 even if
publishing the summary fails. Use a different file for each run. An existing
destination stops the launch, and a destination created during the run stays
untouched. The file appears only after the summary is complete. Dry runs and
configuration commands produce no summary.

On Linux the summary enables teardown reporting. It includes the resource
usage the in-jail supervisor reaped, which may include port bridges and can
exclude processes left to kernel cleanup. On macOS teardown and resources
are `null`. Filtered networking includes proxy totals and reports whether
the proxy finished counting within the grace period. Other network modes
report `egress: null`. If you also specify `--egress-log`, both outputs share
a run ID.

`--run-summary` is a one-run flag. It grants no access and onboarding does
not save it. See the [version 1 JSON schema](run-summary.schema.json).

## Named profiles

A named profile (`[profiles.NAME]`) is a set of grants and restrictions kept
in the trusted global config and selected per launch with `--profile NAME`.
It is not the onboarding access profile: onboarding edits one project's saved
grants, while a named profile is written by hand, applies to any project, and
is never saved into a project policy. It is an advanced CLI/config-only
control, so the onboarding screens do not offer it.

```toml
# ~/.config/ai-jail/config.toml
[profiles.web]
profile_version = 1
github = true
```

- Only `--profile NAME` selects a profile. An entry under `[profiles]` that no
  launch selects is ignored, whatever it contains.
- `profile_version = 1` is required; a typo, an unknown key or a wrong type in
  the selected profile refuses the launch, whatever its value, an empty `[]`,
  `{}` or `""` included. A secret-bearing field of the wrong type is refused without showing its
  value.
- Every access the profile adds that this launch applies is printed before
  the launch, even when other warnings are quiet, as
  `profile=NAME widens=FIELD granted="…"`. A grant the CLI or the project
  already gives, one the restricted first-run defaults replace, and one
  `--lockdown` drops are not the profile's widening and print nothing.

The onboarding header notes `Profile  NAME` when `--profile NAME` is active for
the launch, while the checklist continues to edit only per-project grants (so
unreviewed Additional capabilities do not override the profile's grants or copy
them into the saved project file). The final `Complete effective access` review
names the selected profile as `Named profile: profile=NAME (a trusted global
layer)`; text `status` prints `Named profile: profile=NAME`. The README section
[Named profiles](../README.md#named-profiles---profile-name) lists the merge
order and the trust rules in full.

## Manage global config with a dotfile manager

1. Keep your global `config.toml` in a dotfiles directory outside the
   projects where you run ai-jail. It must be a regular file you own with
   mode `0600` and a single hard link.
2. Link `~/.config/ai-jail/config.toml` directly to that file, for example
   with GNU Stow. Keep `~/.config/ai-jail` as a real directory with mode `0700`.
   Each parent of the linked target must be owned by you or root. In a
   user namespace, the filesystem root's owner also qualifies. A group-
   or world-writable parent needs the sticky bit.
3. Run `ai-jail status` from one of your projects. If ai-jail rejects the
   link, check the path and permission in the error. To run ai-jail from
   the dotfiles repository itself, keep its linked global config outside
   that repository.

When ai-jail saves a global preference, it updates the linked file and
leaves the link in place. A read-only map of the parent directory at its
original path can still be used, with the global config file masked.

## Migration and reapproval

Legacy repository `.ai-jail` files contribute restrictions only. Commands,
outside maps, SSH, GitHub credentials, network access, and other grants are not
imported. A migrated broad request remains disabled until it is selected and
approved again. A legacy `~/.ai-jail` is migrated separately to
`$XDG_CONFIG_HOME/ai-jail/config.toml` after the external copy is written,
parsed, and verified.

When ai-jail finishes, its migration notices name the external destination and
list requests that need reapproval. If the source was tracked, its deletion
appears in `git status`; ai-jail does not edit the Git index. Restoring the
repository file does not override an existing external project profile.

## Custom Claude config directory

`--claude-dir PATH` (or `claude_dir`) sets `CLAUDE_CONFIG_DIR`. It is an
advanced CLI/config-only option; the final effective-access review lists it
as `claude-dir PATH`. Per Claude Code's 2.1.347 changelog, Claude Code then no
longer loads `~/.claude/CLAUDE.md` or `~/.claude/rules`. Add
`@~/.claude/CLAUDE.md` to `PATH/CLAUDE.md` (or symlink it to that file) and
link `PATH/rules` to `~/.claude/rules`. `~/.claude` may not be visible inside
the jail (for example under private home without agent state); map only what
the import needs, `--map ~/.claude/CLAUDE.md --map ~/.claude/rules`, never the
whole `~/.claude`, which holds the host's credentials. When launching Claude,
ai-jail warns on stderr if the host has `~/.claude/CLAUDE.md` and
`PATH/CLAUDE.md` neither links nor imports it. The check is a line-based
heuristic.

A `--claude-dir` that names the host's own Claude config directory shares the
host's login like agent state does: signing out inside the jail signs the
host out too.

## Documentation drift controls

The screen sketches above are curated walkthroughs, not byte-for-byte terminal
captures. Raw Ratatui output contains cursor movement, resize-dependent
wrapping, and redraw sequences that are unsuitable as user documentation.
Internal provenance IDs remain in
[`onboarding-provenance.toml`](onboarding-provenance.toml), where each security
claim maps to implementation and executable tests. Renderer tests cover wide,
narrow, `NO_COLOR`, minimum-size, disclosure-scroll, and terminal-restoration
behavior.
