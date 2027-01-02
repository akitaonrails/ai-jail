# Onboarding TUI design contract

<!-- provenance: onboarding-tui-v1; implementation=src/onboarding.rs,src/onboarding/tui/; tests=tests/onboarding.rs -->

The onboarding interface is one persistent terminal application. It must not
alternate between a full-screen list and printed prompts. Every capability,
explanation, editor, and confirmation is a screen or overlay
inside the same terminal session.

## Interaction model

- A preset bar sits above the capability list. `Tab`/`Shift-Tab` only moves
  focus between access, guarantees, and preset panels; it must
  never change or preview a preset. With the
  preset row focused, left/right moves between `Fully closed`, `For
developers`, and `Mostly open` and previews the resulting checklist without
  mutating the draft; the UI must say `PREVIEW — not applied`. `Enter` or
  `Space` applies the focused preset. `Tab`, `Down`, or `Esc` leaves preview
  without changes.
- `For developers` is applied only for incomplete first-run onboarding. It
  enables the known harness's filtered model API, harness state, and dependency
  tooling, plus the full active host GitHub token. GitHub must be visibly
  marked OPEN and the preset must carry a warning; the final OPEN dialog remains
  mandatory. Harness state explicitly includes any detected well-known API-key
  variable for that harness; its name must appear in the disclosure and its
  value must never render or persist. The preset never enables unrestricted
  network, arbitrary environment variables, extra directories, SSH, or
  loopback. Completed profiles retain their saved choices when reopened.
- The dependency choice names download hosts only where it opens them. On macOS
  it is `Dependency tools and caches`, and downloads need a network choice.
- `Fully closed` clears all optional and granular grants. `Mostly open` opens
  unrestricted network, the full GitHub token, ambient SSH, and loopback, and
  clears granular grants. It requires the shared dialog with Cancel focused and
  names every opened boundary. Unrestricted network already covers the model
  API, so its host is not saved next to it: the launcher rejects filtered hosts
  combined with `--network`. Presets never guess directories or arbitrary
  environment variables; the known harness-key exception belongs to the
  disclosed harness-state grant. Any non-preset combination is visibly labeled
  `Custom`.
- Arrow keys move the visible highlighted row. `Home`, `End`, `PageUp`, and
  `PageDown` work in scrollable lists.
- `Space` toggles a checkbox or begins approval for the highlighted item.
  `Enter` opens the highlighted item or accepts a focused action.
- `Esc` closes the current overlay or returns one level. It never silently
  accepts a grant. `q` cancels only when focus is not inside a text field.
- The current focus is always visible. Instructions describe only keys that
  work in the current context.
- An ALLOWED toggle applies on `Space` or `Enter`. An `OPEN` grant opens a
  two-button dialog. Cancel is focused by default; `Tab` or left/right moves
  to the explicit enable action, and `Enter` selects it. Typed passphrases and
  y/n prompts are not used in the TUI.
- Toggling access is immediate and visibly updates the checklist. Complete
  consequences remain visible in the adjacent security-detail pane.
- Every configurable detail pane includes a short `Use when` statement that
  gives a concrete reason to enable that authority. It remains separate from
  the security consequence. Non-configurable guarantees use `Why it matters`
  instead so the UI never implies that an enforced boundary is optional.
- On the main access screen, every choice backed by an add/remove editor
  summarizes its current granular selections. Environment summaries show names
  only and keep values hidden; directory summaries show each path's read-only
  or read/write mode; selected-key SSH shows keys, destinations, and lifetime;
  additional capabilities show each enabled item and whether it is ALLOWED or
  OPEN. The user opens an editor only to add, remove, or change an entry.

## Visual hierarchy

The interface is dense, restrained, and optimized for careful review.

- Header: a bold colored `AI-JAIL` title, compact identifying project path,
  and exact external profile path (home may be abbreviated as `~`). Do not
  spend header space on explanatory security slogans or empty breadcrumbs.
  When `project_strategy = "repo-root"` resolves a linked worktree to its
  main repository, a `Policy` line states that the policy is shared with its
  linked worktrees and then names that shared root. The statement comes
  before the path, and the header wraps and grows to fit this line, so a long
  path never truncates the disclosure at 80 columns. The line is omitted when
  the policy root is the launch directory, and the header keeps its fixed
  height. The plain-terminal header prints the same facts.
- Primary pane: the current list or editor. Checkbox state is never inferred
  from color alone.
- The main access view has a focusable `Always enforced` pane directly below
  access choices. It lists non-optional protections, including the platform
  sandbox, external trusted policy, directory identity checks, credential-root
  refusal, and names-only environment persistence. Up/down selects a guarantee
  and the context pane explains it. These rows are informative, not toggles.
- Context pane: full resource, access, process, duration, scope, limits,
  default, consequence, remote, and authority facts for the focused item, but
  expressed as short, plain-language `Allows`, `Still blocked`, `Scope`, and
  `Risk` statements. Do not expose the internal data-model field list in the
  normal capability detail pane. Complete field-by-field disclosure remains in
  approval dialogs.
- Footer: current keys on the first line; confirmation, validation error, or
  concise status on the second line.
- A read-only `CLI from defaults` panel near the bottom updates from the current
  draft and is skipped by Tab navigation. It emits only choices that differ
  from built-in defaults, uses shell-safe quoting, and copies the command with
  the global main-screen key `y` through a trusted platform clipboard helper (`wl-copy`,
  `xclip`, or `xsel` on Linux; `pbcopy` on macOS). It never copies environment
  values. Choices that cannot be represented faithfully as launch flags are
  labeled profile-only. The external config path remains in the header instead
  of being repeated in this panel.
- Wide terminals use list/detail split panes. Narrow terminals stack the
  detail pane below the list. Very small terminals show a clear minimum-size
  message without losing cancellation or terminal restoration.
- Color is semantic: cyan marks focus/navigation, green marks a preserved
  boundary such as `CLOSED`, amber marks constrained granted access, and red
  is reserved for enabled `OPEN` authority. `○`, `✓`, `CLOSED`, and `OPEN`
  keep every state understandable without color. `NO_COLOR` preserves weight,
  reverse video, text, borders, and state symbols.
- Internal provenance identifiers such as `AJ-CHOICE-001` never appear in the
  human interface.
- ALLOWED capability rows toggle immediately with `Space` or `Enter`; there is
  no redundant confirmation. Disabled broad rows say `CLOSED`; enabled broad
  rows say `OPEN`. Opening authority uses the shared confirmation dialog.
- GitHub App permissions use `ai-jail forge setup` because setup verifies
  the repository identity and stores the App key outside the checkout.
  Checks and Actions are separate read-only choices there. Effective-access
  review reports the saved forge scopes without loading the key for review.
- Docker/Podman daemon control is a first-page OPEN capability and is closed by
  every preset. The row and detail state that daemon control can mount host
  paths and bypass filesystem isolation.
- The network row names only unrestricted access. Its detail distinguishes the
  three effective states: offline, selected hosts through filtered egress, and
  unrestricted. A closed unrestricted row must never imply that selected-host
  access is also closed. If the CLI, global config, or a named profile opens
  unrestricted network for a launch, the effective-access review shows OPEN.
  Saved model API hosts remain in the project policy for later launches.
  The review and CLI preview preserve named ports on private-host entries.
  A private-host entry without a port allows ports 443 and 80.
- Less common human-facing grants live in one `Additional capabilities`
  screen. It shows only platform-relevant entries, never changes a preset, and
  uses the same immediate ALLOWED toggles and explicit OPEN dialogs as the main
  checklist.
- Terminal appearance is a separate ALLOWED, default-off Additional choice.
  It permits only OSC 11 terminal-background queries/replies (including exact
  tmux-wrapped refreshes), DA1 terminal-identity sentinel queries/replies,
  Mode 2031 support probes/replies (DECRQM), enable/disable controls, and
  theme-change notifications in the interactive ai-jail PTY. The program
  can learn terminal color and identity. It does not turn on raw passthrough,
  clipboard, unrelated queries, exec, or non-TTY output.
  Reviewed disabled choices persist as constraints; the CLI preview names
  `--terminal-appearance` or `--no-terminal-appearance`. The complete
  effective-access review names enabled and closed terminal-appearance states.
- `Protect .git hooks & config` is an ALLOWED, default-off Additional
  restriction (`--protect-git-metadata` / `--no-protect-git-metadata`,
  `protect_git_metadata = true`) that blocks writes to `.git/hooks`,
  `.git/config`, `.git/commondir`, linked-worktree `.git` pointer files, and
  `.gitmodules` inside the writable project while keeping normal commits
  working. Leaving it unchecked in onboarding does not override a global
  `protect_git_metadata = true` policy; when active, the complete
  effective-access review reports `Git metadata protection: ENABLED`.

The Linux GPU devices choice covers WSL2's `/dev/dxg` under the same grant
as native Linux GPU devices. The access review describes it as direct host
device access.

## Directory chooser

- Starts from the canonical project parent or the last browsed directory,
  never an implicit credential directory.
- Shows a breadcrumb, an explicit current-directory row, a child-directory
  list, live filter, and the canonical destination preview.
- Arrow keys browse; `Enter` descends into a child; `Backspace` goes to the
  parent; `/` focuses the filter; `Space` adds the highlighted directory.
- `Down` from a directory filter or environment search focuses its results
  without requiring `Enter`. Typing while those results are focused returns to
  the search field and appends to the current query.
- Read-only/read-write mode is explicit in the header and can be changed before
  approval. The context pane explains the exact resulting authority.
- The first grant opens a lower `Selected directories` pane. `Tab` moves focus
  between browser and selections. `Space` removes the focused grant without a
  second confirmation; removing the last grant closes the pane and returns
  focus to the browser.
- In the selected pane, `m` toggles the focused grant between read-only and
  read/write without leaving the pane. Authority-reducing changes apply
  immediately; broad authority expansion uses the shared confirmation dialog.
- Narrow ALLOWED grants use the first `Space` as the approval action. Broad
  OPEN grants retain complete disclosure and the explicit dialog choice.
- Symlinks, credential roots, filesystem root, overlapping grants, invalid
  UTF-8, identity drift, and broad scopes retain existing fail-closed checks.
  A broad scope still requires an explicit OPEN dialog choice.

## Environment selector

- Searchable multi-select list of variable names. Values are never loaded for
  rendering, displayed, logged, or persisted.
- Existing approvals are checked. Space stages add/remove; the context pane
  explains that every jailed descendant can read and disclose an approved
  value.
- Every newly approved host variable shows complete disclosure followed by
  the shared confirmation dialog, because authority cannot be verified from
  its name. Cancel is focused by default. Apply/Back actions are explicit.
- The launch review uses the actual forge runtime to distinguish verified
  repository credentials from OPEN host tokens. A name such as `GH_TOKEN`
  does not establish scope.

## Selected-key SSH editor

- Lists discovered public identities by safe path, fingerprint, and comment.
  Private-key contents and the ambient agent are never displayed or shared.
- Selected identities and required destinations are separate panes. A
  destination editor validates entries inline and shows verification failures
  without leaving the TUI.
- The final context panel states key lifetime, verified destinations, network
  prerequisite, private-key boundary, and signature authority. Save and launch
  remain refused until at least one key and enforced destination exist.

## Saving

- `Save configuration` persists the choices already visible in the access
  screen without adding a redundant final review page.
- If the first-run developer preset's full host GitHub token has not already
  been explicitly approved, saving opens one short Cancel-first OPEN dialog
  naming its complete token authority. This is a boundary confirmation, not a
  second review screen. A previously saved GitHub grant is not reconfirmed on
  every edit.
- Normal first-run onboarding saves and launches. `ai-jail configure HARNESS`
  saves and exits without launching.
- The TUI offers save-then-launch, or save-and-exit from the unsaved-changes
  dialog. A one-off launch that is not saved remains available in the
  plain-terminal fallback (`Save and launch [s], launch once [o], cancel
[q]`); it is not exposed as a TUI control because a trial run whose grants
  are not persisted would need a second copy of the confirmation flow.
- After saving, terminal output names the exact external config path for later
  inspection.
- `Esc` or `q` from the access overview exits directly only when the draft is
  unchanged. A changed or first-run draft opens the unsaved-changes dialog;
  keeping the draft is the default, discard is explicit, and `Save changes`
  persists without launching a jail.
- Cancellation writes no onboarding grants and starts no harness. Without a
  launch, the session caches prepared for the review on macOS are removed.
  Terminal state is restored on success, cancellation, validation failure, and
  panic.

## Advanced CLI/config-only controls

Some controls deliberately have no onboarding control. They are advanced
CLI/config-only options: precise numeric or per-host primitives where a
checklist row would invite guessing a number, and where the right value
depends on the machine rather than on the access being granted. Their effect
must still appear in the final `Complete effective access` review.

- `--rlimit NAME=VALUE` and the `[rlimit]` table: per-process resource limits.
  The review lists each explicit limit as `rlimit NAME=SOFT/HARD (SOURCE)`,
  with the values the sandbox applies (after a `--lockdown` clamp, and with
  the five-second `cpu` grace). Defaults are not listed there.
- `--profile NAME` selects a named profile, a `[profiles.NAME]` table in the
  trusted global config. It is CLI/config-only because a profile is written
  by hand in the global file and onboarding only edits per-project grants;
  offering it there would let the onboarding screen select trusted authority
  it cannot show in full. It is unrelated to the onboarding access profile
  (the per-project grants these screens edit). When `--profile NAME` is passed
  to an onboarding run, the header notes `Profile  NAME` as an active trusted
  global layer that is not saved to the project, and unreviewed Additional
  capabilities leave that layer's grants intact unless explicitly constrained.
  The final review shows `Named profile: profile=NAME (a trusted global layer)`,
  and every field it widens is printed as a `profile=NAME widens=FIELD` line
  before the launch.
- `--cpus LIST` and `cpus`: the CPU set, locked by seccomp, Linux only. The
  review shows it as `cpus=LIST`.
- `--claude-dir PATH` and `claude_dir`: an explicit Claude config directory
  (`CLAUDE_CONFIG_DIR`), trusted-global or CLI only. It names a host path
  that onboarding cannot validate as a checklist row. The review shows it as
  `claude-dir PATH`.

## Plain-terminal fallback

`TERM=dumb` keeps the sequential text interface. Noninteractive execution
continues to fail closed or use restricted one-run defaults as documented. The
fallback is a compatibility path, not a partial TUI mixed with raw prompts.
On macOS, Ctrl-C, SIGTERM and SIGHUP at its last prompts cancel like `q`, so
that the session caches are removed.

The fallback reviews its sequential core choices but does not have an
Additional-capabilities picker. Users needing terminal appearance in a
plain-terminal session can pass `--terminal-appearance` explicitly; the
complete effective-access review reports whether that permission is active.
