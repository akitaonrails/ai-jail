//! PTY proxy with virtual terminal for persistent status bar.
//!
//! When the status bar is enabled, ai-jail interposes a PTY between
//! itself and the sandbox child. The child writes to the PTY slave
//! while ai-jail owns the real terminal.
//!
//! Rendering uses a hybrid approach:
//!   - **Primary screen**: raw pass-through with a scroll region
//!     protecting the status bar. This preserves natural terminal
//!     scrollback. vt100 processes the output in parallel for
//!     resize recovery.
//!   - **Alternate screen** (vim, less, etc.): cursor-addressed
//!     diff-rendering via vt100::state_diff. No scrollback needed.
//!
//! On resize, the vt100 virtual terminal is resized first, then
//! its state is re-rendered to the real terminal, giving ai-jail
//! full control over screen recovery.
//!
//! By default output is rendered safely: terminal control queries and string
//! commands are not passed from the sandbox to the host terminal, except a
//! window title (OSC 0/1/2), which is rebuilt from printable text only.
//! `--terminal-appearance` additionally permits OSC 11 background queries,
//! Mode 2031 support probes and light/dark notifications;
//! `--terminal-passthrough` restores raw TUI terminal behavior.

use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::signal::{self, Signal};
use nix::sys::termios::{self, SetArg, Termios};
use nix::unistd::Pid;
use std::os::unix::io::{AsRawFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// Stored master raw FD for async-signal-safe resize from SIGWINCH.
static MASTER_FD: AtomicI32 = AtomicI32::new(-1);
/// Whether the current proxy reserves a row for the status bar.
static STATUS_BAR_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Set by signal handler; IO loop clears screen + redraws status bar
/// BEFORE forwarding SIGWINCH to the child, preventing ghost bars.
static SIGWINCH_PENDING: AtomicBool = AtomicBool::new(false);
const RESIZE_REDRAW_DELAY: Duration = Duration::from_millis(75);

/// Mark a SIGWINCH as pending. Called from the signal handler.
pub fn set_sigwinch_pending() {
    SIGWINCH_PENDING.store(true, Ordering::SeqCst);
}

/// Read-and-clear the SIGWINCH pending flag. Test-only — production
/// callers do this implicitly via `SIGWINCH_PENDING.swap(false, ...)`
/// inside the IO loop's `handle_sigwinch` method.
#[cfg(test)]
pub(crate) fn take_sigwinch_pending_for_test() -> bool {
    SIGWINCH_PENDING.swap(false, Ordering::SeqCst)
}

/// Resize the PTY slave to match the real terminal (minus one row
/// for the status bar). Async-signal-safe: only uses ioctl + atomics.
pub fn resize_pty() {
    let master = MASTER_FD.load(Ordering::SeqCst);
    if master < 0 {
        return;
    }
    let mut ws = unsafe { std::mem::zeroed::<nix::libc::winsize>() };
    let ret = unsafe {
        nix::libc::ioctl(
            nix::libc::STDOUT_FILENO,
            nix::libc::TIOCGWINSZ,
            &mut ws,
        )
    };
    if ret != 0 || ws.ws_row == 0 || ws.ws_col == 0 {
        return;
    }
    if STATUS_BAR_ACTIVE.load(Ordering::SeqCst) {
        if ws.ws_row < 2 {
            return;
        }
        ws.ws_row -= 1;
    }
    unsafe {
        nix::libc::ioctl(master, nix::libc::TIOCSWINSZ, &ws);
    }
}

/// Explicitly send SIGWINCH to the PTY foreground process group.
/// TIOCSWINSZ should do this via the kernel, but bwrap's PID
/// namespace can prevent delivery. This is the reliable fallback.
fn forward_sigwinch() {
    let master = MASTER_FD.load(Ordering::SeqCst);
    if master < 0 {
        return;
    }
    let mut pgrp: nix::libc::pid_t = 0;
    let ret =
        unsafe { nix::libc::ioctl(master, nix::libc::TIOCGPGRP, &mut pgrp) };
    if ret == 0 && pgrp > 0 {
        unsafe {
            nix::libc::kill(-pgrp, nix::libc::SIGWINCH);
        }
    }
}

fn enter_raw_mode() -> Result<Termios, String> {
    let stdin = std::io::stdin();
    let saved =
        termios::tcgetattr(&stdin).map_err(|e| format!("tcgetattr: {e}"))?;
    let mut raw = saved.clone();
    termios::cfmakeraw(&mut raw);
    termios::tcsetattr(&stdin, SetArg::TCSANOW, &raw)
        .map_err(|e| format!("tcsetattr raw: {e}"))?;
    Ok(saved)
}

fn restore_mode(saved: &Termios) {
    let stdin = std::io::stdin();
    let _ = termios::tcsetattr(&stdin, SetArg::TCSANOW, saved);
}

/// Consume a stop notification without reaping an exited child.
fn take_child_stop(pid: Pid) -> bool {
    if pid.as_raw() <= 0 {
        return false;
    }
    // SAFETY: zeroed fields are valid for this libc struct and give
    // WNOHANG calls without an event a distinguishable initial state.
    let mut info: nix::libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: info is writable for the duration of the waitid call.
    let ret = unsafe {
        nix::libc::waitid(
            nix::libc::P_PID,
            pid.as_raw() as nix::libc::id_t,
            &mut info,
            nix::libc::WSTOPPED | nix::libc::WNOHANG,
        )
    };
    // SAFETY: CLD_STOPPED selects the child status fields of siginfo_t.
    ret == 0
        && info.si_code == nix::libc::CLD_STOPPED
        && unsafe { info.si_pid() } == pid.as_raw()
}

fn owns_foreground_terminal() -> nix::Result<bool> {
    let group = nix::unistd::getpgrp();
    Ok(nix::unistd::tcgetpgrp(std::io::stdin())? == group
        && nix::unistd::tcgetpgrp(std::io::stdout())? == group)
}

fn is_foreground_shell_job() -> bool {
    let group = nix::unistd::getpgrp();
    let parent = nix::unistd::getppid();
    // Restrict handoff to a job we lead, with a supervising shell in the
    // same session outside our group. A waiting wrapper that owns the job
    // would hide a self-stop from its shell.
    group == nix::unistd::getpid()
        && owns_foreground_terminal() == Ok(true)
        && nix::unistd::getsid(None)
            .is_ok_and(|sid| nix::unistd::getsid(Some(parent)) == Ok(sid))
        && nix::unistd::getpgid(Some(parent)).is_ok_and(|pgrp| pgrp != group)
}

struct RawModeGuard {
    saved: Termios,
    active: bool,
}

impl RawModeGuard {
    fn new(saved: Termios) -> Self {
        Self {
            saved,
            active: true,
        }
    }

    fn pause(&mut self) -> nix::Result<()> {
        termios::tcsetattr(std::io::stdin(), SetArg::TCSANOW, &self.saved)?;
        self.active = false;
        Ok(())
    }

    fn resume(&mut self) -> nix::Result<()> {
        let mut raw = self.saved.clone();
        termios::cfmakeraw(&mut raw);
        termios::tcsetattr(std::io::stdin(), SetArg::TCSANOW, &raw)?;
        self.active = true;
        Ok(())
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            restore_mode(&self.saved);
        }
    }
}

struct InteractiveChild<'a> {
    pid: Pid,
    terminal: &'a mut RawModeGuard,
}

fn set_initial_size(fd: &OwnedFd, rows: u16, cols: u16) {
    let ws = nix::libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    unsafe {
        nix::libc::ioctl(fd.as_raw_fd(), nix::libc::TIOCSWINSZ, &ws);
    }
}

/// Set terminal scroll region to rows 1..content_rows (1-based).
/// Status bar lives on row content_rows+1, outside the region.
fn set_scroll_region(fd: i32, content_rows: u16) {
    let seq = format!("\x1b[1;{content_rows}r");
    write_all_raw(fd, seq.as_bytes());
}

pub fn parse_resize_redraw_key(spec: &str) -> Result<Option<Vec<u8>>, String> {
    let normalized = spec
        .trim()
        .to_ascii_lowercase()
        .replace(['_', '+', ' '], "-");
    if normalized.is_empty()
        || matches!(normalized.as_str(), "off" | "none" | "disabled")
    {
        return Ok(None);
    }

    let parts: Vec<&str> =
        normalized.split('-').filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return Err("expected values like ctrl-l or disabled".into());
    }

    let mut has_ctrl = false;
    let mut has_shift = false;
    let mut key = None;
    for part in parts {
        match part {
            "ctrl" | "control" => has_ctrl = true,
            "shift" => has_shift = true,
            k if k.len() == 1 && k.as_bytes()[0].is_ascii_alphabetic() => {
                key = Some(k.as_bytes()[0].to_ascii_uppercase());
            }
            other => {
                return Err(format!("unsupported modifier or key {other:?}"));
            }
        }
    }

    if !has_ctrl {
        return Err("only ctrl-based redraw keys are supported".into());
    }
    let Some(key) = key else {
        return Err("missing final letter key".into());
    };
    if has_shift {
        // Shift is accepted for config ergonomics, but terminals
        // collapse Ctrl+Shift+<letter> to the same control byte as
        // Ctrl+<letter>, so both spellings send the same sequence.
    }
    Ok(Some(vec![key & 0x1f]))
}

/// Mutable state shared across one run of the PTY IO loop.
///
/// Bundled into one struct so the per-section helpers can take a
/// single `&mut IoLoop<'_>` instead of half a dozen mutable refs.
struct IoLoop<'a> {
    parser: vt100::Parser,
    prev_screen: vt100::Screen,
    content_rows: u16,
    content_cols: u16,
    pending_redraw: bool,
    pending_resize_redraw_at: Option<Instant>,
    was_alt_screen: bool,
    /// Raw stdout fd. Owned by the process; we just use it for writes.
    stdout: i32,
    /// PTY master fd. Lifetime tied to the parent `pty::run` scope.
    master_raw: i32,
    /// Initial terminal size. Used as fallback when `real_term_size()`
    /// fails inside a SIGWINCH handler.
    init_rows: u16,
    init_cols: u16,
    /// Optional control sequence to inject after the child has had a
    /// chance to process SIGWINCH. None when disabled.
    resize_redraw_key: Option<&'a [u8]>,
    /// Extracts OSC sequences (window title, clipboard, color queries)
    /// from the child stream so they survive the alt-screen vt100
    /// re-render (which drops them).
    osc: OscForwarder,
    terminal_passthrough: bool,
    appearance: TerminalAppearance,
    primary_filter: TerminalFilter,
    status_bar: bool,
    /// `CSI 6 n` split across reads of the child PTY.
    cursor_requests: CursorRequestParser,
}

impl<'a> IoLoop<'a> {
    fn new(
        master_raw: i32,
        init_rows: u16,
        init_cols: u16,
        resize_redraw_key: Option<&'a [u8]>,
        terminal_passthrough: bool,
        terminal_appearance: bool,
        status_bar: bool,
    ) -> Self {
        let content_rows = if status_bar { init_rows - 1 } else { init_rows };
        let content_cols = init_cols;
        let parser = vt100::Parser::new(content_rows, content_cols, 0);
        let prev_screen = parser.screen().clone();
        Self {
            parser,
            prev_screen,
            content_rows,
            content_cols,
            pending_redraw: false,
            pending_resize_redraw_at: None,
            was_alt_screen: false,
            stdout: nix::libc::STDOUT_FILENO,
            master_raw,
            init_rows,
            init_cols,
            resize_redraw_key,
            osc: OscForwarder::new(
                terminal_passthrough,
                terminal_appearance && !terminal_passthrough,
            ),
            terminal_passthrough,
            appearance: TerminalAppearance::new(
                terminal_appearance && !terminal_passthrough,
            ),
            primary_filter: TerminalFilter::new(),
            status_bar,
            cursor_requests: CursorRequestParser::default(),
        }
    }

    /// Push existing terminal content into scrollback, clear the
    /// visible area, and set the scroll region so the status bar
    /// row stays untouched by child output.
    fn prime_terminal(&self) {
        if !self.status_bar {
            return;
        }
        let pos = format!("\x1b[{};1H", self.init_rows);
        write_all_raw(self.stdout, pos.as_bytes());
        for _ in 0..self.content_rows {
            write_all_raw(self.stdout, b"\n");
        }
        write_all_raw(self.stdout, b"\x1b[H\x1b[J");
        set_scroll_region(self.stdout, self.content_rows);
    }

    /// Drain a pending SIGWINCH: resize vt100 first, repaint the
    /// real terminal, then resize the PTY and forward SIGWINCH to
    /// the child. Doing it in this order avoids a ghost status-bar
    /// row when the user maximises and avoids a blank flash on the
    /// primary screen.
    fn handle_sigwinch(&mut self) {
        if !SIGWINCH_PENDING.swap(false, Ordering::SeqCst) {
            return;
        }
        let (rows, cols) =
            real_term_size().unwrap_or((self.init_rows, self.init_cols));
        if rows == 0 || (self.status_bar && rows < 2) {
            return;
        }
        let old_content_rows = self.content_rows;
        self.content_rows = if self.status_bar { rows - 1 } else { rows };
        self.content_cols = cols;
        self.parser
            .screen_mut()
            .set_size(self.content_rows, self.content_cols);

        let screen = self.parser.screen();
        let on_alt = screen.alternate_screen();
        if on_alt {
            // Alt screen: full clear + repaint from vt100 so
            // prev_screen matches the real terminal for subsequent
            // state_diff rendering.
            write_all_raw(self.stdout, b"\x1b[r\x1b[H\x1b[J");
            let output = screen.state_formatted();
            write_all_raw(self.stdout, &output);
        } else {
            // Primary screen: preserve visible content (avoid a blank
            // flash on maximize). Reset the scroll region and clean up
            // the old status-bar ghost row, then let the child repaint
            // on its own after SIGWINCH.
            write_all_raw(self.stdout, b"\x1b[r");
            if self.status_bar && old_content_rows < self.content_rows {
                let seq = format!("\x1b[{};1H\x1b[2K", old_content_rows + 1);
                write_all_raw(self.stdout, seq.as_bytes());
            }
            if self.status_bar {
                set_scroll_region(self.stdout, self.content_rows);
            }
            let (row, col) = screen.cursor_position();
            let seq = format!("\x1b[{};{}H", row + 1, col + 1);
            write_all_raw(self.stdout, seq.as_bytes());
        }

        self.prev_screen = screen.clone();
        self.was_alt_screen = on_alt;
        if self.status_bar {
            crate::statusbar::update_terminal_state(screen);
            crate::statusbar::redraw();
        }
        resize_pty();
        forward_sigwinch();
        if !on_alt && self.resize_redraw_key.is_some() {
            // Let the child process SIGWINCH first, then nudge it to
            // repaint once the terminal goes quiet.
            self.pending_resize_redraw_at =
                Some(Instant::now() + RESIZE_REDRAW_DELAY);
        }
        if self.status_bar {
            let _ = crate::statusbar::take_requests();
        }
        self.pending_redraw = false;
    }

    /// One read from the PTY master: hybrid rendering depending on
    /// alt-screen state and screen transitions. Returns
    /// `ControlFlow::Break(())` when the loop should exit (child
    /// closed the PTY).
    fn handle_master_read(&mut self, buf: &[u8]) -> std::ops::ControlFlow<()> {
        let replies = cursor_replies(
            &mut self.parser,
            &mut self.cursor_requests,
            buf,
            true,
        );
        let screen = self.parser.screen();
        let now_alt = screen.alternate_screen();
        // Answer from the vt100 cursor unless this chunk is delivered
        // raw to the host, which then answers the query itself.
        if !host_answers_cursor_request(
            self.terminal_passthrough,
            self.was_alt_screen,
            now_alt,
        ) && !replies.is_empty()
        {
            write_all_raw(self.master_raw, &replies);
        }

        // Forward CSI control/query sequences that vt100 silently
        // drops on alt screen paths, where the chunk is re-rendered
        // instead of passed through. Queries and the kitty keyboard
        // protocol need passthrough; xterm key-modifier resources
        // (modifyOtherKeys) carry no reply and the primary filter keeps
        // them, so they are forwarded either way (#301).
        if now_alt || now_alt != self.was_alt_screen {
            let passthrough = self.terminal_passthrough;
            forward_csi_matching(self.stdout, buf, |b, prefix| {
                (passthrough && csi_final_forwardable(b, prefix))
                    || csi_sets_key_modifiers(b, prefix)
            });
        }

        // vt100 drops OSC strings and unrecognized CSI modes on the alt
        // screen. With the narrow appearance opt-in, scan both screens:
        // the primary filter removes Mode 2031 controls and probes
        // before the scanner puts back only their exact forms.
        if self.appearance.allowed {
            for &b in buf {
                self.osc.push(self.stdout, b);
                if self.osc.take_appearance_query() {
                    self.appearance.query_sent();
                }
                self.appearance.child_byte(self.stdout, b);
            }
        } else if now_alt || !self.terminal_passthrough {
            self.osc.feed(self.stdout, buf);
        }

        if now_alt != self.was_alt_screen {
            // Alt screen transition: full re-render.
            if now_alt {
                write_all_raw(self.stdout, b"\x1b[r");
            } else {
                if self.status_bar {
                    set_scroll_region(self.stdout, self.content_rows);
                }
            }
            write_all_raw(self.stdout, b"\x1b[H\x1b[J");
            // `state_formatted` writes input modes as changes from the
            // terminal defaults, so a mode the child just turned off (the
            // mouse on leaving a picker) emits nothing and stays on in the
            // outer terminal. Rebuild the contents instead and diff the
            // input modes against the screen the terminal is showing.
            let mut output = screen.contents_formatted();
            output
                .extend_from_slice(&screen.input_mode_diff(&self.prev_screen));
            write_all_raw(self.stdout, &output);
            self.was_alt_screen = now_alt;
        } else if now_alt {
            // Alt screen: cursor-addressed diff.
            let diff = screen.state_diff(&self.prev_screen);
            write_all_raw(self.stdout, &diff);
        } else {
            // Primary screen: raw pass-through for natural scrollback.
            if self.terminal_passthrough {
                write_all_raw(self.stdout, buf);
            } else {
                let filtered = self.primary_filter.feed(buf);
                write_all_raw(self.stdout, &filtered);
            }
            // Re-establish scroll region in case child output contained
            // a reset. Only inject when the output ends at ground state
            // — otherwise our escapes corrupt an in-progress CSI/OSC.
            // DECSTBM (\x1b[1;Nr) moves the cursor home as a side
            // effect; restore via absolute CUP, NOT DECSC/DECRC (which
            // on macOS also save/restore scroll margins and would undo
            // the repair).
            if self.status_bar && ends_at_ground_state(buf) {
                let (row, col) = self.parser.screen().cursor_position();
                set_scroll_region(self.stdout, self.content_rows);
                let seq = format!("\x1b[{};{}H", row + 1, col + 1);
                write_all_raw(self.stdout, seq.as_bytes());
            }
        }

        self.prev_screen = screen.clone();
        if self.status_bar {
            crate::statusbar::update_terminal_state(screen);
            self.pending_redraw = true;
        }
        if self.resize_redraw_key.is_some()
            && self.pending_resize_redraw_at.is_some()
        {
            // Child is still talking — push the redraw-key injection
            // out so we don't fire while the screen is actively
            // changing.
            self.pending_resize_redraw_at =
                Some(Instant::now() + RESIZE_REDRAW_DELAY);
        }
        std::ops::ControlFlow::Continue(())
    }

    /// Drain any remaining bytes on POLLHUP/POLLERR so final output
    /// reaches the terminal before the loop exits.
    fn drain_on_hup(&mut self, buf: &mut [u8]) {
        loop {
            match nix::unistd::read(self.master_raw, buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let _ = self.handle_master_read(&buf[..n]);
                }
            }
        }
        if self.status_bar && self.pending_redraw {
            crate::statusbar::redraw();
            self.pending_redraw = false;
        }
    }

    /// Clear the scroll region installed for the status bar using an
    /// explicit DECSTBM reset followed by absolute CUP from vt100.
    ///
    /// Because `prime_terminal()` homed the real terminal at startup,
    /// vt100's cursor matches the real terminal when the status bar is
    /// active. Running this before `output::terminal_reset()` ensures
    /// terminals where DECSC/DECRC (`\x1b7`/`\x1b8`) also save and restore
    /// scroll margins (see macOS note above) save full-screen margins
    /// instead of restoring the restricted status-bar region.
    fn reset_status_bar_scroll_region(&self) {
        if !self.status_bar {
            return;
        }
        let (row, col) = self.parser.screen().cursor_position();
        write_all_raw(self.stdout, b"\x1b[r");
        let seq = format!("\x1b[{};{}H", row + 1, col + 1);
        write_all_raw(self.stdout, seq.as_bytes());
    }

    /// Deliver a lone Escape key after a short grace period for a
    /// terminal response split across adjacent reads.
    fn flush_input_escape(&mut self) {
        if let Some(prefix) = self.appearance.host.flush_escape() {
            write_all_raw(self.master_raw, prefix);
        }
    }

    /// Status bar / pending redraw-key flush, run when the child is
    /// quiet (no POLLIN on master).
    fn flush_when_idle(&mut self) {
        if self.status_bar && self.pending_redraw {
            crate::statusbar::redraw();
            self.pending_redraw = false;
        }
        self.flush_input_escape();
        self.maybe_inject_resize_key();
    }

    /// Fire the pending resize-redraw key if its deadline has passed.
    fn maybe_inject_resize_key(&mut self) {
        if let Some(deadline) = self.pending_resize_redraw_at
            && Instant::now() >= deadline
        {
            if let Some(key) = self.resize_redraw_key {
                write_all_raw(self.master_raw, key);
            }
            self.pending_resize_redraw_at = None;
        }
    }
}

fn suspend_with_child(
    child: &mut InteractiveChild<'_>,
    state: &mut IoLoop<'_>,
) -> nix::Result<bool> {
    child.terminal.pause()?;
    if state.appearance.mode_enabled {
        write_all_raw(state.stdout, b"\x1b[?2031l");
    }
    state.reset_status_bar_scroll_region();
    crate::output::terminal_reset();

    // Stop only our process. With a direct foreground shell job, this is
    // sufficient for the shell to reclaim the terminal.
    signal::raise(Signal::SIGTSTP)?;

    // If resumed with bg, leave terminal modes and input with the shell
    // until it brings this job to the foreground. An interrupted launch
    // must still continue its child long enough to receive the signal.
    while !owns_foreground_terminal()? {
        if crate::signals::cancellation_signal().is_some() {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    child.terminal.resume()?;
    if state.parser.screen().alternate_screen() {
        write_all_raw(state.stdout, b"\x1b[?1049h");
    }
    if state.appearance.mode_enabled {
        write_all_raw(state.stdout, b"\x1b[?2031h");
    }
    set_sigwinch_pending();
    state.handle_sigwinch();
    Ok(true)
}

fn io_loop(
    master: &OwnedFd,
    dimensions: (u16, u16),
    resize_redraw_key: Option<&[u8]>,
    terminal_passthrough: bool,
    terminal_appearance: bool,
    status_bar: bool,
    mut interactive_child: Option<InteractiveChild<'_>>,
) {
    let stdin_is_tty = interactive_child.is_some();
    let stdin_fd = std::io::stdin().as_raw_fd();
    let master_raw = master.as_raw_fd();
    let stdin_bfd = unsafe { BorrowedFd::borrow_raw(stdin_fd) };
    let master_bfd = unsafe { BorrowedFd::borrow_raw(master_raw) };
    let mut buf = [0u8; 8192];

    let mut state = IoLoop::new(
        master_raw,
        dimensions.0,
        dimensions.1,
        resize_redraw_key,
        terminal_passthrough,
        terminal_appearance,
        status_bar,
    );
    if status_bar {
        crate::statusbar::update_terminal_state(state.parser.screen());
    }
    state.prime_terminal();

    let mut fds = vec![PollFd::new(master_bfd, PollFlags::POLLIN)];
    // Redirected stdin belongs to the child directly. Reading it here
    // would steal its input, and polling an exhausted pipe would spin.
    if stdin_is_tty {
        fds.push(PollFd::new(stdin_bfd, PollFlags::POLLIN));
    }
    loop {
        if let Some(child) = &mut interactive_child
            && take_child_stop(child.pid)
        {
            let handoff = if is_foreground_shell_job() {
                suspend_with_child(child, &mut state)
            } else {
                if owns_foreground_terminal() == Ok(true) {
                    crate::output::warn(
                        "Resuming the stopped command because this launch does not own its shell job. Run ai-jail directly to use fg.",
                    );
                }
                Ok(true)
            };
            // The stop was observed on our direct, unreaped child. No
            // process group or other PID receives the continuation.
            let _ = signal::kill(child.pid, Signal::SIGCONT);
            match handoff {
                Ok(true) => {}
                Ok(false) => return,
                Err(error) => {
                    if owns_foreground_terminal() == Ok(true) {
                        crate::output::warn(&format!(
                            "PTY job control: {error}"
                        ));
                    }
                    if !child.terminal.active {
                        return;
                    }
                }
            }
        }
        state.handle_sigwinch();
        state.flush_input_escape();

        if status_bar && crate::statusbar::take_requests() {
            state.pending_redraw = true;
        }

        match poll(&mut fds, PollTimeout::from(100_u16)) {
            Ok(0) => {
                state.flush_when_idle();
                continue;
            }
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
            Ok(_) => {}
        }

        // Check master (child output) first for responsiveness.
        let mut should_break = false;
        if let Some(revents) = fds[0].revents() {
            if revents.contains(PollFlags::POLLIN) {
                match nix::unistd::read(master_raw, &mut buf) {
                    Ok(0) => {
                        should_break = true;
                    }
                    Ok(n) => {
                        let _ = state.handle_master_read(&buf[..n]);
                    }
                    Err(nix::errno::Errno::EINTR) => {}
                    Err(nix::errno::Errno::EIO) => should_break = true,
                    Err(_) => should_break = true,
                }
            }
            if !should_break
                && (revents.contains(PollFlags::POLLHUP)
                    || revents.contains(PollFlags::POLLERR))
            {
                state.drain_on_hup(&mut buf);
                should_break = true;
            }
        }
        if should_break {
            break;
        }

        // Status bar / resize-key flush when child is quiet.
        let child_quiet = !matches!(
            fds[0].revents(),
            Some(r) if r.contains(PollFlags::POLLIN)
        );
        if child_quiet {
            state.flush_when_idle();
        }

        // stdin (user input) → PTY master.
        if let Some(revents) = fds.get(1).and_then(|fd| fd.revents())
            && revents.contains(PollFlags::POLLIN)
        {
            match nix::unistd::read(stdin_fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if terminal_passthrough
                        || state.appearance.can_forward_input_raw(&buf[..n])
                    {
                        write_all_raw(master_raw, &buf[..n]);
                    } else {
                        let input = state.appearance.host_input(&buf[..n]);
                        write_all_raw(master_raw, &input);
                    }
                }
                Err(nix::errno::Errno::EINTR) => {}
                Err(_) => break,
            }
        }
    }

    if state.appearance.mode_enabled
        && std::io::IsTerminal::is_terminal(&std::io::stdout())
    {
        // A child can crash after subscribing. Never leave the host sending
        // unsolicited light/dark notifications into the next shell.
        write_all_raw(nix::libc::STDOUT_FILENO, b"\x1b[?2031l");
    }
    state.reset_status_bar_scroll_region();
    // Defensive terminal-mode reset (issue #40). The raw-mode guard
    // restores termios separately on Drop.
    crate::output::terminal_reset();
}

/// Decide whether a CSI sequence with the given final byte and
/// optional private-prefix byte (`>`, `<`, `?`) is a terminal query
/// or keyboard-protocol control that vt100 swallows and which must be
/// forwarded verbatim to the real terminal.
///
/// Forwarded:
///   - final `u` with a `>`/`<`/`?` prefix — kitty keyboard protocol
///     (push/pop/query). Without it modifier keys are lost.
///   - final `c` (any prefix) — Primary/Secondary Device Attributes
///     query (`CSI c`, `CSI 0 c`, `CSI > c`). TUIs that depend on the
///     DA reply to detect terminal capabilities otherwise hang waiting
///     and fall back to an ASCII/degraded mode — which drops accented
///     characters (é, ã, …) and box-drawing glyphs (opencode, #57).
///   - final `q` with a `>` prefix — XTVERSION (`CSI > q`) terminal
///     name/version query, used for the same capability detection.
fn csi_final_forwardable(final_b: u8, prefix: Option<u8>) -> bool {
    match final_b {
        b'u' => matches!(prefix, Some(b'>' | b'<' | b'?')),
        b'c' => true,
        b'q' => prefix == Some(b'>'),
        _ => false,
    }
}

/// xterm XTMODKEYS: `CSI > Pp ; Pv m` sets a key-modifier resource such
/// as modifyOtherKeys (`CSI > 4 ; 2 m`), and `CSI > Pp m` resets it. The
/// `>` prefix tells it apart from SGR. It only sets a mode and draws no
/// reply. vt100 swallows it on the alt screen, so a child that enables
/// modifyOtherKeys and then resets it there would leave the host terminal
/// sending extended key encodings (`;5;100~` for Ctrl+D) after exit.
fn csi_sets_key_modifiers(final_b: u8, prefix: Option<u8>) -> bool {
    final_b == b'm' && prefix == Some(b'>')
}

/// Parser state for a `CSI 6 n` cursor-position request in child output.
///
/// Drawing commands stay inside vt100. This only notices the request so
/// the proxy can answer it. Forwarding it to the real terminal would
/// race the cursor the proxy itself draws (status bar, scroll region).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CursorReqState {
    #[default]
    Ground,
    Esc,
    /// Saw `ESC [` or an 8-bit CSI, waiting for the first parameter byte.
    Csi,
    /// Saw a parameter that is exactly `6`, with no other bytes yet.
    Param6,
    /// Some other CSI. Wait for its final byte.
    Skip,
    /// OSC, DCS, APC, or PM. A `CSI 6 n` in a string is not a query.
    String,
    /// Saw `ESC` inside a string, waiting for ST (`\`) or another byte.
    StringEsc,
}

/// Incomplete `CSI 6 n` carried across reads of the child PTY.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CursorRequestParser {
    state: CursorReqState,
}

impl CursorRequestParser {
    /// End offsets (exclusive) of each completed `CSI 6 n` in `data`.
    fn observe(&mut self, data: &[u8]) -> Vec<usize> {
        let mut ends = Vec::new();
        for (i, &b) in data.iter().enumerate() {
            self.step(b, i, &mut ends);
        }
        ends
    }

    fn step(&mut self, b: u8, index: usize, ends: &mut Vec<usize>) {
        self.state = match self.state {
            CursorReqState::Ground => self.ground(b),
            CursorReqState::Esc => self.after_esc(b),
            CursorReqState::Csi => self.csi(b),
            CursorReqState::Param6 => self.param6(b, index, ends),
            CursorReqState::Skip => self.skip(b),
            CursorReqState::String => self.string(b),
            CursorReqState::StringEsc => self.string_esc(b),
        };
    }

    fn ground(&self, b: u8) -> CursorReqState {
        match b {
            0x1b => CursorReqState::Esc,
            0x9b => CursorReqState::Csi,
            0x90 | 0x9d | 0x9e | 0x9f => CursorReqState::String,
            _ => CursorReqState::Ground,
        }
    }

    fn after_esc(&self, b: u8) -> CursorReqState {
        match b {
            b'[' => CursorReqState::Csi,
            b']' | b'P' | b'X' | b'^' | b'_' => CursorReqState::String,
            0x1b => CursorReqState::Esc,
            _ => CursorReqState::Ground,
        }
    }

    fn csi(&self, b: u8) -> CursorReqState {
        match b {
            b'6' => CursorReqState::Param6,
            0x1b => CursorReqState::Esc,
            0x40..=0x7e => CursorReqState::Ground,
            _ => CursorReqState::Skip,
        }
    }

    fn param6(
        &self,
        b: u8,
        index: usize,
        ends: &mut Vec<usize>,
    ) -> CursorReqState {
        match b {
            b'n' => {
                ends.push(index + 1);
                CursorReqState::Ground
            }
            0x1b => CursorReqState::Esc,
            0x40..=0x7e => CursorReqState::Ground,
            _ => CursorReqState::Skip,
        }
    }

    fn skip(&self, b: u8) -> CursorReqState {
        match b {
            0x1b => CursorReqState::Esc,
            0x40..=0x7e => CursorReqState::Ground,
            _ => CursorReqState::Skip,
        }
    }

    fn string(&self, b: u8) -> CursorReqState {
        match b {
            0x07 | 0x9c => CursorReqState::Ground,
            0x1b => CursorReqState::StringEsc,
            _ => CursorReqState::String,
        }
    }

    fn string_esc(&self, b: u8) -> CursorReqState {
        match b {
            b'\\' | 0x9c => CursorReqState::Ground,
            0x1b => CursorReqState::StringEsc,
            _ => CursorReqState::String,
        }
    }
}

/// CPR for a 0-based vt100 cursor. The terminal report is 1-based.
fn cursor_position_report(row: u16, col: u16) -> Vec<u8> {
    format!("\x1b[{};{}R", row + 1, col + 1).into_bytes()
}

/// Feed `data` to `parser` and build one CPR per completed `CSI 6 n`.
///
/// The cursor is read when the request completes, so later bytes in the
/// same chunk do not change that report. `synthesize` is false when the
/// real terminal will answer (primary screen with passthrough): the
/// screen and the scanner still advance, and no local report is built.
fn cursor_replies(
    parser: &mut vt100::Parser,
    requests: &mut CursorRequestParser,
    data: &[u8],
    synthesize: bool,
) -> Vec<u8> {
    let ends = requests.observe(data);
    if !synthesize || ends.is_empty() {
        parser.process(data);
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    for end in ends {
        parser.process(&data[start..end]);
        start = end;
        let (row, col) = parser.screen().cursor_position();
        out.extend(cursor_position_report(row, col));
    }
    if start < data.len() {
        parser.process(&data[start..]);
    }
    out
}

/// The real terminal sees child bytes raw only while we stay on the
/// primary screen with passthrough on. That is the one case where it
/// answers `CSI 6 n` itself.
fn host_answers_cursor_request(
    passthrough: bool,
    was_alt: bool,
    now_alt: bool,
) -> bool {
    passthrough && !was_alt && !now_alt
}

/// Scan child output for CSI control/query sequences that vt100 does
/// not re-emit through `state_diff()` / `state_formatted()` and forward
/// the complete 7-bit ones whose final byte and private prefix satisfy
/// `forward` verbatim to the real terminal: the kitty keyboard protocol
/// and capability queries ([`csi_final_forwardable`]) and xterm
/// key-modifier resources ([`csi_sets_key_modifiers`]).
///
/// Only needed on the alt screen — the primary screen uses raw
/// pass-through or the primary filter, which carry these natively.
fn forward_csi_matching(
    fd: i32,
    data: &[u8],
    forward: impl Fn(u8, Option<u8>) -> bool,
) {
    // Tiny state machine:  0=ground  1=ESC  2=CSI-start  3=params
    let mut st: u8 = 0;
    let mut start: usize = 0;
    let mut prefix: Option<u8> = None;
    for (i, &b) in data.iter().enumerate() {
        match st {
            0 => {
                if b == 0x1b {
                    start = i;
                    prefix = None;
                    st = 1;
                }
            }
            1 => {
                if b == b'[' {
                    st = 2;
                } else {
                    st = 0;
                }
            }
            2 => {
                // First byte after CSI — check for a private prefix.
                if b == b'>' || b == b'<' || b == b'?' {
                    prefix = Some(b);
                    st = 3;
                } else if (0x40..=0x7e).contains(&b) {
                    if forward(b, prefix) {
                        write_all_raw(fd, &data[start..=i]);
                    }
                    st = 0;
                } else {
                    st = 3; // params
                }
            }
            3 => {
                if (0x40..=0x7e).contains(&b) {
                    // Final byte
                    if forward(b, prefix) {
                        write_all_raw(fd, &data[start..=i]);
                    }
                    st = 0;
                }
                // else: still in params
            }
            _ => st = 0,
        }
    }
}

/// Only the appearance protocol gets a narrow exception to the default
/// terminal-reply filter. OMP sends DA1 sentinels before and after OSC 11:
/// keep their replies in order so its probe FIFO can complete.
struct TerminalAppearance {
    allowed: bool,
    mode_enabled: bool,
    awaiting_color: bool,
    da1_outstanding: u8,
    mode_query_outstanding: u8,
    utf8_remaining: u8,
    child_state: AppearanceChildState,
    host: HostInputFilter,
}

#[derive(Default)]
enum AppearanceChildState {
    #[default]
    Ground,
    Esc,
    Csi(usize),
    ModeQuery,
    SkipCsi,
    String,
    StringEsc,
}

impl TerminalAppearance {
    fn new(allowed: bool) -> Self {
        Self {
            allowed,
            mode_enabled: false,
            awaiting_color: false,
            da1_outstanding: 0,
            mode_query_outstanding: 0,
            utf8_remaining: 0,
            child_state: AppearanceChildState::Ground,
            host: HostInputFilter::new(),
        }
    }

    fn query_sent(&mut self) {
        self.awaiting_color = true;
    }

    fn child_byte(&mut self, fd: i32, b: u8) {
        use self::AppearanceChildState as State;
        // UTF-8 continuation bytes can equal C1 control introducers.
        // Keep the scanner aligned with the primary-screen filter.
        if matches!(self.child_state, State::Ground) {
            if self.utf8_remaining > 0 && (0x80..=0xbf).contains(&b) {
                self.utf8_remaining -= 1;
                return;
            }
            self.utf8_remaining = match b {
                0xc2..=0xdf => 1,
                0xe0..=0xef => 2,
                0xf0..=0xf4 => 3,
                _ => 0,
            };
            if self.utf8_remaining > 0 {
                return;
            }
        }
        self.child_state = match self.child_state {
            State::Ground => match b {
                0x1b => State::Esc,
                0x90 | 0x9d | 0x9e | 0x9f => State::String,
                0x9b => State::SkipCsi,
                _ => State::Ground,
            },
            State::Esc => match b {
                b'[' => State::Csi(0),
                b']' | b'P' | b'X' | b'^' | b'_' => State::String,
                0x1b => State::Esc,
                _ => State::Ground,
            },
            State::Csi(index) => {
                const MODE: &[u8] = b"?2031";
                if b == 0x1b {
                    State::Esc
                } else if index == 0 && b == b'c' {
                    write_all_raw(fd, b"\x1b[c");
                    self.da1_outstanding =
                        self.da1_outstanding.saturating_add(1);
                    State::Ground
                } else if index == MODE.len() && matches!(b, b'h' | b'l') {
                    let seq = if b == b'h' {
                        b"\x1b[?2031h"
                    } else {
                        b"\x1b[?2031l"
                    };
                    write_all_raw(fd, seq);
                    self.mode_enabled = b == b'h';
                    State::Ground
                } else if index == MODE.len() && b == b'$' {
                    State::ModeQuery
                } else if MODE.get(index) == Some(&b) {
                    State::Csi(index + 1)
                } else if (0x40..=0x7e).contains(&b) {
                    State::Ground
                } else {
                    State::SkipCsi
                }
            }
            State::ModeQuery => match b {
                b'p' => {
                    write_all_raw(fd, b"\x1b[?2031$p");
                    self.mode_query_outstanding =
                        self.mode_query_outstanding.saturating_add(1);
                    State::Ground
                }
                0x1b => State::Esc,
                0x40..=0x7e => State::Ground,
                _ => State::SkipCsi,
            },
            State::SkipCsi => match b {
                0x1b => State::Esc,
                0x40..=0x7e => State::Ground,
                _ => State::SkipCsi,
            },
            State::String => match b {
                0x07 | 0x9c => State::Ground,
                0x1b => State::StringEsc,
                _ => State::String,
            },
            State::StringEsc => match b {
                b'\\' | 0x9c => State::Ground,
                0x1b => State::StringEsc,
                _ => State::String,
            },
        };
    }

    fn can_forward_input_raw(&self, data: &[u8]) -> bool {
        matches!(self.host.state, HostInputState::Ground)
            && self.host.utf8_remaining == 0
            && data.iter().all(|&b| b < 0x80 && b != 0x1b)
    }

    fn host_input(&mut self, data: &[u8]) -> Vec<u8> {
        self.host.feed(
            data,
            self.allowed && self.mode_enabled,
            &mut self.awaiting_color,
            &mut self.da1_outstanding,
            &mut self.mode_query_outstanding,
        )
    }
}

#[derive(Default)]
enum HostInputState {
    #[default]
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
    String,
    StringEsc,
    SkipCsi,
}

/// Split-read-safe host reply filter: preserve ordinary input and key
/// sequences, but never pass an arbitrary OSC or a terminal reply through.
struct HostInputFilter {
    state: HostInputState,
    pending: Vec<u8>,
    utf8_remaining: u8,
    escape_at: Instant,
}

impl HostInputFilter {
    fn new() -> Self {
        Self {
            state: HostInputState::Ground,
            pending: Vec::new(),
            utf8_remaining: 0,
            escape_at: Instant::now(),
        }
    }

    fn flush_escape(&mut self) -> Option<&'static [u8]> {
        // A lone Escape or Meta+[ key can be a fragmented reply.
        // Release only those exact prefixes after one poll interval.
        let prefix = match (&self.state, self.pending.as_slice()) {
            (HostInputState::Esc, b"\x1b") => b"\x1b".as_slice(),
            (HostInputState::Csi, b"\x1b[") => b"\x1b[".as_slice(),
            _ => return None,
        };
        if self.escape_at.elapsed() < Duration::from_millis(100) {
            return None;
        }
        self.state = HostInputState::Ground;
        self.pending.clear();
        Some(prefix)
    }

    fn feed(
        &mut self,
        data: &[u8],
        notifications: bool,
        awaiting_color: &mut bool,
        da1_outstanding: &mut u8,
        mode_query_outstanding: &mut u8,
    ) -> Vec<u8> {
        use self::HostInputState as State;
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            if matches!(self.state, State::Ground) {
                if self.utf8_remaining > 0 && (0x80..=0xbf).contains(&b) {
                    self.utf8_remaining -= 1;
                    out.push(b);
                    continue;
                }
                self.utf8_remaining = match b {
                    0xc2..=0xdf => 1,
                    0xe0..=0xef => 2,
                    0xf0..=0xf4 => 3,
                    _ => 0,
                };
            }
            self.state = match self.state {
                State::Ground => match b {
                    0x1b => {
                        self.pending.push(b);
                        self.escape_at = Instant::now();
                        State::Esc
                    }
                    0x9b => {
                        self.pending.push(b);
                        State::Csi
                    }
                    0x90 | 0x9d | 0x9e | 0x9f => State::String,
                    _ => {
                        out.push(b);
                        State::Ground
                    }
                },
                State::Esc => match b {
                    b'[' => {
                        self.pending.push(b);
                        State::Csi
                    }
                    b']' => {
                        self.pending.push(b);
                        State::Osc
                    }
                    b'P' | b'X' | b'^' | b'_' => {
                        self.pending.clear();
                        State::String
                    }
                    _ => {
                        out.push(0x1b);
                        self.pending.clear();
                        if b == 0x1b {
                            self.pending.push(b);
                            self.escape_at = Instant::now();
                            State::Esc
                        } else {
                            out.push(b);
                            State::Ground
                        }
                    }
                },
                State::Csi => {
                    if b == 0x1b {
                        self.pending.clear();
                        self.pending.push(b);
                        self.escape_at = Instant::now();
                        State::Esc
                    } else {
                        self.pending.push(b);
                        if (0x40..=0x7e).contains(&b) {
                            if notifications
                                && matches!(
                                    self.pending.as_slice(),
                                    b"\x1b[?997;1n" | b"\x1b[?997;2n"
                                )
                            {
                                out.extend_from_slice(&self.pending);
                            } else if b == b'c'
                                && *da1_outstanding > 0
                                && is_da1_reply(&self.pending)
                            {
                                out.extend_from_slice(&self.pending);
                                *da1_outstanding -= 1;
                            } else if b == b'y'
                                && *mode_query_outstanding > 0
                                && is_mode_report(&self.pending)
                            {
                                out.extend_from_slice(&self.pending);
                                *mode_query_outstanding -= 1;
                            } else if !matches!(b, b'R' | b'c' | b'n')
                                && !(b == b'y' && self.pending.contains(&b'$'))
                            {
                                out.extend_from_slice(&self.pending);
                            }
                            self.pending.clear();
                            State::Ground
                        } else if self.pending.len() > 128 {
                            self.pending.clear();
                            State::SkipCsi
                        } else {
                            State::Csi
                        }
                    }
                }
                State::Osc | State::OscEsc => {
                    if matches!(self.state, State::OscEsc) && b == b'\\'
                        || matches!(self.state, State::Osc) && b == 0x07
                    {
                        self.pending.push(b);
                        if *awaiting_color && is_osc11_reply(&self.pending) {
                            out.extend_from_slice(&self.pending);
                            *awaiting_color = false;
                        }
                        self.pending.clear();
                        State::Ground
                    } else if b == 0x1b {
                        if self.pending.len() <= 128 {
                            self.pending.push(b);
                        }
                        State::OscEsc
                    } else if b == 0x9c {
                        self.pending.clear();
                        State::Ground
                    } else {
                        if self.pending.len() <= 128 {
                            self.pending.push(b);
                        }
                        State::Osc
                    }
                }
                State::String => match b {
                    0x07 | 0x9c => State::Ground,
                    0x1b => State::StringEsc,
                    _ => State::String,
                },
                State::StringEsc => match b {
                    b'\\' | 0x9c => State::Ground,
                    0x1b => State::StringEsc,
                    _ => State::String,
                },
                State::SkipCsi => match b {
                    0x40..=0x7e => State::Ground,
                    _ => State::SkipCsi,
                },
            };
        }
        out
    }
}

fn is_da1_reply(seq: &[u8]) -> bool {
    let params = seq
        .strip_prefix(b"\x1b[?")
        .and_then(|seq| seq.strip_suffix(b"c"));
    params.is_some_and(|params| {
        params.first().is_some_and(u8::is_ascii_digit)
            && params.iter().all(|&b| b.is_ascii_digit() || b == b';')
    })
}

fn is_osc11_reply(seq: &[u8]) -> bool {
    let Some(body) = seq.strip_prefix(b"\x1b]11;") else {
        return false;
    };
    let Some(color) = body
        .strip_suffix(b"\x07")
        .or_else(|| body.strip_suffix(b"\x1b\\"))
    else {
        return false;
    };
    let rgb = color
        .strip_prefix(b"rgb:")
        .or_else(|| color.strip_prefix(b"rgba:"));
    let Some(rgb) = rgb else {
        return false;
    };
    let mut parts = rgb.split(|&b| b == b'/');
    (0..3).all(|_| {
        parts.next().is_some_and(|part| {
            (1..=4).contains(&part.len())
                && part.iter().all(u8::is_ascii_hexdigit)
        })
    }) && parts.next().is_none()
}

fn is_mode_report(seq: &[u8]) -> bool {
    seq.strip_prefix(b"\x1b[?2031;")
        .and_then(|seq| seq.strip_suffix(b"$y"))
        .is_some_and(|status| {
            matches!(status, b"0" | b"1" | b"2" | b"3" | b"4")
        })
}

/// A terminal treats zero-padded and grouped private-mode params as modes
/// too; suppress Mode 2031 controls and DECRQM probes before the
/// exact-sequence forwarder puts back only the opted-in forms.
fn contains_appearance_mode(seq: &[u8]) -> bool {
    let params = seq
        .strip_prefix(b"\x1b[?")
        .or_else(|| seq.strip_prefix(b"\x9b?"));
    let Some(params) = params else {
        return false;
    };
    let params = if matches!(params.last(), Some(b'h' | b'l')) {
        &params[..params.len() - 1]
    } else if let Some(params) = params.strip_suffix(b"$p") {
        params
    } else {
        return false;
    };
    params.split(|&b| b == b';' || b == b':').any(|part| {
        let value = part.iter().copied().skip_while(|&b| b == b'0');
        value.eq(b"2031".iter().copied())
    })
}

enum FilterState {
    Ground,
    Esc,
    Csi,
    String,
    StringEsc,
    /// Inside `ESC %` — a character-set designation, dropped whole.
    Charset,
}

/// Streaming primary-screen filter. It retains normal text and CSI display
/// controls while dropping OSC, DCS, APC, PM and terminal capability queries.
///
/// The child's output is UTF-8. A byte in `0x80..=0x9f` is only an 8-bit C1
/// control when it stands on its own; inside a multi-byte character it is a
/// continuation byte and must pass through untouched. The block characters
/// U+2590..U+259F (`▐▛▜▝…`, the Claude Code logo) encode as `E2 96 90..9F`,
/// so without that distinction the filter mistook them for DCS/CSI/OSC
/// introducers and a C1 ST, swallowing rows of the banner and leaking the
/// tail of the window-title OSC as text.
struct TerminalFilter {
    state: FilterState,
    pending: Vec<u8>,
    /// Continuation bytes still expected for the UTF-8 character in
    /// progress; while non-zero, `0x80..=0xbf` is character data.
    utf8_remaining: u8,
    /// `0xc2` lead byte held back in Ground state until its continuation
    /// arrives: `c2 80..=c2 9f` is a UTF-8-encoded C1 control and is
    /// dropped like its raw 8-bit form.
    c1_lead: bool,
}

impl TerminalFilter {
    fn new() -> Self {
        Self {
            state: FilterState::Ground,
            pending: Vec::new(),
            utf8_remaining: 0,
            c1_lead: false,
        }
    }

    /// Track UTF-8 sequence boundaries. Returns `true` when `b` is part
    /// of a multi-byte character (lead or continuation byte) and must be
    /// treated as plain data rather than a C1 control.
    fn utf8_char_byte(&mut self, b: u8) -> bool {
        if self.utf8_remaining > 0 {
            if (0x80..=0xbf).contains(&b) {
                self.utf8_remaining -= 1;
                return true;
            }
            // Truncated sequence: `b` stands on its own.
            self.utf8_remaining = 0;
        }
        self.utf8_remaining = match b {
            0xc2..=0xdf => 1,
            0xe0..=0xef => 2,
            0xf0..=0xf4 => 3,
            _ => 0,
        };
        self.utf8_remaining > 0
    }

    fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            // UTF-8-encoded C1 controls (U+0080..=U+009F, bytes
            // `c2 80..=c2 9f`): a terminal that honours UTF-8 C1 acts on
            // them exactly like the raw 8-bit forms this filter drops,
            // so the pair is dropped too. The `c2` lead is held back in
            // Ground until the continuation decides; a non-C1
            // continuation (e.g. `c2 a0`, U+00A0) forwards both bytes.
            if self.c1_lead {
                self.c1_lead = false;
                if (0x80..=0xbf).contains(&b) {
                    self.utf8_remaining = 0;
                    if (0x80..=0x9f).contains(&b) {
                        continue;
                    }
                    out.push(0xc2);
                    out.push(b);
                    continue;
                }
                // Truncated sequence: the held lead is lone data and
                // `b` stands on its own.
                out.push(0xc2);
                self.utf8_remaining = 0;
            }
            if matches!(self.state, FilterState::Esc) && b == 0xc2 {
                out.extend_from_slice(&self.pending);
                self.pending.clear();
                self.state = FilterState::Ground;
            }
            if matches!(self.state, FilterState::Ground) && b == 0xc2 {
                self.c1_lead = true;
                self.utf8_remaining = 1;
                continue;
            }
            if self.utf8_char_byte(b) {
                // Character data: never an introducer or terminator.
                match self.state {
                    FilterState::Ground => out.push(b),
                    FilterState::Esc => {
                        self.pending.push(b);
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = FilterState::Ground;
                    }
                    FilterState::Csi => {
                        self.pending.push(b);
                        if self.pending.len() > OSC_MAX_LEN {
                            self.pending.clear();
                            self.state = FilterState::Ground;
                        }
                    }
                    FilterState::String => {}
                    FilterState::StringEsc => {
                        self.state = FilterState::String;
                    }
                    // Payload bytes here are ASCII in practice; drop any
                    // stray byte with the rest of the sequence.
                    FilterState::Charset => self.state = FilterState::Ground,
                }
                continue;
            }
            // A fresh ESC outside a string aborts any partial sequence and
            // starts a new one, and the abandoned bytes are never forwarded.
            // Terminals collapse `ESC ESC` and `ESC [ ESC` into a single
            // introducer, so forwarding the partial (the previous behaviour)
            // let `ESC ESC ]52;…BEL` and `ESC [ ESC ]…` smuggle an OSC past
            // the filter (advisory-class terminal-injection). Inside a string
            // ESC may be part of the ST terminator, so String/StringEsc keep
            // their own handling below.
            if b == 0x1b
                && !matches!(
                    self.state,
                    FilterState::String | FilterState::StringEsc
                )
            {
                self.pending.clear();
                self.pending.push(b);
                self.state = FilterState::Esc;
                continue;
            }
            match self.state {
                FilterState::Ground => {
                    if b == 0x1b {
                        self.pending.push(b);
                        self.state = FilterState::Esc;
                    } else if b == 0x9b {
                        self.pending.push(b);
                        self.state = FilterState::Csi;
                    } else if matches!(b, 0x90 | 0x9d | 0x9e | 0x9f) {
                        self.state = FilterState::String;
                    } else {
                        out.push(b);
                    }
                }
                FilterState::Esc => match b {
                    b'[' => {
                        self.pending.push(b);
                        self.state = FilterState::Csi;
                    }
                    // `ESC % @` returns the terminal to ISO 8859-1, where
                    // 0x80..=0x9f are C1 controls again. Everything below
                    // assumes the terminal stays in UTF-8 mode — that is what
                    // makes it safe to pass a continuation byte through as
                    // character data — so the sequence that revokes the
                    // assumption has to go. Dropped rather than forwarded:
                    // ai-jail always speaks UTF-8 to the terminal.
                    b'%' => {
                        self.pending.clear();
                        self.state = FilterState::Charset;
                    }
                    b']' | b'P' | b'X' | b'^' | b'_' => {
                        self.pending.clear();
                        self.state = FilterState::String;
                    }
                    _ => {
                        self.pending.push(b);
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = FilterState::Ground;
                    }
                },
                // `ESC % / F` designates a multi-byte set; `/` means one
                // more byte follows. Anything else ends the sequence.
                FilterState::Charset => {
                    if b != b'/' {
                        self.state = FilterState::Ground;
                    }
                }
                FilterState::Csi => {
                    self.pending.push(b);
                    if (0x40..=0x7e).contains(&b) {
                        let prefix = self
                            .pending
                            .get(2)
                            .copied()
                            .filter(|p| matches!(p, b'>' | b'<' | b'?'));
                        if !csi_final_forwardable(b, prefix)
                            && b != b'n'
                            && !contains_appearance_mode(&self.pending)
                        {
                            out.extend_from_slice(&self.pending);
                        }
                        self.pending.clear();
                        self.state = FilterState::Ground;
                    } else if self.pending.len() > OSC_MAX_LEN {
                        self.pending.clear();
                        self.state = FilterState::Ground;
                    }
                }
                FilterState::String => match b {
                    // 0x07 (BEL) and 0x9c (C1 ST) both terminate OSC.
                    // Without the 0x9c arm a C1-introduced string (0x9d/
                    // 0x90/0x9e/0x9f) closed by a C1 ST would swallow
                    // every subsequent byte — a child-output DoS and a
                    // filter-bypass surface.
                    0x07 | 0x9c => self.state = FilterState::Ground,
                    0x1b => self.state = FilterState::StringEsc,
                    _ => {}
                },
                FilterState::StringEsc => {
                    self.state = if b == b'\\' || b == 0x9c {
                        // ESC \ (7-bit ST) or a raw C1 ST.
                        FilterState::Ground
                    } else if b == 0x1b {
                        FilterState::StringEsc
                    } else {
                        FilterState::String
                    };
                }
            }
        }
        out
    }
}

/// Hard cap on a single captured OSC sequence. Clipboard payloads
/// (OSC 52) are base64 (~4/3 the raw size) and routinely span several
/// read buffers; this guards against unbounded growth on malformed
/// input.
const OSC_MAX_LEN: usize = 1 << 20;

/// OSC command numbers forwarded unconditionally (set or query) when
/// vt100 swallows them on the alt screen:
///   - 0/1/2 — set icon name / window title. Without forwarding, a
///     fullscreen TUI's tab title never updates (opencode, #57).
///   - 52    — clipboard manipulation (copy / query).
///
/// Color commands (OSC 10/11/12) are handled separately in
/// [`OscForwarder::is_forwardable`] — only their *query* form is
/// forwarded.
const OSC_FORWARD_CMDS: &[&[u8]] = &[b"0", b"1", b"2", b"52"];

/// Longest window title (in bytes) forwarded without
/// `--terminal-passthrough`; longer ones are dropped.
const OSC_TITLE_MAX_LEN: usize = 1024;

/// Where the OSC scanner is within a (possibly read-spanning) sequence.
enum OscState {
    /// Not inside a candidate sequence.
    Ground,
    /// Saw `ESC`, waiting for the `]` that starts an OSC.
    Esc,
    /// Inside the OSC body, accumulating until the terminator.
    Body,
    /// Saw `ESC` in the body — maybe the start of an ST (`ESC \`).
    BodyEsc,
    /// Ignore DCS bodies, except one exact tmux-wrapped OSC 11 query.
    Dcs,
    DcsEsc,
}

/// Streaming extractor for OSC sequences that vt100 drops.
///
/// vt100 consumes the OSC string but does not expose or re-emit it, so
/// on the alt-screen rendering paths (`state_diff` / `state_formatted`)
/// a TUI's window-title update, clipboard write, or color query is
/// silently lost. This scans the child's output byte-by-byte and
/// forwards each complete `ESC ] <cmd> ; … (BEL | ST)` verbatim to the
/// real terminal when `<cmd>` is forwardable (see
/// [`OscForwarder::is_forwardable`]).
///
/// State persists across reads on purpose: a base64 OSC 52 selection
/// can easily exceed a single 8 KiB read, so a stateless per-read scan
/// (like [`forward_csi_matching`]) would miss split sequences.
///
/// Without `--terminal-passthrough` window titles are rebuilt by
/// [`OscForwarder::sanitized_title`]. `--terminal-appearance` additionally
/// admits only the exact OSC 11 query; clipboard and other color commands
/// remain blocked.
struct OscForwarder {
    state: OscState,
    buf: Vec<u8>,
    passthrough: bool,
    appearance: bool,
    appearance_query_sent: bool,
}
const TMUX_APPEARANCE_QUERY: &[u8] = b"\x1bPtmux;\x1b\x1b]11;?\x07\x1b\\";

impl OscForwarder {
    fn new(passthrough: bool, appearance: bool) -> Self {
        Self {
            state: OscState::Ground,
            buf: Vec::new(),
            passthrough,
            // Passthrough is the broader opt-in; keeping the narrow DCS
            // appearance filter active alongside it swallows tmux-wrapped
            // OSC 52 clipboard writes on the alternate screen (#274).
            appearance: appearance && !passthrough,
            appearance_query_sent: false,
        }
    }

    fn reset(&mut self) {
        self.state = OscState::Ground;
        self.buf.clear();
    }

    /// Forward the captured sequence only if its OSC command number is
    /// in the allowlist (with passthrough) or it is a safe window title
    /// (without); always reset afterwards.
    fn flush(&mut self, fd: i32) {
        if self.passthrough {
            if Self::is_forwardable(&self.buf) {
                write_all_raw(fd, &self.buf);
            }
        } else if self.appearance && Self::is_appearance_query(&self.buf) {
            write_all_raw(fd, &self.buf);
            self.appearance_query_sent = true;
        } else if let Some(title) = Self::sanitized_title(&self.buf) {
            write_all_raw(fd, &title);
        }
        self.reset();
    }

    fn take_appearance_query(&mut self) -> bool {
        std::mem::take(&mut self.appearance_query_sent)
    }

    fn is_appearance_query(seq: &[u8]) -> bool {
        matches!(seq, b"\x1b]11;?\x07" | b"\x1b]11;?\x1b\\")
    }

    /// A complete OSC 0/1/2 (set icon name / window title) rebuilt as
    /// `ESC ] <cmd> ; <text> BEL`, or `None` unless the text is valid
    /// UTF-8 of at most [`OSC_TITLE_MAX_LEN`] bytes with no C0, DEL or
    /// C1 control. Setting a title is display-only; reading one back
    /// (`CSI 21 t`) is a query and stays filtered.
    fn sanitized_title(buf: &[u8]) -> Option<Vec<u8>> {
        let body = buf.strip_prefix(b"\x1b]")?;
        let body = body
            .strip_suffix(b"\x07")
            .or_else(|| body.strip_suffix(b"\x1b\\"))?;
        let sep = body.iter().position(|&b| b == b';')?;
        let (cmd, text) = (&body[..sep], &body[sep + 1..]);
        if !matches!(cmd, b"0" | b"1" | b"2") || text.len() > OSC_TITLE_MAX_LEN
        {
            return None;
        }
        let text = std::str::from_utf8(text).ok()?;
        if text.chars().any(char::is_control) {
            return None;
        }
        let mut out = Vec::with_capacity(body.len() + 3);
        out.extend_from_slice(b"\x1b]");
        out.extend_from_slice(cmd);
        out.push(b';');
        out.extend_from_slice(text.as_bytes());
        out.push(0x07);
        Some(out)
    }

    /// Inspect a captured `ESC ] <cmd> (;|terminator) …` buffer and
    /// decide whether `<cmd>` is one we forward.
    fn is_forwardable(buf: &[u8]) -> bool {
        // Strip the leading "\x1b]" introducer.
        let body = match buf.strip_prefix(b"\x1b]") {
            Some(b) => b,
            None => return false,
        };
        // The command number runs up to the first ';' (or the
        // terminator, for parameter-less commands).
        let end = body
            .iter()
            .position(|&b| b == b';' || b == 0x07 || b == 0x1b)
            .unwrap_or(body.len());
        let cmd = &body[..end];
        if OSC_FORWARD_CMDS.contains(&cmd) {
            return true;
        }
        // Color commands (fg/bg/cursor). Forward only the *query* form
        // (`\x1b]1{0,1,2};?…`): forwarding a set would change the real
        // terminal's default color, and the matching reset (OSC
        // 110/111/112) is not forwarded, so a set would leak past the
        // child's exit. The query reply round-trips via our stdin.
        if matches!(cmd, b"10" | b"11" | b"12") {
            return body.get(end) == Some(&b';')
                && body.get(end + 1) == Some(&b'?');
        }
        false
    }

    fn feed(&mut self, fd: i32, data: &[u8]) {
        for &b in data {
            self.push(fd, b);
        }
    }

    fn push(&mut self, fd: i32, b: u8) {
        match self.state {
            OscState::Ground => {
                if b == 0x1b {
                    self.buf.push(b);
                    self.state = OscState::Esc;
                }
            }
            OscState::Esc => {
                if b == b']' {
                    self.buf.push(b);
                    self.state = OscState::Body;
                } else if b == b'P' && self.appearance {
                    self.buf.push(b);
                    self.state = OscState::Dcs;
                } else if b == 0x1b {
                    // Another ESC — keep waiting for the ']'.
                    self.buf.clear();
                    self.buf.push(b);
                } else {
                    self.reset();
                }
            }
            OscState::Body => match b {
                0x07 => {
                    // BEL terminator.
                    self.buf.push(b);
                    self.flush(fd);
                }
                0x1b => {
                    self.buf.push(b);
                    self.state = OscState::BodyEsc;
                }
                _ => {
                    self.buf.push(b);
                    if self.buf.len() > OSC_MAX_LEN {
                        self.reset();
                    }
                }
            },
            OscState::BodyEsc => {
                if b == b'\\' {
                    // ST terminator (ESC \).
                    self.buf.push(b);
                    self.flush(fd);
                } else if b == 0x1b {
                    // Another ESC — keep waiting for the backslash.
                    self.buf.push(b);
                } else {
                    // Stray ESC, not a terminator: malformed, drop.
                    self.reset();
                }
            }
            OscState::Dcs | OscState::DcsEsc => {
                if matches!(self.state, OscState::DcsEsc) && b == b'\\' {
                    if self.buf.len() < TMUX_APPEARANCE_QUERY.len() {
                        self.buf.push(b);
                    }
                    if self.buf == TMUX_APPEARANCE_QUERY {
                        write_all_raw(fd, &self.buf);
                    }
                    self.reset();
                } else {
                    if self.buf.len() < TMUX_APPEARANCE_QUERY.len() {
                        self.buf.push(b);
                    }
                    self.state = if b == 0x1b {
                        OscState::DcsEsc
                    } else {
                        OscState::Dcs
                    };
                }
            }
        }
    }
}

/// Check whether raw output ends at the ground state of the VT
/// escape parser.  If `false`, the buffer ends mid-sequence and
/// injecting our own escape codes would corrupt the child's
/// incomplete CSI/OSC/DCS.
fn ends_at_ground_state(data: &[u8]) -> bool {
    // 0 = ground, 1 = ESC, 2 = CSI params, 3 = string (OSC/DCS)
    let mut st: u8 = 0;
    for &b in data {
        st = match (st, b) {
            (0, 0x1b) => 1,
            (0, _) => 0,
            (1, b'[') => 2,
            (1, b']' | b'P' | b'X' | b'^' | b'_') => 3,
            (1, 0x20..=0x2f) => 1, // intermediates
            (1, _) => 0,           // single-char escape done
            (2, 0x40..=0x7e) => 0, // CSI final byte
            (2, _) => 2,           // params / intermediates
            (3, 0x07) => 0,        // BEL terminates OSC
            (3, 0x1b) => 1,        // possible ST (ESC \)
            (3, _) => 3,
            _ => 0,
        };
    }
    st == 0
}

/// Write all bytes to a raw fd using libc::write (works in all
/// contexts including pre_exec).
fn write_all_raw(fd: i32, data: &[u8]) {
    let mut off = 0;
    while off < data.len() {
        let n = unsafe {
            nix::libc::write(
                fd,
                data[off..].as_ptr().cast::<nix::libc::c_void>(),
                data.len() - off,
            )
        };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

/// Whether stdout is attached to a real terminal, i.e. child output
/// must be filtered for hostile terminal control sequences before it
/// reaches the host terminal. Pipes, files, and other non-terminal
/// sinks do not interpret escape sequences, so filtering can be
/// skipped on those paths.
// Not yet referenced from main.rs (wired in a parallel lane); drop
// this allow once a production caller exists.
#[allow(dead_code)]
pub fn stdout_needs_filter() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal()
}

/// Config-aware PTY entry point for the explicit terminal passthrough opt-in.
/// A PTY pair allocated before the sandbox command is built.
///
/// The macOS profile scopes its terminal `file-ioctl` grant to this exact
/// device, so the slave path has to be known while the SBPL profile is still
/// being generated — hence allocating here rather than inside [`run`].
pub struct Pty(nix::pty::OpenptyResult);

/// Allocate the PTY pair the sandboxed child will use as its terminal.
pub fn open() -> Result<Pty, String> {
    nix::pty::openpty(None, None)
        .map(Pty)
        .map_err(|e| format!("openpty: {e}"))
}

impl Pty {
    /// Device path of the slave side (for example `/dev/ttys003`).
    ///
    /// `None` when it cannot be resolved; callers then grant no terminal
    /// ioctl access at all rather than widening the rule to every terminal.
    /// Duplicate of the slave fd, for handing to a child as stdio while
    /// this `Pty` stays alive.
    #[cfg(all(test, target_os = "macos"))]
    pub fn slave_try_clone(&self) -> std::io::Result<OwnedFd> {
        self.0.slave.try_clone()
    }

    pub fn slave_path(&self) -> Option<std::path::PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        // ptsname returns a pointer into static storage, copied immediately.
        let raw = unsafe { nix::libc::ptsname(self.0.master.as_raw_fd()) };
        if raw.is_null() {
            return None;
        }
        let bytes = unsafe { std::ffi::CStr::from_ptr(raw) }.to_bytes();
        Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(bytes)))
    }
}

pub fn run_with_config(
    pty: Pty,
    cmd: &mut std::process::Command,
    resize_redraw_key: Option<&[u8]>,
    config: &crate::config::Config,
    status_bar: bool,
    spawn_bracket: &mut dyn crate::signals::SpawnBracket,
) -> Result<crate::exit_reason::ChildStatus, String> {
    let supervision_gate = crate::signals::wrap_supervised_command(cmd)?;
    run_with_passthrough(
        pty,
        cmd,
        resize_redraw_key,
        config.terminal_passthrough_enabled(),
        config.terminal_appearance_enabled(),
        status_bar,
        supervision_gate,
        spawn_bracket,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "the spawn bracket is the eighth; the flags beside it are \
              read once here, so a struct would only rename them"
)]
fn run_with_passthrough(
    pty: Pty,
    cmd: &mut std::process::Command,
    resize_redraw_key: Option<&[u8]>,
    terminal_passthrough: bool,
    terminal_appearance: bool,
    status_bar: bool,
    supervision_gate: crate::signals::SupervisionGate,
    spawn_bracket: &mut dyn crate::signals::SpawnBracket,
) -> Result<crate::exit_reason::ChildStatus, String> {
    use std::os::unix::process::CommandExt;

    let (rows, cols) = real_term_size().unwrap_or((24, 80));
    if rows == 0 || (status_bar && rows < 2) {
        return Err("Terminal too small for status bar".into());
    }

    // PTY pair was allocated by the caller (see [`open`]).
    let master = pty.0.master;
    let slave = pty.0.slave;

    // Set FD_CLOEXEC on master so child doesn't inherit it
    let master_raw = master.as_raw_fd();
    unsafe {
        let flags = nix::libc::fcntl(master_raw, nix::libc::F_GETFD);
        nix::libc::fcntl(
            master_raw,
            nix::libc::F_SETFD,
            flags | nix::libc::FD_CLOEXEC,
        );
    }

    // Reserve a row only when the status overlay is active.
    set_initial_size(&master, if status_bar { rows - 1 } else { rows }, cols);

    // Only interactive stdin needs raw mode. A pipe/file stays inherited by
    // the child, including its natural EOF, while output still uses the PTY.
    let stdin_is_tty = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let mut raw_mode_guard = if stdin_is_tty {
        Some(RawModeGuard::new(enter_raw_mode()?))
    } else {
        None
    };

    // Configure terminal stdio without replacing redirected stdin.
    let slave_raw = slave.as_raw_fd();
    unsafe {
        cmd.pre_exec(move || {
            if nix::libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            // `ioctl`'s request argument is `c_ulong` on glibc and
            // macOS but `c_int` on musl; `as _` lets the cast follow
            // whichever the target libc declares.
            if nix::libc::ioctl(slave_raw, nix::libc::TIOCSCTTY as _, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if stdin_is_tty {
                nix::libc::dup2(slave_raw, 0);
            }
            nix::libc::dup2(slave_raw, 1);
            nix::libc::dup2(slave_raw, 2);
            if slave_raw > 2 {
                nix::libc::close(slave_raw);
            }
            Ok(())
        });
    }

    // Spawn child
    let child =
        crate::signals::spawn_supervised(cmd, supervision_gate, spawn_bracket)?;

    let pid = child.id() as i32;
    MASTER_FD.store(master_raw, Ordering::SeqCst);
    STATUS_BAR_ACTIVE.store(status_bar, Ordering::SeqCst);

    // Close slave in parent — child has its own copy
    drop(slave);

    // Run IO loop (blocks until child exits / master HUP)
    io_loop(
        &master,
        (rows, cols),
        resize_redraw_key,
        terminal_passthrough,
        terminal_appearance,
        status_bar,
        raw_mode_guard.as_mut().map(|terminal| InteractiveChild {
            pid: Pid::from_raw(pid),
            terminal,
        }),
    );

    // Clean up
    MASTER_FD.store(-1, Ordering::SeqCst);
    STATUS_BAR_ACTIVE.store(false, Ordering::SeqCst);
    drop(master);
    drop(raw_mode_guard);

    // Wait for child
    let status = crate::signals::wait_child_status(pid);

    // Prevent double-wait
    std::mem::forget(child);

    Ok(status)
}

fn real_term_size() -> Option<(u16, u16)> {
    let mut ws = unsafe { std::mem::zeroed::<nix::libc::winsize>() };
    let ret = unsafe {
        nix::libc::ioctl(
            nix::libc::STDOUT_FILENO,
            nix::libc::TIOCGWINSZ,
            &mut ws,
        )
    };
    if ret == 0 && ws.ws_row > 0 && ws.ws_col > 0 {
        Some((ws.ws_row, ws.ws_col))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    /// Start `script` under `sh` and wait until `take_child_stop` reports a
    /// stop or two seconds pass.
    fn wait_for_stop(child: &std::process::Child) -> bool {
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if super::take_child_stop(nix::unistd::Pid::from_raw(
                child.id() as i32
            )) {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    }

    #[test]
    fn take_child_stop_sees_a_self_stopped_child_once() {
        // A TUI's Ctrl-Z stops the child with SIGSTOP; SIGTSTP would be
        // discarded because the child's process group is orphaned.
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -STOP $$; exit 7"])
            .spawn()
            .unwrap();
        assert!(wait_for_stop(&child), "stop not reported");
        assert!(
            !super::take_child_stop(nix::unistd::Pid::from_raw(
                child.id() as i32
            )),
            "one stop must be reported once"
        );
        unsafe {
            nix::libc::kill(child.id() as i32, nix::libc::SIGCONT);
        }
        // The stop check never reaps, so the real exit status survives.
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    #[test]
    fn take_child_stop_never_reaps_an_exited_child() {
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 3"])
            .spawn()
            .unwrap();
        assert!(!wait_for_stop(&child), "exit reported as a stop");
        assert_eq!(child.wait().unwrap().code(), Some(3));
    }

    #[test]
    #[ignore = "standalone subprocess for PTY job-control tests"]
    fn foreground_job_fixture() {
        use super::*;

        if std::env::var_os("PTY_TEST_BINARY").is_none() {
            return;
        }
        let pty = nix::pty::openpty(None, None).unwrap();
        let mut child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'PTY_CHILD_READY\\n'; IFS= read -r input; \
                 kill -STOP $$; printf 'PTY_CHILD_RESUMED:%s\\n' \"$input\"; exit 7",
            ])
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        drop(pty.slave);
        let mut mode = RawModeGuard::new(enter_raw_mode().unwrap());
        io_loop(
            &pty.master,
            (24, 80),
            None,
            false,
            false,
            false,
            Some(InteractiveChild {
                pid: Pid::from_raw(child.id() as i32),
                terminal: &mut mode,
            }),
        );
        assert_eq!(child.wait().unwrap().code(), Some(7));
    }

    fn check_foreground_job(direct: bool) {
        use nix::poll::{PollFd, PollFlags, poll};
        use nix::sys::termios::{LocalFlags, tcgetattr};
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Command};
        use std::time::{Duration, Instant};

        struct Shell(Child);
        impl Drop for Shell {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let pty = nix::pty::openpty(None, None).unwrap();
        let mut command = Command::new("/bin/sh");
        command
            .arg("-i")
            .env_clear()
            .env("TERM", "xterm")
            .env("LC_ALL", "C")
            .env("PS1", "PTY_DRIVER> ")
            .env("PTY_TEST_BINARY", std::env::current_exe().unwrap())
            .stdin(pty.slave.try_clone().unwrap())
            .stdout(pty.slave.try_clone().unwrap())
            .stderr(pty.slave);
        // SAFETY: the forked child only creates a session and acquires
        // its own fixture terminal before exec.
        unsafe {
            command.pre_exec(|| {
                nix::unistd::setsid()?;
                if nix::libc::ioctl(
                    nix::libc::STDIN_FILENO,
                    nix::libc::TIOCSCTTY as _,
                    0,
                ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let _shell = Shell(command.spawn().unwrap());
        let mut terminal = std::fs::File::from(pty.master);
        let saved = tcgetattr(&terminal).unwrap();
        let read_until = |terminal: &mut std::fs::File, expected: &str| {
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut transcript = Vec::new();
            let mut bytes = [0; 4096];
            while Instant::now() < deadline {
                let mut fds =
                    [PollFd::new(terminal.as_fd(), PollFlags::POLLIN)];
                if poll(&mut fds, 100_u16).unwrap() == 0 {
                    continue;
                }
                let count = terminal.read(&mut bytes).unwrap();
                transcript.extend_from_slice(&bytes[..count]);
                if transcript
                    .windows(expected.len())
                    .any(|w| w == expected.as_bytes())
                {
                    return;
                }
            }
            panic!(
                "expected {expected:?}, got {:?}",
                String::from_utf8_lossy(&transcript)
            );
        };
        read_until(&mut terminal, "PTY_DRIVER> ");
        let command = if direct {
            "\"$PTY_TEST_BINARY\" --ignored --exact pty::tests::foreground_job_fixture --nocapture\n"
        } else {
            "sh -c '\"$PTY_TEST_BINARY\" --ignored --exact pty::tests::foreground_job_fixture --nocapture; :'\n"
        };
        terminal.write_all(command.as_bytes()).unwrap();
        read_until(&mut terminal, "PTY_CHILD_READY");
        assert!(
            !tcgetattr(&terminal)
                .unwrap()
                .local_flags
                .contains(LocalFlags::ISIG)
        );

        terminal.write_all(b"pause\n").unwrap();
        if !direct {
            read_until(&mut terminal, "PTY_CHILD_RESUMED:pause");
            return;
        }
        read_until(&mut terminal, "PTY_DRIVER> ");
        // The shell's line editor can change ECHO and ICANON while waiting
        // for input. ISIG distinguishes its input mode from proxy raw mode.
        let mode_bits = LocalFlags::ISIG;
        assert_eq!(
            tcgetattr(&terminal).unwrap().local_flags & mode_bits,
            saved.local_flags & mode_bits
        );

        terminal.write_all(b"bg\n").unwrap();
        read_until(&mut terminal, "PTY_DRIVER> ");
        assert_eq!(
            tcgetattr(&terminal).unwrap().local_flags & mode_bits,
            saved.local_flags & mode_bits
        );

        terminal.write_all(b"fg\n").unwrap();
        read_until(&mut terminal, "PTY_CHILD_RESUMED:pause");
    }

    #[test]
    fn foreground_job_returns_terminal_to_shell() {
        check_foreground_job(true);
    }

    #[test]
    fn waiting_wrapper_resumes_child_without_suspending_the_shell_job() {
        check_foreground_job(false);
    }

    #[test]
    fn vt100_screen_tracks_content() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        parser.process(b"Hello, world!");
        let screen = parser.screen();
        let row = screen.rows(0, 80).next().unwrap();
        assert!(row.starts_with("Hello, world!"));
    }

    #[test]
    fn vt100_diff_produces_output() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        let prev = parser.screen().clone();
        parser.process(b"test output");
        let diff = parser.screen().contents_diff(&prev);
        assert!(!diff.is_empty());
    }

    #[test]
    fn vt100_resize_preserves_content() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        parser.process(b"line1\r\nline2\r\nline3");
        parser.screen_mut().set_size(30, 100);
        let screen = parser.screen();
        let row0 = screen.rows(0, 100).next().unwrap();
        assert!(row0.starts_with("line1"));
    }

    #[test]
    fn vt100_primary_screen_repaint_after_resize_contains_content() {
        let mut parser = vt100::Parser::new(4, 20, 0);
        parser.process(b"line1\r\nline2\r\nline3");
        parser.screen_mut().set_size(6, 30);

        let output = parser.screen().state_formatted();

        assert!(!parser.screen().alternate_screen());
        assert!(!output.is_empty());
        assert!(String::from_utf8_lossy(&output).contains("line1"));
        assert!(String::from_utf8_lossy(&output).contains("line2"));
    }

    #[test]
    fn parse_resize_redraw_key_ctrl_l() {
        assert_eq!(
            super::parse_resize_redraw_key("ctrl-l").unwrap(),
            Some(vec![0x0c])
        );
    }

    #[test]
    fn parse_resize_redraw_key_ctrl_shift_l_aliases_ctrl_l() {
        assert_eq!(
            super::parse_resize_redraw_key("ctrl-shift-l").unwrap(),
            Some(vec![0x0c])
        );
    }

    #[test]
    fn parse_resize_redraw_key_disabled() {
        assert_eq!(super::parse_resize_redraw_key("disabled").unwrap(), None);
    }

    #[test]
    fn parse_resize_redraw_key_rejects_unknown() {
        assert!(super::parse_resize_redraw_key("alt-l").is_err());
    }

    #[test]
    fn vt100_state_diff_includes_mode_changes() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        let prev = parser.screen().clone();
        // Enable bracketed paste mode
        parser.process(b"\x1b[?2004h");
        let diff = parser.screen().state_diff(&prev);
        // state_diff includes both content and mode changes
        assert!(parser.screen().bracketed_paste());
        assert!(!prev.bracketed_paste());
        // Diff should contain the mode change sequence
        assert!(!diff.is_empty());
    }

    #[test]
    fn vt100_alt_screen_tracking() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        assert!(!parser.screen().alternate_screen());
        parser.process(b"\x1b[?1049h");
        assert!(parser.screen().alternate_screen());
        parser.process(b"\x1b[?1049l");
        assert!(!parser.screen().alternate_screen());
    }

    #[test]
    fn vt100_mouse_mode_tracking() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        assert_eq!(
            parser.screen().mouse_protocol_mode(),
            vt100::MouseProtocolMode::None
        );
        parser.process(b"\x1b[?1003h");
        assert_eq!(
            parser.screen().mouse_protocol_mode(),
            vt100::MouseProtocolMode::AnyMotion
        );
    }

    #[test]
    fn vt100_cursor_visibility() {
        let mut parser = vt100::Parser::new(24, 80, 0);
        assert!(!parser.screen().hide_cursor());
        parser.process(b"\x1b[?25l");
        assert!(parser.screen().hide_cursor());
        parser.process(b"\x1b[?25h");
        assert!(!parser.screen().hide_cursor());
    }

    use super::ends_at_ground_state;
    use super::{csi_final_forwardable, forward_csi_matching};
    use std::os::unix::io::AsRawFd;

    fn capture_kbd_forward(data: &[u8]) -> Vec<u8> {
        let (r, w) = nix::unistd::pipe().unwrap();
        forward_csi_matching(w.as_raw_fd(), data, csi_final_forwardable);
        drop(w);
        let mut out = vec![0u8; 256];
        let n = nix::unistd::read(r.as_raw_fd(), &mut out).unwrap_or(0);
        out.truncate(n);
        out
    }

    fn capture_kbd_forward_enabled(data: &[u8], enabled: bool) -> Vec<u8> {
        let (r, w) = nix::unistd::pipe().unwrap();
        if enabled {
            forward_csi_matching(w.as_raw_fd(), data, csi_final_forwardable);
        }
        drop(w);
        let mut out = vec![0u8; 256];
        let n = nix::unistd::read(r.as_raw_fd(), &mut out).unwrap_or(0);
        out.truncate(n);
        out
    }

    #[test]
    fn kbd_push_mode_forwarded() {
        // CSI > 1 u  — push keyboard mode flags=1
        let out = capture_kbd_forward(b"\x1b[>1u");
        assert_eq!(out, b"\x1b[>1u");
    }

    #[test]
    fn terminal_queries_are_denied_without_passthrough() {
        assert!(capture_kbd_forward_enabled(b"\x1b[>1u", false).is_empty());
    }

    #[test]
    fn kbd_pop_mode_forwarded() {
        // CSI < u  — pop keyboard mode
        let out = capture_kbd_forward(b"\x1b[<u");
        assert_eq!(out, b"\x1b[<u");
    }

    #[test]
    fn kbd_query_mode_forwarded() {
        // CSI ? u  — query keyboard mode
        let out = capture_kbd_forward(b"\x1b[?u");
        assert_eq!(out, b"\x1b[?u");
    }

    #[test]
    fn kbd_mixed_with_other_csi() {
        // SGR + keyboard push + cursor move
        let data = b"\x1b[31m\x1b[>1u\x1b[H";
        let out = capture_kbd_forward(data);
        assert_eq!(out, b"\x1b[>1u");
    }

    #[test]
    fn kbd_no_false_positives() {
        // Regular CSI sequences should not be forwarded
        let out = capture_kbd_forward(b"\x1b[31m\x1b[H\x1b[J");
        assert!(out.is_empty());
    }

    #[test]
    fn kbd_plain_text_ignored() {
        let out = capture_kbd_forward(b"hello world");
        assert!(out.is_empty());
    }

    #[test]
    fn primary_device_attributes_forwarded() {
        // CSI c  — Primary DA query. opencode and other TUIs rely on
        // the reply for capability detection; without forwarding they
        // degrade to ASCII and drop accented chars (#57).
        assert_eq!(capture_kbd_forward(b"\x1b[c"), b"\x1b[c");
        // CSI 0 c — same query with an explicit parameter.
        assert_eq!(capture_kbd_forward(b"\x1b[0c"), b"\x1b[0c");
    }

    #[test]
    fn secondary_device_attributes_forwarded() {
        // CSI > c  — Secondary DA query.
        assert_eq!(capture_kbd_forward(b"\x1b[>c"), b"\x1b[>c");
    }

    #[test]
    fn xtversion_query_forwarded() {
        // CSI > q  — XTVERSION terminal name/version query.
        assert_eq!(capture_kbd_forward(b"\x1b[>q"), b"\x1b[>q");
    }

    #[test]
    fn unrelated_csi_finals_not_forwarded() {
        // SGR (m), cursor home (H), erase (J), DSR (n) stay swallowed.
        // vt100 reconstructs drawing commands. Forwarding CSI 6 n would
        // race the cursor the proxy draws on the real terminal. The
        // child is answered from the vt100 cursor in `cursor_replies`.
        assert!(capture_kbd_forward(b"\x1b[31m").is_empty());
        assert!(capture_kbd_forward(b"\x1b[6n").is_empty());
        assert!(capture_kbd_forward(b"\x1b[2J").is_empty());
    }

    #[test]
    fn plain_csi_u_not_forwarded() {
        // `\x1b[u` (no >/</? prefix) is SCORC — restore cursor position,
        // NOT a kitty keyboard control. vt100 handles it on the screen
        // model, so forwarding it would move the real cursor wrongly.
        // This guards the prefix requirement in csi_final_forwardable.
        assert!(capture_kbd_forward(b"\x1b[u").is_empty());
        assert!(capture_kbd_forward(b"\x1b[1;5u").is_empty());
    }

    #[test]
    fn osc_title_split_across_reads_forwarded_whole() {
        // A window-title update can straddle a read boundary just like
        // OSC 52; the forwarder must reassemble and forward it whole.
        let seq = b"\x1b]2;opencode session\x07";
        assert_eq!(capture_osc52(&[&seq[..6], &seq[6..]]), seq);
    }

    fn capture_osc52(chunks: &[&[u8]]) -> Vec<u8> {
        let (r, w) = nix::unistd::pipe().unwrap();
        let mut fwd = super::OscForwarder::new(true, false);
        for chunk in chunks {
            fwd.feed(w.as_raw_fd(), chunk);
        }
        drop(w);
        let mut out = vec![0u8; 8192];
        let n = nix::unistd::read(r.as_raw_fd(), &mut out).unwrap_or(0);
        out.truncate(n);
        out
    }

    #[test]
    fn osc52_bel_terminated_forwarded() {
        let seq = b"\x1b]52;c;aGVsbG8=\x07";
        assert_eq!(capture_osc52(&[seq]), seq);
    }

    #[test]
    fn osc52_st_terminated_forwarded() {
        let seq = b"\x1b]52;c;aGVsbG8=\x1b\\";
        assert_eq!(capture_osc52(&[seq]), seq);
    }

    #[test]
    fn osc52_query_forwarded() {
        // Apps query the clipboard with `?`; the terminal replies on
        // our stdin, which the IO loop already routes to the child.
        let seq = b"\x1b]52;c;?\x07";
        assert_eq!(capture_osc52(&[seq]), seq);
    }

    #[test]
    fn osc52_split_across_reads_forwarded_whole() {
        // A base64 payload can straddle the 8 KiB read boundary.
        let seq = b"\x1b]52;c;aGVsbG8gd29ybGQ=\x07";
        assert_eq!(capture_osc52(&[&seq[..7], &seq[7..]]), seq);
    }

    #[test]
    fn osc52_embedded_in_other_output_extracted() {
        let data = b"some text\x1b[31m\x1b]52;c;Zm9v\x07more";
        assert_eq!(capture_osc52(&[data]), b"\x1b]52;c;Zm9v\x07");
    }

    #[test]
    fn osc_window_title_forwarded() {
        // OSC 0 (icon + title) and OSC 2 (title) must reach the real
        // terminal so the tab shows the TUI name, not the launch
        // command (#57). vt100 swallows them on the alt screen.
        let t0 = b"\x1b]0;opencode\x07";
        assert_eq!(capture_osc52(&[t0]), t0);
        let t2 = b"\x1b]2;opencode\x1b\\";
        assert_eq!(capture_osc52(&[t2]), t2);
    }

    #[test]
    fn osc_color_query_forwarded() {
        // OSC 11 (background color) query — TUIs adapt their palette
        // from the reply, which round-trips via our stdin.
        let q = b"\x1b]11;?\x07";
        assert_eq!(capture_osc52(&[q]), q);
        // OSC 10 (foreground) and OSC 12 (cursor) queries too.
        let q10 = b"\x1b]10;?\x1b\\";
        assert_eq!(capture_osc52(&[q10]), q10);
    }

    #[test]
    fn osc_color_set_not_forwarded() {
        // A color *set* (no `?`) must NOT be forwarded: it would change
        // the real terminal's default color, and the matching reset
        // (OSC 110/111/112) is not forwarded, so the change would leak
        // past the child's exit.
        let set = b"\x1b]11;rgb:0000/0000/0000\x07";
        assert!(capture_osc52(&[set]).is_empty());
    }

    #[test]
    fn osc_unlisted_command_not_forwarded() {
        // OSC 4 (palette set) is not in the allowlist; vt100 handles
        // palette state itself, so we must not double-forward it.
        let out = capture_osc52(&[b"\x1b]4;1;rgb:ff/00/00\x07"]);
        assert!(out.is_empty());
    }

    #[test]
    fn osc52_plain_text_ignored() {
        assert!(capture_osc52(&[b"just plain text"]).is_empty());
    }

    #[test]
    fn osc52_oversized_payload_dropped() {
        let mut seq = b"\x1b]52;c;".to_vec();
        seq.extend(std::iter::repeat_n(b'A', super::OSC_MAX_LEN + 16));
        seq.push(0x07);
        assert!(capture_osc52(&[&seq]).is_empty());
    }

    fn capture_filtered_osc(chunks: &[&[u8]]) -> Vec<u8> {
        let (r, w) = nix::unistd::pipe().unwrap();
        let mut fwd = super::OscForwarder::new(false, false);
        for chunk in chunks {
            fwd.feed(w.as_raw_fd(), chunk);
        }
        drop(w);
        let mut out = vec![0u8; 8192];
        let n = nix::unistd::read(r.as_raw_fd(), &mut out).unwrap_or(0);
        out.truncate(n);
        out
    }

    #[test]
    fn osc_clipboard_denied_and_title_kept_without_passthrough() {
        let out = capture_filtered_osc(&[
            b"\x1b]2;title\x07\x1b]52;c;data\x07\x1b]52;c;?\x07",
        ]);
        assert_eq!(out, b"\x1b]2;title\x07");
    }

    #[test]
    fn osc_color_query_denied_without_passthrough() {
        assert!(capture_filtered_osc(&[b"\x1b]11;?\x07"]).is_empty());
    }

    #[test]
    fn osc_title_without_passthrough_is_rebuilt_with_bel() {
        assert_eq!(capture_filtered_osc(&[b"\x1b]0;a\x1b\\"]), b"\x1b]0;a\x07");
        assert_eq!(
            capture_filtered_osc(&[b"\x1b]1;", b"icon\x07"]),
            b"\x1b]1;icon\x07"
        );
        let utf8 = "\x1b]0;\u{2733} Claude Code\x07";
        assert_eq!(capture_filtered_osc(&[utf8.as_bytes()]), utf8.as_bytes());
    }

    #[test]
    fn osc_title_without_passthrough_drops_unsafe_text() {
        // C0 control, DEL, a C1 control encoded as UTF-8, invalid UTF-8.
        for seq in [
            &b"\x1b]0;a\x08b\x07"[..],
            b"\x1b]0;a\x7fb\x07",
            b"\x1b]0;a\xc2\x9bb\x07",
            b"\x1b]0;a\xffb\x07",
        ] {
            assert!(capture_filtered_osc(&[seq]).is_empty(), "{seq:?}");
        }
        let mut long = b"\x1b]2;".to_vec();
        long.extend(std::iter::repeat_n(b'x', super::OSC_TITLE_MAX_LEN + 1));
        long.push(0x07);
        assert!(capture_filtered_osc(&[&long]).is_empty());
    }

    #[test]
    fn utf8_encoded_c1_controls_are_dropped() {
        // A terminal that honours UTF-8 C1 acts on `c2 9b` (U+009B CSI)
        // exactly like the raw 8-bit form the filter already drops, so
        // the encoded form goes too — including across feed chunks.
        let mut filter = super::TerminalFilter::new();
        assert!(filter.feed(b"\xc2").is_empty());
        // The pair is dropped; the would-be CSI body is literal text.
        assert_eq!(filter.feed(b"\x9b[6n"), b"[6n");
        for seq in [&b"\xc2\x80"[..], b"\xc2\x85", b"\xc2\x9f"] {
            assert!(filter.feed(seq).is_empty(), "{seq:?}");
        }
        // Legitimate `c2` characters (U+00A0 and friends) pass, and the
        // banner block characters (E2 96 90..9F) are untouched.
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\xc2\xa0"), b"\xc2\xa0");
        assert_eq!(filter.feed("▐".as_bytes()), "▐".as_bytes());
        // A held `c2` with no continuation is lone data: emitted as-is
        // once the next byte proves the sequence truncated.
        let mut filter = super::TerminalFilter::new();
        assert!(filter.feed(b"\xc2").is_empty());
        assert_eq!(filter.feed(b"x"), b"\xc2x");
    }

    #[test]
    fn utf8_encoded_c1_after_lone_lead_or_esc_is_dropped() {
        // Consecutive 0xc2 lead bytes: the second lead must be held rather
        // than treated as plain character data.
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\xc2\xc2\x9b6n"), b"\xc26n");

        // Same sequence split byte-by-byte across reads.
        let mut filter = super::TerminalFilter::new();
        let mut out = Vec::new();
        for &byte in b"\xc2\xc2\x9b6n" {
            out.extend_from_slice(&filter.feed(&[byte]));
        }
        assert_eq!(out, b"\xc26n");

        // Runs of lone 0xc2 leads: drop only a trailing encoded C1, keep
        // legitimate non-C1 continuations (e.g. U+00A0).
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\xc2\xc2\xc2\x9d"), b"\xc2\xc2");
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\xc2\xc2\xc2\xa0"), b"\xc2\xc2\xc2\xa0");

        // A lone ESC before 0xc2 returns to Ground and must still hold 0xc2.
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\x1b\xc2\x9b6n"), b"\x1b6n");
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\x1b\xc2\xa0"), b"\x1b\xc2\xa0");
    }

    /// Run child-output chunks through the real IO-loop rendering path.
    fn rendered_appearance(
        passthrough: bool,
        appearance: bool,
        chunks: &[&[u8]],
    ) -> Vec<u8> {
        let (master_r, master_w) = nix::unistd::pipe().unwrap();
        let (out_r, out_w) = nix::unistd::pipe().unwrap();
        let mut io = super::IoLoop::new(
            master_w.as_raw_fd(),
            24,
            80,
            None,
            passthrough,
            appearance,
            false,
        );
        io.stdout = out_w.as_raw_fd();
        for chunk in chunks {
            let _ = io.handle_master_read(chunk);
        }
        drop(out_w);
        drop((master_r, master_w));
        let mut out = vec![0u8; 8192];
        let n = nix::unistd::read(out_r.as_raw_fd(), &mut out).unwrap_or(0);
        out.truncate(n);
        out
    }

    fn rendered_output(passthrough: bool, chunk: &[u8]) -> Vec<u8> {
        rendered_appearance(passthrough, false, &[chunk])
    }

    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }

    #[test]
    fn modify_other_keys_reset_on_the_alt_screen_reaches_the_terminal() {
        // #301: Claude Code enables modifyOtherKeys on the primary screen
        // and resets it on the alt screen. The reset must reach the host
        // with or without passthrough, or tmux stays in `Ext 2`.
        for passthrough in [false, true] {
            let out = rendered_appearance(
                passthrough,
                false,
                &[b"\x1b[>4;2m", b"\x1b[?1049h", b"\x1b[>4m", b"\x1b[?1049l"],
            );
            assert_eq!(count(&out, b"\x1b[>4;2m"), 1, "{out:?}");
            assert_eq!(count(&out, b"\x1b[>4m"), 1, "{out:?}");
            let set = out.windows(7).position(|w| w == b"\x1b[>4;2m");
            let reset = out.windows(5).position(|w| w == b"\x1b[>4m");
            assert!(set < reset, "reset must follow the set: {out:?}");
        }
        // The same reset inside the chunk that leaves the alt screen.
        let out = rendered_appearance(
            false,
            false,
            &[b"\x1b[?1049h\x1b[>4;2m", b"\x1b[>4m\x1b[?1049l"],
        );
        assert_eq!(count(&out, b"\x1b[>4;2m"), 1, "{out:?}");
        assert_eq!(count(&out, b"\x1b[>4m"), 1, "{out:?}");
    }

    #[test]
    fn alt_screen_forwarding_keeps_queries_behind_passthrough() {
        // Only the reply-less key-modifier resource is forwarded without
        // passthrough: the kitty protocol and capability queries are not.
        let out = rendered_appearance(
            false,
            false,
            &[b"\x1b[?1049h", b"\x1b[>1u\x1b[>q\x1b[c\x1b[>4;1m"],
        );
        for seq in [&b"\x1b[>1u"[..], b"\x1b[>q", b"\x1b[c"] {
            assert_eq!(count(&out, seq), 0, "{seq:?} leaked: {out:?}");
        }
        assert_eq!(count(&out, b"\x1b[>4;1m"), 1, "{out:?}");
    }

    #[test]
    fn alt_screen_transition_restores_input_modes_on_the_outer_terminal() {
        // omp's picker enables mouse tracking inside the alternate screen and
        // disables it as it leaves. The transition drops the raw chunk and
        // re-renders, so the disables have to come from the mode diff (#237).
        let out = rendered_appearance(
            false,
            false,
            &[
                b"\x1b[?1000h\x1b[?1003h\x1b[?1006h\x1b[?1049h",
                b"\x1b[?1006l\x1b[?1003l\x1b[?1000l\x1b[?1049l",
            ],
        );
        // vt100 keeps one mouse protocol, so `?1003l` (which turns every
        // tracking mode off) and the encoding reset are what the diff emits.
        for seq in [&b"\x1b[?1003l"[..], b"\x1b[?1006l"] {
            assert!(
                out.windows(seq.len()).any(|w| w == seq),
                "missing {:?} in {out:?}",
                String::from_utf8_lossy(seq)
            );
        }
    }

    #[test]
    fn appearance_default_blocks_queries_and_mode_on_both_screens() {
        for prefix in [&b""[..], b"\x1b[?1049h"] {
            let mut child = prefix.to_vec();
            child.extend_from_slice(
                b"\x1b]11;?\x07\x1b[?2031$p\x1b[?2031h\x1b[?2031l",
            );
            let out = rendered_appearance(false, false, &[&child]);
            assert!(!out.windows(4).any(|w| w == b"11;?"), "{out:?}");
            assert!(!out.windows(4).any(|w| w == b"2031"), "{out:?}");
        }
        // Existing raw passthrough is not restricted by this new option.
        assert_eq!(
            rendered_appearance(
                true,
                false,
                &[b"\x1b]11;?\x07\x1b[?2031$p\x1b[?2031h"],
            ),
            b"\x1b]11;?\x07\x1b[?2031$p\x1b[?2031h"
        );
    }

    #[test]
    fn appearance_forwards_exact_query_and_mode_across_reads() {
        for prefix in [&b""[..], b"\x1b[?1049h"] {
            let out = rendered_appearance(
                false,
                true,
                &[
                    prefix,
                    b"\x1b]11;",
                    b"?\x1b",
                    b"\\\x1b[?20",
                    b"31h\x1b[?2031",
                    b"l",
                ],
            );
            assert_eq!(
                out.windows(b"\x1b]11;?\x1b\\".len())
                    .filter(|w| *w == b"\x1b]11;?\x1b\\")
                    .count(),
                1,
                "{out:?}"
            );
            for mode in [b"\x1b[?2031h", b"\x1b[?2031l"] {
                assert_eq!(
                    out.windows(mode.len()).filter(|w| *w == mode).count(),
                    1,
                    "{out:?}"
                );
            }
        }
    }

    #[test]
    fn appearance_decrqm_query_and_report_are_exact_and_split_safe() {
        for prefix in [&b""[..], b"\x1b[?1049h"] {
            let out = rendered_appearance(
                false,
                true,
                &[prefix, b"\x1b[?20", b"31$", b"p"],
            );
            assert_eq!(
                out.windows(b"\x1b[?2031$p".len())
                    .filter(|w| *w == b"\x1b[?2031$p")
                    .count(),
                1,
                "{out:?}"
            );
        }
        let (read, write) = nix::unistd::pipe().unwrap();
        let mut appearance = super::TerminalAppearance::new(true);
        for &b in b"\x1b[?2031$p" {
            appearance.child_byte(write.as_raw_fd(), b);
        }
        assert!(appearance.host_input(b"\x1b[?2031;").is_empty());
        assert_eq!(appearance.host_input(b"2$y"), b"\x1b[?2031;2$y");
        assert!(appearance.host_input(b"\x1b[?2031;2$y").is_empty());
        assert!(appearance.host_input(b"\x1b[?999;2$y").is_empty());
        for &b in b"\x1b[?2031$p" {
            appearance.child_byte(write.as_raw_fd(), b);
        }
        assert_eq!(appearance.host_input(b"\x1b[?2031;0$y"), b"\x1b[?2031;0$y");
        drop(write);
        let mut buf = [0u8; 64];
        let n = nix::unistd::read(read.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x1b[?2031$p\x1b[?2031$p");
    }

    #[test]
    fn appearance_does_not_admit_other_color_clipboard_or_mode_controls() {
        let out = rendered_appearance(
            false,
            true,
            &[
                b"\x1b]10;?\x07\x1b]12;?\x07\x1b]52;c;?\x07",
                b"\x1b]11;?junk\x07\x1b]11;rgb:ff/ff/ff\x07",
                b"\x1b[?02031h\x1b[?25;2031h\x1b[?2031;1h",
                b"\x1b[?02031$p\x1b[?25;2031$p\x9b?2031hvisible",
            ],
        );
        assert!(!out.windows(3).any(|w| w == b"]10" || w == b"]12"));
        assert!(!out.windows(3).any(|w| w == b"]52" || w == b"]11"));
        assert!(!out.windows(4).any(|w| w == b"2031"), "{out:?}");
        assert!(out.ends_with(b"visible"), "{out:?}");
    }

    #[test]
    fn appearance_reply_and_notification_are_split_read_safe() {
        let mut appearance = super::TerminalAppearance::new(true);
        assert!(
            appearance
                .host_input(b"\x1b]11;rgb:ff/00/00\x07")
                .is_empty()
        );
        appearance.query_sent();
        assert_eq!(appearance.host_input(b"key\x1b[A"), b"key\x1b[A");
        assert!(appearance.host_input(b"\x1b]11;rgba:f/0/").is_empty());
        assert_eq!(
            appearance.host_input(b"f\x1b\\x"),
            b"\x1b]11;rgba:f/0/f\x1b\\x"
        );
        assert!(
            appearance
                .host_input(b"\x1b]11;rgb:aa/bb/cc\x07")
                .is_empty()
        );
        assert!(appearance.host_input(b"\x1b[?997;1n").is_empty());
        appearance.mode_enabled = true;
        assert!(appearance.host_input(b"\x1b[?997;").is_empty());
        assert_eq!(
            appearance.host_input(b"2n\x1b[?997;1n"),
            b"\x1b[?997;2n\x1b[?997;1n"
        );
        appearance.mode_enabled = false;
        assert!(appearance.host_input(b"\x1b[?997;1n").is_empty());
    }

    #[test]
    fn appearance_drops_unrelated_and_malformed_host_replies() {
        let mut appearance = super::TerminalAppearance::new(true);
        appearance.query_sent();
        appearance.mode_enabled = true;
        for input in [
            &b"\x1b]10;rgb:ff/ff/ff\x07"[..],
            b"\x1b]12;rgb:ff/ff/ff\x1b\\",
            b"\x1b]52;c;secret\x07",
            b"\x1b]11;rgb:ff/zz/ff\x07",
            b"\x1b]11;rgb:ff/ff/ff;extra\x07",
            b"\x1b[?997;3n",
            b"\x1b[?997;1;2n",
            b"\x1b[?999;1n",
            b"\x1b[?1;2c",
            b"\x1b[?2031;2$y",
            b"\x1b[12;34R",
        ] {
            assert!(appearance.host_input(input).is_empty(), "{input:?}");
        }
        assert_eq!(appearance.host_input(b"\x1b[Bz"), b"\x1b[Bz");
        assert_eq!(
            appearance.host_input(b"\x1b]11;rgb:ff/ff/ff\x07"),
            b"\x1b]11;rgb:ff/ff/ff\x07"
        );
    }

    #[test]
    fn appearance_da1_sentinels_preserve_omp_probe_fifo() {
        let (read, write) = nix::unistd::pipe().unwrap();
        let mut appearance = super::TerminalAppearance::new(true);
        for &b in b"\x1b[?u\x1b[c" {
            appearance.child_byte(write.as_raw_fd(), b);
        }
        // Kitty includes an empty final DA1 parameter.
        assert_eq!(appearance.host_input(b"\x1b[?62;52;c"), b"\x1b[?62;52;c");
        appearance.query_sent();
        for &b in b"\x1b[c\x1b[?2031h" {
            appearance.child_byte(write.as_raw_fd(), b);
        }
        assert!(appearance.host_input(b"\x1b[?1;").is_empty());
        assert_eq!(
            appearance.host_input(b"2c\x1b[?997;1n"),
            b"\x1b[?1;2c\x1b[?997;1n"
        );
        assert!(appearance.host_input(b"\x1b[?1;2c").is_empty());
        drop(write);
        let mut buf = [0u8; 64];
        let n = nix::unistd::read(read.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x1b[c\x1b[c\x1b[?2031h");
    }

    #[test]
    fn appearance_query_and_reply_round_trip_through_io_loop() {
        let (master_r, master_w) = nix::unistd::pipe().unwrap();
        let (out_r, out_w) = nix::unistd::pipe().unwrap();
        let mut io = super::IoLoop::new(
            master_w.as_raw_fd(),
            24,
            80,
            None,
            false,
            true,
            false,
        );
        io.stdout = out_w.as_raw_fd();
        let _ = io.handle_master_read(b"\x1b[c\x1b]11;?");
        let _ = io.handle_master_read(b"\x07\x1b[c\x1b[?2031h");
        assert!(
            io.appearance
                .host_input(b"\x1b[?1;2c\x1b]11;rgb")
                .starts_with(b"\x1b[?1;2c")
        );
        assert_eq!(
            io.appearance
                .host_input(b":ffff/0000/0000\x07\x1b[?1;2c\x1b[?997;1n"),
            b"\x1b]11;rgb:ffff/0000/0000\x07\x1b[?1;2c\x1b[?997;1n"
        );
        drop(out_w);
        drop(master_w);
        let mut buf = [0u8; 128];
        let n = nix::unistd::read(out_r.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x1b[c\x1b]11;?\x07\x1b[c\x1b[?2031h");
        let n = nix::unistd::read(master_r.as_raw_fd(), &mut buf).unwrap_or(0);
        assert_eq!(n, 0);
    }

    #[test]
    fn appearance_keeps_utf8_keys_and_standalone_escape() {
        let mut appearance = super::TerminalAppearance::new(true);
        assert_eq!(
            appearance.host_input(&"▐".as_bytes()[..2]),
            &"▐".as_bytes()[..2]
        );
        assert_eq!(
            appearance.host_input(&"▐".as_bytes()[2..]),
            &"▐".as_bytes()[2..]
        );
        assert!(appearance.host_input(b"\x1b").is_empty());
        appearance.host.escape_at =
            super::Instant::now() - super::Duration::from_millis(101);
        assert_eq!(appearance.host.flush_escape(), Some(b"\x1b".as_slice()));
        assert_eq!(appearance.host_input(b"a"), b"a");
    }

    #[test]
    fn appearance_preserves_utf8_before_mode_controls() {
        for prefix in [&b""[..], b"\x1b[?1049h"] {
            let out = rendered_appearance(
                false,
                true,
                &[
                    prefix,
                    &"▐".as_bytes()[..2],
                    &"▐".as_bytes()[2..],
                    b"\x1b[?2031h",
                ],
            );
            assert!(out.windows(8).any(|w| w == b"\x1b[?2031h"), "{out:?}");
        }
    }

    #[test]
    fn appearance_releases_incomplete_keyboard_csi_but_holds_replies() {
        let mut appearance = super::TerminalAppearance::new(true);
        assert!(appearance.host_input(b"\x1b[").is_empty());
        appearance.host.escape_at =
            super::Instant::now() - super::Duration::from_millis(101);
        assert_eq!(appearance.host.flush_escape(), Some(b"\x1b[".as_slice()));
        assert_eq!(appearance.host_input(b"x"), b"x");
        assert!(appearance.host_input(b"\x1b[?997;").is_empty());
        appearance.host.escape_at =
            super::Instant::now() - super::Duration::from_millis(101);
        assert_eq!(appearance.host.flush_escape(), None);
        assert!(appearance.host_input(b"1n").is_empty());
    }

    #[test]
    fn appearance_forwards_only_complete_tmux_color_refresh() {
        let wrapped = super::TMUX_APPEARANCE_QUERY;
        for prefix in [&b""[..], b"\x1b[?1049h"] {
            let out = rendered_appearance(
                false,
                true,
                &[prefix, &wrapped[..9], &wrapped[9..16], &wrapped[16..]],
            );
            assert_eq!(
                out.windows(wrapped.len()).filter(|w| *w == wrapped).count(),
                1,
                "{out:?}"
            );
            assert_eq!(
                out.windows(b"\x1b]11;?\x07".len())
                    .filter(|w| *w == b"\x1b]11;?\x07")
                    .count(),
                1,
                "{out:?}"
            );
        }
        let bad = b"\x1bPtmux;\x1b\x1b]11;?\x07extra\x1b\\";
        let clipboard = b"\x1bPtmux;\x1b\x1b]52;c;?\x07\x1b\\";
        let out = rendered_appearance(false, true, &[bad, clipboard]);
        assert!(
            !out.windows(4).any(|w| w == b"11;?" || w == b"52;c"),
            "{out:?}"
        );
    }

    #[test]
    fn passthrough_with_appearance_does_not_drop_tmux_wrapped_osc52() {
        // Regression for #274: enabling terminal_appearance alongside
        // terminal_passthrough must not activate the narrow DCS filter that
        // drops tmux-wrapped OSC 52 clipboard writes on the alt screen.
        let tmux_osc52 = b"\x1bPtmux;\x1b\x1b]52;c;ZGF0YQ==\x07\x1b\\";
        let expected_osc52 = b"\x1b]52;c;ZGF0YQ==\x07";

        let alt_both = rendered_appearance(
            true,
            true,
            &[b"\x1b[?1049h", &tmux_osc52[..11], &tmux_osc52[11..]],
        );
        assert!(
            alt_both
                .windows(expected_osc52.len())
                .any(|w| w == expected_osc52),
            "alt-screen passthrough+appearance dropped tmux OSC 52: {alt_both:?}"
        );

        let primary_both = rendered_appearance(true, true, &[tmux_osc52]);
        assert_eq!(primary_both, tmux_osc52);

        // Negative control: appearance alone still blocks OSC 52.
        let appearance_only =
            rendered_appearance(false, true, &[b"\x1b[?1049h", tmux_osc52]);
        assert!(
            !appearance_only.windows(4).any(|w| w == b"52;c"),
            "{appearance_only:?}"
        );
    }

    #[test]
    fn primary_screen_forwards_title_but_not_clipboard_by_default() {
        let out = rendered_output(
            false,
            b"before\x1b]0;my title\x07\x1b]52;c;ZGF0YQ==\x07after",
        );
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("\x1b]0;my title\x07"), "{text:?}");
        assert!(!text.contains("]52;"), "{text:?}");
        assert!(
            text.contains("before") && text.contains("after"),
            "{text:?}"
        );
    }

    #[test]
    fn alt_screen_forwards_title_but_not_clipboard_by_default() {
        let out = rendered_output(
            false,
            b"\x1b[?1049h\x1b]2;tui\x07\x1b]52;c;ZGF0YQ==\x07",
        );
        let text = String::from_utf8_lossy(&out);
        assert!(text.contains("\x1b]2;tui\x07"), "{text:?}");
        assert!(!text.contains("]52;"), "{text:?}");
    }

    #[test]
    fn primary_screen_title_passes_through_once_with_passthrough() {
        let out = rendered_output(true, b"\x1b]0;raw\x07");
        assert_eq!(out, b"\x1b]0;raw\x07");
    }

    #[test]
    fn primary_filter_keeps_display_controls_and_strips_queries() {
        let mut filter = super::TerminalFilter::new();
        let out =
            filter.feed(b"text\x1b[31mred\x1b[2;4H\x1b]52;c;data\x07\x1b[c");
        assert_eq!(out, b"text\x1b[31mred\x1b[2;4H");
    }

    #[test]
    fn primary_filter_strips_c1_terminal_strings_and_queries() {
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed(b"text\x9d52;c;data\x07\x9b?1;2cvisible");
        assert_eq!(out, b"textvisible");
        let mut host = super::TerminalAppearance::new(false);
        assert!(host.host_input(b"\x9b12;4R").is_empty());
        assert!(host.host_input(b"\x9d52;c;reply\x07").is_empty());
    }

    #[test]
    fn primary_filter_c1_st_terminates_c1_osc() {
        // C1 OSC (0x9d) closed by C1 ST (0x9c): text after the
        // terminator must survive instead of being swallowed forever.
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed(b"text\x9d2;title\x9cafter");
        assert_eq!(out, b"textafter");
    }

    #[test]
    fn primary_filter_c1_st_terminates_all_c1_introducers() {
        // DCS (0x90), OSC (0x9d), PM (0x9e), APC (0x9f): every C1
        // string introducer must end on a raw C1 ST (0x9c).
        for introducer in [0x90u8, 0x9d, 0x9e, 0x9f] {
            let mut filter = super::TerminalFilter::new();
            let seq = [introducer, b'p', b'!', 0x9c, b'o', b'k'];
            assert_eq!(
                filter.feed(&seq),
                b"ok",
                "introducer {introducer:#04x} not terminated by C1 ST"
            );
        }
    }

    #[test]
    fn primary_filter_c1_st_split_across_reads() {
        // The C1 ST may land in the next read buffer; the filter state
        // must persist and still terminate the string.
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\x9d0;evil"), b"");
        assert_eq!(filter.feed(b"title\x9cresumed"), b"resumed");
    }

    #[test]
    fn primary_filter_output_resumes_after_c1_st() {
        // After a C1 ST terminator the filter is back at ground state:
        // plain text and CSI display controls pass through again.
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed(b"\x9fpayload\x9c\x1b[31mred");
        assert_eq!(out, b"\x1b[31mred");
    }

    #[test]
    fn primary_filter_c1_st_after_string_esc() {
        // ESC inside a string followed by a raw C1 ST also terminates
        // (treat 0x9c as ST in all string states).
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed(b"\x9d0;t\x1b\x9cok");
        assert_eq!(out, b"ok");
    }

    #[test]
    fn primary_filter_doubled_esc_does_not_leak_osc() {
        // Advisory-class terminal injection: terminals collapse ESC ESC and
        // ESC [ ESC into one introducer, so a following OSC would reach the
        // terminal. The filter must not forward the OSC introducer.
        for prefix in [&b"\x1b"[..], &b"\x1b["[..]] {
            let mut f = super::TerminalFilter::new();
            let mut input = prefix.to_vec();
            input.extend_from_slice(b"\x1b]52;c;QUJD\x07");
            let out = f.feed(&input);
            assert!(
                !out.windows(3).any(|w| w == b"\x1b]5"),
                "OSC introducer leaked after {prefix:?}: {out:?}"
            );
            // And no raw ] 5 2 payload leaks as text either.
            assert!(
                !out.windows(4).any(|w| w == b"]52;"),
                "OSC payload leaked as text after {prefix:?}: {out:?}"
            );
        }
    }

    #[test]
    fn primary_filter_drops_charset_designation() {
        // Treating a UTF-8 continuation byte as character data is only safe
        // while the terminal is in UTF-8 mode. `ESC % @` returns it to
        // ISO 8859-1, where 0x80..=0x9f are C1 controls again — so an agent
        // could send that, then smuggle a C1 CSI through as the third byte
        // of a UTF-8 sequence and have the terminal act on it. Dropping the
        // designation keeps the assumption the filter relies on true.
        let mut filter = super::TerminalFilter::new();
        assert_eq!(
            filter.feed(b"\x1b%@"),
            b"",
            "ESC % @ must not reach the terminal"
        );
        assert_eq!(
            filter.feed(b"\x1b%G"),
            b"",
            "ESC % G must not reach the terminal"
        );
        // `ESC % / F` designates a multi-byte set: three bytes after ESC.
        assert_eq!(
            filter.feed(b"\x1b%/4"),
            b"",
            "ESC % / F must not reach the terminal"
        );
        // Text on either side is untouched.
        assert_eq!(filter.feed(b"ok\x1b%@done"), b"okdone");
        // And a lone ESC % mid-stream does not swallow what follows.
        assert_eq!(filter.feed(b"\x1b%@\xe2\x96\x9c"), b"\xe2\x96\x9c");
    }

    #[test]
    fn primary_filter_passes_utf8_block_characters_through() {
        // U+2590..U+259F encode as E2 96 90..9F: the continuation bytes
        // coincide with the C1 DCS (0x90), CSI (0x9b), ST (0x9c), OSC
        // (0x9d) codes. The Claude Code logo is drawn with them and
        // used to lose whole rows (issue seen on macOS startup).
        let mut filter = super::TerminalFilter::new();
        let logo = " ▐\x1b[48;2;0;0;0m▛████▜█\x1b[12G\x1b[1mClaude\x1b[19GCode"
            .as_bytes();
        assert_eq!(filter.feed(logo), logo);
        let row2 = "▝▜\x1b[48;2;0;0;0m█████\x1b[49m█▀\x1b[12GFable".as_bytes();
        assert_eq!(filter.feed(row2), row2);
        // Four-byte characters carry 0x9f-style bytes as well.
        assert_eq!(filter.feed("😀 ok".as_bytes()), "😀 ok".as_bytes());
    }

    #[test]
    fn primary_filter_utf8_character_split_across_reads() {
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\xe2\x96"), b"\xe2\x96");
        // 0x9c here is the last byte of U+259C, not a C1 ST.
        assert_eq!(filter.feed(b"\x9c rest"), b"\x9c rest");
    }

    #[test]
    fn primary_filter_drops_osc_title_with_utf8_payload_whole() {
        // OSC 0 with "✳" (E2 9C B3) in the title: the 0x9c continuation
        // byte used to terminate the string early and leak
        // "\xb3 Claude Code\x07" to the terminal.
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed("\x1b]0;✳ Claude Code\x07after".as_bytes());
        assert_eq!(out, b"after");
    }

    #[test]
    fn primary_filter_c1_after_complete_utf8_char_still_recognized() {
        // A standalone 0x9d following a finished character is still an
        // 8-bit OSC introducer and gets stripped up to its terminator.
        let mut filter = super::TerminalFilter::new();
        let out = filter.feed(b"\xc3\xa9\x9d0;evil\x07ok");
        assert_eq!(out, b"\xc3\xa9ok");
    }

    #[test]
    fn terminal_reply_detection_is_conservative() {
        let mut host = super::TerminalAppearance::new(false);
        assert!(host.host_input(b"\x1b[12;4R").is_empty());
        assert_eq!(host.host_input(b"\x1b[A"), b"\x1b[A");
    }

    fn cursor_replies(chunks: &[&[u8]], synthesize: bool) -> Vec<u8> {
        let mut parser = vt100::Parser::new(24, 80, 0);
        let mut requests = super::CursorRequestParser::default();
        let mut out = Vec::new();
        for chunk in chunks {
            out.extend(super::cursor_replies(
                &mut parser,
                &mut requests,
                chunk,
                synthesize,
            ));
        }
        out
    }

    #[test]
    fn cursor_request_is_answered_from_vt100_origin() {
        // CSI 6 n at the home position. The report is 1-based.
        assert_eq!(cursor_replies(&[b"\x1b[6n"], true), b"\x1b[1;1R");
    }

    #[test]
    fn cursor_request_uses_position_at_the_request() {
        // CUP is 1-based. Bytes after the request must not move the
        // reported position. "ab" leaves the cursor in column 3.
        assert_eq!(cursor_replies(&[b"\x1b[8;3H\x1b[6n"], true), b"\x1b[8;3R");
        assert_eq!(cursor_replies(&[b"ab\x1b[6ncd"], true), b"\x1b[1;3R");
        assert_eq!(
            cursor_replies(&[b"\x1b[6n\x1b[4;5H\x1b[6n"], true),
            b"\x1b[1;1R\x1b[4;5R"
        );
    }

    #[test]
    fn cursor_request_ignores_other_status_reports() {
        // CSI 5 n is device status, not the cursor. Extra digits,
        // a private prefix, or another parameter are not CSI 6 n.
        assert!(cursor_replies(&[b"\x1b[5n"], true).is_empty());
        assert!(cursor_replies(&[b"\x1b[16n"], true).is_empty());
        assert!(cursor_replies(&[b"\x1b[?6n"], true).is_empty());
        assert!(cursor_replies(&[b"\x1b[6;1n"], true).is_empty());
    }

    #[test]
    fn cursor_request_split_across_reads_is_answered_once() {
        assert_eq!(
            cursor_replies(&[b"\x1b[2;4H\x1b[6", b"n"], true),
            b"\x1b[2;4R"
        );
    }

    #[test]
    fn cursor_request_inside_osc_is_not_a_query() {
        assert!(cursor_replies(&[b"\x1b]0;\x1b[6n\x07"], true).is_empty());
        assert_eq!(
            cursor_replies(&[b"\x1b]0;title\x07\x1b[6n"], true),
            b"\x1b[1;1R"
        );
    }

    #[test]
    fn cursor_request_stays_silent_when_the_host_answers() {
        // Primary screen + passthrough forwards the query raw. A second
        // report from the vt100 model would race that reply. The cursor
        // still moves, so a later local answer uses that position.
        let mut parser = vt100::Parser::new(24, 80, 0);
        let mut requests = super::CursorRequestParser::default();
        let silent = super::cursor_replies(
            &mut parser,
            &mut requests,
            b"\x1b[3;3H\x1b[6n",
            false,
        );
        assert!(silent.is_empty());
        let answered =
            super::cursor_replies(&mut parser, &mut requests, b"\x1b[6n", true);
        assert_eq!(answered, b"\x1b[3;3R");
    }

    #[test]
    fn child_pty_receives_the_cursor_report() {
        let (read, write) = nix::unistd::pipe().unwrap();
        let mut io = super::IoLoop::new(
            write.as_raw_fd(),
            24,
            80,
            None,
            false,
            false,
            false,
        );
        let _ = io.handle_master_read(b"\x1b[4;2H\x1b[6n");
        drop(write);
        let mut buf = [0u8; 32];
        let n = nix::unistd::read(read.as_raw_fd(), &mut buf).unwrap();
        assert_eq!(&buf[..n], b"\x1b[4;2R");
    }

    #[test]
    fn host_answers_cursor_only_on_primary_passthrough() {
        assert!(super::host_answers_cursor_request(true, false, false));
        assert!(!super::host_answers_cursor_request(false, false, false));
        assert!(!super::host_answers_cursor_request(true, true, true));
        assert!(!super::host_answers_cursor_request(true, false, true));
        assert!(!super::host_answers_cursor_request(true, true, false));
    }

    #[test]
    fn primary_filter_drops_cursor_position_request() {
        let mut filter = super::TerminalFilter::new();
        assert_eq!(filter.feed(b"\x1b[6nvisible"), b"visible");
    }

    #[test]
    fn ground_state_plain_text() {
        assert!(ends_at_ground_state(b"hello world"));
    }

    #[test]
    fn ground_state_complete_csi() {
        // Complete SGR: \x1b[31m
        assert!(ends_at_ground_state(b"\x1b[31m"));
        // Complete 24-bit color
        assert!(ends_at_ground_state(b"\x1b[38;2;255;0;0mRed"));
    }

    #[test]
    fn ground_state_incomplete_csi() {
        // Ends mid-CSI (no final byte yet)
        assert!(!ends_at_ground_state(b"\x1b[38;2;255"));
        // Just ESC [
        assert!(!ends_at_ground_state(b"\x1b["));
        // Just ESC
        assert!(!ends_at_ground_state(b"\x1b"));
    }

    #[test]
    fn ground_state_text_then_incomplete() {
        assert!(!ends_at_ground_state(b"hello\x1b[31"));
    }

    #[test]
    fn ground_state_osc_complete() {
        // OSC terminated by BEL
        assert!(ends_at_ground_state(b"\x1b]0;title\x07"));
        // OSC terminated by ST (ESC \)
        assert!(ends_at_ground_state(b"\x1b]0;title\x1b\\"));
    }

    #[test]
    fn ground_state_osc_incomplete() {
        assert!(!ends_at_ground_state(b"\x1b]0;title"));
    }

    #[test]
    fn ground_state_empty() {
        assert!(ends_at_ground_state(b""));
    }

    #[test]
    fn ground_state_single_char_escape() {
        // ESC 7 (DECSC) is a complete single-char escape
        assert!(ends_at_ground_state(b"\x1b7"));
    }

    #[test]
    fn ground_state_scroll_region_reset() {
        // \x1b[r resets scroll margins — full CSI, ends at ground
        assert!(ends_at_ground_state(b"\x1b[r"));
        // Table border followed by scroll region reset
        assert!(ends_at_ground_state(
            b"\xe2\x94\x80\xe2\x94\x80\xe2\x94\x80\x1b[r"
        ));
    }

    #[test]
    fn allocated_pty_resolves_a_slave_device_path() {
        // macOS scopes its terminal file-ioctl grant to exactly this path.
        // If ptsname ever stopped resolving, the profile would silently
        // emit no terminal ioctl rule and agents could not enter raw mode.
        let pty = super::open().expect("openpty");
        let path = pty.slave_path().expect("slave path");
        assert!(
            path.starts_with("/dev/"),
            "unexpected slave device path: {}",
            path.display()
        );
        assert!(
            path.exists(),
            "slave device does not exist: {}",
            path.display()
        );
    }

    #[test]
    fn ground_state_cup_sequence() {
        // CUP (\x1b[row;colH) used to restore cursor position
        // after set_scroll_region — complete CSI, ends at ground.
        assert!(ends_at_ground_state(b"\x1b[12;1H"));
        assert!(ends_at_ground_state(b"\x1b[1;80H"));
    }

    #[test]
    fn drain_on_hup_without_status_bar_preserves_host_cursor_position() {
        let (master_read, master_write) = nix::unistd::pipe().unwrap();
        let (out_read, out_write) = nix::unistd::pipe().unwrap();

        let mut io = super::IoLoop::new(
            master_read.as_raw_fd(),
            24,
            80,
            None,
            false,
            false,
            false,
        );
        io.stdout = out_write.as_raw_fd();

        // Simulate a host terminal whose cursor is already partway down the
        // screen before the child runs (no status bar => prime_terminal did
        // not clear or home the screen).
        let mut host = vt100::Parser::new(24, 80, 0);
        host.process(b"\x1b[15;1H");
        assert_eq!(host.screen().cursor_position(), (14, 0));

        let _ = io.handle_master_read(b"Select [q]: q\r\n");
        super::write_all_raw(master_write.as_raw_fd(), b"bye\r\n");
        drop(master_write);

        let mut buf = [0u8; 256];
        io.drain_on_hup(&mut buf);
        drop(out_write);

        let mut captured = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match nix::unistd::read(out_read.as_raw_fd(), &mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => captured.extend_from_slice(&chunk[..n]),
            }
        }
        host.process(&captured);

        assert_eq!(
            host.screen().cursor_position(),
            (16, 0),
            "drain_on_hup without status bar must keep host cursor after child output"
        );
        assert_eq!(host.screen().rows(0, 80).nth(14).unwrap(), "Select [q]: q");
        assert_eq!(host.screen().rows(0, 80).nth(15).unwrap(), "bye");
    }

    #[test]
    fn reset_status_bar_scroll_region_uses_cup_when_active_and_noop_otherwise()
    {
        let (master_read, _master_write) = nix::unistd::pipe().unwrap();
        let (out_read, out_write) = nix::unistd::pipe().unwrap();
        let mut io = super::IoLoop::new(
            master_read.as_raw_fd(),
            24,
            80,
            None,
            false,
            false,
            true,
        );
        io.stdout = out_write.as_raw_fd();
        let _ = io.handle_master_read(b"line1\r\nline2\r\nhello");

        // Drain handle_master_read output so we inspect only the exit reset.
        let mut drain = [0u8; 256];
        let _ = nix::unistd::read(out_read.as_raw_fd(), &mut drain);

        io.reset_status_bar_scroll_region();
        drop(out_write);

        let mut captured = Vec::new();
        let mut chunk = [0u8; 64];
        loop {
            match nix::unistd::read(out_read.as_raw_fd(), &mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => captured.extend_from_slice(&chunk[..n]),
            }
        }
        assert_eq!(captured, b"\x1b[r\x1b[3;6H");

        // Without status bar, vt100 does not know the host terminal's starting
        // row, so reset_status_bar_scroll_region must emit nothing.
        let (out_read2, out_write2) = nix::unistd::pipe().unwrap();
        let mut io_no_bar = super::IoLoop::new(
            master_read.as_raw_fd(),
            24,
            80,
            None,
            false,
            false,
            false,
        );
        io_no_bar.stdout = out_write2.as_raw_fd();
        let _ = io_no_bar.handle_master_read(b"hello\r\n");
        let _ = nix::unistd::read(out_read2.as_raw_fd(), &mut drain);
        io_no_bar.reset_status_bar_scroll_region();
        drop(out_write2);

        let n = nix::unistd::read(out_read2.as_raw_fd(), &mut chunk).unwrap();
        assert_eq!(n, 0);
    }
}
