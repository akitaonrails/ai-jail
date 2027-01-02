// End-to-end tests for dependency caches on macOS: package managers are
// pointed at the jail-owned store, their downloads outlive a launch and what
// was built from them does not, nothing else in the store is writable, and the
// network and the package managers' own settings stay as they were.
//
// macOS-only (requires sandbox-exec); tests skip gracefully when a
// profile cannot be applied.
#![cfg(target_os = "macos")]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

mod common;

use common::{SANDBOX_RUN_LOCK, ai_jail, assert_ok};

struct Tree {
    root: PathBuf,
}

impl Tree {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "ai-jail-toolchain-caches-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        for dir in ["home", "xdg", "project"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        Self { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn store(&self) -> PathBuf {
        self.home().join(".local/share/ai-jail/cache")
    }

    fn global_config(&self, content: &str) {
        let config = self.root.join("xdg/ai-jail/config.toml");
        write(&config, content, 0o600);
        let dir = config.parent().unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
    }

    fn run(&self, flags: &[&str], script: &str) -> Output {
        self.run_command(Command::new(ai_jail()), flags, script)
    }

    fn run_command(
        &self,
        mut command: Command,
        flags: &[&str],
        script: &str,
    ) -> Output {
        let _lock = SANDBOX_RUN_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        command
            .args(["--no-status-bar", "--no-save-config", "--no-mise"])
            .arg("--exec")
            .args(flags)
            .args(["/bin/bash", "-c", script])
            .current_dir(self.root.join("project"))
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.root.join("xdg"));
        for var in [
            "XDG_DATA_HOME",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "http_proxy",
            "HTTP_PROXY",
        ] {
            command.env_remove(var);
        }
        command.output().expect("failed to spawn ai-jail")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A script for `sh -c` that becomes ai-jail. It prints the temporary directory
/// of that launch first, which is named after the process: `exec` keeps the id.
/// An earlier process with the same one can have left a directory there.
fn exec_with_tmpdir(before: &str) -> String {
    format!(
        "tmpdir=\"$(getconf DARWIN_USER_TEMP_DIR)ai-jail-$$\"; \
         rm -rf \"$tmpdir\"; echo \"$tmpdir\"; {before} exec \"$0\" \"$@\""
    )
}

/// A first run with a harness, at a terminal that `script` provides.
struct Onboarding {
    child: Child,
    output: Receiver<String>,
    /// What was printed since the last answer.
    text: String,
    tmpdir: PathBuf,
}

impl Onboarding {
    fn start(tree: &Tree, term: &str, args: &[&str]) -> Self {
        let bin = tree.root.join("bin");
        let harness = "#!/bin/sh\n[ -d \"$GOCACHE\" ] && echo started\n";
        write(&bin.join("claude"), harness, 0o755);
        let mut child = Command::new("/usr/bin/script")
            .args(["-q", "/dev/null", "/bin/sh", "-c"])
            .arg(exec_with_tmpdir("stty cols 120 rows 45;"))
            .arg(ai_jail())
            .args(["--no-status-bar", "--no-github"])
            .args(args)
            .current_dir(tree.root.join("project"))
            .env_clear()
            .env("HOME", tree.home())
            .env("XDG_CONFIG_HOME", tree.root.join("xdg"))
            .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
            .env("TERM", term)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let (sender, output) = channel();
        std::thread::spawn(move || {
            let mut buffer = [0; 4096];
            while let Ok(read @ 1..) = stdout.read(&mut buffer) {
                let text = String::from_utf8_lossy(&buffer[..read]);
                let _ = sender.send(text.into_owned());
            }
        });
        let mut run = Self {
            child,
            output,
            text: String::new(),
            tmpdir: PathBuf::new(),
        };
        run.wait_for(&["\n"]);
        let (tmpdir, rest) = run.text.split_once('\n').unwrap();
        run.tmpdir = tmpdir.trim().into();
        run.text = rest.into();
        run
    }

    /// The plain prompts, up to the last one. The launch is prepared by then.
    fn up_to(tree: &Tree, args: &[&str], last: &str) -> Self {
        let mut run = Self::start(tree, "dumb", args);
        loop {
            run.wait_for(&["[y/N/q] ", "cancel [q]: ", last]);
            if run.text.contains(last) {
                break;
            }
            run.answer("\n");
        }
        assert!(run.tmpdir.join("ai-jail-cache/go-build").is_dir());
        run
    }

    /// Read on. False at the end of the output.
    fn read(&mut self) -> bool {
        match self.output.recv_timeout(Duration::from_secs(20)) {
            Ok(more) => self.text += &more,
            Err(RecvTimeoutError::Disconnected) => return false,
            Err(RecvTimeoutError::Timeout) => {
                panic!("still waiting after {}", self.text)
            }
        }
        true
    }

    fn wait_for(&mut self, texts: &[&str]) {
        while !texts.iter().any(|text| self.text.contains(text)) {
            assert!(self.read(), "none of {texts:?} in {}", self.text);
        }
    }

    fn answer(&mut self, input: &str) {
        self.text.clear();
        let mut stdin = self.child.stdin.as_ref().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
    }

    fn kill(&self, signal: &str) {
        let (_, pid) = self.tmpdir.to_str().unwrap().rsplit_once('-').unwrap();
        let sent = Command::new("/bin/kill").args([signal, pid]).status();
        assert!(sent.unwrap().success());
    }

    /// The exit code. Nothing of the launch may be left by then.
    fn finish(mut self) -> (Option<i32>, String) {
        while self.read() {}
        let code = self.child.wait().unwrap().code();
        assert!(!self.tmpdir.exists(), "{:?}: {}", self.tmpdir, self.text);
        (code, std::mem::take(&mut self.text))
    }
}

/// A test that fails half way must not leave it waiting for an answer.
impl Drop for Onboarding {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn write(path: &Path, content: &str, mode: u32) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .unwrap();
}

/// Every place where downloads are kept, as the jail and the host see it.
const DOWNLOADS: &[(&str, &str)] = &[
    ("$CARGO_HOME/registry", "cargo/registry"),
    ("$CARGO_HOME/git", "cargo/git"),
    ("$GOPATH/pkg/mod", "go/pkg/mod"),
    ("$GOPATH/pkg/sumdb", "go/pkg/sumdb"),
    ("$npm_config_cache/_cacache", "npm/_cacache"),
    ("$YARN_GLOBAL_FOLDER/cache", "yarn/cache"),
];

#[test]
fn downloads_persist_in_the_jail_owned_store() {
    require_any_sandbox!();
    let tree = Tree::new("persist");
    // Reached through a link, as when `~/.local` is on another disk.
    let local = tree.root.join("local");
    std::fs::create_dir(&local).unwrap();
    std::os::unix::fs::symlink(&local, tree.home().join(".local")).unwrap();

    let each = |action: &str| -> String {
        DOWNLOADS
            .iter()
            .map(|(dir, _)| format!("dir=\"{dir}\"; {action} || exit 1; "))
            .collect()
    };
    let write = each("mkdir -p \"$dir\" && echo cached > \"$dir/item\"");
    assert_ok(&tree.run(&[], &write));
    for (_, dir) in DOWNLOADS {
        assert!(tree.store().join(dir).join("item").is_file(), "{dir}");
    }
    for host in [".cargo", "go", ".npm", "Library", ".cache"] {
        assert!(!tree.home().join(host).exists(), "{host}");
    }
    let read = tree.run(&[], &each("cat \"$dir/item\""));
    assert_eq!(assert_ok(&read), "cached\n".repeat(DOWNLOADS.len()));
}

/// These tools keep programs next to what they downloaded, so a later jail
/// would run them.
#[test]
fn what_a_tool_builds_lasts_for_one_launch() {
    require_any_sandbox!();
    let tree = Tree::new("session");
    let script = "for dir in \"$GOCACHE\" \"$UV_CACHE_DIR\" \"$DENO_DIR\" \
                    \"$npm_config_cache\"; do \
                    ls -A \"$dir\" | grep -v _cacache; \
                    case \"$dir\" in \"$TMPDIR\"/*) ;; *) echo \"$dir\";; esac; \
                    printf '#!/bin/sh\\necho ran\\n' > \"$dir/built\"; \
                    chmod +x \"$dir/built\"; \"$dir/built\" || exit 1; \
                  done; echo \"$GOCACHE\"";
    for _ in 0..2 {
        // The second launch finds nothing from the first one.
        let output = tree.run(&[], script);
        let stdout = assert_ok(&output);
        let (ran, cache) = stdout.trim().rsplit_once('\n').unwrap();
        assert_eq!(ran, "ran\nran\nran\nran");
        assert!(!Path::new(cache).exists(), "{cache}");
    }
    let mut stored: Vec<_> = std::fs::read_dir(tree.store())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    stored.sort();
    assert_eq!(stored, ["cargo", "go", "npm", "yarn"]);
    assert!(!tree.store().join("npm/built").exists());

    // Also when the command fails.
    let output =
        tree.run(&[], "touch \"$GOCACHE/built\"; echo $GOCACHE; exit 3");
    assert_eq!(output.status.code(), Some(3));
    let cache = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(cache.ends_with("/go-build"), "{cache}");
    assert!(!Path::new(&cache).exists(), "{cache}");
}

#[test]
fn nothing_else_in_the_store_is_writable() {
    require_any_sandbox!();
    let tree = Tree::new("scope");
    let output = tree.run(
        &[],
        "store=$(dirname \"$CARGO_HOME\"); \
         for file in \"$CARGO_HOME/config.toml\" \
           \"$CARGO_HOME/credentials.toml\" \"$GOPATH/item\" \
           \"$store/npm/item\" \"$store/item\"; \
         do (echo x > \"$file\") 2>/dev/null && echo \"$file\"; done; \
         for dir in \"$CARGO_HOME/bin\" \"$GOPATH/bin\" \"$GOPATH/pkg/bin\" \
           \"$store/npm/_npx\" \"$YARN_GLOBAL_FOLDER/store\" \
           \"$store/other\"; \
         do mkdir \"$dir\" 2>/dev/null && echo \"$dir\"; done; \
         mv \"$CARGO_HOME\" \"$store/npm/_cacache\" 2>/dev/null && echo moved; \
         : > \"$CARGO_HOME/.package-cache\" && echo locked",
    );
    assert_eq!(assert_ok(&output).trim(), "locked");
}

/// A later jail would run what an earlier one left in these places.
#[test]
fn the_store_keeps_dependencies_but_no_programs() {
    require_any_sandbox!();
    let tree = Tree::new("programs");
    let kept = [
        ("$GOPATH/pkg/mod/golang.org/x", "go/pkg/mod/golang.org/x"),
        (
            "$GOPATH/pkg/mod/cache/download/golang.org/x",
            "go/pkg/mod/cache/download/golang.org/x",
        ),
        ("$npm_config_cache/_cacache", "npm/_cacache"),
    ];
    let refused = [
        (
            "$GOPATH/pkg/mod/golang.org/toolchain@v0.0.1-go1.99.0",
            "go/pkg/mod/golang.org/toolchain@v0.0.1-go1.99.0",
        ),
        (
            "$GOPATH/pkg/mod/cache/download/golang.org/toolchain/@v",
            "go/pkg/mod/cache/download/golang.org/toolchain/@v",
        ),
    ];
    let make = |dirs: &[(&str, &str)]| -> String {
        dirs.iter()
            .map(|(dir, _)| format!("mkdir -p \"{dir}\" 2>/dev/null; "))
            .collect()
    };
    // For one session, a tool can still be sent elsewhere.
    let script = format!(
        "{}{}GOPATH=\"$TMPDIR/go\"; \
         mkdir -p \"$GOPATH/pkg/mod/golang.org/toolchain@v0\" && echo ok",
        make(&kept),
        make(&refused)
    );
    assert_eq!(assert_ok(&tree.run(&[], &script)).trim(), "ok");
    let store = tree.store();
    for (_, dir) in kept {
        assert!(store.join(dir).is_dir(), "{dir}");
    }

    // Making the store writable for another reason does not let them in.
    let script = format!("{} mkdir \"$CARGO_HOME/new\"", make(&refused));
    let map = ["--rw-map", store.to_str().unwrap()];
    assert_ok(&tree.run(&map, &script));
    for (_, dir) in refused {
        assert!(!store.join(dir).exists(), "{dir}");
    }
}

/// A jail can replace a directory it may write to, and one that can write to
/// `~/.local` can replace the whole store. Neither may decide what a later
/// launch can reach: the tool concerned gets no cache there.
#[test]
fn a_link_in_the_store_does_not_move_the_grant() {
    require_any_sandbox!();
    for (link, target, kept) in [
        ("npm", "private", "[go cargo]"),
        ("npm/_cacache", "private", "[go cargo]"),
        ("cargo/registry", "private", "[go npm]"),
        // Nothing there may stop the launch either.
        ("npm", "../xdg/ai-jail", "[go cargo]"),
        ("cargo/registry", "../xdg/ai-jail", "[go npm]"),
        ("npm", "missing", "[go cargo]"),
        ("", "private", "[]"),
    ] {
        let label = format!("{link} -> {target}");
        let tree = Tree::new("link");
        tree.global_config("");
        // The directories a link to the whole store would lead to.
        let private = tree.home().join("private");
        write(&private.join("item"), "secret\n", 0o600);
        write(&private.join("npm/item"), "secret\n", 0o600);
        let link = tree.store().join(link).components().collect::<PathBuf>();
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(tree.home().join(target), &link).unwrap();
        let output = tree.run(
            &[],
            "echo \"[${GOPATH:+go}${npm_config_cache:+ npm}\
             ${CARGO_HOME:+ cargo}]\"; \
             for dir in \"${npm_config_cache-}\" \"${CARGO_HOME-}/registry\" \
               \"$HOME/private\" \"$HOME/private/npm\"; do \
               cat \"$dir/item\" 2>/dev/null; \
               (echo x > \"$dir/new\") 2>/dev/null; \
             done; true",
        );
        assert_eq!(assert_ok(&output).trim(), kept, "{label}");
        assert!(!private.join("new").exists(), "{label}");
        assert!(!private.join("npm/new").exists(), "{label}");
        assert!(!tree.root.join("xdg/ai-jail/new").exists(), "{label}");
    }
}

#[test]
fn an_explicit_location_wins() {
    require_any_sandbox!();
    let tree = Tree::new("override");
    let file = tree.root.join("vars");
    write(&file, "GOPATH=/tmp/go\n", 0o600);
    let file = file.to_str().unwrap();
    for flags in [["--env", "GOPATH=/tmp/go"], ["--env-from-file", file]] {
        let output = tree.run(
            &flags,
            "echo \"$GOPATH\"; \
             mkdir \"$(dirname \"$CARGO_HOME\")/go/pkg\" 2>/dev/null \
               && echo \"store is writable\"; true",
        );
        assert_eq!(assert_ok(&output).trim(), "/tmp/go", "{flags:?}");
    }

    // Even at the path ai-jail would have used, the tool has the access that
    // the user gave it, not that of the cache.
    let npm = tree.store().join("npm");
    std::fs::create_dir_all(&npm).unwrap();
    let variable = format!("npm_config_cache={}", npm.display());
    let script = "echo \"$npm_config_cache\"; \
                  touch \"$npm_config_cache/new\" 2>/dev/null; true";
    let map = npm.to_str().unwrap();
    for (flags, writable) in [
        (vec!["--env", &variable], false),
        (vec!["--env", &variable, "--rw-map", map], true),
    ] {
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), map, "{flags:?}");
        assert_eq!(npm.join("new").exists(), writable, "{flags:?}");
    }

    // The tool goes back to its own directory, with the access of the map.
    let npm = tree.home().join(".npm");
    write(&npm.join("item"), "host\n", 0o644);
    let script = "echo \"[${npm_config_cache-}]\"; cat \"$HOME/.npm/item\"; \
                  touch \"$HOME/.npm/new\" 2>/dev/null; true";
    for (flag, writable) in [("--map", false), ("--rw-map", true)] {
        let output = tree.run(&[flag, npm.to_str().unwrap()], script);
        assert_eq!(assert_ok(&output).trim(), "[]\nhost", "{flag}");
        assert_eq!(npm.join("new").exists(), writable, "{flag}");
    }
}

/// Yarn can hard-link files from two directories into every project, so that a
/// change in one project shows up in another one. All its installs create the
/// first one, but need no file in it.
#[test]
fn yarn_shares_no_files_between_projects() {
    require_any_sandbox!();
    let tree = Tree::new("yarn");
    let output = tree.run(
        &[],
        "cd \"$YARN_GLOBAL_FOLDER\"; \
         mkdir -p index/00 index/ff && echo directories; \
         (echo x > index/00/file.dat) 2>/dev/null && echo index; \
         mkdir -p store/v1/00 2>/dev/null && echo store; true",
    );
    assert_eq!(assert_ok(&output).trim(), "directories");
}

/// ai-jail removes caches in the temporary directory by path, outside the
/// sandbox. A jail must not be able to aim that somewhere else.
#[test]
fn cleanup_stays_in_the_temporary_directory() {
    require_any_sandbox!();
    let tree = Tree::new("cleanup");
    let other = tree.root.join("other/ai-jail-cache/item");
    write(&other, "", 0o600);
    let output = tree.run(
        &[
            "--env",
            &format!("OTHER={}", tree.root.join("other").display()),
        ],
        "touch \"$TMPDIR/item\" || exit 1; \
         mv \"$TMPDIR\" moved 2>/dev/null && ln -s \"$OTHER\" \"$TMPDIR\" \
           && echo moved; \
         rm -rf \"$GOCACHE\" \"$(dirname \"$GOCACHE\")\"; \
         ln -s \"$OTHER/ai-jail-cache\" \"$(dirname \"$GOCACHE\")\"; \
         echo \"$GOCACHE\"",
    );
    let stdout = assert_ok(&output);
    assert!(!stdout.contains("moved"), "{stdout}");
    let cache = stdout.trim().strip_suffix("/go-build").unwrap();
    assert!(cache.ends_with("/ai-jail-cache"), "{cache}");
    assert!(!Path::new(cache).is_symlink(), "{cache}");
    assert!(other.exists());
}

/// Refused after the caches were created and before a command starts.
const REFUSED: &[&str] =
    &["--allow-host", "a.test", "--egress-log", "/nonexistent/log"];

/// Onboarding prepares the launch, caches included, for the user to review.
#[test]
fn onboarding_leaves_no_session_caches_behind() {
    require_any_sandbox!();
    let _lock = SANDBOX_RUN_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let refused = [REFUSED, &["claude"]].concat();
    let launch = "launch once [o], cancel [q]: ";
    let save = "Save this project profile? [y/N] ";
    for (args, last, answer, code) in [
        (&["claude"][..], launch, "q\n", 130),
        (&["claude"], launch, "\x03", 130),
        (&["claude"], launch, "\x04", 130),
        (&["configure", "claude"], save, "n\n", 130),
        (&["configure", "claude"], save, "\x03", 130),
        (&["configure", "claude"], save, "y\n", 0),
        (&refused, launch, "o\n", 1),
        // The caches are there for as long as the harness runs.
        (&["--no-network", "claude"], launch, "o\n", 0),
    ] {
        let tree = Tree::new("onboarding");
        let mut run = Onboarding::up_to(&tree, args, last);
        run.answer(answer);
        let (exit, text) = run.finish();
        assert_eq!(exit, Some(code), "{args:?} {answer:?}: {text}");
        let started = args.contains(&"--no-network");
        assert_eq!(text.contains("started\r\n"), started, "{text}");
    }

    for signal in ["-TERM", "-HUP"] {
        let tree = Tree::new("onboarding");
        let run = Onboarding::up_to(&tree, &["claude"], launch);
        run.kill(signal);
        let (exit, text) = run.finish();
        assert_eq!(exit, Some(130), "{signal}: {text}");
    }

    // Full screen: discard, save only, and a launch that is refused.
    for (args, keys, code) in [
        (
            &["claude"][..],
            &[("Configure ", "q"), ("Discard ", "d")][..],
            130,
        ),
        (
            &["claude"],
            &[
                ("Configure ", "q"),
                ("Discard ", "s"),
                ("OPEN GitHub ", "\t\r"),
            ],
            0,
        ),
        (
            &refused,
            &[("Configure ", "s"), ("OPEN GitHub ", "\t\r")],
            1,
        ),
    ] {
        let tree = Tree::new("onboarding-screen");
        let mut run = Onboarding::start(&tree, "xterm", args);
        for (text, key) in keys {
            run.wait_for(&[text]);
            run.answer(key);
        }
        let (exit, text) = run.finish();
        assert_eq!(exit, Some(code), "{args:?} {keys:?}: {text}");
        // Unlike the first one, the others prepared the launch.
        assert_eq!(tree.store().join("npm/_cacache").is_dir(), code != 130);
    }

    // A limit that macOS does not have is refused after preparing the launch.
    // The screen stays, and a signal ends it as before.
    let tree = Tree::new("onboarding-screen");
    let args = &["--rlimit", "nofile=100", "claude"];
    let mut run = Onboarding::start(&tree, "xterm", args);
    for (text, key) in [("Configure ", "s"), ("OPEN GitHub ", "\t\r")] {
        run.wait_for(&[text]);
        run.answer(key);
    }
    run.wait_for(&["explicit limits"]);
    assert!(tree.store().join("npm/_cacache").is_dir());
    assert!(!run.tmpdir.exists());
    run.kill("-TERM");
    run.finish();
}

#[test]
fn a_refused_launch_leaves_no_session_caches_behind() {
    require_any_sandbox!();
    // The second one is refused before that.
    let missing = &["--allow-host", "a.test", "--secret", "MISSING=a.test"];
    for (flags, created) in [(REFUSED, true), (missing, false)] {
        let tree = Tree::new("refused");
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &exec_with_tmpdir("")]).arg(ai_jail());
        let output = tree.run_command(command, flags, "echo started");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert_eq!(tree.store().join("npm/_cacache").is_dir(), created);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let tmpdir = stdout.trim();
        assert!(tmpdir.contains("/ai-jail-"), "{tmpdir}");
        assert!(!Path::new(tmpdir).exists(), "{tmpdir}");
    }
}

/// The user closes the directory that the session caches would be in.
#[test]
fn a_closed_session_directory_gets_no_caches() {
    require_any_sandbox!();
    for (flag, path) in [
        ("--deny-path", "$tmpdir/ai-jail-cache"),
        ("--mask", "$tmpdir/ai-jail-cache"),
        ("--mask", "$tmpdir/ai-jail-c*"),
        ("--map", "$tmpdir"),
    ] {
        let tree = Tree::new("closed-session");
        let before = format!("set -- {flag} \"{path}\" \"$@\";");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &exec_with_tmpdir(&before)])
            .arg(ai_jail());
        let output = tree.run_command(
            command,
            &[],
            "echo \"[${GOCACHE-}${UV_CACHE_DIR-}${DENO_DIR-}\
             ${npm_config_cache-}]\"; touch \"$CARGO_HOME/registry\"",
        );
        let stdout = assert_ok(&output);
        let (tmpdir, caches) = stdout.trim().split_once('\n').unwrap();
        assert_eq!(caches, "[]", "{flag} {path}");
        assert!(tree.store().join("cargo/registry").exists());
        assert!(!Path::new(tmpdir).exists(), "{flag} {path}");
    }
}

#[test]
fn a_link_is_not_used_as_the_temporary_directory() {
    require_any_sandbox!();
    let tree = Tree::new("tmpdir-link");
    let other = tree.root.join("other");
    std::fs::create_dir(&other).unwrap();
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", &exec_with_tmpdir("ln -s \"$OTHER\" \"$tmpdir\";")])
        .arg(ai_jail())
        .env("OTHER", &other);
    let output = tree.run_command(
        command,
        &["--env", &format!("OTHER={}", other.display())],
        "touch \"$TMPDIR/item\" \"$OTHER/item\" 2>/dev/null; \
         echo \"[${GOCACHE-}]\"",
    );
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let (link, cache) = stdout.trim().split_once('\n').unwrap();
    std::fs::remove_file(link).unwrap();
    assert_ok(&output);
    assert_eq!(cache, "[]");
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 0);
}

/// ai-jail says where a cache is. Which package manager runs, at which
/// version, and what happens when it does not match stay with the project.
#[test]
fn package_managers_keep_their_own_settings() {
    require_any_sandbox!();
    let tree = Tree::new("policy");
    // Names and values, except for the directory that every launch gets.
    let env = |flags: &[&str]| -> Vec<String> {
        let output = tree.run(flags, "env | grep -v ^TMPDIR=");
        let env = assert_ok(&output);
        env.lines().map(String::from).collect()
    };
    let without = env(&["--no-toolchains"]);
    let with = env(&[]);
    let changed: Vec<_> =
        without.iter().filter(|line| !with.contains(line)).collect();
    assert!(changed.is_empty(), "{changed:?}");
    let mut added: Vec<_> = with
        .iter()
        .filter(|line| !without.contains(line))
        .map(|line| line.split_once('=').unwrap().0)
        .collect();
    added.sort_unstable();
    assert_eq!(
        added,
        [
            "CARGO_HOME",
            "DENO_DIR",
            "GOCACHE",
            "GOPATH",
            "UV_CACHE_DIR",
            "YARN_GLOBAL_FOLDER",
            "npm_config_cache",
        ]
    );

    let script = "echo \"[${PNPM_HOME-}] [${pnpm_config_pm_on_fail-}]\"";
    assert_eq!(assert_ok(&tree.run(&[], script)).trim(), "[] []");
    let own = ["--env", "pnpm_config_pm_on_fail=error"];
    assert_eq!(assert_ok(&tree.run(&own, script)).trim(), "[] [error]");
}

#[test]
fn host_rust_binaries_run_but_stay_read_only() {
    require_any_sandbox!();
    let tree = Tree::new("rust");
    let tool = tree.home().join(".cargo/bin/tool");
    write(&tool, "#!/bin/sh\necho ran\n", 0o755);
    let token = tree.home().join(".cargo/credentials.toml");
    write(&token, "secret\n", 0o600);
    let output = tree.run(
        &[],
        // By name: mise looks for Rust in CARGO_HOME/bin, which is empty.
        "tool; \
         (echo x > \"$HOME/.cargo/bin/tool\") 2>/dev/null && echo WRITTEN; \
         cat \"$HOME/.cargo/credentials.toml\" 2>/dev/null; true",
    );
    assert_eq!(assert_ok(&output).trim(), "ran");
}

#[test]
fn a_writable_map_keeps_the_rust_binaries_writable() {
    require_any_sandbox!();
    let tree = Tree::new("rust-rw");
    let cargo = tree.home().join(".cargo");
    std::fs::create_dir_all(cargo.join("bin")).unwrap();
    let output = tree.run(
        &["--rw-map", cargo.to_str().unwrap()],
        "echo \"[${CARGO_HOME-}]\"; touch \"$HOME/.cargo/bin/new\"",
    );
    assert_eq!(assert_ok(&output).trim(), "[]");
}

#[test]
fn opting_out_leaves_the_environment_and_store_alone() {
    require_any_sandbox!();
    let script = "echo \"[${CARGO_HOME-}${GOPATH-}${npm_config_cache-}]\"; \
                  mkdir -p \"$HOME/.local/share/ai-jail/cache/npm/item\" \
                    2>/dev/null && echo written; true";
    let off = "no_toolchains = true\n";
    for (name, flags, global, project) in [
        ("flag", vec!["--no-toolchains"], "", ""),
        ("lockdown", vec!["--lockdown"], "", ""),
        ("global", vec![], off, ""),
        // A repository cannot turn the caches on, but it can turn them off.
        ("project", vec![], "", off),
    ] {
        let tree = Tree::new(&format!("opt-out-{name}"));
        tree.global_config(global);
        std::fs::write(tree.root.join("project/.ai-jail"), project).unwrap();
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), "[]", "{name}");
        assert!(!tree.store().exists(), "{name}");
        // Nor is a store from an earlier launch writable.
        std::fs::create_dir_all(tree.store().join("npm")).unwrap();
        let output = tree.run(&flags, script);
        assert_eq!(assert_ok(&output).trim(), "[]", "{name}");
    }

    // The host's own caches are in reach here.
    let tree = Tree::new("opt-out-home");
    let output = tree.run(&["--no-private-home"], "echo \"[${GOPATH-}]\"");
    assert_eq!(assert_ok(&output).trim(), "[]");
    assert!(!tree.store().exists());
}

#[test]
fn a_dry_run_names_the_caches_without_creating_them() {
    let tree = Tree::new("dry-run");
    let output = tree.run(&["--dry-run"], "true");
    let stdout = assert_ok(&output);
    for dir in ["cargo/registry", "go/pkg/mod", "npm/_cacache"] {
        let rule = format!(
            "(allow file-read* file-write* (subpath \"{}\"))",
            tree.store().join(dir).display()
        );
        assert!(stdout.contains(&rule), "{rule}\n{stdout}");
    }
    assert!(!tree.store().exists());

    // A cache that is skipped gets no rule.
    std::fs::create_dir_all(tree.store()).unwrap();
    std::os::unix::fs::symlink(tree.home(), tree.store().join("npm")).unwrap();
    let output = tree.run(&["--dry-run"], "true");
    let stdout = assert_ok(&output);
    let store = tree.store().display().to_string();
    assert!(
        stdout.contains(&format!("{store}/go/pkg/mod\"")),
        "{stdout}"
    );
    assert!(!stdout.contains(&format!("{store}/npm")), "{stdout}");
}

/// `no_toolchains = false` in a config from before macOS had caches was never
/// a choice about the network.
#[test]
fn choosing_toolchains_does_not_open_the_network() {
    require_any_sandbox!();
    let tree = Tree::new("offline");
    // Filtered egress is on exactly when the child is given the proxy.
    let run = |flags: &[&str]| {
        let output =
            tree.run(flags, "echo \"${GOPATH:+cache} ${http_proxy:+proxy}\"");
        assert_ok(&output).trim().to_string()
    };
    assert_eq!(run(&["--allow-host", "example.com"]), "cache proxy");
    assert_eq!(run(&[]), "cache");
    assert_eq!(run(&["--toolchains"]), "cache");
    tree.global_config("no_toolchains = false\n");
    assert_eq!(run(&[]), "cache");

    // The same choice in a saved profile, as a constraint and as a grant.
    tree.global_config("");
    assert_eq!(run(&["--save-config", "--toolchains"]), "cache");
    let mut profiles =
        std::fs::read_dir(tree.root.join("xdg/ai-jail/projects")).unwrap();
    let profile = profiles.next().unwrap().unwrap().path();
    let saved = std::fs::read_to_string(&profile).unwrap();
    assert!(saved.contains("no_toolchains = false"), "{saved}");
    assert_eq!(run(&[]), "cache");
    let approved = saved
        .replace("no_toolchains = false\n", "")
        .replace("[grants]", "[grants]\nno_toolchains = false")
        .replace("onboarding_complete = false", "onboarding_complete = true");
    assert!(approved.contains("[grants]\nno_toolchains"), "{approved}");
    write(&profile, &approved, 0o600);
    assert_eq!(run(&[]), "cache");
}
