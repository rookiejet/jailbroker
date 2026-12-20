#![allow(clippy::unwrap_used, clippy::expect_used)]

//! The daemon as a client sees it: bind, probe, run a plan, refuse one the policy does not admit.
//!
//! The daemon runs in dry-run mode here, which is the mode that exists for exactly this. It
//! skips the mounts and the jail, so the protocol, the prefix policy and the plan expansion are
//! exercised without root and without touching the host's mount table.

use std::{
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use serde_json::{Value, json};

/// Makes each daemon's directory unique within the suite, which runs its tests in parallel.
static NEXT: AtomicUsize = AtomicUsize::new(0);

/// How long anything in this suite waits for the daemon. It runs its daemons in parallel, and a
/// deadline that is comfortable in isolation is a flake under a loaded host.
const WAIT: Duration = Duration::from_secs(60);

/// A directory on this host that a plan can name as its writable root.
///
/// The daemon resolves a plan's paths before the policy matches them, so a writable root has to be
/// a path this host has, and a policy line specifies the resolved path rather than the one it
/// was written as. A suite that spells out a home directory is a suite for one machine, so the root
/// is made under the temporary directory and removed with the test that made it.
struct Workspace {
    path: PathBuf,
}

impl Workspace {
    /// Create one, resolved the way the daemon will resolve it.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "jailbroker-workspace-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).expect("a directory to name as a writable root");
        let path = path.canonicalize().expect("the writable root resolves");
        Self { path }
    }

    /// The path as a policy line and a plan carry it.
    fn path(&self) -> &str {
        self.path.to_str().expect("a path this host can spell")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A daemon running over a socket in a directory of its own.
struct Daemon {
    process: Child,
    socket: PathBuf,
    root: PathBuf,
    directory: PathBuf,
    log: Arc<Mutex<String>>,
}

impl Daemon {
    /// Start a dry-run daemon with these prefixes, as path and mode pairs.
    fn start(prefixes: &[(&str, &str)]) -> Self {
        let directory = std::env::temp_dir().join(format!(
            "jailbroker-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let root = directory.join("root");
        let socket = directory.join("jailbroker.sock");
        std::fs::create_dir_all(&directory).expect("a directory for the socket and the config");
        let group = current_group();
        let mut config = format!(
            "socket {}\ngroup {group}\nroot {} tmpfs\n",
            socket.display(),
            root.display()
        );
        for (path, mode) in prefixes {
            config.push_str(&format!("prefix {path} {mode}\n"));
        }
        let config_path = directory.join("jailbroker.conf");
        std::fs::write(&config_path, config).expect("a configuration file");

        // The daemon's log is collected rather than inherited: it is two processes, and what they
        // do or do not write is what says whether a request was handled by the one with privilege.
        let mut process = Command::new(env!("CARGO_BIN_EXE_jailbrokerd"))
            .arg("--config")
            .arg(&config_path)
            .arg("--dry-run")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the daemon starts");
        let log = Arc::new(Mutex::new(String::new()));
        let stderr = process.stderr.take().expect("a pipe for the daemon's log");
        std::thread::spawn({
            let log = Arc::clone(&log);
            move || {
                for line in BufReader::new(stderr).lines() {
                    let Ok(line) = line else { return };
                    if let Ok(mut log) = log.lock() {
                        log.push_str(&line);
                        log.push('\n');
                    }
                }
            }
        });
        let daemon = Self {
            process,
            socket,
            root,
            directory,
            log,
        };
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            if daemon.socket.exists() {
                return daemon;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the daemon did not bind its socket");
    }

    /// Everything the daemon's two processes have written so far.
    fn log(&self) -> String {
        self.log.lock().expect("the daemon's log").clone()
    }

    /// Wait for a line to appear in the daemon's log.
    fn wait_for_log(&self, needle: &str) -> String {
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            let log = self.log();
            if log.contains(needle) {
                return log;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("the daemon never logged {needle}:\n{}", self.log());
    }

    /// A connection to the daemon.
    fn connect(&self) -> Client {
        Client {
            stream: UnixStream::connect(&self.socket).expect("connecting to the daemon"),
            lines: None,
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if std::thread::panicking() {
            eprintln!("--- the daemon's log ---\n{}", self.log());
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// One connection, reading the daemon's events line by line.
struct Client {
    stream: UnixStream,
    lines: Option<BufReader<UnixStream>>,
}

impl Client {
    /// Send one request.
    fn send(&mut self, request: Value) {
        self.send_line(&request.to_string());
    }

    /// Send one line, whatever it holds.
    fn send_line(&mut self, line: &str) {
        let mut line = line.to_string();
        line.push('\n');
        self.stream
            .write_all(line.as_bytes())
            .expect("writing a request");
        self.stream.flush().expect("flushing a request");
    }

    /// Send bytes that are not a line at all.
    ///
    /// A write that fails is ignored. The daemon refuses a request as it fills. The rest of an
    /// oversized write goes to a connection it has already ended. That is its only answer.
    fn send_bytes(&mut self, bytes: &[u8]) {
        let _ = self.stream.write_all(bytes);
        let _ = self.stream.flush();
    }

    /// Whether the daemon has closed this connection.
    fn closed(&mut self) -> bool {
        self.stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a read timeout");
        let mut byte = [0_u8; 1];
        matches!(self.stream.read(&mut byte), Ok(0))
    }

    /// Read until the daemon closes the connection, and say whether it did.
    fn drained(&mut self) -> bool {
        self.stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .expect("a read timeout");
        let mut buffer = [0_u8; 8192];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) => return true,
                Ok(_) => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return false;
                }
                Err(_) => return true,
            }
        }
    }

    /// Read one event.
    fn event(&mut self) -> Value {
        if self.lines.is_none() {
            let clone = self.stream.try_clone().expect("cloning the connection");
            self.lines = Some(BufReader::new(clone));
        }
        let lines = self.lines.as_mut().expect("a reader");
        let mut line = String::new();
        let read = lines.read_line(&mut line).expect("reading an event");
        assert!(read > 0, "the daemon closed without an answer");
        serde_json::from_str(&line).expect("an event is JSON")
    }

    /// Read events until one of `kind` arrives.
    fn event_of(&mut self, kind: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            let event = self.event();
            if event["event"] == kind {
                return event;
            }
        }
        panic!("no {kind} event arrived");
    }
}

/// Ask for a small receive buffer on a connection.
///
/// What the daemon writes to a client fills that client's receive buffer, so a client that is not
/// reading backs up on it. Asking for a small one makes the daemon's queue fill fast, and keeps
/// a check on what the daemon does about a client that stopped reading from depending on how much
/// the kernel is willing to buffer for it.
#[allow(unsafe_code)]
fn shrink_receive_buffer(stream: &UnixStream) {
    use std::os::fd::AsRawFd;

    let size: libc::c_int = 4096;
    // SAFETY: setsockopt(2) reads one integer of this length and applies it to one socket.
    let code = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &size as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(code, 0, "a small receive buffer");
}

/// The name of the group this process belongs to, which the socket can be handed to without root.
fn current_group() -> String {
    let output = Command::new("id")
        .arg("-gn")
        .output()
        .expect("id -gn answers");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// A plan that mounts the whole host read-only and one writable root, as a client renders one.
fn plan(level: &str, writable: &[&str]) -> Value {
    json!({
        "v": 1,
        "op": "run",
        "id": "6f2c",
        "level": level,
        "cwd": std::env::temp_dir().to_string_lossy(),
        "base": "/",
        "masks": [
            {"path": std::env::temp_dir().to_string_lossy(), "mode": "1777", "owner": current_user()}
        ],
        "writable": writable,
        "hidden": [],
        "env": {"PATH": "/bin:/usr/bin"},
        "argv": ["/bin/sh", "-c", "make test"]
    })
}

/// The name of the user running the suite, for a mask owner that resolves.
fn current_user() -> String {
    let output = Command::new("id")
        .arg("-un")
        .output()
        .expect("id -un answers");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
fn a_probe_reports_the_versions_levels_and_prefixes() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut client = daemon.connect();
    client.send(json!({"v": 1, "op": "probe"}));
    let event = client.event();
    assert_eq!(event["event"], "probe");
    assert_eq!(event["v"], 1);
    assert_eq!(event["levels"], json!(["read", "workspace"]));
    assert_eq!(
        event["prefixes"],
        json!([
            {"path": "/", "mode": "ro"},
            {"path": workspace.path(), "mode": "rw"},
        ])
    );
}

#[test]
fn a_run_in_dry_run_mode_expands_the_plan_and_runs_nothing() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut client = daemon.connect();
    client.send(plan("workspace", &[workspace.path()]));
    let started = client.event_of("started");
    assert_eq!(started["dry_run"], true);
    assert!(
        started["mounts"].as_u64().unwrap_or(0) > 10,
        "the whole host expanded into mounts: {started}"
    );
    let error = client.event_of("error");
    assert_eq!(error["kind"], "dry-run");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("dry-run")
    );
    assert!(
        !daemon.root.exists(),
        "a dry run creates nothing, not even the root directory"
    );
}

#[test]
fn a_writable_root_the_policy_does_not_admit_is_refused_by_name() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro")]);
    let mut client = daemon.connect();
    client.send(plan("workspace", &[workspace.path()]));
    let error = client.event_of("error");
    assert_eq!(error["kind"], "policy");
    assert_eq!(error["id"], "6f2c");
    let message = error["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&format!("refuses {} at rw", workspace.path())),
        "{message}"
    );
    assert!(message.contains("prefix / grants ro"), "{message}");
}

#[test]
fn a_read_plan_that_names_a_writable_root_is_refused() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut client = daemon.connect();
    client.send(plan("read", &[workspace.path()]));
    let error = client.event_of("error");
    assert_eq!(error["kind"], "plan");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("read level mounts nothing read-write")
    );
}

#[test]
fn a_request_for_another_version_is_refused() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let mut client = daemon.connect();
    client.send(json!({"v": 99, "op": "probe"}));
    let error = client.event();
    assert_eq!(error["event"], "error");
    assert_eq!(error["kind"], "protocol");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("speaks version 1")
    );
}

#[test]
fn cancelling_a_request_that_is_not_running_is_refused() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let mut client = daemon.connect();
    client.send(json!({"v": 1, "op": "cancel", "id": "nope"}));
    let error = client.event();
    assert_eq!(error["kind"], "protocol");
    assert!(
        error["message"]
            .as_str()
            .unwrap_or_default()
            .contains("no running request")
    );
}

#[test]
fn a_second_daemon_on_the_same_socket_refuses_to_start() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let output = Command::new(env!("CARGO_BIN_EXE_jailbrokerd"))
        .arg("--config")
        .arg(daemon.directory.join("jailbroker.conf"))
        .arg("--dry-run")
        .output()
        .expect("the second daemon runs");
    assert!(!output.status.success());
    let complaint = String::from_utf8_lossy(&output.stderr);
    assert!(
        complaint.contains("another daemon is listening"),
        "{complaint}"
    );
}

#[test]
fn a_configuration_line_the_daemon_does_not_understand_stops_it() {
    let directory = std::env::temp_dir().join(format!("jailbroker-bad-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("a directory");
    let config = directory.join("jailbroker.conf");
    std::fs::write(
        &config,
        "root /var/db/x tmpfs\nprefix / ro\nmount /tmp ro\n",
    )
    .expect("a configuration file");
    let output = Command::new(env!("CARGO_BIN_EXE_jailbrokerd"))
        .arg("--config")
        .arg(&config)
        .arg("--dry-run")
        .output()
        .expect("the daemon runs");
    let _ = std::fs::remove_dir_all(&directory);
    assert!(!output.status.success());
    let complaint = String::from_utf8_lossy(&output.stderr);
    assert!(complaint.contains("jailbroker.conf:3"), "{complaint}");
    assert!(complaint.contains("unknown key 'mount'"), "{complaint}");
}

#[test]
fn the_socket_is_created_with_the_configured_mode() {
    use std::os::unix::fs::PermissionsExt;
    let daemon = Daemon::start(&[("/", "rw")]);
    let mode = std::fs::metadata(&daemon.socket)
        .expect("the socket exists")
        .permissions()
        .mode()
        & 0o777;
    // A dry run is not root. The owner stays the caller, but the mode is the one the protocol
    // promises: the group and nobody else.
    assert_eq!(mode, 0o660);
    assert!(Path::new(&daemon.socket).exists());
}

/// Requests that the process serving a client refuses, as a client would send them.
///
/// The parser refuses each line here. Some are not JSON. Some are not a request at all. The
/// rest are plans with a field outside what a request may contain. None of them may reach the
/// half of the daemon that can mount. A plan that is
/// merely *wrong* (a level that disagrees with its roots, a command with no words) is not here:
/// that is the doer's to refuse, and it is refused after the plan has arrived.
fn malformed() -> Vec<String> {
    let run = |body: &str| format!(r#"{{"v":1,"op":"run",{body}}}"#);
    let masks = (0..65)
        .map(|index| format!(r#"{{"path":"/var/tmp/{index}","mode":"1777","owner":"root"}}"#))
        .collect::<Vec<String>>()
        .join(",");
    let words = (0..300)
        .map(|_| "\"/bin/true\"")
        .collect::<Vec<&str>>()
        .join(",");
    vec![
        "not JSON at all".to_string(),
        "[]".to_string(),
        r#"{"op":"probe"}"#.to_string(),
        r#"{"v":9,"op":"probe"}"#.to_string(),
        r#"{"v":1,"op":"exec"}"#.to_string(),
        r#"{"v":1,"op":"cancel"}"#.to_string(),
        r#"{"v":1,"op":"run"}"#.to_string(),
        run(r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["/bin/true"],"mounts":[]"#),
        run(r#""id":"1","level":"read","cwd":"relative/path","base":"/","argv":["/bin/true"]"#),
        run(r#""id":"1","level":"read","cwd":"/tmp","base":"relative","argv":["/bin/true"]"#),
        run(
            r#""id":"1\njailbrokerd: a forged line","level":"read","cwd":"/tmp","base":"/","argv":["/bin/true"]"#,
        ),
        run(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["/bin/sh","-c","id\u0000"]"#,
        ),
        run(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["/bin/true"],"hidden":[{"path":"/var/tmp/\u0000","mode":"0555","owner":"root"}]"#,
        ),
        run(&format!(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["{}"]"#,
            "a".repeat(4100)
        )),
        run(&format!(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["/bin/true"],"masks":[{masks}]"#
        )),
        run(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":["/bin/true"],"env":{"TERM=xterm":"xterm"}"#,
        ),
        run(&format!(
            r#""id":"1","level":"read","cwd":"/tmp","base":"/","argv":[{words}]"#
        )),
    ]
}

#[test]
fn every_request_in_the_corpus_is_refused_and_the_doer_never_sees_one() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut client = daemon.connect();
    // The connection itself is logged, so the snapshot is taken after it.
    daemon.wait_for_log("session 0001");
    let before = daemon.log();

    for line in malformed() {
        client.send_line(&line);
        let event = client.event();
        assert_eq!(event["event"], "error", "for {line}");
    }

    // Both processes log what they do. The doer logs what it builds and the parser logs what
    // it forwards. A log that has not moved means no request was handled by either one.
    assert_eq!(
        daemon.log(),
        before,
        "a request from the corpus reached a process that acts on one"
    );

    // And the daemon is still serving. The corpus was refused, not fatal. A plan it does
    // accept is handled by the doer, and the log says so.
    client.send(plan("workspace", &[workspace.path()]));
    let started = client.event_of("started");
    assert_eq!(started["dry_run"], true);
    assert!(
        daemon
            .wait_for_log("dry run: mkdir")
            .contains("dry run: mount"),
        "the accepted plan did not reach the doer"
    );
}

#[test]
fn a_request_line_longer_than_the_daemon_carries_ends_the_connection() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let mut client = daemon.connect();
    let mut line = "a".repeat(2 * 1024 * 1024);
    line.push('\n');
    client.send_bytes(line.as_bytes());
    let event = client.event();
    assert_eq!(event["event"], "error");
    assert!(
        event["message"]
            .as_str()
            .expect("a message")
            .contains("longer than"),
        "{event}"
    );
    assert!(
        client.closed(),
        "the daemon kept a connection it cannot frame"
    );
}

#[test]
fn a_request_that_is_not_text_ends_the_connection() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let mut client = daemon.connect();
    client.send_bytes(b"{\"v\":1,\"op\":\"probe\"}\n\xff\xfe\n");
    // The first line is answered, and the second is not a request this daemon will read.
    let event = client.event();
    assert_eq!(event["event"], "probe", "{event}");
    let event = client.event();
    assert_eq!(event["event"], "error", "{event}");
    assert!(
        client.closed(),
        "the daemon kept a connection it cannot frame"
    );
}

#[test]
fn the_parser_is_in_capability_mode_with_only_what_it_serves_with() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let log = daemon.wait_for_log("capability mode with 5 descriptor(s)");
    // Five: the three standard streams, the listening socket and the link. A daemon
    // that grew a sixth would fail here rather than in a document nobody re-reads.
    assert!(log.contains("(the listening socket)"), "{log}");
    assert!(log.contains("(the link to the doer)"), "{log}");
    assert!(log.contains("(standard error)"), "{log}");
}

#[test]
fn two_connections_are_served_apart() {
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut first = daemon.connect();
    first.send(plan("workspace", &[workspace.path()]));
    let started = first.event_of("started");
    assert_eq!(started["id"], "6f2c");

    // The first connection still has an event on the way. The second sends a probe and must
    // read its own answer rather than the first one's traffic.
    let mut second = daemon.connect();
    second.send(json!({"v": 1, "op": "probe"}));
    let event = second.event();
    assert_eq!(event["event"], "probe", "{event}");

    let event = first.event_of("error");
    assert_eq!(event["id"], "6f2c", "{event}");
}

#[test]
fn a_client_that_stops_reading_is_let_go_rather_than_queued() {
    let daemon = Daemon::start(&[("/", "rw")]);
    let mut client = daemon.connect();
    shrink_receive_buffer(&client.stream);
    // More events than the connection's queue and its buffers hold together, asked for without ever
    // reading an answer. The daemon's reply is to end the connection: the alternative is a queue
    // that grows as fast as a client can ask, which is the client deciding how much memory the
    // daemon holds. A small plan makes each request cheap, and the count is what fills the queue.
    let small = json!({
        "v": 1,
        "op": "run",
        "id": "6f2c",
        "level": "read",
        "cwd": "/tmp",
        "base": "/tmp",
        "masks": [],
        "writable": [],
        "hidden": [],
        "env": {},
        "argv": ["/bin/true"]
    });
    for _ in 0..2000 {
        client.send_bytes(format!("{small}\n").as_bytes());
    }
    // The daemon reads what it has room for and then lets the connection go, saying so: what it
    // must not do is keep reading and queueing until the client is finished or the memory runs
    // out.
    assert!(
        daemon
            .wait_for_log("is not reading its events")
            .contains("run 6f2c at"),
        "the daemon never read a request, so nothing was asked of its queue"
    );
    assert!(
        client.drained(),
        "the daemon kept serving a client that stopped reading"
    );
}

#[test]
fn a_response_to_a_probe_is_the_parsers_own() {
    // The parser answers a probe out of the configuration it was handed, so a probe is served even
    // while the doer is busy: this asks for a probe while a plan's expansion is under way.
    let workspace = Workspace::new();
    let daemon = Daemon::start(&[("/", "ro"), (workspace.path(), "rw")]);
    let mut first = daemon.connect();
    first.send(plan("workspace", &[workspace.path()]));
    let mut second = daemon.connect();
    second.send(json!({"v": 1, "op": "probe"}));
    let event = second.event();
    assert_eq!(event["levels"], json!(["read", "workspace"]), "{event}");
}
