//! One client connection's session: the jails it has built, and everything they mounted.
//!
//! A session belongs to a connection. That keeps a second client out of the first one's jail.
//! A jail belongs to a plan: two commands that send the same plan are served by the jail that
//! already exists, and a plan that differs in the level or the roots gets its own tree.
//!
//! The session also holds what it is running, which is what makes a cancel possible: a command's
//! process group while it runs, and a flag that says the cancel is what ended it.

use std::{
    collections::HashMap,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use crate::{
    config::{Config, Network},
    error::{Error, Kind, Result},
    log,
    ops::{MASK_TMPFS_INODES, MASK_TMPFS_SIZE, MountPoint, Ops},
    plan::{Expansion, Level, Prepared, RunSpec, Source},
};

/// How many requests one session's audit record names before it counts the rest.
const RECORD_REQUESTS: usize = 16;

/// How much of a command's line the audit record keeps.
///
/// A log line is read by a person and by a log daemon with limited space for it. The
/// command is kept to its first bytes, and the record says how many bytes were dropped.
const RECORD_COMMAND_BYTES: usize = 512;

/// Who the daemon is running commands for: the client at the other end of the socket.
///
/// The name comes from the peer's uid, never from the request, so the socket cannot be used to run
/// a command as somebody else.
#[derive(Clone, Debug)]
pub(crate) struct Caller {
    /// The login name, which `jexec -u` resolves against the host's own accounts.
    pub(crate) name: String,
    /// The uid the peer connected as.
    pub(crate) uid: u32,
    /// Its primary gid.
    pub(crate) gid: u32,
}

/// A jail a plan has been built into.
#[derive(Clone, Debug)]
pub(crate) struct Jail {
    /// The jail's name.
    pub(crate) name: String,
    /// The root directory its mounts were made into.
    pub(crate) dir: PathBuf,
    /// How many mounts the tree was assembled from, for the log and the `started` event.
    pub(crate) count: usize,
    /// Paths the policy kept out of the base.
    pub(crate) clipped: Vec<String>,
}

/// Everything one connection builds and later takes apart.
#[derive(Debug)]
pub(crate) struct Session {
    id: u32,
    root: PathBuf,
    caller: Caller,
    /// Whether jails built by this session have network access, from the configuration.
    network: Network,
    built: Mutex<HashMap<crate::plan::PlanKey, Jail>>,
    next_jail: Mutex<usize>,
    running: Mutex<HashMap<String, Running>>,
    /// When the session opened, for the length reported in its record.
    opened: Instant,
    /// When it was last asked for work, which is what the idle timeout measures.
    last_activity: Mutex<Instant>,
    /// What it was asked to run, in order, for the record written when it closes.
    asked: Mutex<Vec<Ask>>,
    /// The jails it has built over its life, for the same record.
    ///
    /// Kept apart from what is built right now, because the idle timeout gives those back while
    /// the record of a session still has to say what it held.
    made: Mutex<Vec<Made>>,
}

/// One jail a session built, as described in its record.
#[derive(Clone, Debug)]
struct Made {
    /// The jail's name.
    name: String,
    /// How many mounts its tree was assembled from.
    count: usize,
    /// Paths the policy kept out of its base.
    clipped: Vec<String>,
}

/// One command a session was asked to run, as described in its audit record.
///
/// The command is the answer to "what was run here,": an audit is asking what ran. The record
/// keeps it rather than only counting requests. It is rendered on one line and cut to
/// [`RECORD_COMMAND_BYTES`], because the line goes to a log and not to a terminal.
#[derive(Clone, Debug)]
pub(crate) struct Ask {
    /// The request id the client chose, which correlates the record with its own events.
    pub(crate) id: String,
    /// The level the plan asked for.
    pub(crate) level: Level,
    /// The jail the command ran in, which ties the record to the mounts that were built for it.
    pub(crate) jail: String,
    /// What the command exited with, as the client was told: the code, or 128 plus a signal.
    pub(crate) status: i32,
    /// How long it ran.
    pub(crate) took: Duration,
    /// Whether a cancel is what ended it.
    pub(crate) canceled: bool,
    /// The command's arguments, joined on one line and cut to length.
    pub(crate) command: String,
}

impl Ask {
    /// Note one request from what the daemon has in hand.
    pub(crate) fn new(
        id: &str,
        level: Level,
        jail: &str,
        argv: &[String],
        status: i32,
        took: Duration,
        canceled: bool,
    ) -> Self {
        Self {
            id: id.to_string(),
            level,
            jail: jail.to_string(),
            status,
            took,
            canceled,
            command: command_line(argv),
        }
    }

    /// Whether this request ended in a way an operator reading a record would want counted.
    fn notable(&self) -> bool {
        self.canceled || self.status != 0
    }

    /// The whole of one request, on one line.
    pub(crate) fn line(&self) -> String {
        format!(
            "request {} at {} in {} exited {}{} after {} ms: {}",
            self.id,
            self.level.name(),
            self.jail,
            self.status,
            if self.canceled { " (canceled)" } else { "" },
            self.took.as_millis(),
            self.command
        )
    }
}

/// A command's arguments as one line: what a person and a log line can hold.
///
/// The arguments are what the client sent, so a newline in one of them would put the rest of a
/// record on a line of its own. Every character that is not text a terminal prints is replaced
/// rather than escaped, and what is past the limit is counted rather than kept.
fn command_line(argv: &[String]) -> String {
    let mut line = String::new();
    for (index, word) in argv.iter().enumerate() {
        if index > 0 {
            line.push(' ');
        }
        for character in word.chars() {
            line.push(if character.is_control() {
                ' '
            } else {
                character
            });
        }
        if line.len() > RECORD_COMMAND_BYTES {
            break;
        }
    }
    if line.len() <= RECORD_COMMAND_BYTES {
        return line;
    }
    // Cut to the byte limit on a character boundary, and say how many bytes were dropped: the
    // line is bounded in bytes regardless of the characters in the command.
    let mut cut = RECORD_COMMAND_BYTES;
    while cut > 0 && !line.is_char_boundary(cut) {
        cut -= 1;
    }
    let kept = &line[..cut];
    format!(
        "{kept}... ({} more byte(s))",
        line.len() - kept.len()
    )
}

/// One command this session is running.
#[derive(Debug)]
struct Running {
    /// The process group the command was started in, which is what a cancel signals. 0 while
    /// its jail is still being built and the command has not been spawned yet.
    pid: i32,
    /// Set when a cancel is what ended it, so the exit event can say so.
    canceled: Arc<AtomicBool>,
}

impl Session {
    /// Open a session whose trees live in their own directory under the configured root.
    pub(crate) fn open(id: u32, config: &Config, caller: Caller, ops: &dyn Ops) -> Result<Self> {
        let name = format!("{id:04x}");
        let root = config.root().join(&name);
        ops.create_directory(&root)?;
        // Only the daemon may access the tree. A writable root inside it is the caller's.
        // Everything else is the daemon's. A dry run does not create any of it. Permissions
        // are set only outside dry-run mode.
        if !ops.dry_run() {
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).map_err(
                |error| Error::os(Kind::Internal, format!("chmod {}", root.display()), error),
            )?;
        }
        log::note(format!(
            "session {name} for {} (uid {}, gid {}) at {}",
            caller.name,
            caller.uid,
            caller.gid,
            root.display()
        ));
        Ok(Self {
            id,
            root,
            caller,
            network: config.network(),
            built: Mutex::new(HashMap::new()),
            next_jail: Mutex::new(0),
            running: Mutex::new(HashMap::new()),
            opened: Instant::now(),
            last_activity: Mutex::new(Instant::now()),
            asked: Mutex::new(Vec::new()),
            made: Mutex::new(Vec::new()),
        })
    }

    /// The client this session runs commands for.
    pub(crate) fn caller(&self) -> &Caller {
        &self.caller
    }

    /// Note that the session did something, which is what the idle timeout measures from.
    fn touch(&self) {
        if let Ok(mut last) = self.last_activity.lock() {
            *last = Instant::now();
        }
    }

    /// How long this session has had nothing running and nothing asked for.
    ///
    /// Nothing while a command is running, because a client that is waiting for output is not idle.
    pub(crate) fn idle_for(&self) -> Option<Duration> {
        let since = match self.last_activity.lock() {
            Ok(last) => *last,
            Err(_) => return None,
        };
        let running = match self.running.lock() {
            Ok(running) => running.is_empty(),
            Err(_) => return None,
        };
        if running { Some(since.elapsed()) } else { None }
    }

    /// Note a request this session ran, for the record it writes when it closes.
    pub(crate) fn note(&self, ask: Ask) {
        if let Ok(mut asked) = self.asked.lock() {
            asked.push(ask);
        }
        self.touch();
    }

    /// This session's audit record: the caller and every command it ran.
    ///
    /// One line, written when the session closes, which is the one place an operator can read a
    /// session back from. The requests themselves are named by id here and described in full by the
    /// line each of them was logged on as it ended.
    pub(crate) fn record(&self) -> String {
        let made = match self.made.lock() {
            Ok(made) => made.clone(),
            Err(_) => Vec::new(),
        };
        let jails: Vec<String> = made
            .iter()
            .map(|jail| format!("{} with {} mount(s)", jail.name, jail.count))
            .collect();
        let clipped: Vec<String> = made
            .iter()
            .flat_map(|jail| jail.clipped.iter().cloned())
            .take(RECORD_REQUESTS)
            .collect();
        let asked = match self.asked.lock() {
            Ok(asked) => asked.clone(),
            Err(_) => Vec::new(),
        };
        let named: Vec<String> = asked
            .iter()
            .take(RECORD_REQUESTS)
            .map(|ask| ask.id.clone())
            .collect();
        let rest = asked.len().saturating_sub(named.len());
        let notable = asked.iter().filter(|ask| ask.notable()).count();
        let mut line = format!(
            "session {:04x}: audit: {} (uid {}, gid {}) open {} second(s), {} request(s): {}{}, \
             {} jail(s){}",
            self.id,
            self.caller.name,
            self.caller.uid,
            self.caller.gid,
            self.opened.elapsed().as_secs(),
            asked.len(),
            named.join(","),
            if rest > 0 {
                format!(" and {rest} more")
            } else {
                String::new()
            },
            jails.len(),
            if jails.is_empty() {
                String::new()
            } else {
                format!(" ({})", jails.join(", "))
            },
        );
        if notable > 0 {
            line.push_str(&format!(", {notable} that failed or was canceled"));
        }
        if !clipped.is_empty() {
            let total_clipped: usize = made.iter().map(|jail| jail.clipped.len()).sum();
            line.push_str(&format!(
                ", {} clipped: {}{}",
                total_clipped,
                clipped.join(","),
                if total_clipped > clipped.len() {
                    format!(" and {} more", total_clipped - clipped.len())
                } else {
                    String::new()
                }
            ));
        }
        line.push_str(&format!(", root {}", self.root.display()));
        line
    }

    /// Register a request the moment it arrives, before its jail is built, so a cancel or a
    /// disconnect that lands during the build is not lost.
    ///
    /// Returns the flag the worker checks after building, before spawning. A second registration
    /// under an id already in flight is refused: the daemon tracks requests by the client's id,
    /// and two commands under one id would overwrite each other's process group.
    pub(crate) fn register(&self, id: &str) -> Result<Arc<AtomicBool>> {
        let canceled = Arc::new(AtomicBool::new(false));
        match self.running.lock() {
            Ok(mut running) => {
                if running.contains_key(id) {
                    return Err(Error::new(
                        Kind::Protocol,
                        format!("a request with id {id} is already running on this connection"),
                    ));
                }
                running.insert(
                    id.to_string(),
                    Running {
                        pid: 0,
                        canceled: Arc::clone(&canceled),
                    },
                );
                Ok(canceled)
            }
            Err(_) => Err(internal("the running table is poisoned")),
        }
    }

    /// Record a command that has started. A cancel can then signal it.
    pub(crate) fn started(&self, id: &str, pid: i32, canceled: &Arc<AtomicBool>) {
        match self.running.lock() {
            Ok(mut running) => {
                running.insert(
                    id.to_string(),
                    Running {
                        pid,
                        canceled: Arc::clone(canceled),
                    },
                );
            }
            Err(_) => log::warn(format!("{id}: the running table is poisoned")),
        }
    }

    /// Note a command that has finished.
    pub(crate) fn finished(&self, id: &str) {
        if let Ok(mut running) = self.running.lock() {
            running.remove(id);
        }
        // The idle timeout runs from here, not from the start of the command. A session is not
        // idle while it is running something, however long that takes.
        self.touch();
    }

    /// The process group of a request this session is running, marked as canceled.
    ///
    /// A request whose jail is still being built has no group yet: marking it canceled is the
    /// whole of the answer, and the worker honours the mark before anything is spawned. Zero is
    /// returned for it, which the caller reads as "nothing to signal yet."
    pub(crate) fn cancel(&self, id: &str) -> Result<i32> {
        match self.running.lock() {
            Ok(running) => match running.get(id) {
                Some(entry) => {
                    entry.canceled.store(true, Ordering::SeqCst);
                    Ok(entry.pid)
                }
                None => Err(Error::new(
                    Kind::Protocol,
                    format!("no running request with id {id}"),
                )),
            },
            Err(_) => Err(internal("the running table is poisoned")),
        }
    }

    /// Stop everything this session is running.
    ///
    /// Groups are signalled before any of them is waited for. The signal cannot be caught. A
    /// session whose client has gone does not leave any processes of its own behind.
    pub(crate) fn stop(&self) {
        let running: Vec<Running> = match self.running.lock() {
            Ok(mut running) => running.drain().map(|(_, entry)| entry).collect(),
            Err(_) => Vec::new(),
        };
        for entry in running {
            entry.canceled.store(true, Ordering::SeqCst);
            // A request still being built has no group to signal (pid 0): the mark is what stops
            // it, honoured by its worker before anything is spawned.
            if entry.pid > 0
                && let Err(error) = kill_group(entry.pid)
            {
                log::warn(format!("session {:04x}: {error}", self.id));
            }
        }
    }

    /// The jail for this plan, built now if this session has not built it already.
    pub(crate) fn ensure(
        &self,
        prepared: &Prepared,
        expansion: &Expansion,
        ops: &dyn Ops,
    ) -> Result<Jail> {
        let key = prepared.key();
        let mut built = self.lock()?;
        if let Some(jail) = built.get(&key) {
            return Ok(jail.clone());
        }
        let index = {
            let mut next = self
                .next_jail
                .lock()
                .map_err(|_| internal("the jail counter is poisoned"))?;
            let index = *next;
            *next += 1;
            index
        };
        let dir = self.root.join(format!("j{index}"));
        let name = format!("jb-{:04x}-{index}", self.id);
        ops.create_directory(&dir)?;
        // The jail's own `devfs` is mounted by `jail(8)` when the jail starts, so its mount point
        // has to be there before that.
        ops.create_directory(&dir.join("dev"))?;

        let mounts = match self.apply(&dir, expansion, ops) {
            Ok(mounts) => mounts,
            Err(error) => {
                let _ = self.unwind(&dir, ops);
                return Err(error);
            }
        };
        if let Err(error) = ops.create_jail(&name, &dir, self.network) {
            let _ = self.unwind(&dir, ops);
            return Err(error);
        }
        let jail = Jail {
            name,
            dir,
            count: mounts.len(),
            clipped: expansion
                .clipped()
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
        };
        log::note(format!(
            "session {:04x}: jail {} for level {} over {} with {} mount(s)",
            self.id,
            jail.name,
            prepared.level().name(),
            jail.dir.display(),
            jail.count
        ));
        if let Ok(mut made) = self.made.lock() {
            made.push(Made {
                name: jail.name.clone(),
                count: jail.count,
                clipped: jail.clipped.clone(),
            });
        }
        built.insert(key, jail.clone());
        self.touch();
        Ok(jail)
    }

    /// Make every mount the expansion specifies, in order.
    fn apply(&self, dir: &Path, expansion: &Expansion, ops: &dyn Ops) -> Result<Vec<PathBuf>> {
        // The mount table is read once up front. The guard below checks what is already mounted.
        // Reading it per entry would read the kernel's table once per mount.
        let before = ops.mount_table()?;
        let mut made: Vec<(PathBuf, bool)> = Vec::new();
        let mut mounts = Vec::new();
        for entry in expansion.entries() {
            let target = dir.join(entry.path.strip_prefix("/").unwrap_or(&entry.path));
            // Whether this entry makes a `nullfs` mount, which is what the guard below cares about:
            // only a `nullfs` mount refuses to cover a vnode another one already covers.
            let nullfs = matches!(
                entry.source,
                Source::Nullfs { .. } | Source::NullfsFile { .. }
            );
            match &entry.source {
                Source::Nullfs { read_write } => {
                    // A `nullfs` mount refuses a source that is the directory its target already
                    // resolves to (`EDEADLK`, `nullfs_mount`). A parity mount inside a covering
                    // `nullfs` would be refused here. The exception is a host mount
                    // point: its source is the file system mounted there,
                    // not the directory the covering mount shows. The expansion names such a
                    // point on that basis.
                    if let Some(covering) =
                        covering_nullfs(&before, &made, dir, &entry.path, &target)
                    {
                        return Err(Error::new(
                            Kind::Plan,
                            format!(
                                "{} is inside the nullfs mount {}, and nullfs refuses a mount of \
                                 the directory that mount already shows",
                                entry.path.display(),
                                covering.display()
                            ),
                        ));
                    }
                    ops.create_directory(&target)?;
                    ops.mount_nullfs(&entry.path, &target, *read_write)?;
                }
                Source::Tmpfs { mode, uid, gid } => {
                    // A mask subtracts, so its mount point is not created for it. It must
                    // already be there. If it is not, the plan cannot be applied as asked.
                    if !ops.dry_run() && !target.is_dir() {
                        return Err(Error::new(
                            Kind::Plan,
                            format!(
                                "the mask {} has no directory to cover in the tree",
                                entry.path.display()
                            ),
                        ));
                    }
                    ops.mount_tmpfs(
                        &target,
                        *mode,
                        *uid,
                        *gid,
                        MASK_TMPFS_SIZE,
                        MASK_TMPFS_INODES,
                    )?;
                }
                Source::NullfsFile { read_write } => {
                    // The mount point has to be a file of the same kind as the source, so it is
                    // created as one: a `nullfs` mount of a file is a file mount.
                    if let Some(parent) = target.parent() {
                        ops.create_directory(parent)?;
                    }
                    ops.create_file(&target)?;
                    ops.mount_nullfs(&entry.path, &target, *read_write)?;
                }
                Source::Symlink { target: link } => {
                    if let Some(parent) = target.parent() {
                        ops.create_directory(parent)?;
                    }
                    ops.create_symlink(&target, link)?;
                    // A link is not a mount, so it is not one of the things to unmount later.
                    continue;
                }
                Source::Procfs => {
                    ops.create_directory(&target)?;
                    ops.mount_procfs(&target)?;
                }
            }
            made.push((target.clone(), nullfs));
            mounts.push(target);
        }
        if !ops.dry_run() {
            let table = ops.mount_table()?;
            for target in &mounts {
                if !table.iter().any(|mount| mount.target == *target) {
                    return Err(Error::new(
                        Kind::Mount,
                        format!("{} is not mounted after mounting it", target.display()),
                    ));
                }
            }
        }
        Ok(mounts)
    }

    /// Unmount what a half-built tree contains. A refusal part way through does not leave
    /// any mounts behind.
    fn unwind(&self, dir: &Path, ops: &dyn Ops) -> Result<()> {
        for target in ops.mounts_under(dir)? {
            ops.unmount(&target)?;
        }
        Ok(())
    }

    /// Run a command in a jail, as the caller.
    pub(crate) fn spawn(&self, jail: &Jail, prepared: &Prepared, spec: &RunSpec) -> Result<Child> {
        // `-u` resolves the user from the host's accounts before attaching, so a jail whose base
        // has no `/etc/passwd` still runs as the right uid; `-U` would look the
        // user up inside the jail instead. `-d` is the working directory, and the caller's
        // own environment is scrubbed to what the plan specifies: the login class supplies
        // the rest.
        let mut command = Command::new("/usr/sbin/jexec");
        command
            .arg("-u")
            .arg(&self.caller.name)
            .arg("-d")
            .arg(prepared.cwd())
            .arg(&jail.name)
            .args(&spec.argv)
            .env_clear()
            .envs(&spec.env)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Cancellation reaches the whole tree, the way meka kills a command it timed out: the
            // group leader is the command itself, which `jexec` reaches by `execvp`.
            .process_group(0);
        command.spawn().map_err(|error| {
            Error::os(
                Kind::Jail,
                format!("jexec into {} as {}", jail.name, self.caller.name),
                error,
            )
        })
    }

    /// Take the session apart: jails, mounts and trees.
    ///
    /// Anything that fails here is logged and carried on with, because a session that ends badly
    /// still has to give back as much as it can. The start-up sweep catches the rest.
    pub(crate) fn teardown(&self, ops: &dyn Ops) {
        self.release(ops);
        // Never remove a tree that still has a mount on it: removing through the mount would descend
        // into the host's own file system.
        match ops.mounts_under(&self.root) {
            Ok(leftovers) if leftovers.is_empty() => {
                if !ops.dry_run()
                    && let Err(error) = std::fs::remove_dir_all(&self.root)
                {
                    log::warn(format!("removing {}: {error}", self.root.display()));
                }
            }
            Ok(leftovers) => log::warn(format!(
                "leaving {} in place: {} mount(s) are still under it",
                self.root.display(),
                leftovers.len()
            )),
            Err(error) => log::warn(format!("reading the mount table: {error}")),
        }
        log::note(format!("session {:04x} closed", self.id));
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<crate::plan::PlanKey, Jail>>> {
        self.built
            .lock()
            .map_err(|_| internal("the jail table is poisoned"))
    }

    /// Give back the jails and their mounts, and keep the session's own directory.
    ///
    /// The idle timeout calls `release` on a session with nothing to do. It stops holding a tree
    /// of hundreds of mounts. A client that asks for work again has a jail built for it. The
    /// client does not have to be gone, and the session does not end.
    pub(crate) fn release(&self, ops: &dyn Ops) {
        let jails: Vec<Jail> = match self.built.lock() {
            Ok(mut built) => built.drain().map(|(_, jail)| jail).collect(),
            Err(_) => Vec::new(),
        };
        for jail in &jails {
            // Stop first: a command still finishing in the jail would hold it, and removing the
            // jail under a running command is what `jail -r` refuses. On the idle path nothing
            // is running, so this stops nothing; on a teardown path it is the same signal the
            // session's own stop already sent.
            if let Err(error) = ops.stop_jail(&jail.name) {
                log::warn(format!("stopping {}: {error}", jail.name));
            }
            if let Err(error) = ops.remove_jail(&jail.name) {
                log::warn(format!("removing {}: {error}", jail.name));
            }
        }
        for jail in &jails {
            if let Err(error) = self.unwind(&jail.dir, ops) {
                log::warn(format!("unmounting {}: {error}", jail.dir.display()));
            }
        }
    }
}

/// Kill a process group, which is what cancelling a request does.
///
/// A process descriptor is a tidier handle. This daemon uses the group anyway. Measured on this
/// host, closing a descriptor stops the process it names, not the processes that it started.
/// The signal goes to a shell's children through the group.
#[allow(unsafe_code)]
pub(crate) fn kill_group(pid: i32) -> Result<()> {
    // SAFETY: `kill` with a negative pid signals the process group whose id is that value, which is
    // the group the child was started in. SIGKILL cannot be caught, so the group cannot refuse it.
    let code = unsafe { libc::kill(-pid, libc::SIGKILL) };
    if code != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("killing the process group {pid}"),
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

fn internal(message: &str) -> Error {
    Error::new(Kind::Internal, message)
}

/// The covering `nullfs` mount that a parity mount would be refused for, if it would be refused.
///
/// A `nullfs` mount refuses a source that is the directory its target already resolves to
/// (`EDEADLK`, `nullfs_mount`). A parity mount inside a covering `nullfs` is refused there,
/// unless the entry's path is a host mount point of its own, because what it then mounts is the file
/// system mounted there, a different vnode from the directory the covering mount shows.
///
/// `made` carries what this call has mounted so far, which the table read before it does not have
/// yet.
fn covering_nullfs(
    table: &[MountPoint],
    made: &[(PathBuf, bool)],
    dir: &Path,
    path: &Path,
    target: &Path,
) -> Option<PathBuf> {
    if table.iter().any(|mount| mount.target == path) {
        return None;
    }
    table
        .iter()
        .filter(|mount| mount.kind == "nullfs")
        .map(|mount| mount.target.as_path())
        .chain(
            made.iter()
                .filter(|(_, nullfs)| *nullfs)
                .map(|(path, _)| path.as_path()),
        )
        .find(|covering| {
            *covering != target && covering.starts_with(dir) && target.starts_with(covering)
        })
        .map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_session() -> Session {
        let config = Config::parse(
            "jailbroker.conf",
            "root /var/db/jailbroker tmpfs\nprefix / ro\n",
        )
        .expect("a configuration");
        Session::open(
            0x1a,
            &config,
            Caller {
                name: "example".to_string(),
                uid: 1001,
                gid: 1001,
            },
            &crate::ops::DryRun,
        )
        .expect("a session")
    }

    #[test]
    fn a_command_is_recorded_as_one_line() {
        let argv: Vec<String> = ["sh", "-c", "printf 'a\nb'"]
            .iter()
            .map(|w| w.to_string())
            .collect();
        assert_eq!(command_line(&argv), "sh -c printf 'a b'");
    }

    #[test]
    fn a_command_past_the_limit_is_cut_and_counted() {
        let argv = vec!["sh".to_string(), "x".repeat(RECORD_COMMAND_BYTES * 2)];
        let line = command_line(&argv);
        assert!(line.ends_with("more byte(s))"), "{line}");
        assert!(line.len() < RECORD_COMMAND_BYTES * 2, "{line}");
    }

    #[test]
    fn a_duplicate_registration_is_refused_and_a_cancel_before_spawn_is_honoured() {
        let session = a_session();
        let canceled = session.register("6f2c").expect("the first registration");
        let error = session.register("6f2c").unwrap_err();
        assert!(error.message().contains("already running"), "{error}");
        // A cancel while the jail is still being built marks the request and signals nothing.
        assert_eq!(session.cancel("6f2c").expect("the cancel"), 0);
        assert!(canceled.load(Ordering::SeqCst));
        session.finished("6f2c");
        // And the id is free again once the request has ended.
        session.register("6f2c").expect("a fresh registration");
    }

    #[test]
    fn a_session_records_who_it_ran_for_and_what_it_ran() {
        let session = a_session();
        let ran = |id: &str, status: i32, canceled: bool| {
            session.note(Ask::new(
                id,
                Level::Read,
                "jb-001a-0",
                &["sh".to_string(), "-c".to_string(), "id".to_string()],
                status,
                Duration::from_millis(12),
                canceled,
            ));
        };
        ran("6f2c", 0, false);
        ran("6f2d", 137, true);

        let record = session.record();
        assert!(record.contains("session 001a: audit:"), "{record}");
        assert!(record.contains("example (uid 1001, gid 1001)"), "{record}");
        assert!(record.contains("2 request(s): 6f2c,6f2d"), "{record}");
        assert!(record.contains("1 that failed or was canceled"), "{record}");
        assert!(record.contains("root /var/db/jailbroker/001a"), "{record}");
    }

    #[test]
    fn a_record_keeps_the_requests_it_has_room_for_and_counts_the_rest() {
        let session = a_session();
        for index in 0..RECORD_REQUESTS + 3 {
            session.note(Ask::new(
                &format!("6f{index:02x}"),
                Level::Read,
                "jb-001a-0",
                &["true".to_string()],
                0,
                Duration::from_millis(1),
                false,
            ));
        }
        let record = session.record();
        assert!(
            record.contains(&format!("{} request(s):", RECORD_REQUESTS + 3)),
            "{record}"
        );
        assert!(record.contains("and 3 more"), "{record}");
    }

    #[test]
    fn a_request_line_says_what_ran_and_how_it_ended() {
        let ask = Ask::new(
            "6f2c",
            Level::Workspace,
            "jb-001a-1",
            &["sh".to_string(), "-c".to_string(), "make test".to_string()],
            0,
            Duration::from_millis(812),
            false,
        );
        assert_eq!(
            ask.line(),
            "request 6f2c at workspace in jb-001a-1 exited 0 after 812 ms: sh -c make test"
        );
    }

    #[test]
    fn a_covering_nullfs_refuses_a_directory_but_not_a_mount_point_of_its_own() {
        let root = Path::new("/var/db/jailbroker/0001/j0");
        let covered = root.join("data");
        let table = vec![
            // The host's own mount points, which is what "a mount point of its own" asks about.
            MountPoint {
                source: PathBuf::from("zfs"),
                target: PathBuf::from("/data"),
                kind: "zfs".to_string(),
            },
            MountPoint {
                source: PathBuf::from("zfs"),
                target: PathBuf::from("/data/jail_conf"),
                kind: "zfs".to_string(),
            },
            // And what the base put in the jail: a `nullfs` over `/data`, whose lower tree is what
            // a second mount at a parity path would resolve through.
            MountPoint {
                source: PathBuf::from("/data"),
                target: covered.clone(),
                kind: "nullfs".to_string(),
            },
        ];

        // A directory the covering mount already shows: mounting it again is the `EDEADLK` the
        // daemon refuses by name.
        assert_eq!(
            covering_nullfs(
                &table,
                &[],
                root,
                Path::new("/data/legacy"),
                &covered.join("legacy")
            ),
            Some(covered.clone())
        );
        // A file system mounted below it: the source is the file system mounted there, a different
        // vnode from the directory the covering mount shows, so nullfs accepts the mount.
        assert_eq!(
            covering_nullfs(
                &table,
                &[],
                root,
                Path::new("/data/jail_conf"),
                &covered.join("jail_conf")
            ),
            None
        );
    }

    #[test]
    fn a_mount_made_in_this_call_covers_what_a_later_entry_would_have_mounted() {
        let root = Path::new("/var/db/jailbroker/0001/j0");
        let made = vec![(root.join("data"), true)];
        assert_eq!(
            covering_nullfs(
                &[],
                &made,
                root,
                Path::new("/data/legacy"),
                &root.join("data/legacy")
            ),
            Some(root.join("data"))
        );
        // A mask is a `tmpfs`: it is not a `nullfs` vnode, so a `nullfs` mount inside one is
        // accepted.
        let masked = vec![(root.join("tmp"), false)];
        assert_eq!(
            covering_nullfs(&[], &masked, root, Path::new("/tmp/x"), &root.join("tmp/x")),
            None
        );
    }
}
