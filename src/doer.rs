//! The doer: the half of the daemon that may mount a file system and create a jail.
//!
//! It has no socket of its own and no free-form input. It reads a fixed-format message from the
//! parser. It answers with a message back. The privileged process never interprets client
//! bytes. Every request is a plan. Plans are resolved, checked against the prefix policy,
//! and applied here, where the host is.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::Child,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
};

use crate::{
    config::Config,
    error::{Error, Kind, Result},
    frame::{CHUNK_MAX, Message},
    link::Link,
    log,
    ops::{self, MountPoint, Ops},
    plan::{HostTree, Prepared, RunSpec},
    policy::Policy,
    protocol::Event,
    session::{Ask, Caller, Jail, Session},
    users::{Accounts, SystemAccounts},
};

/// How often the doer scans for idle sessions, at most.
///
/// The scan is cheap and does nothing when every session is busy. It runs on a tick short
/// against the idle timeout rather than at an exact deadline. The operator's idle timeout bounds
/// how long an idle session is retained. Precision to the second is not promised.
const IDLE_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// The host mount points the expansion is given, with the daemon's own left out.
///
/// The mount table lists everything mounted on the host. The daemon's own root is part of it:
/// the file system sessions are built on, and every mount made in one. A jail mirroring those
/// entries would show one session's tree inside another's. They are not offered to the expansion
/// at all.
fn host_mounts(root: &Path, table: Vec<MountPoint>) -> Vec<PathBuf> {
    table
        .into_iter()
        .map(|mount| mount.target)
        .filter(|target| !target.starts_with(root))
        .collect()
}

/// The doer, and everything a request needs.
pub(crate) struct Doer {
    /// The operator's configuration.
    config: Config,
    /// The prefix policy, built once from it.
    policy: Policy,
    /// The privileged operations, or the dry run that replaces them.
    ops: Box<dyn Ops + Send + Sync>,
    /// The host's accounts, for resolving the caller's uid into the name a command runs as.
    accounts: SystemAccounts,
    /// The link back to the parser, which is where every event goes.
    link: Arc<Link>,
    /// One session per connection the parser is serving, built when it first asks for work.
    sessions: Mutex<HashMap<u32, Arc<Session>>>,
    /// The threads streaming commands, so a session is taken apart only after they have stopped.
    workers: Mutex<HashMap<u32, Vec<JoinHandle<()>>>>,
}

/// Serve the parser's requests until it goes away, and then take everything apart.
pub(crate) fn serve(
    link: Link,
    config: Config,
    policy: Policy,
    ops: Box<dyn Ops + Send + Sync>,
    accounts: SystemAccounts,
) -> Result<()> {
    // This process stops when the parser's end of the link closes, not on a signal. The service
    // stops both processes at once. A doer that exited on the signal would leave the session's
    // mounts and jails behind. End of file instead takes them apart during a stop. Teardown
    // does not depend on the signal. `SIGKILL` is what the sweep is for.
    ignore_sigterm();
    let doer = Arc::new(Doer {
        config,
        policy,
        ops,
        accounts,
        link: Arc::new(link),
        sessions: Mutex::new(HashMap::new()),
        workers: Mutex::new(HashMap::new()),
    });
    doer.run()
}

impl Doer {
    /// Read requests until the parser goes away.
    fn run(self: &Arc<Self>) -> Result<()> {
        // A session that has nothing to do keeps holding a jail and the few hundred mounts under
        // it, so one thread watches for the ones whose client has stopped asking.
        std::thread::spawn({
            let doer = Arc::clone(self);
            move || doer.reap_idle()
        });
        while let Some(message) = self.link.recv()? {
            match message {
                Message::Run {
                    session,
                    uid,
                    gid,
                    pid,
                    spec,
                } => {
                    let doer = Arc::clone(self);
                    self.remember_worker(
                        session,
                        std::thread::spawn(move || doer.run_request(session, uid, gid, pid, *spec)),
                    );
                }
                Message::Cancel { session, id } => self.cancel(session, &id),
                Message::Close { session } => self.close(session),
                other => log::warn(format!("the parser sent {other:?}, which is not work")),
            }
        }
        log::note("the parser is gone, so the sessions are being taken apart");
        self.close_all();
        Ok(())
    }

    /// Run one plan, and stream what it does.
    fn run_request(self: &Arc<Self>, session: u32, uid: u32, gid: u32, pid: i32, spec: RunSpec) {
        // This comes before the session is opened, because a session opens a directory and its
        // refusal has to land before anything of the daemon's exists for the request.
        if let Err(error) = self.refuse_nesting(pid) {
            return report_event(&self.link, session, Event::error(spec.id.clone(), &error));
        }
        let session_state = match self.session(session, uid, gid) {
            Ok(state) => state,
            Err(error) => {
                return report_event(&self.link, session, Event::error(spec.id.clone(), &error));
            }
        };
        // Registration happens before the jail is built. A cancel or disconnect during the build
        // (seconds, for a whole-host plan) is honoured instead of answered with "not running."
        // The command does not start anyway. The flag is checked below, before anything runs.
        let canceled = match session_state.register(&spec.id) {
            Ok(flag) => flag,
            Err(error) => {
                return report_event(&self.link, session, Event::error(spec.id.clone(), &error));
            }
        };
        let built = match self.build(&session_state, &spec) {
            Ok(built) => built,
            Err(error) => {
                session_state.finished(&spec.id);
                log::note(format!(
                    "request {} at {} refused: {}",
                    spec.id,
                    spec.level.name(),
                    error.message()
                ));
                return report_event(&self.link, session, Event::error(spec.id.clone(), &error));
            }
        };
        if canceled.load(Ordering::SeqCst) {
            session_state.finished(&spec.id);
            return report_event(
                &self.link,
                session,
                Event::error(
                    spec.id.clone(),
                    &Error::new(
                        Kind::Protocol,
                        "the request was cancelled before it ran".to_string(),
                    ),
                ),
            );
        }
        if self.ops.dry_run() {
            report_event(&self.link, session, Event::Started {
                id: spec.id.clone(),
                jail: built.jail.name.clone(),
                mounts: built.jail.count,
                clipped: built.jail.clipped.clone(),
                dry_run: true,
            });
            session_state.finished(&spec.id);
            return report_event(
                &self.link,
                session,
                Event::error(
                    spec.id.clone(),
                    &Error::new(
                        Kind::DryRun,
                        "nothing was run: the daemon is in dry-run mode",
                    ),
                ),
            );
        }
        let child = match session_state.spawn(&built.jail, &built.prepared, &spec) {
            Ok(child) => child,
            Err(error) => {
                session_state.finished(&spec.id);
                log::note(format!(
                    "request {} at {} refused: {}",
                    spec.id,
                    spec.level.name(),
                    error.message()
                ));
                return report_event(&self.link, session, Event::error(spec.id.clone(), &error));
            }
        };
        self.stream(session, &spec, child, &built.jail, &session_state, canceled);
    }

    /// Refuse a request whose peer is a process inside a jail this daemon built.
    ///
    /// A command in one of this daemon's jails runs with the caller's uid and groups, and has
    /// every path the caller requested. Socket credentials do not separate it from the client
    /// that requested the jail. Only the jail does. From inside, a client could submit a plan
    /// built without the masks its own jail used. Those masks embody the client's promise about
    /// which paths the command cannot access.
    ///
    /// Placement uses the peer's prison, not its ancestry. A prison is inherited and cannot be
    /// shed. Ancestry changes: a process whose parent exits is reparented to `init`. A peer that
    /// cannot be placed is refused as well. A connection can remain open after its opener exits.
    /// A pid passed to a successor process does not identify the original requester.
    fn refuse_nesting(&self, pid: i32) -> Result<()> {
        let unplaced = |why: String| {
            Error::new(
                Kind::Policy,
                format!(
                    "the request is refused because where it came from cannot be established: {why}"
                ),
            )
        };
        if pid <= 0 {
            return Err(unplaced(
                "the kernel reported no process for the connection".to_string(),
            ));
        }
        let Some(id) = ops::jail_of_pid(pid)? else {
            return Err(unplaced(format!(
                "process {pid} is gone, and a connection outlives the process that opened it"
            )));
        };
        if id == 0 {
            return Ok(());
        }
        let Some(jail_root) = ops::jail_root_of(id)? else {
            return Err(unplaced(format!("jail {id} is gone")));
        };
        if ops::is_our_jail(self.config.root(), &jail_root) {
            return Err(Error::new(
                Kind::Policy,
                format!(
                    "the request came from inside {}, a jail this daemon built, so it is refused: a \
                     command in a jail does not get a second one",
                    jail_root.display()
                ),
            ));
        }
        Ok(())
    }

    /// Resolve a plan, expand it, and build or find the jail it describes.
    fn build(&self, session: &Session, spec: &RunSpec) -> Result<Built> {
        let tree = self.tree()?;
        let prepared = Prepared::new(spec, &self.policy, &self.accounts, &tree)?;
        let expansion = prepared.expand(&tree)?;
        let jail = session.ensure(&prepared, &expansion, self.ops.as_ref())?;
        Ok(Built { prepared, jail })
    }

    /// The host as the expansion reads it, with the daemon's own mounts left out.
    fn tree(&self) -> Result<HostTree> {
        Ok(HostTree::new(host_mounts(
            self.config.root(),
            self.ops.mount_table()?,
        )))
    }

    /// The session for a connection. Created on first use, when the connection first has work.
    fn session(&self, id: u32, uid: u32, gid: u32) -> Result<Arc<Session>> {
        let mut sessions = self
            .sessions
            .lock()
            .map_err(|_| internal("the session table is poisoned"))?;
        if let Some(session) = sessions.get(&id) {
            // The uid comes from the kernel's own report about the socket, so a session that
            // disagrees with it is this daemon's defect rather than a client's.
            if session.caller().uid != uid {
                return Err(Error::new(
                    Kind::Internal,
                    format!(
                        "session {id:04x} was opened for uid {} and is asked for by uid {uid}",
                        session.caller().uid
                    ),
                ));
            }
            return Ok(Arc::clone(session));
        }
        // The name is resolved here rather than in the parser, which is in capability mode and has
        // no name service to ask.
        let name = self.accounts.name(uid).ok_or_else(|| {
            Error::new(
                Kind::Policy,
                format!("uid {uid} has no account, so there is no user to run a command as"),
            )
        })?;
        let session = Arc::new(Session::open(
            id,
            &self.config,
            Caller { name, uid, gid },
            self.ops.as_ref(),
        )?);
        sessions.insert(id, Arc::clone(&session));
        Ok(session)
    }

    /// Stop a request that is running.
    fn cancel(&self, session: u32, id: &str) {
        let state = self
            .sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(&session).map(Arc::clone));
        let pid = match state {
            Some(state) => state.cancel(id),
            None => Err(no_such_request(id)),
        };
        match pid {
            Ok(0) => {
                // No group yet: the request is still being built, and the mark the session set is
                // honoured by its worker before anything is spawned.
                log::note(format!("cancel {id}: marked before its jail was built"));
            }
            Ok(pid) => {
                log::note(format!("cancel {id}: killing the process group {pid}"));
                if let Err(error) = crate::session::kill_group(pid) {
                    log::warn(format!("cancel {id}: {error}"));
                }
            }
            Err(error) => {
                report_event(&self.link, session, Event::error(id.to_string(), &error))
            }
        }
    }

    /// Take a session apart, and say so.
    fn close(&self, session: u32) {
        let state = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut sessions| sessions.remove(&session));
        if let Some(state) = state {
            // Stop what is running, wait for the threads streaming it, and only then unmount: a
            // teardown that ran while a worker was still mounting would unmount out from under it.
            state.stop();
            self.join_workers(session);
            log::note(state.record());
            state.teardown(self.ops.as_ref());
        }
        self.report_gone(session);
    }

    /// Release the jails of every session idle for the timeout.
    ///
    /// The connection remains open. A slow client keeps its session. Its next command builds a jail
    /// again. The parser alone decides when a client has been silent long enough to disconnect.
    fn reap_idle(self: &Arc<Self>) {
        let idle = self.config.idle();
        loop {
            std::thread::sleep(idle.min(IDLE_TICK));
            for session in self.idle_sessions(idle) {
                let state = self
                    .sessions
                    .lock()
                    .ok()
                    .and_then(|sessions| sessions.get(&session).map(Arc::clone));
                let Some(state) = state else { continue };
                // A request that arrived while this thread was deciding is what makes it busy
                // again, and then there is nothing to give back.
                if state.idle_for().is_none_or(|quiet| quiet < idle) {
                    continue;
                }
                log::note(format!(
                    "session {session:04x}: nothing running for {} second(s), so its jails are \
                     given back",
                    idle.as_secs()
                ));
                state.release(self.ops.as_ref());
            }
        }
    }

    /// The sessions that have had nothing running for the idle timeout.
    fn idle_sessions(&self, idle: std::time::Duration) -> Vec<u32> {
        let sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(_) => return Vec::new(),
        };
        idle_of(&sessions, idle)
    }

    /// Take every session apart, for a daemon that is stopping.
    fn close_all(&self) {
        let sessions: Vec<(u32, Arc<Session>)> = match self.sessions.lock() {
            Ok(mut sessions) => sessions.drain().collect(),
            Err(_) => Vec::new(),
        };
        for (_, state) in &sessions {
            state.stop();
        }
        for (session, state) in &sessions {
            self.join_workers(*session);
            state.teardown(self.ops.as_ref());
        }
    }

    /// Stream a command's output as events, and then its exit status.
    fn stream(
        self: &Arc<Self>,
        session: u32,
        spec: &RunSpec,
        mut child: Child,
        jail: &Jail,
        state: &Session,
        canceled: Arc<AtomicBool>,
    ) {
        let id = spec.id.as_str();
        // The command is noted as running before the client is told it started, so a cancel that
        // arrives the moment the started event does cancels something rather than being refused as
        // a request that is in fact running. The flag is the one registered when the request
        // arrived, so a cancel during the build and one during the run are the same mark.
        let started_at = std::time::Instant::now();
        match i32::try_from(child.id()) {
            Ok(pid) => state.started(id, pid, &canceled),
            Err(_) => log::warn(format!(
                "{id}: the kernel gave a pid this daemon cannot hold"
            )),
        }
        report_event(&self.link, session, Event::Started {
            id: id.to_string(),
            jail: jail.name.clone(),
            mounts: jail.count,
            clipped: jail.clipped.clone(),
            dry_run: false,
        });
        // Both pipes are read by their own thread: a command that fills one while this thread waits
        // on the other would deadlock.
        let pipes: [(Option<Box<dyn std::io::Read + Send>>, bool); 2] = [
            (
                child
                    .stdout
                    .take()
                    .map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>),
                false,
            ),
            (
                child
                    .stderr
                    .take()
                    .map(|pipe| Box::new(pipe) as Box<dyn std::io::Read + Send>),
                true,
            ),
        ];
        let readers: Vec<JoinHandle<()>> = pipes
            .into_iter()
            .filter_map(|(pipe, is_error)| {
                let pipe = pipe?;
                let link = Arc::clone(&self.link);
                let id = id.to_string();
                Some(std::thread::spawn(move || {
                    copy_output(&link, session, &id, pipe, is_error)
                }))
            })
            .collect();
        let status = child.wait();
        if canceled.load(Ordering::SeqCst) {
            // A cancel that landed between the build check and the spawn is honoured here: the
            // group is already signalled by the cancel itself.
            let _ = crate::session::kill_group(child.id() as i32);
        }
        for reader in readers {
            let _ = reader.join();
        }
        state.finished(id);
        let status = match status {
            Ok(status) => exit_status(&status),
            Err(error) => {
                log::warn(format!("waiting for {id}: {error}"));
                1
            }
        };
        let canceled = canceled.load(Ordering::SeqCst);
        // What was run, for whose benefit, and what came of it: the line an audit reads, and the
        // entry the session's own record is built from.
        let ask = Ask::new(
            id,
            spec.level,
            &jail.name,
            &spec.argv,
            status,
            started_at.elapsed(),
            canceled,
        );
        log::note(ask.line());
        state.note(ask);
        report(&self.link, session, Event::Exit {
            id: id.to_string(),
            status,
            canceled,
        });
    }

    /// Remember a worker thread, forgetting the ones that have already finished.
    fn remember_worker(&self, session: u32, worker: JoinHandle<()>) {
        match self.workers.lock() {
            Ok(mut workers) => {
                let session_workers = workers.entry(session).or_default();
                session_workers.retain(|worker| !worker.is_finished());
                session_workers.push(worker);
            }
            Err(_) => log::warn("the worker table is poisoned"),
        }
    }

    /// Wait for a session's worker threads, which is what makes its teardown safe.
    fn join_workers(&self, session: u32) {
        let workers = match self.workers.lock() {
            Ok(mut workers) => workers.remove(&session),
            Err(_) => None,
        };
        for worker in workers.unwrap_or_default() {
            let _ = worker.join();
        }
    }

    /// Tell the parser a session is taken apart.
    fn report_gone(&self, session: u32) {
        if let Err(error) = self.link.send(&Message::Gone { session }) {
            log::warn(format!("session {session:04x}: {error}"));
        }
    }
}

/// A plan that checked out, with the jail built for it.
struct Built {
    prepared: Prepared,
    jail: Jail,
}

/// Send one event, and say nothing when the parser is gone: its read loop is what notices that, and
/// there is nothing to retry.
fn report(link: &Link, session: u32, event: Event) {
    if let Err(error) = link.send(&Message::Event { session, event }) {
        log::warn(format!("session {session:04x}: {error}"));
    }
}

/// Send one event, after making it safe to encode on the link.
///
/// The link encoder cuts an oversized error message or clipped list rather than refusing it (see
/// `frame::bounded_event`), so every event the doer reports crosses as sent.
fn report_event(link: &Link, session: u32, event: Event) {
    report(link, session, event);
}

/// Carry a command's output to the client in chunks.
///
/// Chunks end at a newline when one is present. Clients reading events read lines. A command
/// printing a longer line sends it in pieces instead of retaining it in this process's memory.
/// The wire carries text. Each piece is what [`Carry`] makes of it. A character split across two
/// chunks is held back instead of replaced.
fn copy_output(link: &Link, session: u32, id: &str, pipe: impl std::io::Read, is_error: bool) {
    let mut reader = BufReader::with_capacity(CHUNK_MAX, pipe);
    let mut carry = Carry::default();
    loop {
        let chunk = match reader.fill_buf() {
            Ok([]) => break,
            Ok(chunk) => chunk,
            Err(error) => {
                log::warn(format!("{id}: reading its output: {error}"));
                return;
            }
        };
        let take = match chunk.iter().position(|byte| *byte == b'\n') {
            Some(at) => at + 1,
            None => chunk.len().min(CHUNK_MAX),
        };
        send_output(link, session, id, is_error, carry.take(&chunk[..take]));
        reader.consume(take);
    }
    // The stream ends here, mid-character. The command never finished that character. It is
    // replaced, because a stream ending inside a character has said all it will say.
    send_output(link, session, id, is_error, carry.flush());
}

/// Send one piece of a command's output, and nothing at all for an empty piece.
///
/// A piece is sent in pieces of at most [`CHUNK_MAX`] bytes. Bytes a command wrote can expand
/// when invalid bytes are replaced (one byte becomes the three of U+FFFD). A reader-bounded piece
/// is not text-bounded until it is cut here, on a character boundary. Splitting instead
/// of refusing keeps the client stream intact.
fn send_output(link: &Link, session: u32, id: &str, is_error: bool, data: String) {
    if data.is_empty() {
        return;
    }
    for piece in split_pieces(&data) {
        send_piece(link, session, id, is_error, piece.to_string());
    }
}

/// Cut `data` into pieces of at most [`CHUNK_MAX`] bytes, on character boundaries.
fn split_pieces(data: &str) -> Vec<&str> {
    if data.len() <= CHUNK_MAX {
        return vec![data];
    }
    let mut pieces = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let mut end = (start + CHUNK_MAX).min(data.len());
        while end > start && !data.is_char_boundary(end) {
            end -= 1;
        }
        pieces.push(&data[start..end]);
        start = end;
    }
    pieces
}

/// Send one bounded piece of a command's output.
fn send_piece(link: &Link, session: u32, id: &str, is_error: bool, data: String) {
    let event = if is_error {
        Event::Stderr {
            id: id.to_string(),
            data,
        }
    } else {
        Event::Stdout {
            id: id.to_string(),
            data,
        }
    };
    report(link, session, event);
}

/// The text of one piece of a command's output, holding back a character it split.
///
/// A command writes bytes, and the wire carries text. Both cannot be reconciled at every
/// boundary. A multi-byte character straddling two pipe reads would be replaced by the replacement
/// character in both reads, corrupting the line for a client. Holding incomplete bytes until the
/// rest of the character arrives keeps the reassembled stream identical to what the command
/// wrote. Bytes that are not text at all are not held back. They are replaced where they are,
/// because binary output is not a request to stop.
#[derive(Debug, Default)]
struct Carry {
    /// Bytes of a character whose rest has not been read yet, at most three.
    pending: Vec<u8>,
}

impl Carry {
    /// The text this piece makes, once what came before it is joined to it.
    fn take(&mut self, bytes: &[u8]) -> String {
        let mut piece = std::mem::take(&mut self.pending);
        piece.extend_from_slice(bytes);
        let mut text = String::with_capacity(piece.len());
        let mut rest = piece.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    text.push_str(valid);
                    break;
                }
                Err(error) => {
                    let valid = error.valid_up_to();
                    // Everything before the error is text by definition of `valid_up_to`.
                    text.push_str(&String::from_utf8_lossy(&rest[..valid]));
                    match error.error_len() {
                        // A sequence that cannot be a character at all: it stands for one
                        // replacement character, and the bytes after it are read as usual.
                        Some(invalid) => {
                            text.push(char::REPLACEMENT_CHARACTER);
                            rest = &rest[valid + invalid..];
                        }
                        // The rest of a character the command has not written yet.
                        None => {
                            self.pending = rest[valid..].to_vec();
                            break;
                        }
                    }
                }
            }
        }
        text
    }

    /// What is left when the command has stopped writing.
    fn flush(&mut self) -> String {
        let pending = std::mem::take(&mut self.pending);
        String::from_utf8_lossy(&pending).to_string()
    }
}

/// The status a client sees: the exit code, or 128 plus the signal that ended it.
fn exit_status(status: &std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    use std::os::unix::process::ExitStatusExt;
    status.signal().map_or(1, |signal| 128 + signal)
}

/// The refusal for a cancel whose request this session is not running.
fn no_such_request(id: &str) -> Error {
    Error::new(Kind::Protocol, format!("no running request with id {id}"))
}

/// Leave `SIGTERM` to the link, which is what stops this process.
#[allow(unsafe_code)]
fn ignore_sigterm() {
    // SAFETY: signal(3) sets the disposition of one signal for this process and returns what the
    // disposition was.
    let previous = unsafe { libc::signal(libc::SIGTERM, libc::SIG_IGN) };
    if previous == libc::SIG_ERR {
        log::warn("the doer could not ignore SIGTERM, so a stop will not take its sessions apart");
    }
}

fn internal(message: &str) -> Error {
    Error::new(Kind::Internal, message)
}

/// The sessions that have had nothing running and nothing asked for, for the idle timeout.
///
/// A session running a command is never among them, however long that command takes.
fn idle_of(sessions: &HashMap<u32, Arc<Session>>, idle: std::time::Duration) -> Vec<u32> {
    let mut idling: Vec<u32> = sessions
        .iter()
        .filter(|(_, state)| state.idle_for().is_some_and(|quiet| quiet >= idle))
        .map(|(session, _)| *session)
        .collect();
    idling.sort_unstable();
    idling
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A piece of command output, fed one byte at a time as a pipe delivers it.
    fn one_byte_at_a_time(text: &str) -> String {
        let mut carry = Carry::default();
        let mut out = String::new();
        for byte in text.as_bytes() {
            out.push_str(&carry.take(&[*byte]));
        }
        out.push_str(&carry.flush());
        out
    }

    #[test]
    fn a_character_split_across_two_pieces_is_carried_rather_than_replaced() {
        // An e-acute is two bytes, and the split between them is the case that made this necessary:
        // replacing either half would put two replacement characters where one letter was.
        assert_eq!(one_byte_at_a_time("caf\u{e9}!"), "caf\u{e9}!");
        assert_eq!(one_byte_at_a_time("a\u{1F600}b"), "a\u{1F600}b");
    }

    #[test]
    fn a_split_character_is_held_back_until_its_rest_arrives() {
        let mut carry = Carry::default();
        let first = carry.take(&[b'c', b'a', b'f', 0xC3]);
        assert_eq!(first, "caf", "the incomplete byte is not sent as text");
        assert_eq!(carry.take(&[0xA9, b'!']), "\u{e9}!");
        assert_eq!(carry.flush(), "");
    }

    #[test]
    fn bytes_that_cannot_be_text_are_replaced_where_they_are() {
        let mut carry = Carry::default();
        // A byte that cannot start a character, followed by text: the byte stands for one
        // replacement character and the text after it is carried as usual.
        assert_eq!(carry.take(&[0xFF, b'o', b'k']), "\u{FFFD}ok");
        assert_eq!(carry.pending.len(), 0);
    }

    #[test]
    fn a_stream_that_stops_inside_a_character_says_so() {
        let mut carry = Carry::default();
        assert_eq!(carry.take(&[b'a', 0xE2, 0x82]), "a");
        assert_eq!(carry.flush(), "\u{FFFD}");
    }

    #[test]
    fn an_output_piece_wider_as_text_than_its_bytes_is_cut_to_the_link_limit() {
        // Invalid bytes expand threefold when replaced, so a 64 KiB piece can arrive as text
        // three times wider and must still be carried whole, in pieces the link accepts.
        let wide: String = "\u{FFFD}".repeat(CHUNK_MAX);
        let pieces = split_pieces(&wide);
        assert!(pieces.len() > 1, "the wide piece is split");
        assert!(pieces.iter().all(|piece| piece.len() <= CHUNK_MAX));
        assert_eq!(pieces.concat(), wide, "nothing is lost in the cutting");
        // And a piece already within the limit is one piece, untouched.
        assert_eq!(split_pieces("a line\n"), vec!["a line\n"]);
    }

    #[test]
    fn a_session_with_nothing_running_and_nothing_asked_for_reads_as_idle() {
        let config = Config::parse(
            "jailbroker.conf",
            "root /var/db/jailbroker tmpfs\nprefix / ro\nidle 1\n",
        )
        .expect("a configuration");
        let session = Arc::new(
            Session::open(
                1,
                &config,
                Caller {
                    name: "example".to_string(),
                    uid: 1001,
                    gid: 1001,
                },
                &crate::ops::DryRun,
            )
            .expect("a session"),
        );
        let mut sessions = HashMap::new();
        sessions.insert(1, Arc::clone(&session));
        assert!(idle_of(&sessions, std::time::Duration::from_secs(1)).is_empty());

        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(idle_of(&sessions, std::time::Duration::from_secs(1)), vec![
            1
        ]);

        // A command that is running keeps the session out of the sweep, however quiet the client
        // is.
        session.started("6f2c", 1, &Arc::new(AtomicBool::new(false)));
        assert!(idle_of(&sessions, std::time::Duration::from_secs(1)).is_empty());
        session.finished("6f2c");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert_eq!(idle_of(&sessions, std::time::Duration::from_secs(1)), vec![
            1
        ]);
    }

    #[test]
    fn the_daemons_own_mounts_are_not_offered_to_the_expansion() {
        let table = vec![
            MountPoint {
                source: PathBuf::from("tmpfs"),
                target: PathBuf::from("/var/db/jailbroker"),
                kind: "tmpfs".to_string(),
            },
            MountPoint {
                source: PathBuf::from("/data"),
                target: PathBuf::from("/var/db/jailbroker/0001/j0/data"),
                kind: "nullfs".to_string(),
            },
            MountPoint {
                source: PathBuf::from("/data"),
                target: PathBuf::from("/data"),
                kind: "zfs".to_string(),
            },
        ];
        let offered = host_mounts(Path::new("/var/db/jailbroker"), table);
        assert_eq!(offered, [PathBuf::from("/data")]);
    }
}
