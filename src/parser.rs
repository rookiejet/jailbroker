//! The parser: the half of the daemon that talks to a client.
//!
//! It owns the listening socket and reads what a client sends. It refuses what a request may not
//! contain, and turns the rest into messages for the doer. It is unprivileged and it is in capability mode: it
//! can read and write the descriptors it was handed and nothing else, so a defect in the code that
//! reads a client's bytes is not a defect in a process that can mount a file system.
//!
//! The other direction is a relay. Only one thread may read the link. That thread reads it and
//! routes each event to the connection it belongs to. A writer thread per connection writes what
//! it is handed to its client. A client that stops reading fills its own queue and is let go; the
//! relay itself never waits on a client.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
        },
    },
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
};

use crate::{
    capsicum,
    config::Config,
    error::{Error, Kind, Result},
    frame::{FRAME_MAX, Message},
    link::Link,
    log,
    protocol::{Event, Prefix, Request, VERSION},
    users::{Accounts, SystemAccounts},
};

/// How many events may be waiting for one client before the parser decides it is not reading them.
const BACKLOG: usize = 1024;

/// How often the parser looks for a connection that has stopped asking for anything, at most.
const IDLE_TICK: std::time::Duration = std::time::Duration::from_secs(30);

/// The largest request line. One connection cannot make this process store more than this.
const REQUEST_MAX: usize = FRAME_MAX;

/// The account the parser gives up root for.
const PARSER_USER: &str = "nobody";

/// The rights a connection needs. It is read and written. It is asked about itself, which is how a
/// UNIX socket reports the peer's credentials. It can be ended from this side.
const CONNECTION_RIGHTS: [u64; 4] = [
    capsicum::READ,
    capsicum::WRITE,
    capsicum::GETSOCKOPT,
    capsicum::SHUTDOWN,
];

/// The rights the listening socket needs, which a connection inherits when it is accepted.
const LISTENER_RIGHTS: [u64; 5] = [
    capsicum::ACCEPT,
    capsicum::READ,
    capsicum::WRITE,
    capsicum::GETSOCKOPT,
    capsicum::SHUTDOWN,
];

/// The parser's own state: the configuration it was handed and the connections it is serving.
struct Parser {
    /// The configuration, which is where a probe's answer comes from.
    config: Config,
    /// The link to the doer.
    link: Arc<Link>,
    /// The events each connection is waiting for, by session.
    connections: Mutex<HashMap<u32, Connection>>,
    /// How many connections this daemon has served, for their names.
    sessions: AtomicU32,
}

/// What one connection's reader thread needs, and what the relay answers it through.
#[derive(Clone)]
struct Reader {
    /// Events the relay routes to this connection. Its writer thread takes them off.
    events: SyncSender<Option<Event>>,
    /// The requests the connection has sent and not yet heard the end of.
    ///
    /// An idle timeout may not end a connection with a command in flight. It counts these
    /// rather than the bytes. A client waiting on a slow command is not idle. It is waiting.
    inflight: Arc<Mutex<std::collections::HashSet<String>>>,
    /// When it last sent a request line.
    last_seen: Arc<Mutex<std::time::Instant>>,
}
/// One connection, and the socket its events go out on.
struct Connection {
    /// What the connection's reader and the relay share.
    reader: Reader,
    /// The client, so that one that has stopped reading can be let go.
    client: Arc<UnixStream>,
}

/// How many connections the parser serves at once, which bounds the threads that many connects
/// can make it create. A connection beyond it is refused rather than queued.
const MAX_CONNECTIONS: usize = 128;

impl Reader {
    /// Note that a request line arrived, whatever it asked for.
    fn heard(&self) {
        if let Ok(mut seen) = self.last_seen.lock() {
            *seen = std::time::Instant::now();
        }
    }

    /// Note a request that has been sent to the doer and not answered yet.
    ///
    /// Returns false when the id is already in flight on this connection: the daemon tracks
    /// requests by the client's id, and a second command under an id already running would
    /// overwrite the first's process group and take the first's exit as its own.
    fn sent(&self, id: &str) -> bool {
        let fresh = match self.inflight.lock() {
            Ok(mut inflight) => inflight.insert(id.to_string()),
            Err(_) => false,
        };
        self.heard();
        fresh
    }

    /// Note an answer, which is what lets a connection with nothing else in flight go quiet.
    fn answered(&self, id: &str) {
        if let Ok(mut inflight) = self.inflight.lock() {
            inflight.remove(id);
        }
    }

    /// Whether this connection has sent nothing for the idle timeout, with nothing in flight.
    ///
    /// Nothing while a request is in flight. A client waiting on a slow command has not sent
    /// anything either, and it is not idle.
    fn is_quiet(&self, now: std::time::Instant, idle: std::time::Duration) -> bool {
        match self.inflight.lock() {
            Ok(inflight) if !inflight.is_empty() => return false,
            Ok(_) => {}
            Err(_) => return false,
        }
        match self.last_seen.lock() {
            Ok(seen) => now.duration_since(*seen) >= idle,
            Err(_) => false,
        }
    }
}

/// Bind the socket and take ownership of it.
///
/// The bind is also the single-instance lock. When a live daemon has bound the address, a second one
/// fails here rather than sweeping the first one's mounts out from under it.
pub(crate) fn bind(config: &Config, accounts: &SystemAccounts) -> Result<UnixListener> {
    let path = config.socket();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| {
            Error::os(
                Kind::Internal,
                format!("creating {}", parent.display()),
                error,
            )
        })?;
    }
    let listener = match UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            if UnixStream::connect(path).is_ok() {
                return Err(Error::new(
                    Kind::Config,
                    format!("another daemon is listening on {}", path.display()),
                ));
            }
            // A socket nobody is listening on is a leftover from a killed daemon.
            std::fs::remove_file(path).map_err(|error| {
                Error::os(
                    Kind::Internal,
                    format!("removing the stale socket {}", path.display()),
                    error,
                )
            })?;
            UnixListener::bind(path).map_err(|error| {
                Error::os(Kind::Internal, format!("binding {}", path.display()), error)
            })?
        }
        Err(error) => {
            return Err(Error::os(
                Kind::Internal,
                format!("binding {}", path.display()),
                error,
            ));
        }
    };
    let gid = accounts.group(config.group()).ok_or_else(|| {
        Error::new(
            Kind::Config,
            format!(
                "no group '{}', so the socket cannot be restricted to it",
                config.group()
            ),
        )
    })?;
    // The owner first, then the mode, so there is no window where the socket belongs to the
    // caller's group with the wrong rights. A dry run is not root and has nothing to hand over.
    if crate::users::is_root() {
        chown(path, 0, gid)?;
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|error| Error::os(Kind::Internal, format!("chmod {}", path.display()), error))?;
    Ok(listener)
}

/// Serve connections until the listener fails.
pub(crate) fn serve(
    listener: UnixListener,
    link: Link,
    config: Config,
    accounts: SystemAccounts,
) -> Result<()> {
    confine(&listener, &link, &accounts)?;
    let parser = Arc::new(Parser {
        config,
        link: Arc::new(link),
        connections: Mutex::new(HashMap::new()),
        sessions: AtomicU32::new(0),
    });
    log::note(format!("listening on {}", parser.config.socket().display()));
    // One thread reads the link, because only one reader can have it, and it is the thread that
    // never waits on a client.
    std::thread::spawn({
        let parser = Arc::clone(&parser);
        move || parser.relay()
    });
    // And one thread watches for a client that has stopped asking for anything, which is the other
    // half of the idle timeout: the doer gives back the jails of a session that has been idle, and
    // this ends a connection that has.
    std::thread::spawn({
        let parser = Arc::clone(&parser);
        move || parser.watch_for_idle()
    });
    for connection in listener.incoming() {
        match connection {
            Ok(stream) => {
                // Many connects are refused past the cap rather than each served with a thread,
                // since the cap is more than every honest client needs. A connection beyond it
                // costs the daemon nothing but a close.
                let serving = parser
                    .connections
                    .lock()
                    .map(|connections| connections.len())
                    .unwrap_or(MAX_CONNECTIONS);
                if serving >= MAX_CONNECTIONS {
                    log::warn(format!(
                        "refusing a connection: {} already being served",
                        serving
                    ));
                    drop(stream);
                    continue;
                }
                let parser = Arc::clone(&parser);
                std::thread::spawn(move || parser.serve_connection(stream));
            }
            Err(error) => {
                log::warn(format!("accept: {error}"));
                capsicum::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    Ok(())
}

impl Parser {
    /// Serve one connection until the client goes away, then have the session taken apart.
    fn serve_connection(&self, stream: UnixStream) {
        let session = self.sessions.fetch_add(1, Ordering::Relaxed) + 1;
        let client = Arc::new(stream);
        // The connection inherited the listening socket's rights. It does not need to accept.
        if let Err(error) = capsicum::limit(client.as_raw_fd(), &CONNECTION_RIGHTS) {
            log::warn(format!("connection: {error}"));
            return;
        }
        let peer = match peer(&client) {
            Ok(peer) => peer,
            Err(error) => {
                log::warn(format!("connection: {error}"));
                return;
            }
        };
        let (events, waiting) = sync_channel(BACKLOG);
        let reader = Reader {
            events: events.clone(),
            inflight: Arc::new(Mutex::new(std::collections::HashSet::new())),
            last_seen: Arc::new(Mutex::new(std::time::Instant::now())),
        };
        match self.connections.lock() {
            Ok(mut connections) => {
                connections.insert(session, Connection {
                    reader: reader.clone(),
                    client: Arc::clone(&client),
                });
            }
            Err(_) => {
                log::warn("the connection table is poisoned");
                return;
            }
        }
        log::note(format!(
            "session {session:04x} for uid {}, gid {}, pid {}",
            peer.uid, peer.gid, peer.pid
        ));
        let writer = std::thread::spawn({
            let client = Arc::clone(&client);
            move || write_events(&client, &waiting)
        });
        self.read_requests(session, peer, &client, &reader);
        // The client is gone, so the doer is asked to take the session apart, and the reply is what
        // ends the writer thread.
        if let Err(error) = self.link.send(&Message::Close { session }) {
            log::warn(format!("session {session:04x}: {error}"));
        }
        drop(events);
        let _ = writer.join();
    }

    /// Read requests from one client and hand them to the doer.
    fn read_requests(&self, session: u32, peer: Peer, client: &UnixStream, reader: &Reader) {
        let mut client_reader = BufReader::with_capacity(8192, client);
        let mut line = Vec::new();
        loop {
            match read_line(&mut client_reader, &mut line, REQUEST_MAX) {
                Read::Closed => return,
                Read::Refused(message) => {
                    // A line this daemon cannot read leaves the connection's framing unknown, so it
                    // ends here rather than being resynchronized by guessing.
                    deliver(&reader.events, Some(Event::error(String::new(), &message)));
                    log::warn(format!("session {session:04x}: {message}"));
                    return;
                }
                Read::Line => {}
            }
            let Ok(text) = std::str::from_utf8(&line) else {
                deliver(
                    &reader.events,
                    Some(Event::error(
                        String::new(),
                        &Error::new(Kind::Protocol, "the request is not text".to_string()),
                    )),
                );
                return;
            };
            if text.trim().is_empty() {
                continue;
            }
            reader.heard();
            let request = match Request::parse(text) {
                Ok(request) => request,
                Err(error) => {
                    deliver(&reader.events, Some(Event::error(String::new(), &error)));
                    continue;
                }
            };
            match request {
                Request::Probe => deliver(&reader.events, Some(self.probe())),
                Request::Cancel { id } => {
                    if let Err(error) = self.link.send(&Message::Cancel { session, id }) {
                        log::warn(format!("session {session:04x}: {error}"));
                        return;
                    }
                }
                Request::Run(spec) => {
                    if let Err(error) = spec.validate() {
                        deliver(&reader.events, Some(Event::error(spec.id.clone(), &error)));
                        continue;
                    }
                    log::note(format!(
                        "session {session:04x}: run {} at {}, {} argument(s)",
                        spec.id,
                        spec.level.name(),
                        spec.argv.len()
                    ));
                    if !reader.sent(&spec.id) {
                        // The id is already in flight, so it stays in flight for the request
                        // that owns it: only the duplicate is answered, here.
                        let error = Error::new(
                            Kind::Protocol,
                            format!(
                                "a request with id {} is already running on this connection",
                                spec.id
                            ),
                        );
                        deliver(
                            &reader.events,
                            Some(Event::error(spec.id.clone(), &error)),
                        );
                        continue;
                    }
                    if let Err(error) = self.link.send(&Message::Run {
                        session,
                        uid: peer.uid,
                        gid: peer.gid,
                        pid: peer.pid,
                        spec,
                    }) {
                        log::warn(format!("session {session:04x}: {error}"));
                        return;
                    }
                }
            }
        }
    }

    /// What this daemon can do, from the configuration it was handed.
    fn probe(&self) -> Event {
        Event::Probe {
            v: VERSION,
            levels: Event::levels(),
            prefixes: self
                .config
                .prefixes()
                .iter()
                .map(|rule| Prefix {
                    path: rule.path().display().to_string(),
                    mode: rule.mode().name(),
                })
                .collect(),
        }
    }

    /// Hand each event from the doer to the connection it belongs to.
    fn relay(&self) {
        loop {
            match self.link.recv() {
                Ok(Some(Message::Event { session, event })) => self.route(session, Some(event)),
                Ok(Some(Message::Gone { session })) => {
                    // Taking the session apart ends the connection's writer, and any event
                    // that arrives after it is dropped.
                    self.route(session, None);
                    if let Ok(mut connections) = self.connections.lock() {
                        connections.remove(&session);
                    }
                }
                Ok(Some(other)) => {
                    log::warn(format!("the doer sent {other:?}, which is not an answer"));
                }
                Ok(None) => {
                    log::warn("the doer is gone, so the daemon has nowhere to send work");
                    std::process::exit(1);
                }
                Err(error) => {
                    log::warn(format!("the link to the doer is broken: {error}"));
                    std::process::exit(1);
                }
            }
        }
    }

    /// End the connections that have stopped asking for anything.
    ///
    /// A client that connects and says nothing, or says something and then waits forever, holds a
    /// thread, a session and whatever that session mounted. Nothing is in flight for it, so letting
    /// it go cannot interrupt a command; the read it is blocking on ends, and the session goes with
    /// it the way any other disconnected client's does.
    fn watch_for_idle(&self) {
        let idle = self.config.idle();
        loop {
            // Not `std::thread::sleep`: this process is in capability mode, where the call that
            // builds it is refused (see [`crate::capsicum::sleep`]).
            capsicum::sleep(idle.min(IDLE_TICK));
            for (session, client) in self.quiet_connections(std::time::Instant::now(), idle) {
                log::note(format!(
                    "session {session:04x}: nothing asked for {} second(s), so the connection is \
                     over",
                    idle.as_secs()
                ));
                let _ = client.shutdown(Shutdown::Both);
            }
        }
    }

    /// The connections that have sent nothing for the idle timeout, with nothing in flight.
    fn quiet_connections(
        &self,
        now: std::time::Instant,
        idle: std::time::Duration,
    ) -> Vec<(u32, Arc<UnixStream>)> {
        match self.connections.lock() {
            Ok(connections) => connections
                .iter()
                .filter(|(_, connection)| connection.reader.is_quiet(now, idle))
                .map(|(session, connection)| (*session, Arc::clone(&connection.client)))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Hand one event to its connection, and let go of a client that is not reading.
    fn route(&self, session: u32, event: Option<Event>) {
        let connection = match self.connections.lock() {
            Ok(connections) => connections
                .get(&session)
                .map(|connection| (connection.reader.clone(), Arc::clone(&connection.client))),
            Err(_) => None,
        };
        let Some((reader, client)) = connection else {
            return;
        };
        // A request that has ended is one this connection is no longer waiting on, which is what
        // lets the idle timeout end the connection once the last of them is done.
        if let Some(id) = event.as_ref().and_then(Event::ends_request) {
            reader.answered(id);
        }
        match reader.events.try_send(event) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                // A client that will not read is one this daemon stops serving: the alternative is
                // a queue that grows as fast as its commands can write.
                log::warn(format!(
                    "session {session:04x} is not reading its events, so it is over"
                ));
                let _ = client.shutdown(Shutdown::Both);
                if let Err(error) = self.link.send(&Message::Close { session }) {
                    log::warn(format!("session {session:04x}: {error}"));
                }
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
}

/// What reading one request line found.
enum Read {
    /// A request line, without its newline, in `line`.
    Line,
    /// The client closed the connection.
    Closed,
    /// The line is not one this daemon will read.
    Refused(Error),
}

/// Read one line, without ever storing more than `limit` bytes of it.
fn read_line(reader: &mut BufReader<&UnixStream>, line: &mut Vec<u8>, limit: usize) -> Read {
    line.clear();
    loop {
        let available = match reader.fill_buf() {
            Ok(available) => available,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Read::Refused(Error::os(Kind::Protocol, "reading the request", error));
            }
        };
        if available.is_empty() {
            return Read::Closed;
        }
        let end = available.iter().position(|byte| *byte == b'\n');
        let take = end.map_or(available.len(), |at| at + 1);
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if end.is_some() {
            line.pop();
            return Read::Line;
        }
        if line.len() > limit {
            return Read::Refused(Error::new(
                Kind::Protocol,
                format!("the request is longer than the {limit} bytes one may be"),
            ));
        }
    }
}

/// Write a connection's events to its client until the session is over.
fn write_events(client: &UnixStream, waiting: &std::sync::mpsc::Receiver<Option<Event>>) {
    for event in waiting {
        // Nothing is the session's end, and a channel with no senders left is the same thing.
        let Some(event) = event else { return };
        if (&*client).write_all(event.line().as_bytes()).is_err() {
            // A client that has gone is ordinary: its session is taken apart when the read ends.
            return;
        }
    }
}

/// Hand one event to the writer thread of a connection that is being read.
fn deliver(events: &SyncSender<Option<Event>>, event: Option<Event>) {
    let _ = events.try_send(event);
}

/// The kernel's report about the process at the other end of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Peer {
    /// The uid the process runs as.
    uid: u32,
    /// Its effective gid.
    gid: u32,
    /// The process itself, which is what tells a client from a command inside a jail.
    pid: i32,
}

/// The layout version of the credential structure this daemon reads.
const XUCRED_VERSION: u32 = 0;

/// The uid, gid and pid at the other end of a connection.
///
/// This is `LOCAL_PEERCRED` rather than `getpeereid(2)`, which is the same call with the structure
/// trimmed to two fields. The pid is the reason. It separates a client from a command inside a
/// jail this daemon built. The doer is the half that checks jails with the kernel. The pid is
/// read here and passed across the link.
#[allow(unsafe_code)]
fn peer(stream: &UnixStream) -> Result<Peer> {
    let mut credentials: libc::xucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    // SAFETY: getsockopt(2) writes the credential structure into a local of its own size and reads
    // nothing else.
    let code = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERCRED,
            &mut credentials as *mut libc::xucred as *mut libc::c_void,
            &mut size,
        )
    };
    if code != 0 {
        return Err(Error::os(
            Kind::Internal,
            "reading the peer's credentials",
            std::io::Error::last_os_error(),
        ));
    }
    // The structure contains its own version, and the field read below is the one an older layout
    // uses for something else. A version this build does not know is refused rather than read.
    if credentials.cr_version != XUCRED_VERSION {
        return Err(Error::new(
            Kind::Internal,
            format!(
                "the peer's credentials are version {} and this build reads {XUCRED_VERSION}",
                credentials.cr_version
            ),
        ));
    }
    // SAFETY: of the union's two arms, this build reads the pid and never the pointer, and the
    // kernel fills the pid for a connected socket.
    let pid = unsafe { credentials.cr_pid__c_anonymous_union.cr_pid };
    Ok(Peer {
        uid: credentials.cr_uid,
        // The effective gid is the first element of the group list, for historical reasons.
        gid: credentials.cr_groups[0],
        pid,
    })
}

/// Give the socket to root and the configured group.
#[allow(unsafe_code)]
fn chown(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let path =
        std::ffi::CString::new(path.as_os_str().to_string_lossy().as_bytes()).map_err(|_| {
            Error::new(
                Kind::Internal,
                "the socket path has a NUL in it".to_string(),
            )
        })?;
    // SAFETY: chown(2) takes a path that ends in a NUL byte and two ids.
    let code = unsafe { libc::chown(path.as_ptr(), uid, gid) };
    if code != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("chown {}", path.to_string_lossy()),
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

/// Put the parser where it can do nothing but serve.
///
/// Limits are taken in order. The account comes first, because after it is dropped the
/// `nobody` lookup below could not be made at all. It is resolved before the drop for exactly
/// that reason. The descriptor table is closed down to what the parser serves with. Any
/// descriptor the lookup opened is closed again after it. Capability mode is entered last,
/// over a table whose contents were re-read after every earlier step rather than assumed.
fn confine(listener: &UnixListener, link: &Link, accounts: &SystemAccounts) -> Result<()> {
    // Resolved before the privilege drop: the lookup needs the name service, which capability
    // mode does not allow and an unprivileged process cannot be relied on to reach by path.
    let parser_ids = if crate::users::is_root() {
        Some(accounts.user(PARSER_USER).ok_or_else(|| {
            Error::new(
                Kind::Config,
                format!("no account '{PARSER_USER}' for the parser to run as"),
            )
        })?)
    } else {
        None
    };

    let mut roles: Vec<(RawFd, &[u64], &str)> = Vec::new();
    let open = capsicum::descriptors();
    for (fd, rights, role) in [
        (
            libc::STDIN_FILENO,
            &[capsicum::READ] as &[u64],
            "standard input",
        ),
        (libc::STDOUT_FILENO, &[capsicum::WRITE], "standard output"),
        (libc::STDERR_FILENO, &[capsicum::WRITE], "standard error"),
    ] {
        // A daemon started without one of these streams is a daemon that does not use it.
        if open.contains(&fd) {
            roles.push((fd, rights, role));
        }
    }
    // An accepted connection inherits the rights of the socket it was accepted on, so the listening
    // socket has the rights a connection needs as well as the one to accept.
    roles.push((
        listener.as_raw_fd(),
        &LISTENER_RIGHTS,
        "the listening socket",
    ));
    roles.push((
        link.descriptor(),
        &[capsicum::READ, capsicum::WRITE],
        "the link to the doer",
    ));

    // Whatever this daemon was started with beyond that is closed rather than carried.
    let keep: Vec<RawFd> = roles.iter().map(|(fd, ..)| *fd).collect();
    capsicum::close_all_but(&keep)?;

    if let Some((uid, gid)) = parser_ids {
        capsicum::drop_to(uid, gid)?;
    }

    // The account lookup above may have opened descriptors of its own. An NSS backend does.
    // The drop itself opens none. The table is closed down again and then re-read. What is
    // limited and logged below is what the kernel reports for this process now, not what the
    // first enumeration found.
    capsicum::close_all_but(&keep)?;
    let still_open = capsicum::descriptors();
    if still_open != keep {
        return Err(Error::new(
            Kind::Internal,
            format!(
                "the parser holds descriptors {still_open:?} after confinement, not the \
                 {keep:?} it serves with"
            ),
        ));
    }

    let mut held = Vec::new();
    for (fd, rights, role) in &roles {
        held.push(format!(
            "{fd} {} ({role})",
            capsicum::limit(*fd, rights)?.join("+")
        ));
    }
    capsicum::enter()?;
    // Verified against the kernel a last time, after the limits. A descriptor the account lookup
    // left open would have been closed above. One the rights limit refused is an error there.
    // This set is the whole of what capability mode was entered with.
    let verified = capsicum::descriptors();
    if verified != keep {
        return Err(Error::new(
            Kind::Internal,
            format!(
                "the parser entered capability mode holding {verified:?}, not the {keep:?} it \
                 serves with"
            ),
        ));
    }
    log::note(format!(
        "capability mode with {} descriptor(s): {}",
        verified.len(),
        held.join(", ")
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A parser with no connections, for the readers that only ask it about them.
    fn a_parser(idle_seconds: u64) -> Parser {
        let config = Config::parse(
            "jailbroker.conf",
            &format!("root /var/db/jailbroker tmpfs\nidle {idle_seconds}\nprefix / ro\n"),
        )
        .expect("a configuration");
        let (link, _doer) = Link::pair().expect("a link");
        Parser {
            config,
            link: Arc::new(link),
            connections: Mutex::new(HashMap::new()),
            sessions: AtomicU32::new(0),
        }
    }

    /// One connection whose last request was `ago` long and which is waiting on `inflight`.
    fn a_connection(ago: std::time::Duration, inflight: &[&str]) -> (Connection, UnixStream) {
        let (client, peer) = UnixStream::pair().expect("a pair");
        let (events, _waiting) = sync_channel(BACKLOG);
        let waiting: std::collections::HashSet<String> =
            inflight.iter().map(|id| id.to_string()).collect();
        (
            Connection {
                reader: Reader {
                    events,
                    inflight: Arc::new(Mutex::new(waiting)),
                    last_seen: Arc::new(Mutex::new(std::time::Instant::now() - ago)),
                },
                client: Arc::new(client),
            },
            peer,
        )
    }

    #[test]
    fn a_connection_that_has_said_nothing_for_the_idle_timeout_is_quiet() {
        let parser = a_parser(1);
        let idle = parser.config.idle();
        let (connection, _peer) = a_connection(idle, &[]);
        parser
            .connections
            .lock()
            .expect("the table")
            .insert(1, connection);
        assert_eq!(
            parser
                .quiet_connections(std::time::Instant::now(), idle)
                .len(),
            1
        );
    }

    #[test]
    fn a_connection_with_a_request_in_flight_is_not_quiet() {
        let parser = a_parser(1);
        let idle = parser.config.idle();
        // A client waiting on a slow command has said nothing for longer than the timeout, and it
        // is not idle: ending it here would cut a command off at its last line.
        let (connection, _peer) = a_connection(idle * 10, &["6f2c"]);
        parser
            .connections
            .lock()
            .expect("the table")
            .insert(1, connection);
        assert!(
            parser
                .quiet_connections(std::time::Instant::now(), idle)
                .is_empty()
        );
    }

    #[test]
    fn a_connection_that_has_just_sent_something_is_not_quiet() {
        let parser = a_parser(300);
        let idle = parser.config.idle();
        let (connection, _peer) = a_connection(std::time::Duration::ZERO, &[]);
        parser
            .connections
            .lock()
            .expect("the table")
            .insert(1, connection);
        assert!(
            parser
                .quiet_connections(std::time::Instant::now(), idle)
                .is_empty()
        );
    }

    #[test]
    fn the_end_of_a_request_is_what_lets_a_connection_go_quiet() {
        let parser = a_parser(1);
        let idle = parser.config.idle();
        let (connection, _peer) = a_connection(idle, &["6f2c"]);
        let inflight = Arc::clone(&connection.reader.inflight);
        parser
            .connections
            .lock()
            .expect("the table")
            .insert(1, connection);

        parser.route(
            1,
            Some(Event::Exit {
                id: "6f2c".to_string(),
                status: 0,
                canceled: false,
            }),
        );
        assert!(
            inflight.lock().expect("in flight").is_empty(),
            "an exit event ends the request it names"
        );
        // And a line of output does not: only the end of a request does.
        parser.route(
            1,
            Some(Event::Stdout {
                id: "6f2d".to_string(),
                data: "line\n".to_string(),
            }),
        );
        assert!(inflight.lock().expect("in flight").is_empty());
    }
}
