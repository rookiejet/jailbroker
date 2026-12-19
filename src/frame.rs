//! The link between the parser and the doer. It uses one message format and no grammar.
//!
//! The daemon is two processes. Clients connect to the parser. The doer mounts file systems and
//! creates jails. Traffic between them is not JSON. A message is a tag plus a fixed sequence of
//! fields. Each field's size is stated before it is read. The doer's side is a total function
//! over bytes, not an interpreter. A message whose fields do not add up to the expected format
//! is refused. It is never guessed at.
//!
//! Framing is a four-byte length and then the message. Both ends are this binary, so the length is
//! never the interesting part: it is checked against [`FRAME_MAX`] before anything is allocated.

use std::{collections::BTreeMap, path::PathBuf};

use crate::{
    error::{Error, Kind, Result},
    plan::{
        Level, MAX_COMMAND_WORDS, MAX_ENVIRONMENT_VARS, MAX_ID_BYTES, MAX_MASKS, MAX_ROOTS,
        MAX_TEXT_BYTES, MaskSpec, RunSpec,
    },
    protocol::Event,
};

/// The largest message the link transports. It bounds what one end can make the other allocate.
pub(crate) const FRAME_MAX: usize = 1024 * 1024;

/// The longest run of a command's output in one event.
///
/// A command can print a line of any length. The doer retains it in memory before sending it.
/// Output travels in chunks of this size instead of in lines.
pub(crate) const CHUNK_MAX: usize = 64 * 1024;

/// How many paths one run may report as clipped from its base.
pub(crate) const MAX_CLIPPED: usize = 4096;

/// Length prefix size, in bytes, before every message.
pub(crate) const LENGTH_BYTES: usize = 4;

/// The tag in front of every message.
mod tag {
    /// A run, which is a plan and a command.
    pub(super) const RUN: u8 = 1;
    /// Stop a running request.
    pub(super) const CANCEL: u8 = 2;
    /// The connection is over: take the session apart.
    pub(super) const CLOSE: u8 = 3;
    /// Something happened to a request.
    pub(super) const EVENT: u8 = 4;
    /// The session is taken apart and nothing more will be sent for it.
    pub(super) const GONE: u8 = 5;
}

/// The tag in front of each kind of event.
mod event_tag {
    pub(super) const STARTED: u8 = 1;
    pub(super) const STDOUT: u8 = 2;
    pub(super) const STDERR: u8 = 3;
    pub(super) const EXIT: u8 = 4;
    pub(super) const ERROR: u8 = 5;
}

/// One message across the link.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Message {
    /// Run a plan in the session, as the uid and gid of the client at the other end of the socket.
    Run {
        /// Which connection the request belongs to.
        session: u32,
        /// The uid the kernel reported for the client.
        uid: u32,
        /// Its gid.
        gid: u32,
        /// The process the kernel reported at the other end, which is what the doer checks for a
        /// request that comes from inside a jail rather than from a client.
        pid: i32,
        /// The plan and the command.
        spec: Box<RunSpec>,
    },
    /// Stop a request that is running.
    Cancel {
        /// Which connection the request belongs to.
        session: u32,
        /// The request to stop.
        id: String,
    },
    /// The client is gone: take the session apart.
    Close {
        /// Which connection it was.
        session: u32,
    },
    /// One event for the client.
    Event {
        /// Which connection it is for.
        session: u32,
        /// What happened.
        event: Event,
    },
    /// The session is taken apart, so the parser can forget the connection.
    Gone {
        /// Which connection it was.
        session: u32,
    },
}

impl Message {
    /// The bytes to write. Format: a four-byte length, then the message.
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut encoder = Encoder::default();
        match self {
            Self::Run {
                session,
                uid,
                gid,
                pid,
                spec,
            } => {
                encoder.u8(tag::RUN);
                encoder.u32(*session);
                encoder.u32(*uid);
                encoder.u32(*gid);
                encoder.i32(*pid);
                encoder.plan(spec)?;
            }
            Self::Cancel { session, id } => {
                encoder.u8(tag::CANCEL);
                encoder.u32(*session);
                encoder.text("a request id", id, MAX_ID_BYTES)?;
            }
            Self::Close { session } => {
                encoder.u8(tag::CLOSE);
                encoder.u32(*session);
            }
            Self::Event { session, event } => {
                encoder.u8(tag::EVENT);
                encoder.u32(*session);
                // The encoder cuts an oversized `Started` clipped list or error text here, on
                // the sending side. The receiving side never has to refuse it mid-stream.
                encoder.event(&bounded_event(event))?;
            }
            Self::Gone { session } => {
                encoder.u8(tag::GONE);
                encoder.u32(*session);
            }
        }
        let body = encoder.bytes;
        if body.len() > FRAME_MAX {
            return Err(Error::new(
                Kind::Internal,
                format!(
                    "a message of {} bytes does not fit the link's {FRAME_MAX}",
                    body.len()
                ),
            ));
        }
        let mut frame = Vec::with_capacity(LENGTH_BYTES + body.len());
        frame.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Read one message, or refuse it.
    pub(crate) fn decode(body: &[u8]) -> Result<Self> {
        let Some((&tag, rest)) = body.split_first() else {
            return Err(link_error("a message with no tag"));
        };
        let mut decoder = Decoder::new(rest);
        let message = match tag {
            tag::RUN => {
                let session = decoder.u32()?;
                let uid = decoder.u32()?;
                let gid = decoder.u32()?;
                let pid = decoder.i32()?;
                Self::Run {
                    session,
                    uid,
                    gid,
                    pid,
                    spec: Box::new(decoder.plan()?),
                }
            }
            tag::CANCEL => Self::Cancel {
                session: decoder.u32()?,
                id: decoder.text("a request id", MAX_ID_BYTES)?,
            },
            tag::CLOSE => Self::Close {
                session: decoder.u32()?,
            },
            tag::EVENT => Self::Event {
                session: decoder.u32()?,
                event: decoder.event()?,
            },
            tag::GONE => Self::Gone {
                session: decoder.u32()?,
            },
            other => return Err(link_error(&format!("tag {other} is not a message"))),
        };
        // A field outside the expected format means the message is not well-formed.
        decoder.done()?;
        Ok(message)
    }

    /// The length in front of a message, or nothing when the frame is not one.
    pub(crate) fn length(prefix: [u8; LENGTH_BYTES]) -> Result<usize> {
        let length = u32::from_be_bytes(prefix) as usize;
        if length > FRAME_MAX {
            return Err(link_error(&format!(
                "a frame of {length} bytes is longer than the link's {FRAME_MAX}"
            )));
        }
        Ok(length)
    }
}

/// An event truncated to fit the link. Encoding it then cannot be refused by the decoder.
///
/// Output pieces are bounded by the reader that makes them; a `Started` event's clipped list and
/// an `Error` event's message are the two that can grow without bound (thousands of denied mount
/// points, an OS error chain). Both are cut here, on a character boundary with the cut marked,
/// rather than encoded whole and refused by the other end.
fn bounded_event(event: &Event) -> Event {
    match event {
        Event::Started {
            id,
            jail,
            mounts,
            clipped,
            dry_run,
        } => Event::Started {
            id: id.clone(),
            jail: jail.clone(),
            mounts: *mounts,
            clipped: bounded_clipped(clipped.clone()),
            dry_run: *dry_run,
        },
        Event::Error { id, kind, message } => Event::Error {
            id: id.clone(),
            kind: kind.clone(),
            message: cut_text(message, MAX_TEXT_BYTES),
        },
        // A piece of output the reader bounded at CHUNK_MAX bytes of input can be wider as text
        // once invalid bytes are replaced, so it is cut here too rather than refused.
        Event::Stdout { id, data } => Event::Stdout {
            id: id.clone(),
            data: cut_text(data, CHUNK_MAX),
        },
        Event::Stderr { id, data } => Event::Stderr {
            id: id.clone(),
            data: cut_text(data, CHUNK_MAX),
        },
        other => other.clone(),
    }
}

/// A clipped list truncated to the count maximum and to what the link transports. The overflow
/// is counted.
///
/// The cut list is within the decoder's count maximum, marker included. The marker replaces the
/// first dropped entry instead of following the last kept one. The total never exceeds what the
/// other end accepts.
fn bounded_clipped(clipped: Vec<String>) -> Vec<String> {
    let mut kept: Vec<String> = Vec::new();
    let mut used = 0_usize;
    for path in clipped.iter() {
        if kept.len() >= MAX_CLIPPED.saturating_sub(1) || used + path.len() + 8 > FRAME_MAX / 2 {
            break;
        }
        used += path.len() + 8;
        kept.push(cut_text(path, MAX_TEXT_BYTES));
    }
    let dropped = clipped.len() - kept.len();
    if dropped > 0 {
        kept.push(format!("... ({dropped} more)"));
    }
    kept
}

/// Cut text to at most `max` bytes on a character boundary, marking the cut.
fn cut_text(message: &str, max: usize) -> String {
    if message.len() <= max {
        return message.to_string();
    }
    if max <= 4 {
        let mut cut = message.to_string();
        cut.truncate(max);
        while !cut.is_char_boundary(cut.len()) {
            cut.pop();
        }
        return cut;
    }
    let mut cut = max - 4;
    while cut > 0 && !message.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &message[..cut])
}

/// The bytes of one message, built field by field.
#[derive(Debug, Default)]
struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    /// The whole plan contained in a run message.
    fn plan(&mut self, spec: &RunSpec) -> Result<()> {
        self.text("a request id", &spec.id, MAX_ID_BYTES)?;
        self.u8(level_code(spec.level));
        self.text("the base", &spec.base.to_string_lossy(), MAX_TEXT_BYTES)?;
        self.text(
            "the working directory",
            &spec.cwd.to_string_lossy(),
            MAX_TEXT_BYTES,
        )?;
        self.masks(&spec.masks)?;
        self.paths("a writable root", &spec.writable)?;
        self.masks(&spec.hidden)?;
        self.u32(count(spec.env.len())?);
        for (name, value) in &spec.env {
            self.text("a variable name", name, MAX_TEXT_BYTES)?;
            self.text("a variable value", value, MAX_TEXT_BYTES)?;
        }
        self.texts("an argument", &spec.argv)?;
        Ok(())
    }

    /// A list of masks, of either kind.
    fn masks(&mut self, masks: &[MaskSpec]) -> Result<()> {
        self.u32(count(masks.len())?);
        for mask in masks {
            self.text("a mask path", &mask.path.to_string_lossy(), MAX_TEXT_BYTES)?;
            self.text("a mask mode", &mask.mode, MAX_TEXT_BYTES)?;
            self.text("a mask owner", &mask.owner, MAX_TEXT_BYTES)?;
        }
        Ok(())
    }

    /// A list of paths.
    fn paths(&mut self, what: &str, paths: &[PathBuf]) -> Result<()> {
        self.u32(count(paths.len())?);
        for path in paths {
            self.text(what, &path.to_string_lossy(), MAX_TEXT_BYTES)?;
        }
        Ok(())
    }

    /// A list of strings.
    fn texts(&mut self, what: &str, texts: &[String]) -> Result<()> {
        self.u32(count(texts.len())?);
        for text in texts {
            self.text(what, text, MAX_TEXT_BYTES)?;
        }
        Ok(())
    }

    /// One event.
    fn event(&mut self, event: &Event) -> Result<()> {
        match event {
            Event::Started {
                id,
                jail,
                mounts,
                clipped,
                dry_run,
            } => {
                self.u8(event_tag::STARTED);
                self.text("a request id", id, MAX_ID_BYTES)?;
                self.text("a jail name", jail, MAX_TEXT_BYTES)?;
                self.u32(count(*mounts)?);
                self.texts("a clipped path", clipped)?;
                self.flag(*dry_run);
            }
            Event::Stdout { id, data } => {
                self.u8(event_tag::STDOUT);
                self.text("a request id", id, MAX_ID_BYTES)?;
                self.text("a line of output", data, CHUNK_MAX)?;
            }
            Event::Stderr { id, data } => {
                self.u8(event_tag::STDERR);
                self.text("a request id", id, MAX_ID_BYTES)?;
                self.text("a line of output", data, CHUNK_MAX)?;
            }
            Event::Exit {
                id,
                status,
                canceled,
            } => {
                self.u8(event_tag::EXIT);
                self.text("a request id", id, MAX_ID_BYTES)?;
                self.i32(*status);
                self.flag(*canceled);
            }
            Event::Error { id, kind, message } => {
                self.u8(event_tag::ERROR);
                self.text("a request id", id, MAX_ID_BYTES)?;
                self.text("an error kind", kind, MAX_TEXT_BYTES)?;
                self.text("an error message", message, MAX_TEXT_BYTES)?;
            }
            // A probe is answered by the parser out of the configuration it was handed, so it is
            // not one of the things that crosses the link.
            Event::Probe { .. } => {
                return Err(Error::new(
                    Kind::Internal,
                    "a probe answer is the parser's, and does not cross the link".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// A length and then the bytes of a string.
    fn text(&mut self, what: &str, text: &str, max: usize) -> Result<()> {
        if text.len() > max {
            return Err(Error::new(
                Kind::Internal,
                format!(
                    "{what} is {} bytes, more than the {max} the link carries",
                    text.len()
                ),
            ));
        }
        self.u32(count(text.len())?);
        self.bytes.extend_from_slice(text.as_bytes());
        Ok(())
    }

    /// A flag. It takes one byte, so the message format never depends on its value.
    fn flag(&mut self, value: bool) {
        self.u8(u8::from(value));
    }

    fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    fn i32(&mut self, value: i32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }
}

/// Reading one message, field by field, with every size checked against what is left.
#[derive(Debug)]
struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// Nothing left. A fully consumed fixed-format message reports success.
    fn done(&self) -> Result<()> {
        if self.at == self.bytes.len() {
            return Ok(());
        }
        Err(link_error(&format!(
            "a message has {} bytes too many",
            self.bytes.len() - self.at
        )))
    }

    /// The whole plan.
    fn plan(&mut self) -> Result<RunSpec> {
        let id = self.text("a request id", MAX_ID_BYTES)?;
        let level = self.level()?;
        let base = PathBuf::from(self.text("the base", MAX_TEXT_BYTES)?);
        let cwd = PathBuf::from(self.text("the working directory", MAX_TEXT_BYTES)?);
        let masks = self.masks(MAX_MASKS)?;
        let writable = self.paths("a writable root", MAX_ROOTS)?;
        let hidden = self.masks(MAX_MASKS)?;
        let variables = self.count("a variable count", MAX_ENVIRONMENT_VARS)?;
        let mut env = BTreeMap::new();
        for _ in 0..variables {
            let name = self.text("a variable name", MAX_TEXT_BYTES)?;
            let value = self.text("a variable value", MAX_TEXT_BYTES)?;
            env.insert(name, value);
        }
        let argv = self.texts("an argument", MAX_COMMAND_WORDS)?;
        Ok(RunSpec {
            id,
            level,
            cwd,
            base,
            masks,
            writable,
            hidden,
            env,
            argv,
        })
    }

    /// A list of masks.
    fn masks(&mut self, most: usize) -> Result<Vec<MaskSpec>> {
        let count = self.count("a mask count", most)?;
        let mut masks = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            masks.push(MaskSpec {
                path: PathBuf::from(self.text("a mask path", MAX_TEXT_BYTES)?),
                mode: self.text("a mask mode", MAX_TEXT_BYTES)?,
                owner: self.text("a mask owner", MAX_TEXT_BYTES)?,
            });
        }
        Ok(masks)
    }

    /// A list of paths.
    fn paths(&mut self, what: &str, most: usize) -> Result<Vec<PathBuf>> {
        let count = self.count("a path count", most)?;
        let mut paths = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            paths.push(PathBuf::from(self.text(what, MAX_TEXT_BYTES)?));
        }
        Ok(paths)
    }

    /// A list of strings.
    fn texts(&mut self, what: &str, most: usize) -> Result<Vec<String>> {
        let count = self.count("a count", most)?;
        let mut texts = Vec::with_capacity(count.min(16));
        for _ in 0..count {
            texts.push(self.text(what, MAX_TEXT_BYTES)?);
        }
        Ok(texts)
    }

    /// One event.
    fn event(&mut self) -> Result<Event> {
        let tag = self.u8()?;
        match tag {
            event_tag::STARTED => {
                let id = self.text("a request id", MAX_ID_BYTES)?;
                let jail = self.text("a jail name", MAX_TEXT_BYTES)?;
                let mounts = self.u32()? as usize;
                let clipped = self.texts("a clipped path", MAX_CLIPPED)?;
                let dry_run = self.flag()?;
                Ok(Event::Started {
                    id,
                    jail,
                    mounts,
                    clipped,
                    dry_run,
                })
            }
            event_tag::STDOUT => Ok(Event::Stdout {
                id: self.text("a request id", MAX_ID_BYTES)?,
                data: self.text("a line of output", CHUNK_MAX)?,
            }),
            event_tag::STDERR => Ok(Event::Stderr {
                id: self.text("a request id", MAX_ID_BYTES)?,
                data: self.text("a line of output", CHUNK_MAX)?,
            }),
            event_tag::EXIT => Ok(Event::Exit {
                id: self.text("a request id", MAX_ID_BYTES)?,
                status: self.i32()?,
                canceled: self.flag()?,
            }),
            event_tag::ERROR => Ok(Event::Error {
                id: self.text("a request id", MAX_ID_BYTES)?,
                kind: self.text("an error kind", MAX_TEXT_BYTES)?,
                message: self.text("an error message", MAX_TEXT_BYTES)?,
            }),
            other => Err(link_error(&format!("event tag {other} is not an event"))),
        }
    }

    /// A level, which is one byte on the link.
    fn level(&mut self) -> Result<Level> {
        match self.u8()? {
            1 => Ok(Level::Read),
            2 => Ok(Level::Workspace),
            other => Err(link_error(&format!("level {other} is not a level"))),
        }
    }

    /// A flag, which is one byte.
    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(link_error(&format!("{other} is not a flag"))),
        }
    }

    /// A count, which is bounded by what the list it belongs to may hold.
    fn count(&mut self, what: &str, most: usize) -> Result<usize> {
        let value = self.u32()? as usize;
        if value > most {
            return Err(link_error(&format!(
                "{what} of {value} is more than {most}"
            )));
        }
        Ok(value)
    }

    /// A length and then that many bytes, which must be the text of the message.
    fn text(&mut self, what: &str, max: usize) -> Result<String> {
        let length = self.count(what, max)?;
        let end = self
            .at
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| {
                link_error(&format!(
                    "{what} says it is {length} bytes, and only {} are left",
                    self.bytes.len().saturating_sub(self.at)
                ))
            })?;
        let text = std::str::from_utf8(&self.bytes[self.at..end])
            .map_err(|error| link_error(&format!("{what} is not text: {error}")))?
            .to_string();
        self.at = end;
        Ok(text)
    }

    fn u8(&mut self) -> Result<u8> {
        let byte = *self
            .bytes
            .get(self.at)
            .ok_or_else(|| link_error("a message ended in the middle of a field"))?;
        self.at += 1;
        Ok(byte)
    }

    fn u32(&mut self) -> Result<u32> {
        let end = self.at + 4;
        let bytes = self
            .bytes
            .get(self.at..end)
            .ok_or_else(|| link_error("a message ended in the middle of a number"))?;
        let mut value = [0_u8; 4];
        value.copy_from_slice(bytes);
        self.at = end;
        Ok(u32::from_be_bytes(value))
    }

    fn i32(&mut self) -> Result<i32> {
        Ok(self.u32()? as i32)
    }
}

/// The numeric code for a level on the link.
fn level_code(level: Level) -> u8 {
    match level {
        Level::Read => 1,
        Level::Workspace => 2,
    }
}

/// A length as a `u32`, which every size on the link is.
fn count(length: usize) -> Result<u32> {
    u32::try_from(length).map_err(|_| {
        Error::new(
            Kind::Internal,
            format!("{length} does not fit in the four bytes a length gets"),
        )
    })
}

/// An error for a malformed message.
fn link_error(message: &str) -> Error {
    Error::new(Kind::Protocol, format!("the link: {message}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::MaskSpec;

    fn spec() -> RunSpec {
        let mut env = BTreeMap::new();
        env.insert("TERM".to_string(), "xterm".to_string());
        RunSpec {
            id: "6f2c".to_string(),
            level: Level::Workspace,
            cwd: PathBuf::from("/usr/home/example/src"),
            base: PathBuf::from("/"),
            masks: vec![MaskSpec {
                path: PathBuf::from("/var/tmp"),
                mode: "1777".to_string(),
                owner: "root".to_string(),
            }],
            writable: vec![PathBuf::from("/usr/home/example/src")],
            hidden: vec![MaskSpec {
                path: PathBuf::from("/usr/home/example/.ssh"),
                mode: "0500".to_string(),
                owner: "example".to_string(),
            }],
            env,
            argv: vec!["/bin/sh".to_string(), "-c".to_string(), "id".to_string()],
        }
    }

    /// A message put on the link and read back, which both ends do for every message they send.
    fn round_trip(message: &Message) -> Message {
        let frame = message.encode().expect("encoding");
        let (prefix, body) = frame.split_at(LENGTH_BYTES);
        let length = Message::length(prefix.try_into().expect("four bytes")).expect("a length");
        assert_eq!(
            length,
            body.len(),
            "the length states the message's own size"
        );
        Message::decode(body).unwrap_or_else(|error| panic!("decoding: {error}"))
    }

    #[test]
    fn a_run_carries_the_whole_plan() {
        let message = Message::Run {
            session: 7,
            uid: 1001,
            gid: 1001,
            pid: 4242,
            spec: Box::new(spec()),
        };
        assert_eq!(round_trip(&message), message);
    }

    #[test]
    fn every_kind_of_event_survives_the_link() {
        let events = [
            Event::Started {
                id: "6f2c".to_string(),
                jail: "jb-0007-0".to_string(),
                mounts: 115,
                clipped: vec!["/usr/home/example/.gnupg".to_string()],
                dry_run: false,
            },
            Event::Stdout {
                id: "6f2c".to_string(),
                data: "a line\n".to_string(),
            },
            Event::Stderr {
                id: "6f2c".to_string(),
                data: "a complaint\n".to_string(),
            },
            Event::Exit {
                id: "6f2c".to_string(),
                status: 137,
                canceled: true,
            },
            Event::Error {
                id: "6f2c".to_string(),
                kind: "plan".to_string(),
                message: "the prefix policy refuses /usr/local/etc at rw".to_string(),
            },
        ];
        for event in events {
            assert_eq!(
                round_trip(&Message::Event {
                    session: 7,
                    event: event.clone()
                }),
                Message::Event { session: 7, event }
            );
        }
    }

    #[test]
    fn a_probe_answer_is_not_a_link_message() {
        let probe = Message::Event {
            session: 7,
            event: Event::Probe {
                v: 1,
                levels: vec!["read", "workspace"],
                prefixes: Vec::new(),
            },
        };
        let error = probe.encode().unwrap_err();
        assert!(
            error.message().contains("does not cross the link"),
            "{error}"
        );
    }

    #[test]
    fn a_message_that_does_not_fit_its_shape_is_refused() {
        let mut frame = Message::Close { session: 7 }.encode().expect("encoding");
        frame.push(0);
        let error = Message::decode(&frame[LENGTH_BYTES..]).unwrap_err();
        assert!(error.message().contains("too many"), "{error}");
    }

    #[test]
    fn a_truncated_message_is_refused_rather_than_guessed_at() {
        let frame = Message::Run {
            session: 7,
            uid: 0,
            gid: 0,
            pid: 1,
            spec: Box::new(spec()),
        }
        .encode()
        .expect("encoding");
        let body = &frame[LENGTH_BYTES..];
        for cut in 1..body.len() {
            let error = Message::decode(&body[..cut]).unwrap_err();
            assert_eq!(error.kind(), Kind::Protocol, "a cut at {cut}");
        }
    }

    #[test]
    fn a_length_beyond_the_link_is_refused_before_anything_is_read() {
        let error = Message::length(u32::MAX.to_be_bytes()).unwrap_err();
        assert!(error.message().contains("longer than the link"), "{error}");
        assert!(Message::length((FRAME_MAX as u32).to_be_bytes()).is_ok());
    }

    #[test]
    fn a_tag_that_is_not_a_message_is_refused() {
        let error = Message::decode(&[200]).unwrap_err();
        assert!(error.message().contains("is not a message"), "{error}");
    }

    #[test]
    fn a_string_that_is_not_text_is_refused() {
        // A close message with a session, and then an event whose id is not valid UTF-8.
        let mut encoder = Encoder::default();
        encoder.u8(tag::EVENT);
        encoder.u32(7);
        encoder.u8(event_tag::STDOUT);
        encoder.u32(1);
        encoder.bytes.push(0xff);
        let error = Message::decode(&encoder.bytes).unwrap_err();
        assert!(error.message().contains("not text"), "{error}");
    }

    #[test]
    fn a_count_larger_than_its_list_may_hold_is_refused() {
        let mut encoder = Encoder::default();
        encoder.u8(tag::EVENT);
        encoder.u32(7);
        encoder.u8(event_tag::STARTED);
        encoder
            .text("a request id", "6f2c", MAX_ID_BYTES)
            .expect("a text field");
        encoder
            .text("a jail name", "jb-0007-0", MAX_TEXT_BYTES)
            .expect("a text field");
        encoder.u32(0);
        encoder.u32(u32::MAX);
        let error = Message::decode(&encoder.bytes).unwrap_err();
        assert!(error.message().contains("is more than"), "{error}");
    }

    #[test]
    fn an_overlong_error_message_and_clipped_list_are_cut_rather_than_refused() {
        // An event too wide for the link is truncated to fit, with the cut marked. The receiving
        // end never refuses a well-formed encoding.
        let message = Message::Event {
            session: 7,
            event: Event::Error {
                id: "6f2c".to_string(),
                kind: "internal".to_string(),
                message: "x".repeat(MAX_TEXT_BYTES * 3),
            },
        };
        let frame = message.encode().expect("encoding cuts to fit");
        let (prefix, body) = frame.split_at(LENGTH_BYTES);
        let length = Message::length(prefix.try_into().expect("four bytes")).expect("a length");
        let _ = length;
        let decoded = Message::decode(body).expect("the cut message decodes");
        let Message::Event { event, .. } = decoded else {
            panic!("expected an event");
        };
        let Event::Error { message, .. } = event else {
            panic!("expected an error event");
        };
        assert!(message.len() <= MAX_TEXT_BYTES, "{}", message.len());
        assert!(message.ends_with("..."), "{message}");

        let clipped: Vec<String> = (0..5000).map(|i| format!("/denied/{i}")).collect();
        let started = Message::Event {
            session: 7,
            event: Event::Started {
                id: "6f2c".to_string(),
                jail: "jb-0007-0".to_string(),
                mounts: 1,
                clipped,
                dry_run: false,
            },
        };
        let frame = started.encode().expect("encoding cuts the list to fit");
        let decoded = Message::decode(&frame[LENGTH_BYTES..]).expect("the cut list decodes");
        let Message::Event { event, .. } = decoded else {
            panic!("expected an event");
        };
        let Event::Started { clipped, .. } = event else {
            panic!("expected a started event");
        };
        assert!(clipped.len() <= MAX_CLIPPED, "{}", clipped.len());
        assert!(
            clipped.last().is_some_and(|last| last.contains("more")),
            "{:?}",
            clipped.last()
        );
    }

    #[test]
    fn a_plan_whose_text_is_over_the_limit_is_refused() {
        let mut spec = spec();
        spec.writable = vec![PathBuf::from(format!(
            "/{}",
            "a".repeat(MAX_TEXT_BYTES + 1)
        ))];
        let message = Message::Run {
            session: 7,
            uid: 0,
            gid: 0,
            pid: 1,
            spec: Box::new(spec),
        };
        let error = message.encode().unwrap_err();
        assert!(error.message().contains("more than"), "{error}");
    }
}
