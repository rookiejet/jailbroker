//! The socketpair between the parser and the doer, and the framing on it.
//!
//! One end each, both ends this binary's. The link transports messages. No client can access the
//! stream. Only the parser writes to it, and it writes only what it has already refused or
//! rendered. The doer does not trust the link without checks either. The doer holds privilege. A
//! frame from outside this format stops the daemon instead of being interpreted.

use std::{
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    sync::Mutex,
};

use crate::{
    error::{Error, Kind, Result},
    frame::{LENGTH_BYTES, Message},
};

/// One end of the link between the daemon's two processes.
#[derive(Debug)]
pub(crate) struct Link {
    stream: UnixStream,
    /// Writes are serialized. One end has several threads writing (a connection's reader sends a
    /// plan while the relay sends a refusal), and two writes interleaved would leave a frame
    /// neither end could read.
    writing: Mutex<()>,
}

impl Link {
    /// Make the two ends of a new link.
    #[allow(unsafe_code)]
    pub(crate) fn pair() -> Result<(Self, Self)> {
        let mut descriptors = [0_i32; 2];
        // SAFETY: socketpair(2) writes two descriptors into the array it is handed and reads
        // nothing else. `SOCK_CLOEXEC` matters here: the doer runs commands, and a command holding
        // a copy of the link would keep the other end from ever reading an end of file.
        let code = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                descriptors.as_mut_ptr(),
            )
        };
        if code != 0 {
            return Err(Error::os(
                Kind::Internal,
                "creating the link between the daemon's two processes",
                std::io::Error::last_os_error(),
            ));
        }
        // SAFETY: the call succeeded, so both descriptors are open and this process owns them.
        let (first, second) = unsafe {
            (
                OwnedFd::from_raw_fd(descriptors[0]),
                OwnedFd::from_raw_fd(descriptors[1]),
            )
        };
        Ok((
            Self::from_stream(UnixStream::from(first)),
            Self::from_stream(UnixStream::from(second)),
        ))
    }

    /// The descriptor. The parser keeps it and nothing else from the link end.
    pub(crate) fn descriptor(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    /// Write one message.
    pub(crate) fn send(&self, message: &Message) -> Result<()> {
        self.write_all(&message.encode()?)
    }

    /// Write bytes that are already a frame.
    pub(crate) fn write_all(&self, frame: &[u8]) -> Result<()> {
        let _writing = self
            .writing
            .lock()
            .map_err(|_| internal("the link's writer is poisoned"))?;
        (&self.stream)
            .write_all(frame)
            .map_err(|error| Error::os(Kind::Internal, "writing to the link", error))
    }

    /// Read one message, or nothing when the other end has gone.
    pub(crate) fn recv(&self) -> Result<Option<Message>> {
        let mut prefix = [0_u8; LENGTH_BYTES];
        match (&self.stream).read_exact(&mut prefix) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => return Ok(None),
            Err(error) => {
                return Err(Error::os(Kind::Internal, "reading the link", error));
            }
        }
        let length = Message::length(prefix)?;
        let mut body = vec![0_u8; length];
        if let Err(error) = (&self.stream).read_exact(&mut body) {
            return Err(Error::os(
                Kind::Internal,
                format!("reading a {length}-byte message on the link"),
                error,
            ));
        }
        Message::decode(&body).map(Some)
    }

    fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            writing: Mutex::new(()),
        }
    }
}

/// A message nobody wrote to the link.
fn internal(message: &str) -> Error {
    Error::new(Kind::Internal, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{plan::Level, protocol::Event};

    #[test]
    fn a_message_crosses_the_link_and_the_next_one_waits_its_turn() {
        let (parser, doer) = Link::pair().expect("a link");
        let messages = [
            Message::Close { session: 1 },
            Message::Event {
                session: 1,
                event: Event::Exit {
                    id: "6f2c".to_string(),
                    status: 0,
                    canceled: false,
                },
            },
            Message::Cancel {
                session: 2,
                id: "6f2d".to_string(),
            },
        ];
        for message in &messages {
            parser.send(message).expect("sending");
        }
        for message in &messages {
            assert_eq!(doer.recv().expect("reading").as_ref(), Some(message));
        }
    }

    #[test]
    fn the_end_of_the_other_end_reads_as_nothing_rather_than_a_failure() {
        let (parser, doer) = Link::pair().expect("a link");
        parser
            .send(&Message::Close { session: 1 })
            .expect("sending");
        drop(parser);
        assert_eq!(
            doer.recv().expect("reading").as_ref(),
            Some(&Message::Close { session: 1 })
        );
        assert!(doer.recv().expect("reading the end").is_none());
    }

    #[test]
    fn a_frame_that_stops_in_the_middle_is_a_failure() {
        let (parser, doer) = Link::pair().expect("a link");
        let frame = Message::Run {
            session: 1,
            uid: 0,
            gid: 0,
            pid: 1,
            spec: Box::new(crate::plan::RunSpec {
                id: "6f2c".to_string(),
                level: Level::Read,
                cwd: std::path::PathBuf::from("/"),
                base: std::path::PathBuf::from("/"),
                masks: Vec::new(),
                writable: Vec::new(),
                hidden: Vec::new(),
                env: Default::default(),
                argv: vec!["/bin/true".to_string()],
            }),
        }
        .encode()
        .expect("encoding");
        parser
            .write_all(&frame[..frame.len() - 1])
            .expect("writing");
        drop(parser);
        let error = doer.recv().unwrap_err();
        assert!(error.message().contains("reading a"), "{error}");
    }

    #[test]
    fn two_threads_writing_at_once_produce_frames_and_not_a_tangle() {
        let (parser, doer) = Link::pair().expect("a link");
        let parser = std::sync::Arc::new(parser);
        let threads: Vec<_> = (0..4)
            .map(|session| {
                let parser = std::sync::Arc::clone(&parser);
                std::thread::spawn(move || {
                    for _ in 0..32 {
                        parser.send(&Message::Close { session }).expect("sending");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("a writer");
        }
        let mut counts = std::collections::HashMap::new();
        for _ in 0..128 {
            let message = doer.recv().expect("reading").expect("a message");
            let Message::Close { session } = message else {
                panic!("expected a close message, and got {message:?}");
            };
            *counts.entry(session).or_insert(0) += 1;
        }
        assert_eq!(counts.len(), 4);
        assert!(counts.values().all(|count| *count == 32), "{counts:?}");
    }
}
