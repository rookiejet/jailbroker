//! The daemon's log, which goes to standard error and nowhere else.
//!
//! `daemon(8)` hands standard error to syslog for the process it supervises. This module writes
//! there and does not open a log of its own. Nothing persistent may live under the root prefix, which
//! the daemon clears at startup. Each line states the half of the daemon that wrote it. The
//! daemon is two processes, and a syslog reader sees one stream.

use std::{fmt::Display, io::Write, sync::OnceLock};

/// Which half of the daemon a line comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Role {
    /// The half a client connects to.
    Parser,
    /// The half that may mount and create jails.
    Doer,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Parser => "parser",
            Self::Doer => "doer",
        }
    }
}

/// The half of the daemon this process is, set once after the split.
static ROLE: OnceLock<Role> = OnceLock::new();

/// Record which half of the daemon this process is. Later lines include that marker.
pub(crate) fn as_role(role: Role) {
    let _ = ROLE.set(role);
}

/// Note something that happened.
pub(crate) fn note(message: impl Display) {
    write("jailbrokerd: ", message);
}

/// Note something that went wrong but was survived.
pub(crate) fn warn(message: impl Display) {
    write("jailbrokerd: warning: ", message);
}

fn write(prefix: &str, message: impl Display) {
    let mut stderr = std::io::stderr();
    // Before the split there is no half yet. The line still writes a marker instead of omitting
    // it. A startup failure is still this daemon's line, in the same stream an operator greps
    // for the role.
    let line = match ROLE.get() {
        Some(role) => format!("{prefix}{}: {message}", role.name()),
        None => format!("{prefix}startup: {message}"),
    };
    let _ = writeln!(stderr, "{line}");
    let _ = stderr.flush();
}
