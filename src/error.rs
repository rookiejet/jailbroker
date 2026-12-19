//! The failure type every layer returns. The kind field is sent on the wire.

use std::fmt;

/// What kind of failure this is.
///
/// The kind is sent on the wire. A client separates refusals it caused (a bad plan, a path its
/// policy does not admit) from daemon failures by reading it. The daemon's log line also leads
/// with the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The configuration file is wrong or missing.
    Config,
    /// The client's request did not parse, or asked for a version this daemon does not speak.
    Protocol,
    /// The prefix policy does not admit something the plan asked for.
    Policy,
    /// The plan itself is malformed or cannot be applied as asked.
    Plan,
    /// A mount or unmount failed.
    Mount,
    /// Creating, removing or entering a jail failed.
    Jail,
    /// The daemon runs in dry-run mode. Creation and execution are both skipped.
    DryRun,
    /// Anything else the daemon owns: sockets, threads, its own bookkeeping.
    Internal,
}

impl Kind {
    /// The spelling on the wire and in the log.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Config => "config",
            Self::Protocol => "protocol",
            Self::Policy => "policy",
            Self::Plan => "plan",
            Self::Mount => "mount",
            Self::Jail => "jail",
            Self::DryRun => "dry-run",
            Self::Internal => "internal",
        }
    }
}

/// A failure with a message written for the person reading it.
///
/// The message says what happened and, when there is exactly one, the remedy. It is one sentence
/// where one sentence does, because it is both what a client shows its user and what the operator
/// finds in the log.
#[derive(Debug)]
pub(crate) struct Error {
    kind: Kind,
    message: String,
}

impl Error {
    /// A failure of `kind` described by `message`.
    pub(crate) fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// A failure wrapping an OS error, preceded by a phrase that states the failed operation.
    pub(crate) fn os(kind: Kind, context: impl fmt::Display, error: std::io::Error) -> Self {
        Self::new(kind, format!("{context}: {error}"))
    }

    /// The kind, for the wire and the log.
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    /// The message, for the wire and the log.
    pub(crate) fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.name(), self.message)
    }
}

impl std::error::Error for Error {}

/// What every fallible operation in this crate returns.
pub(crate) type Result<T> = std::result::Result<T, Error>;
