//! The wire: one JSON object per line, requests in and events out.
//!
//! Newline-delimited JSON both ways. Output events are correlated by request id. Clients do not
//! need a framing library for that, and humans can read a session by hand. Unknown fields are
//! refused instead of ignored. A mistyped plan field dropped without notice would produce a session
//! narrower or wider than the client requested.

use serde::Serialize;
use serde_json::Value;

use crate::{
    error::{Error, Kind, Result},
    plan::{Level, RunSpec},
};

/// The protocol version this daemon speaks.
pub(crate) const VERSION: u32 = 1;

/// One request from a client.
#[derive(Debug)]
pub(crate) enum Request {
    /// What this daemon can do.
    Probe,
    /// Run a command in a jail built from a plan.
    Run(Box<RunSpec>),
    /// Stop a running request.
    Cancel {
        /// The request to stop.
        id: String,
    },
}

impl Request {
    /// Parse one line of a connection.
    pub(crate) fn parse(line: &str) -> Result<Self> {
        let value: Value = serde_json::from_str(line)
            .map_err(|error| Error::new(Kind::Protocol, format!("not JSON: {error}")))?;
        if !value.is_object() {
            return Err(Error::new(
                Kind::Protocol,
                "a request is a JSON object".to_string(),
            ));
        }
        let Some(version) = value.get("v").and_then(Value::as_u64) else {
            return Err(Error::new(
                Kind::Protocol,
                format!("no version: every request carries \"v\":{VERSION}"),
            ));
        };
        if version != u64::from(VERSION) {
            return Err(Error::new(
                Kind::Protocol,
                format!("this daemon speaks version {VERSION}, not {version}"),
            ));
        }
        let Some(op) = value.get("op").and_then(Value::as_str) else {
            return Err(Error::new(
                Kind::Protocol,
                "no op: expected probe, run or cancel".to_string(),
            ));
        };
        match op {
            "probe" => {
                // A field this daemon does not know is refused on every op, not only on `run`:
                // a client that mistyped a field name would otherwise be told its request was
                // understood when nothing it meant was carried.
                reject_unknown(&value, &["v", "op"], op)?;
                Ok(Self::Probe)
            }
            "cancel" => {
                reject_unknown(&value, &["v", "op", "id"], op)?;
                let id = value.get("id").and_then(Value::as_str).ok_or_else(|| {
                    Error::new(Kind::Protocol, "cancel needs the id of a running request")
                })?;
                if id.len() > crate::plan::MAX_ID_BYTES {
                    return Err(Error::new(
                        Kind::Protocol,
                        format!(
                            "the cancel id is {} bytes, more than the {} an id may be",
                            id.len(),
                            crate::plan::MAX_ID_BYTES
                        ),
                    ));
                }
                Ok(Self::Cancel { id: id.to_string() })
            }
            "run" => {
                let mut value = value;
                if let Some(object) = value.as_object_mut() {
                    object.remove("op");
                    object.remove("v");
                }
                let spec: RunSpec = serde_json::from_value(value).map_err(|error| {
                    Error::new(Kind::Protocol, format!("the run request: {error}"))
                })?;
                Ok(Self::Run(Box::new(spec)))
            }
            other => Err(Error::new(
                Kind::Protocol,
                format!("unknown op '{other}': expected probe, run or cancel"),
            )),
        }
    }
}

/// Refuse a request object carrying a field `op` does not have.
fn reject_unknown(value: &Value, known: &[&str], op: &str) -> Result<()> {
    if let Some(object) = value.as_object() {
        for field in object.keys() {
            if !known.contains(&field.as_str()) {
                return Err(Error::new(
                    Kind::Protocol,
                    format!("the {op} request carries an unknown field '{field}'"),
                ));
            }
        }
    }
    Ok(())
}

/// One line back to the client.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", rename_all = "lowercase")]
pub(crate) enum Event {
    /// The jail exists and the command is about to run.
    Started {
        /// The request.
        id: String,
        /// The jail the command runs in.
        jail: String,
        /// How many mounts the jail's filesystem was assembled from.
        mounts: usize,
        /// Paths the daemon's prefix policy kept out of the base. Reporting them prevents an
        /// unnoticed omission.
        clipped: Vec<String>,
        /// Whether the daemon is in dry-run mode, where nothing was created or run.
        dry_run: bool,
    },
    /// A line of standard output.
    Stdout {
        /// The request.
        id: String,
        /// The line, with its newline.
        data: String,
    },
    /// A line of standard error.
    Stderr {
        /// The request.
        id: String,
        /// The line, with its newline.
        data: String,
    },
    /// The command finished.
    Exit {
        /// The request.
        id: String,
        /// The exit status, or 128 plus the signal that killed it.
        status: i32,
        /// Whether a cancel request ended it.
        canceled: bool,
    },
    /// The request was refused or the daemon failed.
    Error {
        /// The request, or the empty string when the request could not be read.
        id: String,
        /// The kind of failure, from [`crate::error::Kind`].
        kind: String,
        /// What happened, in one sentence.
        message: String,
    },
    /// The answer to a probe.
    Probe {
        /// The version the daemon speaks.
        v: u32,
        /// The confinement levels it can back.
        levels: Vec<&'static str>,
        /// The prefixes it will honour.
        prefixes: Vec<Prefix>,
    },
}

/// One configured prefix, as a probe reports it.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub(crate) struct Prefix {
    /// The path the prefix names.
    pub(crate) path: String,
    /// The widest mode it grants there.
    pub(crate) mode: &'static str,
}

impl Event {
    /// The request this event ends, when it ends one.
    ///
    /// A connection tracks the requests it has sent and not yet heard the end of, which is what
    /// tells an idle connection apart from one whose command is still running.
    pub(crate) fn ends_request(&self) -> Option<&str> {
        match self {
            Self::Exit { id, .. } | Self::Error { id, .. } => Some(id),
            _ => None,
        }
    }

    /// The line to write, newline included.
    pub(crate) fn line(&self) -> String {
        let mut line = serde_json::to_string(self).unwrap_or_else(|error| {
            // Serialising the daemon's own event cannot fail unless a string holds something JSON
            // cannot write, so this is a defect rather than a condition to handle.
            format!(
                "{{\"event\":\"error\",\"kind\":\"internal\",\"message\":\"cannot write an event: \
                 {error}\"}}"
            )
        });
        line.push('\n');
        line
    }

    /// The levels this daemon can back, for a probe.
    pub(crate) fn levels() -> Vec<&'static str> {
        vec![Level::Read.name(), Level::Workspace.name()]
    }

    /// An error event for a failure.
    pub(crate) fn error(id: String, error: &crate::error::Error) -> Self {
        Self::Error {
            id,
            kind: error.kind().name().to_string(),
            message: error.message().to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_probe_parses() {
        assert!(matches!(
            Request::parse(r#"{"v":1,"op":"probe"}"#).unwrap(),
            Request::Probe
        ));
    }

    #[test]
    fn a_run_carries_its_plan() {
        let line = r#"{"v":1,"op":"run","id":"6f2c","level":"workspace","cwd":"/tmp",
            "base":"/","masks":[{"path":"/var/tmp","mode":"1777","owner":"root"}],
            "writable":["/tmp"],"hidden":[],"argv":["/bin/sh","-c","true"]}"#;
        let Request::Run(spec) = Request::parse(line).unwrap() else {
            panic!("expected a run request");
        };
        assert_eq!(spec.id, "6f2c");
        assert_eq!(spec.level, Level::Workspace);
        assert_eq!(spec.masks.len(), 1);
        assert_eq!(spec.argv.len(), 3);
    }

    #[test]
    fn a_missing_version_parameter_is_refused() {
        let error = Request::parse(r#"{"op":"probe"}"#).unwrap_err();
        assert!(error.message().contains("no version"), "{error}");
    }

    #[test]
    fn another_version_is_refused_rather_than_best_efforted() {
        let error = Request::parse(r#"{"v":9,"op":"probe"}"#).unwrap_err();
        assert!(error.message().contains("speaks version 1"), "{error}");
    }

    #[test]
    fn an_unknown_op_names_the_ones_there_are() {
        let error = Request::parse(r#"{"v":1,"op":"exec"}"#).unwrap_err();
        assert!(
            error.message().contains("expected probe, run or cancel"),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_field_in_a_plan_is_refused() {
        let line = r#"{"v":1,"op":"run","id":"1","level":"read","cwd":"/tmp","base":"/",
            "writable":[],"masks":[],"hidden":[],"argv":["/bin/true"],"mounts":[]}"#;
        let error = Request::parse(line).unwrap_err();
        assert!(error.message().contains("mounts"), "{error}");
    }

    #[test]
    fn an_unknown_field_on_a_probe_or_a_cancel_is_refused() {
        let error = Request::parse(r#"{"v":1,"op":"probe","levles":[]}"#).unwrap_err();
        assert!(
            error.message().contains("unknown field 'levles'"),
            "{error}"
        );
        let error =
            Request::parse(r#"{"v":1,"op":"cancel","id":"6f2c","force":true}"#).unwrap_err();
        assert!(error.message().contains("unknown field 'force'"), "{error}");
    }

    #[test]
    fn a_cancel_with_an_overlong_id_is_refused_rather_than_dropped() {
        let line = format!(r#"{{"v":1,"op":"cancel","id":"{}"}}"#, "a".repeat(65));
        let error = Request::parse(&line).unwrap_err();
        assert!(error.message().contains("more than"), "{error}");
    }

    #[test]
    fn a_cancel_needs_an_id() {
        let error = Request::parse(r#"{"v":1,"op":"cancel"}"#).unwrap_err();
        assert!(error.message().contains("cancel needs the id"), "{error}");
    }

    #[test]
    fn an_event_is_one_line_of_json() {
        let line = Event::Exit {
            id: "6f2c".to_string(),
            status: 137,
            canceled: true,
        }
        .line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["event"], "exit");
        assert_eq!(value["status"], 137);
        assert_eq!(value["canceled"], true);
    }
}
