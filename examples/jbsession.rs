//! A hand-driven client. Send one plan to a running daemon. Print what comes back.
//!
//!     jbsession probe [socket-flag <path>]
//!     jbsession run <plan.json> [socket-flag <path>] [cancel-flag <seconds>]
//!
//! The flags take two leading hyphens on the command line. The plan file contains the plan's
//! fields only. The client adds the version, the op, and a request id. Plans are then plain JSON,
//! with no protocol noise around them:
//!
//! Exit status is the command's, so a caller can use the tool in a test.

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
};

use serde_json::{Value, json};

/// The socket a daemon listens on unless the caller names another.
const DEFAULT_SOCKET: &str = "/var/run/jailbroker.sock";

fn usage() -> String {
    "usage: jbsession probe [--socket <path>]\n\
     \x20      jbsession run <plan.json> [--socket <path>] [--cancel-after <seconds>]\n"
        .to_string()
}

fn main() -> std::process::ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(status) => std::process::ExitCode::from(status),
        Err(message) => {
            eprintln!("jbsession: {message}");
            eprintln!("{}", usage());
            std::process::ExitCode::FAILURE
        }
    }
}

/// Send one request, print every event, and hand back the command's status.
fn run(argv: &[String]) -> Result<u8, String> {
    let mut socket = DEFAULT_SOCKET.to_string();
    let mut cancel_after: Option<u64> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut rest = argv.iter();
    while let Some(argument) = rest.next() {
        match argument.as_str() {
            "--socket" => {
                socket = rest
                    .next()
                    .ok_or_else(|| "--socket needs a path".to_string())?
                    .clone();
            }
            "--cancel-after" => {
                let seconds = rest
                    .next()
                    .ok_or_else(|| "--cancel-after needs a number of seconds".to_string())?;
                cancel_after = Some(
                    seconds
                        .parse()
                        .map_err(|_| format!("'{seconds}' is not a number of seconds"))?,
                );
            }
            "--help" | "-h" => {
                print!("{}", usage());
                return Ok(0);
            }
            other => positional.push(other.to_string()),
        }
    }
    let Some(command) = positional.first() else {
        return Err("nothing to do".to_string());
    };
    let request = match command.as_str() {
        "probe" => json!({"v": 1, "op": "probe"}),
        "run" => {
            let path = positional
                .get(1)
                .ok_or_else(|| "run needs a plan file".to_string())?;
            let text = std::fs::read_to_string(path)
                .map_err(|error| format!("reading {path}: {error}"))?;
            let plan: Value =
                serde_json::from_str(&text).map_err(|error| format!("{path}: {error}"))?;
            let fields = plan
                .as_object()
                .ok_or_else(|| format!("{path} is not a JSON object"))?;
            let mut request = json!({"v": 1, "op": "run", "id": "hand"});
            if let Some(object) = request.as_object_mut() {
                for (key, value) in fields {
                    object.insert(key.clone(), value.clone());
                }
            }
            request
        }
        other => return Err(format!("unknown command '{other}'")),
    };

    let stream =
        UnixStream::connect(&socket).map_err(|error| format!("connecting to {socket}: {error}"))?;
    let mut writer = stream
        .try_clone()
        .map_err(|error| format!("cloning the connection: {error}"))?;
    let mut line = request.to_string();
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .map_err(|error| format!("sending the request: {error}"))?;
    writer.flush().map_err(|error| format!("{error}"))?;

    if let Some(seconds) = cancel_after {
        // The cancel goes on the same connection the run did, which is where the daemon tracks it.
        let mut cancel = writer
            .try_clone()
            .map_err(|error| format!("cloning the connection: {error}"))?;
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
            let request = json!({"v": 1, "op": "cancel", "id": "hand"}).to_string();
            let _ = cancel.write_all(format!("{request}\n").as_bytes());
            let _ = cancel.flush();
        });
    }
    let mut lines = BufReader::new(stream).lines();
    if command == "probe" {
        // One answer, and the connection is done: the daemon keeps it open for the next request.
        let line = lines
            .next()
            .ok_or_else(|| "the daemon closed without answering".to_string())?
            .map_err(|error| format!("reading the probe: {error}"))?;
        println!("{line}");
        return Ok(0);
    }
    let mut status = 0_u8;
    for line in lines {
        let line = line.map_err(|error| format!("reading an event: {error}"))?;
        let event: Value = serde_json::from_str(&line)
            .map_err(|error| format!("the daemon sent something else: {error}"))?;
        match event["event"].as_str().unwrap_or("") {
            "probe" => println!("{event}"),
            "started" => println!(
                "started: jail {}, {} mount(s){}",
                event["jail"].as_str().unwrap_or(""),
                event["mounts"],
                match event["clipped"].as_array() {
                    Some(clipped) if !clipped.is_empty() => format!(
                        ", clipped {}",
                        serde_json::to_string(clipped).unwrap_or_default()
                    ),
                    _ => String::new(),
                }
            ),
            "stdout" => print!("{}", event["data"].as_str().unwrap_or("")),
            "stderr" => eprint!("{}", event["data"].as_str().unwrap_or("")),
            "exit" => {
                println!(
                    "exit: status {}{}",
                    event["status"],
                    if event["canceled"] == true {
                        " (canceled)"
                    } else {
                        ""
                    }
                );
                status = event["status"].as_i64().unwrap_or(1).clamp(0, 255) as u8;
                return Ok(status);
            }
            "error" => {
                println!(
                    "error: {}: {}",
                    event["kind"].as_str().unwrap_or(""),
                    event["message"].as_str().unwrap_or("")
                );
                return Ok(1);
            }
            other => return Err(format!("unknown event '{other}'")),
        }
    }
    Ok(status)
}
