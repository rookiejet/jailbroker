//! `jailbrokerd`: a privileged broker that runs a command inside a FreeBSD jail on behalf of an
//! unprivileged client over a UNIX socket.
//!
//! The daemon is two processes. The parser is the client-facing one. It runs unprivileged, in
//! capability mode. It reads requests and refuses the ones it cannot forward. Valid requests
//! become messages. The doer mounts file systems and creates jails. It reads only those
//! messages. `docs/design.md` is the design. `docs/operator.md` documents the configuration this
//! binary reads.

// The test suite panics on purpose. A failed assertion is the intended outcome there. The lints
// that forbid panicking calls are lifted for test builds only.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod capsicum;
mod config;
mod doer;
mod error;
mod frame;
mod link;
mod log;
mod ops;
mod parser;
mod plan;
mod policy;
mod protocol;
mod session;
mod sweep;
mod users;

use std::{path::PathBuf, process::ExitCode};

use crate::{
    config::Config,
    error::{Error, Kind, Result},
    link::Link,
    log::Role,
    ops::{DryRun, Host, Ops},
    policy::Policy,
    users::{SystemAccounts, is_root},
};

/// The configuration path used when the config flag is absent. That flag takes two leading
/// hyphens on the command line.
const DEFAULT_CONFIG: &str = "/usr/local/etc/jailbroker.conf";

/// What the command line asked for.
struct Args {
    config: PathBuf,
    dry_run: bool,
}

impl Args {
    /// The command line with nothing on it.
    fn defaults() -> Self {
        Self {
            config: PathBuf::from(DEFAULT_CONFIG),
            dry_run: false,
        }
    }
}

/// The usage text. The `-help` flag prints it too, spelled with two hyphens.
fn usage() -> String {
    format!(
        "usage: jailbrokerd [--config <path>] [--dry-run]\n\
         \n\
         Runs a command in a FreeBSD jail for a client on a unix socket.\n\
         \n\
         --config <path>  configuration file (default {DEFAULT_CONFIG})\n\
         --dry-run        validate and expand plans, mount nothing, run nothing\n"
    )
}

/// Parse the command line, or `None` when the caller asked for usage.
fn parse_args(argv: &[String]) -> Result<Option<Args>> {
    let mut args = Args::defaults();
    let mut rest = argv.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--config" => {
                let path = rest
                    .next()
                    .ok_or_else(|| Error::new(Kind::Config, "--config needs a path".to_string()))?;
                args.config = PathBuf::from(path);
            }
            "--dry-run" => args.dry_run = true,
            "--help" | "-h" => return Ok(None),
            other => {
                return Err(Error::new(
                    Kind::Config,
                    format!("unknown argument '{other}'"),
                ));
            }
        }
    }
    Ok(Some(args))
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // Failures before the split get the `startup` marker. Failures after it get the
            // failing half. Both use the one log stream.
            log::warn(error.to_string());
            ExitCode::FAILURE
        }
    }
}

fn run(argv: &[String]) -> Result<()> {
    let Some(args) = parse_args(argv)? else {
        print!("{}", usage());
        return Ok(());
    };
    let mut config = Config::load(&args.config)?;
    config.canonicalise_root(args.dry_run)?;
    let accounts = SystemAccounts;
    let ops: Box<dyn Ops + Send + Sync> = if args.dry_run {
        Box::new(DryRun)
    } else {
        if !is_root() {
            return Err(Error::new(
                Kind::Config,
                "creating jails and mounting needs root; --dry-run needs nothing",
            ));
        }
        Box::new(Host)
    };

    // Binding comes first. The socket is the single-instance lock as well. A live daemon has
    // bound the address already. This process must not sweep that daemon's mounts away. The sweep
    // is the last privileged step before the split. The parser keeps the socket afterward.
    let listener = parser::bind(&config, &accounts)?;
    sweep::run(&config, ops.as_ref())?;
    let policy = Policy::new(config.prefixes().to_vec());
    let (parser_end, doer_end) = Link::pair()?;

    // The doer is the child, so the process the service starts and stops is the parser, which owns
    // the socket and is the one a client talks to.
    match split()? {
        Side::Doer => {
            drop(listener);
            drop(parser_end);
            log::as_role(Role::Doer);
            doer::serve(doer_end, config, policy, ops, accounts)
        }
        Side::Parser => {
            drop(doer_end);
            log::as_role(Role::Parser);
            parser::serve(listener, parser_end, config, accounts)
        }
    }
}

/// Which half of the daemon this process is.
enum Side {
    /// The half a client connects to.
    Parser,
    /// The half that may mount and create jails.
    Doer,
}

/// Split the daemon in two: the caller is the parser and the new process is the doer.
///
/// The fork happens before this process has a thread. The child runs nothing that a
/// fork in a threaded process would make unsafe. It leaves by way of the doer's own loop.
#[allow(unsafe_code)]
fn split() -> Result<Side> {
    // SAFETY: fork(2) takes no arguments and returns in both processes.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(Error::os(
            Kind::Internal,
            "splitting the daemon in two",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(if pid == 0 { Side::Doer } else { Side::Parser })
}
