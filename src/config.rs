//! The operator's configuration file. It specifies the socket and its access group. It also
//! specifies the session root directory, the idle timeout, and the host paths the daemon will
//! mount.
//!
//! The grammar is one statement per line, whitespace-separated. `#` starts a comment that runs to
//! the end of the line. Parsing is strict. An unrecognized line stops the daemon. The error states
//! the file and the line. A file that controls what a root daemon mounts is no place to guess at
//! intent.

use std::path::{Path, PathBuf};

use crate::{
    error::{Error, Kind, Result},
    policy::{Mode, Rule},
};

/// Where a session's root directory is built, and what clears it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootType {
    /// A `tmpfs` the daemon mounts over the path at startup, so clearing it is a remount.
    Tmpfs,
    /// The directory as it stands on whatever file system holds it.
    Dir,
}

impl RootType {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "tmpfs" => Some(Self::Tmpfs),
            "dir" => Some(Self::Dir),
            _ => None,
        }
    }
}

/// Whether a jail command has network access.
///
/// A jail without an address has no network. Its routing table is empty. Name resolution fails,
/// so a `git fetch` fails with an error about something else. `inherit` gives the command the
/// host's own addresses and routes. The operator decides, because network access is a separate
/// question from write access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Network {
    /// The jail uses the host's own addresses and routes.
    Inherit,
    /// The jail has no address and no route.
    None,
}

impl Network {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "inherit" => Some(Self::Inherit),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

/// Where the socket is, who may use it, and what the daemon will mount.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    socket: PathBuf,
    group: String,
    root: PathBuf,
    root_type: RootType,
    idle: u64,
    network: Network,
    prefixes: Vec<Rule>,
}

impl Config {
    /// The group that may use the socket when the file does not say.
    pub(crate) const DEFAULT_GROUP: &'static str = "jailbroker";
    /// Idle timeout in seconds when the file does not say. Five minutes exceeds the duration of
    /// any command a client is likely to run. It is short enough that the mounts of a departed
    /// client are released without a reboot.
    pub(crate) const DEFAULT_IDLE_SECONDS: u64 = 300;
    /// Network mode when the file does not say. `inherit` matches the other sandbox backends.
    /// Jail shells then behave like host shells. Operators who want no outbound access set
    /// `network none`.
    pub(crate) const DEFAULT_NETWORK: Network = Network::Inherit;
    /// The socket path when the file does not say.
    pub(crate) const DEFAULT_SOCKET: &'static str = "/var/run/jailbroker.sock";

    /// Read and validate the configuration at `path`.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).map_err(|error| {
            Error::os(Kind::Config, format!("reading {}", path.display()), error)
        })?;
        Self::parse(&path.display().to_string(), &text)
    }

    /// Parse and validate the text of a configuration file, as `load` would.
    ///
    /// `file` is only used in error messages. The function is separate from `load` so tests can
    /// exercise the grammar without a file system.
    pub(crate) fn parse(file: &str, text: &str) -> Result<Self> {
        let mut socket: Option<PathBuf> = None;
        let mut group: Option<String> = None;
        let mut root: Option<(PathBuf, RootType)> = None;
        let mut idle: Option<u64> = None;
        let mut network: Option<Network> = None;
        let mut prefixes: Vec<Rule> = Vec::new();

        let mut seen: Vec<&str> = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line = index + 1;
            let body = raw.split('#').next().unwrap_or("").trim();
            if body.is_empty() {
                continue;
            }
            let fields: Vec<&str> = body.split_whitespace().collect();
            let key = fields[0];
            let at =
                |message: String| Error::new(Kind::Config, format!("{file}:{line}: {message}"));

            match key {
                "socket" => {
                    exactly(&fields, 2, file, line, "socket <path>")?;
                    once(&mut seen, "socket", file, line)?;
                    socket = Some(absolute_path(fields[1], file, line, "socket")?);
                }
                "group" => {
                    exactly(&fields, 2, file, line, "group <name>")?;
                    once(&mut seen, "group", file, line)?;
                    group = Some(fields[1].to_string());
                }
                "root" => {
                    exactly(&fields, 3, file, line, "root <path> <tmpfs|dir>")?;
                    once(&mut seen, "root", file, line)?;
                    let path = absolute_path(fields[1], file, line, "root")?;
                    if path == Path::new("/") {
                        return Err(at(
                            "the root directory is never '/', which the kernel treats as seeing \
                             every mount point in the system"
                                .to_string(),
                        ));
                    }
                    let root_type = RootType::parse(fields[2]).ok_or_else(|| {
                        at(format!(
                            "unknown root type '{}', expected tmpfs or dir",
                            fields[2]
                        ))
                    })?;
                    root = Some((path, root_type));
                }
                "idle" => {
                    exactly(&fields, 2, file, line, "idle <seconds>")?;
                    once(&mut seen, "idle", file, line)?;
                    let seconds: u64 = fields[1].parse().map_err(|_| {
                        at(format!("'{}' is not a whole number of seconds", fields[1]))
                    })?;
                    if seconds == 0 {
                        return Err(at(
                            "an idle timeout of 0 seconds would take a session apart the moment \
                             it was quiet; the smallest is 1"
                                .to_string(),
                        ));
                    }
                    idle = Some(seconds);
                }
                "network" => {
                    exactly(&fields, 2, file, line, "network <inherit|none>")?;
                    once(&mut seen, "network", file, line)?;
                    let value = Network::parse(fields[1]).ok_or_else(|| {
                        at(format!(
                            "unknown network '{}', expected inherit or none",
                            fields[1]
                        ))
                    })?;
                    network = Some(value);
                }
                "prefix" => {
                    exactly(&fields, 3, file, line, "prefix <path> <ro|rw|none>")?;
                    let path = absolute_path(fields[1], file, line, "prefix")?;
                    let mode = Mode::parse(fields[2]).ok_or_else(|| {
                        at(format!(
                            "unknown mode '{}', expected ro, rw or none",
                            fields[2]
                        ))
                    })?;
                    if prefixes.iter().any(|rule| rule.path() == path) {
                        return Err(at(format!("two prefix lines for {}", path.display())));
                    }
                    prefixes.push(Rule::new(path, mode));
                }
                _ => {
                    return Err(at(format!(
                        "unknown key '{key}', expected socket, group, root, idle, network or \
                         prefix"
                    )));
                }
            }
        }

        let root = root.ok_or_else(|| {
            Error::new(
                Kind::Config,
                format!("{file}: no root line, so the daemon has nowhere to build a session"),
            )
        })?;
        if prefixes.is_empty() {
            return Err(Error::new(
                Kind::Config,
                format!("{file}: no prefix line, so every plan would be refused"),
            ));
        }

        Ok(Self {
            socket: socket.unwrap_or_else(|| PathBuf::from(Self::DEFAULT_SOCKET)),
            group: group.unwrap_or_else(|| Self::DEFAULT_GROUP.to_string()),
            root: root.0,
            root_type: root.1,
            network: network.unwrap_or(Self::DEFAULT_NETWORK),
            idle: idle.unwrap_or(Self::DEFAULT_IDLE_SECONDS),
            prefixes,
        })
    }

    /// The socket to listen on.
    pub(crate) fn socket(&self) -> &Path {
        &self.socket
    }

    /// The group whose members may use the socket.
    pub(crate) fn group(&self) -> &str {
        &self.group
    }

    /// The path a session's root directory is built under, one directory per session.
    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    /// Replace the root with its physical path, once, before anything is swept or mounted.
    ///
    /// All comparisons against the root (the sweep's, the nesting refusal's, the mount table's)
    /// are textual prefix tests. The kernel resolves symlinks the mount table does not spell. A
    /// root reached through a symlinked component would make those answers disagree with the
    /// kernel's view of the same tree. Canonicalizing once here makes the configured path and
    /// the physical path the same string everywhere it is compared. The directory is created
    /// first when it does not exist yet. A first start with a directory-backed root needs that
    /// creation in any case.
    pub(crate) fn canonicalise_root(&mut self, dry_run: bool) -> Result<()> {
        // A dry run does not create anything, root directory included. It resolves the longest
        // existing prefix of the path and appends the rest. That agrees with the physical path
        // whenever every component above the first missing one exists. That is the ordinary case,
        // and the only case a dry run expands against.
        if dry_run {
            self.root = physical_prefix(&self.root);
            return Ok(());
        }
        std::fs::create_dir_all(&self.root).map_err(|error| {
            Error::os(
                Kind::Config,
                format!("creating {}", self.root.display()),
                error,
            )
        })?;
        let physical = self.root.canonicalize().map_err(|error| {
            Error::os(
                Kind::Config,
                format!("resolving {}", self.root.display()),
                error,
            )
        })?;
        if physical != self.root {
            crate::log::note(format!(
                "root {} resolves to {}, which is the path every check below uses",
                self.root.display(),
                physical.display()
            ));
            self.root = physical;
        }
        Ok(())
    }

    /// How that path is backed.
    pub(crate) fn root_type(&self) -> RootType {
        self.root_type
    }

    /// How long a session may have nothing running and nothing asked for before the daemon takes it
    /// apart, which is the read timeout the parser gives a connection with no request in flight.
    pub(crate) fn idle(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.idle)
    }

    /// The prefix policy, in the order the file lists it.
    pub(crate) fn prefixes(&self) -> &[Rule] {
        &self.prefixes
    }

    /// Whether a jail command has network access.
    pub(crate) fn network(&self) -> Network {
        self.network
    }
}

/// Refuse a key that is not there exactly once already.
fn once(seen: &mut Vec<&'static str>, key: &'static str, file: &str, line: usize) -> Result<()> {
    if seen.contains(&key) {
        return Err(Error::new(
            Kind::Config,
            format!("{file}:{line}: two {key} lines, and only one would take effect"),
        ));
    }
    seen.push(key);
    Ok(())
}

/// Refuse a statement whose field count is not the one its grammar has.
fn exactly(fields: &[&str], count: usize, file: &str, line: usize, grammar: &str) -> Result<()> {
    if fields.len() != count {
        return Err(Error::new(
            Kind::Config,
            format!(
                "{file}:{line}: expected `{grammar}`, found {} field(s)",
                fields.len()
            ),
        ));
    }
    Ok(())
}

/// A path from the file: absolute, and with no way back up the tree.
fn absolute_path(text: &str, file: &str, line: usize, what: &str) -> Result<PathBuf> {
    let bad = |message: &str| {
        Err(Error::new(
            Kind::Config,
            format!("{file}:{line}: {what} {message}"),
        ))
    };
    if !text.starts_with('/') {
        return bad(&format!("'{text}' is not absolute"));
    }
    let path = Path::new(text);
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return bad(&format!("'{text}' contains '..'"));
    }
    // Trailing slashes are the same path written twice, which would make two prefix lines that are
    // the same rule look distinct.
    let mut normalized = PathBuf::from("/");
    for part in path.strip_prefix("/").unwrap_or(path).components() {
        normalized.push(part);
    }
    Ok(normalized)
}

/// The physical form of `path` without creating anything: resolve the longest prefix that
/// exists and re-append the rest. Used only by a dry run, which resolves paths for comparison
/// without being allowed to create the root it compares against.
fn physical_prefix(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(physical) = existing.canonicalize() {
            let mut resolved = physical;
            for part in rest.iter().rev() {
                resolved.push(part);
            }
            return resolved;
        }
        match existing.file_name().map(|name| name.to_os_string()) {
            Some(name) => {
                rest.push(name);
                existing.pop();
            }
            None => return path.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        Config::parse("jailbroker.conf", text)
    }

    fn minimal() -> &'static str {
        "root /var/db/jailbroker tmpfs\nprefix / ro\n"
    }

    #[test]
    fn a_minimal_file_takes_the_default_socket_and_group() {
        let config = parse(minimal()).unwrap();
        assert_eq!(config.socket(), Path::new(Config::DEFAULT_SOCKET));
        assert_eq!(config.group(), Config::DEFAULT_GROUP);
        assert_eq!(config.root(), Path::new("/var/db/jailbroker"));
        assert_eq!(config.root_type(), RootType::Tmpfs);
        assert_eq!(config.network(), Network::Inherit);
        assert_eq!(config.prefixes().len(), 1);
        assert_eq!(config.prefixes()[0].mode(), Mode::ReadOnly);
    }

    #[test]
    fn a_jail_can_be_given_no_network_at_all() {
        let config = parse("root /x tmpfs\nnetwork none\nprefix / ro\n").unwrap();
        assert_eq!(config.network(), Network::None);
    }

    #[test]
    fn an_unknown_network_is_refused() {
        let error = parse("root /x tmpfs\nnetwork off\nprefix / ro\n").unwrap_err();
        assert!(
            error.message().contains("expected inherit or none"),
            "{error}"
        );
    }

    #[test]
    fn the_idle_timeout_defaults_and_can_be_set() {
        let config = parse(minimal()).unwrap();
        assert_eq!(
            config.idle(),
            std::time::Duration::from_secs(Config::DEFAULT_IDLE_SECONDS)
        );
        let config = parse("root /x tmpfs\nidle 45\nprefix / ro\n").unwrap();
        assert_eq!(config.idle(), std::time::Duration::from_secs(45));
    }

    #[test]
    fn an_idle_timeout_of_zero_is_refused() {
        let error = parse("root /x tmpfs\nidle 0\nprefix / ro\n").unwrap_err();
        assert!(error.message().contains("0 seconds"), "{error}");
    }

    #[test]
    fn an_idle_timeout_that_is_not_a_number_is_refused() {
        let error = parse("root /x tmpfs\nidle soon\nprefix / ro\n").unwrap_err();
        assert!(
            error.message().contains("'soon' is not a whole number"),
            "{error}"
        );
    }

    #[test]
    fn two_idle_lines_are_refused() {
        let error = parse("root /x tmpfs\nidle 10\nidle 20\nprefix / ro\n").unwrap_err();
        assert!(error.message().contains("two idle lines"), "{error}");
    }

    #[test]
    fn comments_blank_lines_and_the_last_line_without_a_newline_are_read() {
        let config = parse("# a comment\n\nprefix / ro   # trailing\nroot /x dir").unwrap();
        assert_eq!(config.root_type(), RootType::Dir);
        assert_eq!(config.root(), Path::new("/x"));
    }

    #[test]
    fn an_unknown_key_names_the_line() {
        let error = parse(&format!("{}mount /tmp ro\n", minimal())).unwrap_err();
        assert!(error.message().contains("jailbroker.conf:3"), "{error}");
        assert!(error.message().contains("unknown key 'mount'"), "{error}");
    }

    #[test]
    fn the_shipped_configuration_parses() {
        // Tests parse the exact file an operator installs. A typo is then caught here instead of
        // at first start on the host.
        let shipped = include_str!("../jailbroker.conf");
        let config = parse(shipped).expect("the shipped configuration");
        assert_eq!(config.socket(), Path::new("/var/run/jailbroker.sock"));
        assert_eq!(config.group(), "jailbroker");
        assert_eq!(config.root(), Path::new("/var/db/jailbroker"));
        assert_eq!(config.root_type(), RootType::Tmpfs);
        assert_eq!(config.network(), Network::Inherit);
        assert_eq!(config.prefixes().len(), 1);
        assert_eq!(config.prefixes()[0].mode(), Mode::ReadOnly);
    }

    #[test]
    fn a_wrong_field_count_is_refused() {
        let error = parse("root /var/db/jailbroker\n").unwrap_err();
        assert!(
            error.message().contains("root <path> <tmpfs|dir>"),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_mode_is_refused() {
        let error = parse("root /x tmpfs\nprefix / read-only\n").unwrap_err();
        assert!(
            error.message().contains("unknown mode 'read-only'"),
            "{error}"
        );
    }

    #[test]
    fn a_relative_prefix_is_refused() {
        let error = parse("root /x tmpfs\nprefix usr ro\n").unwrap_err();
        assert!(error.message().contains("not absolute"), "{error}");
    }

    #[test]
    fn a_prefix_with_a_parent_component_is_refused() {
        let error = parse("root /x tmpfs\nprefix /usr/../etc ro\n").unwrap_err();
        assert!(error.message().contains("contains '..'"), "{error}");
    }

    #[test]
    fn a_root_of_slash_is_refused() {
        let error = parse("root / tmpfs\nprefix / ro\n").unwrap_err();
        assert!(
            error.message().contains("seeing every mount point"),
            "{error}"
        );
    }

    #[test]
    fn the_root_line_is_required() {
        let error = parse("prefix / ro\n").unwrap_err();
        assert!(error.message().contains("no root line"), "{error}");
    }

    #[test]
    fn at_least_one_prefix_is_required() {
        let error = parse("root /x tmpfs\n").unwrap_err();
        assert!(
            error.message().contains("every plan would be refused"),
            "{error}"
        );
    }

    #[test]
    fn two_lines_for_one_key_are_refused() {
        let text = format!("{}socket /run/a.sock\nsocket /run/b.sock\n", minimal());
        let error = parse(&text).unwrap_err();
        assert!(error.message().contains("two socket lines"), "{error}");
    }

    #[test]
    fn two_prefix_lines_for_one_path_are_refused() {
        let error = parse("root /x tmpfs\nprefix / ro\nprefix / rw\n").unwrap_err();
        assert!(
            error.message().contains("two prefix lines for /"),
            "{error}"
        );
    }

    #[test]
    fn a_trailing_slash_is_the_same_prefix() {
        let error = parse("root /x tmpfs\nprefix /usr/ ro\nprefix /usr rw\n").unwrap_err();
        assert!(
            error.message().contains("two prefix lines for /usr"),
            "{error}"
        );
    }

    #[test]
    fn an_unknown_root_type_is_refused() {
        let error = parse("root /x dataset\nprefix / ro\n").unwrap_err();
        assert!(error.message().contains("expected tmpfs or dir"), "{error}");
    }
}
