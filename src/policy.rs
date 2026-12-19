//! The prefix policy: which host paths the daemon will mount, and the widest mode at each.
//!
//! A prefix grants a mode to a path and to everything under it. The grant is a ceiling. An entry
//! is mounted at the requested mode or refused. It is never mounted at a narrower mode instead.
//! The longest matching prefix decides. Coverage is required: a path outside every prefix is
//! refused. A narrower rule can carve an exception inside a wider one.

use std::path::{Path, PathBuf};

use crate::error::{Error, Kind, Result};

/// Prefix grants and plan requests share this mode type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Mounted read-only.
    ReadOnly,
    /// Mounted read-write.
    ReadWrite,
    /// Never mounted: a path the operator keeps out of every jail.
    Denied,
}

impl Mode {
    /// The spelling in the configuration file, on the wire and in a refusal.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ReadOnly => "ro",
            Self::ReadWrite => "rw",
            Self::Denied => "none",
        }
    }

    /// Parse the spelling this module writes.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        match text {
            "ro" => Some(Self::ReadOnly),
            "rw" => Some(Self::ReadWrite),
            "none" => Some(Self::Denied),
            _ => None,
        }
    }

    /// Whether a mount asking for `self` is admitted by a grant of `grant`.
    ///
    /// Plans do not request `none`. That would mean mounting nothing. A caller that does decides
    /// `false` here and is refused.
    pub(crate) fn within(self, grant: Self) -> bool {
        match (self, grant) {
            (_, Self::Denied) | (Self::Denied, _) => false,
            (Self::ReadOnly, _) => true,
            (Self::ReadWrite, Self::ReadWrite) => true,
            (Self::ReadWrite, Self::ReadOnly) => false,
        }
    }
}

/// One configured prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    path: PathBuf,
    mode: Mode,
}

impl Rule {
    /// A rule granting `mode` at `path` and below it.
    pub(crate) fn new(path: PathBuf, mode: Mode) -> Self {
        Self { path, mode }
    }

    /// The path this rule names.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// What it grants there.
    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }
}

/// What the policy decided about a path, and the rule that decided it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Grant<'a> {
    /// The rule with the longest path that covers the path in question.
    pub(crate) rule: &'a Rule,
    /// What that rule grants.
    pub(crate) mode: Mode,
}

/// The configured prefixes, matched longest first.
#[derive(Clone, Debug)]
pub(crate) struct Policy {
    rules: Vec<Rule>,
}

impl Policy {
    /// A policy built from `rules`, in any order.
    pub(crate) fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    /// What the policy grants at `path`, which must already be resolved.
    pub(crate) fn grant(&self, path: &Path) -> Option<Grant<'_>> {
        let rule = self.longest(path)?;
        Some(Grant {
            mode: rule.mode,
            rule,
        })
    }

    /// What the policy grants at `path`, or `Denied` when no prefix covers it.
    ///
    /// The expansion consults this for children of an admitted root (a file or a link inside a
    /// hole). Coverage absence and explicit denial have the same consequence there: the entry is
    /// not imported. An uncovered path is answered as a denial here, matching the refusal
    /// `admits` gives at the top level.
    pub(crate) fn grant_any(&self, path: &Path) -> Mode {
        self.grant(path).map_or(Mode::Denied, |grant| grant.mode)
    }

    /// The grant at `path`, or the refusal that names why the plan cannot have what it asked for.
    pub(crate) fn admits(&self, path: &Path, asked: Mode) -> Result<Grant<'_>> {
        let Some(grant) = self.grant(path) else {
            return Err(Error::new(
                Kind::Policy,
                format!(
                    "the prefix policy refuses {} at {}: no prefix covers it",
                    path.display(),
                    asked.name()
                ),
            ));
        };
        if !asked.within(grant.mode) {
            return Err(Error::new(
                Kind::Policy,
                format!(
                    "the prefix policy refuses {} at {}: prefix {} grants {}",
                    path.display(),
                    asked.name(),
                    grant.rule.path().display(),
                    grant.mode.name()
                ),
            ));
        }
        Ok(grant)
    }

    /// Rules whose paths lie below `path`. Their presence forces expansion to descend into `path`
    /// instead of mounting it whole.
    pub(crate) fn rules_below<'a>(&'a self, path: &'a Path) -> impl Iterator<Item = &'a Rule> {
        self.rules
            .iter()
            .filter(move |rule| rule.path != path && rule.path.starts_with(path))
    }

    /// The rule with the most path components that covers `path`.
    fn longest(&self, path: &Path) -> Option<&Rule> {
        self.rules
            .iter()
            .filter(|rule| path.starts_with(&rule.path))
            .max_by_key(|rule| rule.path.components().count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(rules: &[(&str, Mode)]) -> Policy {
        Policy::new(
            rules
                .iter()
                .map(|(path, mode)| Rule::new(PathBuf::from(path), *mode))
                .collect(),
        )
    }

    #[test]
    fn the_longest_matching_prefix_decides() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
        ]);
        let grant = policy.grant(Path::new("/usr/home/example/src")).unwrap();
        assert_eq!(grant.mode, Mode::ReadWrite);
        assert_eq!(grant.rule.path(), Path::new("/usr/home/example"));
    }

    #[test]
    fn root_covers_every_absolute_path() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        assert_eq!(policy.grant(Path::new("/")).unwrap().mode, Mode::ReadOnly);
        assert_eq!(
            policy.grant(Path::new("/etc/passwd")).unwrap().mode,
            Mode::ReadOnly
        );
    }

    #[test]
    fn a_read_write_ask_under_a_read_only_prefix_is_refused_and_named() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        let error = policy
            .admits(Path::new("/usr/home/example/src"), Mode::ReadWrite)
            .unwrap_err();
        assert_eq!(error.kind(), Kind::Policy);
        assert!(
            error
                .message()
                .contains("refuses /usr/home/example/src at rw: prefix / grants ro"),
            "{error}"
        );
    }

    #[test]
    fn a_read_only_ask_under_a_read_write_prefix_is_admitted() {
        let policy = policy(&[("/", Mode::ReadOnly), ("/srv", Mode::ReadWrite)]);
        let grant = policy
            .admits(Path::new("/srv/data"), Mode::ReadOnly)
            .unwrap();
        assert_eq!(grant.mode, Mode::ReadWrite);
    }

    #[test]
    fn a_path_no_prefix_covers_is_refused() {
        let policy = policy(&[("/srv", Mode::ReadWrite)]);
        let error = policy
            .admits(Path::new("/etc"), Mode::ReadOnly)
            .unwrap_err();
        assert!(error.message().contains("no prefix covers it"), "{error}");
    }

    #[test]
    fn a_denied_prefix_grants_nothing_and_can_be_carved_open() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home", Mode::Denied),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        assert_eq!(
            policy.grant(Path::new("/usr/home/example")).unwrap().mode,
            Mode::Denied
        );
        assert!(
            policy
                .admits(Path::new("/usr/home/example"), Mode::ReadOnly)
                .is_err()
        );
        assert_eq!(
            policy
                .admits(Path::new("/usr/home/example/src"), Mode::ReadWrite)
                .unwrap()
                .mode,
            Mode::ReadWrite
        );
    }

    #[test]
    fn a_sibling_with_a_shared_prefix_is_not_covered() {
        let policy = policy(&[("/srv", Mode::ReadWrite)]);
        // `/srv-old` shares the first four bytes with `/srv` but not a path component.
        assert!(policy.grant(Path::new("/srv-old")).is_none());
        assert!(policy.rules_below(Path::new("/srv-old")).next().is_none());
    }

    #[test]
    fn rules_below_finds_only_strict_descendants() {
        let policy = policy(&[("/", Mode::ReadOnly), ("/usr", Mode::Denied)]);
        let below: Vec<&Path> = policy
            .rules_below(Path::new("/"))
            .map(|rule| rule.path())
            .collect();
        assert_eq!(below, vec![Path::new("/usr")]);
        assert!(policy.rules_below(Path::new("/usr")).next().is_none());
    }

    #[test]
    fn modes_round_trip_through_their_spelling() {
        for mode in [Mode::ReadOnly, Mode::ReadWrite, Mode::Denied] {
            assert_eq!(Mode::parse(mode.name()), Some(mode));
        }
        assert_eq!(Mode::parse("read"), None);
    }
}
