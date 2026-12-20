//! The plan: what the client asks the jail's filesystem to look like, and how it becomes a list of
//! mounts.
//!
//! A run request contains the plan inline, because the client sends both as one JSON object. The
//! fields are the same ones meka renders for its other sandbox backends. They are a read-only base
//! with masks over it. The plan also gives a working directory and writable roots, followed by the
//! paths to hide last.
//!
//! The result depends on how the kernel treats `nullfs` and `tmpfs`. A `nullfs` mount whose target
//! already resolves through a `nullfs` mount of the same directory is refused by the kernel
//! (`EDEADLK`). Parity mounts are exactly that case, so the base is expanded into one mount
//! per directory entry, with holes around every writable root. A `tmpfs` is a different file
//! system. A mask does not need a hole in the base. One is inside a read-only mount, and masks cost
//! one mount each.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::{
    error::{Error, Kind, Result},
    policy::{Mode, Policy},
    users::Accounts,
};

/// The longest path, argument, environment value or account name a plan may contain.
pub(crate) const MAX_TEXT_BYTES: usize = 4096;

/// The longest request id, which is echoed into every event and into the log.
pub(crate) const MAX_ID_BYTES: usize = 64;

/// How many masks, of the two kinds, a plan may name.
pub(crate) const MAX_MASKS: usize = 64;

/// How many writable roots a plan may name.
pub(crate) const MAX_ROOTS: usize = 64;

/// How many words a command may have.
pub(crate) const MAX_COMMAND_WORDS: usize = 256;

/// How many variables a plan may set.
pub(crate) const MAX_ENVIRONMENT_VARS: usize = 256;

/// The total size of a plan's own text, which bounds what one request can make the daemon carry.
pub(crate) const MAX_PLAN_BYTES: usize = 256 * 1024;

/// The confinement level a plan is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Level {
    /// Reads only: nothing is mounted read-write.
    Read,
    /// The session's writable roots are mounted read-write.
    Workspace,
}

impl Level {
    /// The spelling on the wire.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Workspace => "workspace",
        }
    }
}

/// A `tmpfs` specified by the plan: a mask over a path, or the scratch directory a path becomes.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MaskSpec {
    /// The path to cover, which must exist as a directory on the host.
    pub(crate) path: PathBuf,
    /// The mode of the new file system's root, in octal.
    pub(crate) mode: String,
    /// Whose uid and gid own it.
    pub(crate) owner: String,
}

/// One `run` request: the plan and the command.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RunSpec {
    /// The client's id for this request, echoed on every event.
    pub(crate) id: String,
    /// The level the plan is for.
    pub(crate) level: Level,
    /// The directory the command starts in.
    pub(crate) cwd: PathBuf,
    /// The read-only base, expanded into one mount per directory entry.
    pub(crate) base: PathBuf,
    /// `tmpfs` masks applied after the base and the working directory.
    #[serde(default)]
    pub(crate) masks: Vec<MaskSpec>,
    /// The roots mounted read-write at `workspace`.
    #[serde(default)]
    pub(crate) writable: Vec<PathBuf>,
    /// `tmpfs` masks applied last, after the writable roots, so nothing can undo them.
    #[serde(default)]
    pub(crate) hidden: Vec<MaskSpec>,
    /// The environment the command gets, on top of what the jail user's login class sets. The
    /// daemon's own environment is not passed on.
    #[serde(default)]
    pub(crate) env: std::collections::BTreeMap<String, String>,
    /// The command and its arguments, run without a shell.
    pub(crate) argv: Vec<String>,
}

impl RunSpec {
    /// Check a plan's form: everything that can be decided without looking at the host.
    ///
    /// This is the half of the checking that belongs to the process a client talks to. It covers
    /// what the plan is, such as a path that is not absolute or a word that contains a NUL. A list
    /// longer than a request may be belongs here too. What the plan means is decided where the
    /// host is. That includes whether a level and its roots agree, whether paths resolve, and which
    /// modes the prefix policy grants. No rule is stated twice.
    pub(crate) fn validate(&self) -> Result<()> {
        let mut bytes = self.id.len();
        check_id(&self.id)?;
        bytes += check_path("the base", &self.base)?;
        bytes += check_path("the working directory", &self.cwd)?;

        for (what, masks) in [("masks", &self.masks), ("hidden", &self.hidden)] {
            if masks.len() > MAX_MASKS {
                return Err(plan_error(&format!(
                    "the plan names {} {what} paths, more than the {MAX_MASKS} a request may",
                    masks.len()
                )));
            }
            for mask in masks {
                bytes += check_path(&format!("a {what} path"), &mask.path)?;
                bytes += check_text(&format!("a {what} mode"), &mask.mode)?;
                bytes += check_text(&format!("a {what} owner"), &mask.owner)?;
            }
        }

        if self.writable.len() > MAX_ROOTS {
            return Err(plan_error(&format!(
                "the plan names {} writable roots, more than the {MAX_ROOTS} a request may",
                self.writable.len()
            )));
        }
        for root in &self.writable {
            bytes += check_path("a writable root", root)?;
        }

        if self.env.len() > MAX_ENVIRONMENT_VARS {
            return Err(plan_error(&format!(
                "the plan sets {} variables, more than the {MAX_ENVIRONMENT_VARS} a request may",
                self.env.len()
            )));
        }
        for (name, value) in &self.env {
            bytes += check_text("an environment variable name", name)?;
            if name.is_empty() {
                return Err(plan_error("the plan sets a variable with no name"));
            }
            if name.contains('=') {
                return Err(plan_error(&format!(
                    "the environment variable name '{name}' holds '=', which is what separates a \
                     name from its value"
                )));
            }
            bytes += check_text("an environment value", value)?;
        }

        if self.argv.len() > MAX_COMMAND_WORDS {
            return Err(plan_error(&format!(
                "the command has {} words, more than the {MAX_COMMAND_WORDS} a request may",
                self.argv.len()
            )));
        }
        for word in &self.argv {
            bytes += check_text("an argument", word)?;
        }

        if bytes > MAX_PLAN_BYTES {
            return Err(plan_error(&format!(
                "the plan is {bytes} bytes of text, more than the {MAX_PLAN_BYTES} a request may \
                 carry"
            )));
        }
        Ok(())
    }
}

/// Check a request id, which is echoed into every event and into the log.
fn check_id(id: &str) -> Result<()> {
    if id.is_empty() {
        return Err(plan_error(
            "the request id is empty, which is the id the daemon uses for a request it could \
             not read",
        ));
    }
    if id.len() > MAX_ID_BYTES {
        return Err(plan_error(&format!(
            "the request id is {} bytes, more than the {MAX_ID_BYTES} an id may be",
            id.len()
        )));
    }
    if !id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(plan_error(&format!(
            "the request id '{id}' is not a word of letters, digits, '.', '-', '_' or ':', so it \
             could be read as more than one line of the log"
        )));
    }
    Ok(())
}

/// Check one of the paths a plan names, and report how many bytes it contains.
fn check_path(what: &str, path: &Path) -> Result<usize> {
    let Some(text) = path.to_str() else {
        return Err(plan_error(&format!(
            "{} is not text, so it cannot be a path",
            path.display()
        )));
    };
    if !path.is_absolute() {
        return Err(plan_error(&format!(
            "{what} {} is not absolute, and a relative path would be resolved against the daemon's \
             own directory rather than the client's",
            path.display()
        )));
    }
    check_text(what, text)
}

/// Check one of the strings a plan contains, and report how many bytes it holds.
fn check_text(what: &str, text: &str) -> Result<usize> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(plan_error(&format!(
            "{what} is {} bytes, more than the {MAX_TEXT_BYTES} one may be",
            text.len()
        )));
    }
    if text.contains('\0') {
        return Err(plan_error(&format!(
            "{what} carries a NUL, which cannot be a path, an argument or a variable"
        )));
    }
    Ok(text.len())
}

/// A mask, with its mode and owner resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mask {
    path: PathBuf,
    mode: u16,
    uid: u32,
    gid: u32,
}

/// A plan that has been resolved and checked, ready to be expanded into mounts.
#[derive(Clone, Debug)]
pub(crate) struct Prepared {
    level: Level,
    cwd: PathBuf,
    base: PathBuf,
    masks: Vec<Mask>,
    writable: Vec<PathBuf>,
    hidden: Vec<Mask>,
    policy: Policy,
}

impl Prepared {
    /// Resolve every path in `spec`, check it against `policy`, and refuse the whole plan
    /// otherwise.
    ///
    /// Everything a plan can get wrong is decided here, before the daemon has created anything.
    /// Checks cover failing paths and modes the policy does not grant. They also cover owners no
    /// account has and a level and plan that disagree. Every check runs, and nothing is narrowed.
    pub(crate) fn new(
        spec: &RunSpec,
        policy: &Policy,
        accounts: &dyn Accounts,
        tree: &dyn Tree,
    ) -> Result<Self> {
        if spec.argv.is_empty() {
            return Err(plan_error("the plan carries no command"));
        }
        match (spec.level, spec.writable.is_empty()) {
            (Level::Read, false) => {
                return Err(plan_error(
                    "the read level mounts nothing read-write, and the plan names writable roots",
                ));
            }
            (Level::Workspace, true) => {
                return Err(plan_error(
                    "the workspace level needs at least one writable root, and the plan names none",
                ));
            }
            _ => {}
        }

        let base = resolve(tree, &spec.base, "the base")?;
        if tree.node(&base) != Node::Directory {
            return Err(plan_error(&format!(
                "the base {} is not a directory",
                spec.base.display()
            )));
        }
        policy.admits(&base, Mode::ReadOnly)?;

        let cwd = resolve(tree, &spec.cwd, "the working directory")?;
        if tree.node(&cwd) != Node::Directory {
            return Err(plan_error(&format!(
                "the working directory {} is not a directory",
                spec.cwd.display()
            )));
        }
        policy.admits(&cwd, Mode::ReadOnly)?;

        let masks = prepare_masks(&spec.masks, accounts, tree, "mask")?;
        let hidden = prepare_masks(&spec.hidden, accounts, tree, "hidden")?;
        for mask in &hidden {
            if mask.path == cwd || cwd.starts_with(&mask.path) {
                return Err(plan_error(&format!(
                    "the working directory {} is inside {}, which the plan hides",
                    cwd.display(),
                    mask.path.display()
                )));
            }
        }

        let mut writable = Vec::new();
        for root in &spec.writable {
            let resolved = resolve(tree, root, "a writable root")?;
            if resolved == Path::new("/") {
                return Err(plan_error(
                    "a writable root of '/' would make the jail's whole view read-write",
                ));
            }
            if tree.node(&resolved) != Node::Directory {
                return Err(plan_error(&format!(
                    "the writable root {} is not a directory",
                    root.display()
                )));
            }
            policy.admits(&resolved, Mode::ReadWrite)?;
            // A denial below a writable root is not a reason to refuse the plan. The root is
            // mounted read-write with each denied path cut out of it, which is the same hole the
            // read-only base cuts, and the start event reports what was cut. Refusing instead let
            // one denied path take a session's whole workspace away. The plan asked to write here.
            // The policy granted that. A narrower item inside it is subtracted.
            writable.push(resolved);
        }
        // Roots that nest are the same mount: the outer one covers the inner, and two `nullfs`
        // mounts of nested parity paths are refused by the kernel anyway.
        writable.sort_by_key(|path| path.components().count());
        writable.dedup();
        let mut outermost: Vec<PathBuf> = Vec::new();
        for root in writable {
            if !outermost.iter().any(|outer| root.starts_with(outer)) {
                outermost.push(root);
            }
        }

        let prepared = Self {
            level: spec.level,
            cwd: cwd.clone(),
            base: base.clone(),
            masks,
            writable: outermost,
            hidden,
            policy: policy.clone(),
        };
        // The plan is refused whole when its own mounts leave the working directory out of the
        // jail's view, which happens when the base does not cover it (or a denial hole leaves it
        // out), no writable root is it or above it, and no mask remount brings it back. Otherwise
        // `jexec -d` would fail against an empty ancestor directory the tree made as a mount point.
        let remounted = prepared.masked_cwd().is_some_and(|back| back == cwd);
        let in_writable = prepared
            .writable
            .iter()
            .any(|root| cwd == *root || cwd.starts_with(root));
        if !remounted && !in_writable && !Self::in_base_view(&base, &cwd, policy) {
            return Err(plan_error(&format!(
                "the working directory {} is not in the jail's view: it is outside the base {}, \
                 no writable root covers it, and no mask remounts it",
                cwd.display(),
                base.display()
            )));
        }
        Ok(prepared)
    }

    /// Whether the policy grants any rule below `path` a mode other than what a mount asking
    /// for `asked` there may use: a denial, or a narrower grant than the root was admitted at.
    ///
    /// Such a rule forces the expansion to descend: mounting `path` whole at `asked` would either
    /// bring the denied subtree in, or mount a narrower subtree wider than its grant.
    fn grants_differ_below(&self, path: &Path, asked: Mode) -> bool {
        self.policy
            .rules_below(path)
            .any(|rule| !asked.within(rule.mode()))
    }

    /// Whether a `cwd` under `base` is still present after the base's own holes are cut.
    ///
    /// A denial hole leaves everything at or below the denied path out of the base, unless a
    /// writable root or a mask remount brings the `cwd` back in. This is asked about the base
    /// alone, before those are considered.
    fn in_base_view(base: &Path, cwd: &Path, policy: &Policy) -> bool {
        cwd == base
            || (cwd.starts_with(base)
                && !policy.rules_below(base).any(|rule| {
                    rule.mode() == Mode::Denied
                        && (cwd == rule.path() || cwd.starts_with(rule.path()))
                }))
    }

    /// The level this plan is for.
    pub(crate) fn level(&self) -> Level {
        self.level
    }

    /// The resolved working directory.
    pub(crate) fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// What identifies this plan, so that a second command with the same plan reuses the same jail.
    ///
    /// A tuple of owned values rather than a joined string: paths may contain `|` or `:`, and a
    /// joined key could make two different plans collide by writing the separator inside a
    /// component. The fields are the jail's mount set: level, base, writable roots and masks.
    /// They are never the working directory, which does not change the tree a command is run in.
    pub(crate) fn key(&self) -> PlanKey {
        PlanKey {
            level: self.level,
            base: self.base.clone(),
            writable: self.writable.clone(),
            masks: self
                .masks
                .iter()
                .map(|mask| (mask.path.clone(), mask.mode, mask.uid, mask.gid))
                .collect(),
            hidden: self
                .hidden
                .iter()
                .map(|mask| (mask.path.clone(), mask.mode, mask.uid, mask.gid))
                .collect(),
        }
    }

    /// Expand the plan into the list of mounts to make, in the order they are made.
    pub(crate) fn expand(&self, tree: &dyn Tree) -> Result<Expansion> {
        let mut expansion = Expansion::default();
        self.expand_base(&self.base.clone(), tree, &mut expansion)?;
        // The jail gets its own `devfs` through its parameters and its own `procfs` mounted here.
        // The base skips `/dev`, `/proc` and `/sys` for that reason.
        expansion.entries.push(Entry {
            stage: Stage::Base,
            path: PathBuf::from("/proc"),
            source: Source::Procfs,
        });
        for mask in &self.masks {
            expansion.entries.push(Entry {
                stage: Stage::Mask,
                path: mask.path.clone(),
                source: Source::Tmpfs {
                    mode: mask.mode,
                    uid: mask.uid,
                    gid: mask.gid,
                },
            });
        }
        // A working directory inside a mask is mounted back, read-only and by itself, or the
        // session would start in a directory the mask removed. Read-only, because a
        // writable root that is also a mask is mounted read-write a step later. The later
        // mount covers this one.
        if let Some(cwd) = self.masked_cwd() {
            expansion.entries.push(Entry {
                stage: Stage::Cwd,
                path: cwd,
                source: Source::Nullfs { read_write: false },
            });
        }
        for root in &self.writable {
            if self.grants_differ_below(root, Mode::ReadWrite) {
                // One mount per child, read-write, with the denied paths left as holes. The root
                // itself is then never mounted. That leaves the denied paths out of it.
                self.expand_children(root, tree, &mut expansion, Stage::Writable, true)?;
            } else {
                // A root with nothing denied inside it is one mount. This is the ordinary case.
                // One parity mount of the whole root costs less than one per child.
                expansion.entries.push(Entry {
                    stage: Stage::Writable,
                    path: root.clone(),
                    source: Source::Nullfs { read_write: true },
                });
            }
        }
        // A `workspace` plan whose every path is denied inside the root would mount nothing
        // read-write and run read-only, which is a level narrower than the one the client
        // asked for. Refused here, where the mounts are known, rather than guessed at from the
        // policy: what matters is that the expansion came out empty.
        if self.level == Level::Workspace
            && !expansion
                .entries
                .iter()
                .any(|entry| entry.stage == Stage::Writable)
        {
            return Err(plan_error(
                "every path of a writable root is denied by the prefix policy, so nothing would be \
                 mounted read-write; name a root the policy grants in full",
            ));
        }
        // A mount of a whole directory hides what is below it. A `nullfs` mount does not cross into
        // a file system mounted below it.
        self.expand_mount_points(tree, &mut expansion);
        for mask in &self.hidden {
            expansion.entries.push(Entry {
                stage: Stage::Hidden,
                path: mask.path.clone(),
                source: Source::Tmpfs {
                    mode: mask.mode,
                    uid: mask.uid,
                    gid: mask.gid,
                },
            });
        }
        Ok(expansion)
    }

    /// The working directory when a mask covers it, and nothing when the base already contains it.
    fn masked_cwd(&self) -> Option<PathBuf> {
        let covered = self
            .masks
            .iter()
            .any(|mask| mask.path != self.cwd && self.cwd.starts_with(&mask.path));
        covered.then(|| self.cwd.clone())
    }

    /// Mount the base: whole when nothing forces a descent into it, one entry per child otherwise.
    fn expand_base(&self, path: &Path, tree: &dyn Tree, out: &mut Expansion) -> Result<()> {
        if self.needs_descent(path, Mode::ReadOnly) {
            return self.expand_children(path, tree, out, Stage::Base, false);
        }
        out.entries.push(Entry {
            stage: Stage::Base,
            path: path.to_path_buf(),
            source: Source::Nullfs { read_write: false },
        });
        Ok(())
    }

    /// Mount one entry per child of the directory, descending where a hole has to be cut.
    ///
    /// The directory itself is never mounted here. A hole is a plain directory in the tree whose
    /// siblings are mounted around it.
    ///
    /// `stage` and `read_write` are what make one walk serve both callers. The base is read-only,
    /// and a hole there keeps a writable root or a denied path from being covered by a read-only
    /// mount. The same walk serves a writable root that has a denied path under it. The hole there
    /// keeps the denied path out of a read-write mount.
    fn expand_children(
        &self,
        dir: &Path,
        tree: &dyn Tree,
        out: &mut Expansion,
        stage: Stage,
        read_write: bool,
    ) -> Result<()> {
        let children = tree
            .children(dir)
            .map_err(|error| Error::os(Kind::Plan, format!("reading {}", dir.display()), error))?;
        for child in children {
            let name = child
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            if dir == Path::new("/") && matches!(name.as_str(), "dev" | "proc" | "sys") {
                // The jail's own devfs, the procfs mounted below, and a path FreeBSD does not have.
                continue;
            }
            // A file or a link is checked against the policy by its own resolved path, exactly as
            // a directory is below: a `none` prefix naming a file keeps it out even when the walk
            // descended into its parent for an unrelated reason, and a link is reproduced only
            // when its target is admitted at the mode this stage requires.
            match tree.node(&child) {
                Node::Symlink { target } => {
                    let asked = if read_write {
                        Mode::ReadWrite
                    } else {
                        Mode::ReadOnly
                    };
                    let admitted = tree
                        .resolve(&child)
                        .ok()
                        .is_some_and(|resolved| asked.within(self.policy.grant_any(&resolved)));
                    if admitted {
                        out.entries.push(Entry {
                            stage,
                            path: child,
                            source: Source::Symlink { target },
                        });
                    } else {
                        out.clipped.push(child);
                    }
                    continue;
                }
                Node::File => {
                    let asked = if read_write {
                        Mode::ReadWrite
                    } else {
                        Mode::ReadOnly
                    };
                    let grant = tree
                        .resolve(&child)
                        .ok()
                        .map_or(Mode::Denied, |resolved| self.policy.grant_any(&resolved));
                    if asked.within(grant) {
                        out.entries.push(Entry {
                            stage,
                            path: child,
                            source: Source::NullfsFile { read_write },
                        });
                    } else if Mode::ReadOnly.within(grant) {
                        // A narrower grant at the file itself: mounted read-only, never wider
                        // than the prefix allows.
                        out.entries.push(Entry {
                            stage,
                            path: child,
                            source: Source::NullfsFile { read_write: false },
                        });
                    } else {
                        out.clipped.push(child);
                    }
                    continue;
                }
                Node::Directory => {}
                Node::Other => {
                    // A device or a socket cannot be brought in this way, and leaving it out
                    // without saying so would be a hole the client cannot see. `/dev` is the jail's
                    // own.
                    out.clipped.push(child);
                    continue;
                }
            }
            let Ok(resolved) = tree.resolve(&child) else {
                out.clipped.push(child);
                continue;
            };
            if self.writable.iter().any(|root| root == &resolved) {
                continue;
            }
            if matches!(self.policy.grant(&resolved), Some(grant) if grant.mode == Mode::Denied) {
                if self.policy.rules_below(&resolved).next().is_some() {
                    // A narrower rule carves an exception out of the denied path, so descend to
                    // find it rather than mounting anything that covers it.
                    self.expand_children(&child, tree, out, stage, read_write)?;
                } else {
                    out.clipped.push(child);
                }
                continue;
            }
            let asked = if read_write {
                Mode::ReadWrite
            } else {
                Mode::ReadOnly
            };
            if self.needs_descent(&resolved, asked) {
                self.expand_children(&child, tree, out, stage, read_write)?;
            } else {
                // Mounted at its own grant. It is no wider than the prefix allows, and no wider
                // than the level requires. A read-write grant inside a read-only base is mounted
                // read-only unless a writable root covers it. Writes come from the level, not from
                // the prefix alone. A narrower grant inside a writable
                // root (a `ro` prefix below a `rw` root the walk descended into for a denial)
                // is mounted read-only, a read-write grant under a read-write ask is the
                // writable stage's own mount, and no grant at all clips the entry.
                let grant = self.policy.grant_any(&resolved);
                let in_writable = self
                    .writable
                    .iter()
                    .any(|root| resolved == *root || resolved.starts_with(root));
                let effective_read_write =
                    if grant == Mode::ReadWrite && (read_write || in_writable) {
                        true
                    } else if Mode::ReadOnly.within(grant) {
                        false
                    } else {
                        out.clipped.push(child);
                        continue;
                    };
                out.entries.push(Entry {
                    stage,
                    path: child,
                    source: Source::Nullfs {
                        read_write: effective_read_write,
                    },
                });
            }
        }
        Ok(())
    }

    /// Mount each host mount point that a whole mount would have hidden.
    ///
    /// A `nullfs` mount does not cross into a file system mounted below the directory it mounts.
    /// The name is looked up in the lower tree. The mount is on the host's vnode rather than
    /// on the `nullfs` vnode wrapping it. A command reads the directory the mount covers instead
    /// of what is mounted there. Every path the expansion mounts whole is searched for
    /// mount points below it, and each is mounted on its own: parents first, so that a mount point
    /// under another one has a directory to mount on.
    fn expand_mount_points(&self, tree: &dyn Tree, out: &mut Expansion) {
        let whole: Vec<PathBuf> = out
            .entries
            .iter()
            .filter(|entry| matches!(entry.source, Source::Nullfs { .. }))
            .map(|entry| entry.path.clone())
            .collect();
        let mounted: Vec<PathBuf> = out.entries.iter().map(|entry| entry.path.clone()).collect();
        let mut points: Vec<PathBuf> = tree
            .mount_points()
            .iter()
            .filter(|point| {
                whole
                    .iter()
                    .any(|path| path != *point && point.starts_with(path))
            })
            .cloned()
            .collect();
        // Deepest last: the target of a mount point under another one exists only once the mount
        // above it has been made.
        points.sort();
        points.sort_by_key(|point| point.components().count());
        points.dedup();
        for point in points {
            if replaced_by_the_jail(&point)
                || self
                    .masks
                    .iter()
                    .chain(&self.hidden)
                    .any(|mask| point == mask.path || point.starts_with(&mask.path))
                || mounted.contains(&point)
            {
                continue;
            }
            match self.policy.grant(&point) {
                Some(grant) if grant.mode != Mode::Denied => {
                    // Read-write only where the plan asked for writes, so that a mount point cannot
                    // widen what the level allows.
                    let read_write = grant.mode == Mode::ReadWrite
                        && self.writable.iter().any(|root| point.starts_with(root));
                    out.entries.push(Entry {
                        stage: Stage::Mount,
                        path: point,
                        source: Source::Nullfs { read_write },
                    });
                }
                // A mount point the policy keeps out is named, so that the client learns what its
                // base lost rather than finding an empty directory.
                _ => out.clipped.push(point),
            }
        }
    }

    /// Whether a path has to be descended into rather than mounted whole.
    ///
    /// Descent is forced where holes have to be cut, and by rules below `path`. A path that is not
    /// the host root may still have a writable root or a denied path below it, and both need
    /// cutting. A read-write rule below it can force descent too.
    /// Any of those has to be cut out of a read-only mount that would otherwise cover it. The
    /// caller passes the mode the walk is asking for at `path`: read-only for the base, read-write
    /// inside a writable root. A rule below `path` at a mode that ask may use does not force
    /// anything. A read-write rule below a read-only base does. A read-only rule below a read-write
    /// root does. A read-write rule below a read-write root is covered by the mount the root
    /// already makes. Descending for it would multiply mounts the plan does not need.
    fn needs_descent(&self, path: &Path, asked: Mode) -> bool {
        if path == Path::new("/") {
            return true;
        }
        if matches!(self.policy.grant(path), Some(grant) if grant.mode == Mode::Denied) {
            return true;
        }
        if self
            .writable
            .iter()
            .any(|root| root != path && root.starts_with(path))
        {
            return true;
        }
        self.policy
            .rules_below(path)
            .any(|rule| !asked.within(rule.mode()))
    }
}

/// The mounts a plan expands into, in the order they are made.
#[derive(Clone, Debug, Default)]
pub(crate) struct Expansion {
    entries: Vec<Entry>,
    clipped: Vec<PathBuf>,
}

impl Expansion {
    /// The mounts to make, in order.
    pub(crate) fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Paths the policy keeps out of the jail, so that the client learns what its base lost.
    pub(crate) fn clipped(&self) -> &[PathBuf] {
        &self.clipped
    }
}

/// Where in the plan's order an entry sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The read-only base, expanded, and the procfs the daemon adds.
    Base,
    /// The plan's masks, after the base and the working directory.
    Mask,
    /// The working directory when a mask covers it.
    Cwd,
    /// The writable roots.
    Writable,
    /// The host mount points a whole mount would have hidden, after everything that covers them.
    Mount,
    /// The plan's hidden paths, after everything else.
    Hidden,
}

/// What is mounted at an entry's path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// A `nullfs` mount of the same host path at a parity path.
    Nullfs {
        /// Whether the mount is read-write.
        read_write: bool,
    },
    /// A `nullfs` mount of one host file, onto a file. A hole has to contain the files beside
    /// its subdirectories as well, and a file cannot be mounted onto a directory.
    NullfsFile {
        /// Whether the mount is read-write.
        read_write: bool,
    },
    /// A symbolic link, reproduced as the host has it. A link is a name, not content, so it costs a
    /// link rather than the mounts it would take to bring the same tree in under a second name.
    Symlink {
        /// The target to write into the link.
        target: PathBuf,
    },
    /// A private `tmpfs` with the mode and owner the plan named.
    Tmpfs {
        /// The mode of the new file system's root.
        mode: u16,
        /// The uid that owns it.
        uid: u32,
        /// The gid that owns it.
        gid: u32,
    },
    /// The `procfs` the daemon mounts over the base's skipped `/proc`.
    Procfs,
}

/// One mount: a path inside the jail, and what is mounted there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    /// Where in the plan's order this mount is made.
    pub(crate) stage: Stage,
    /// The host path, which is the parity path inside the jail too.
    pub(crate) path: PathBuf,
    /// What is mounted over it.
    pub(crate) source: Source,
}

/// What identifies a plan's mount set, for reusing the jail built for it.
///
/// Owned path values rather than a joined string: a path may contain any byte a separator could
/// be made of, and a string key built by joining fields could make two different plans collide
/// across a field boundary. A jail is keyed by its mount set: level, base, writable roots and
/// masks. It is never keyed by the working directory or the command, which do not change the tree.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct PlanKey {
    level: Level,
    base: PathBuf,
    writable: Vec<PathBuf>,
    masks: Vec<(PathBuf, u16, u32, u32)>,
    hidden: Vec<(PathBuf, u16, u32, u32)>,
}

/// What is at a path, as far as the expansion cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    /// A directory, which is mounted as a parity `nullfs`.
    Directory,
    /// A regular file, which is mounted the same way, onto a file.
    File,
    /// A symbolic link, which the skeleton reproduces as a link rather than a mount.
    Symlink {
        /// The link's own target, exactly as the host has it.
        target: PathBuf,
    },
    /// Anything else, such as a device, a socket, or a FIFO. The expansion leaves it out and says
    /// so.
    Other,
}

/// The host's own filesystem, as the expansion reads it.
pub(crate) trait Tree {
    /// The names directly under a directory, as full paths, in a stable order.
    fn children(&self, dir: &Path) -> std::io::Result<Vec<PathBuf>>;

    /// What a path resolves to with symlinks followed.
    fn resolve(&self, path: &Path) -> std::io::Result<PathBuf>;

    /// What is at a path.
    fn node(&self, path: &Path) -> Node;

    /// The paths the host has a file system mounted at, in unspecified order.
    ///
    /// A `nullfs` mount does not cross into a file system mounted below the directory it mounts, so
    /// these are the paths the expansion has to mount on their own to keep the jail's view the
    /// host's.
    fn mount_points(&self) -> &[PathBuf];
}

/// The host's filesystem, and the mount points the caller read off it.
#[derive(Clone, Debug, Default)]
pub(crate) struct HostTree {
    /// The host paths with a file system mounted at them.
    mounts: Vec<PathBuf>,
}

impl HostTree {
    /// The host read through the mount points `mounts`.
    pub(crate) fn new(mounts: Vec<PathBuf>) -> Self {
        Self { mounts }
    }
}

impl Tree for HostTree {
    fn children(&self, dir: &Path) -> std::io::Result<Vec<PathBuf>> {
        let mut children: Vec<PathBuf> = std::fs::read_dir(dir)?
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        children.sort();
        Ok(children)
    }

    fn resolve(&self, path: &Path) -> std::io::Result<PathBuf> {
        path.canonicalize()
    }

    fn node(&self, path: &Path) -> Node {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => match std::fs::read_link(path) {
                Ok(target) => Node::Symlink { target },
                Err(_) => Node::Other,
            },
            Ok(metadata) if metadata.is_dir() => Node::Directory,
            Ok(metadata) if metadata.is_file() => Node::File,
            _ => Node::Other,
        }
    }

    fn mount_points(&self) -> &[PathBuf] {
        &self.mounts
    }
}

fn resolve(tree: &dyn Tree, path: &Path, what: &str) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(plan_error(&format!(
            "{what} {} is not an absolute path",
            path.display()
        )));
    }
    tree.resolve(path).map_err(|error| {
        Error::os(
            Kind::Plan,
            format!("{what} {} does not resolve", path.display()),
            error,
        )
    })
}

fn prepare_masks(
    specs: &[MaskSpec],
    accounts: &dyn Accounts,
    tree: &dyn Tree,
    what: &str,
) -> Result<Vec<Mask>> {
    let mut masks: Vec<Mask> = Vec::new();
    for spec in specs {
        let path = resolve(tree, &spec.path, &format!("a {what} path"))?;
        if path == Path::new("/") {
            return Err(plan_error(&format!(
                "a {what} of '/' would hide the whole view"
            )));
        }
        if tree.node(&path) != Node::Directory {
            return Err(plan_error(&format!(
                "the {what} path {} is not a directory",
                spec.path.display()
            )));
        }
        if masks.iter().any(|mask| mask.path == path) {
            return Err(plan_error(&format!(
                "{} is named twice in the {what} list",
                spec.path.display()
            )));
        }
        let mode = parse_mode(&spec.mode, what)?;
        let (uid, gid) = accounts.user(&spec.owner).ok_or_else(|| {
            plan_error(&format!(
                "the {what} {} names the owner '{}', which no account has",
                spec.path.display(),
                spec.owner
            ))
        })?;
        masks.push(Mask {
            path,
            mode,
            uid,
            gid,
        });
    }
    Ok(masks)
}

fn parse_mode(text: &str, what: &str) -> Result<u16> {
    let digits = text.strip_prefix('0').unwrap_or(text);
    let octal = !digits.is_empty()
        && digits.len() <= 4
        && digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte));
    if !octal {
        return Err(plan_error(&format!(
            "the {what} mode '{text}' is not an octal mode such as 1777"
        )));
    }
    let value = u16::from_str_radix(digits, 8).map_err(|_| {
        plan_error(&format!(
            "the {what} mode '{text}' is not an octal mode such as 1777"
        ))
    })?;
    if value > 0o7777 {
        return Err(plan_error(&format!(
            "the {what} mode '{text}' is above 07777"
        )));
    }
    Ok(value)
}

/// Whether the jail has a view of its own at a path, so that the host's mount there is left out.
///
/// `/dev` is the jail's own `devfs` and `/proc` the `procfs` the daemon mounts; the base walk skips
/// them for the same reason.
fn replaced_by_the_jail(path: &Path) -> bool {
    ["/dev", "/proc", "/sys"].iter().any(|replaced| {
        let replaced = Path::new(replaced);
        path == replaced || path.starts_with(replaced)
    })
}

fn plan_error(message: &str) -> Error {
    Error::new(Kind::Plan, message)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::policy::Rule;

    /// A host tree small enough to read in a test. It has the interesting cases. It has a
    /// symlinked `/home` and a writable project directory, plus a directory inside a mask.
    struct Fixture {
        dirs: HashMap<PathBuf, Vec<&'static str>>,
        files: Vec<PathBuf>,
        others: Vec<PathBuf>,
        links: HashMap<PathBuf, PathBuf>,
        mounts: Vec<PathBuf>,
    }

    impl Fixture {
        fn host() -> Self {
            let mut dirs: HashMap<PathBuf, Vec<&'static str>> = HashMap::new();
            let mut links = HashMap::new();
            dirs.insert(PathBuf::from("/"), vec![
                "bin", "etc", "home", "tmp", "usr", "var", "dev", "proc", "sys",
            ]);
            dirs.insert(PathBuf::from("/usr"), vec![
                "bin", "lib", "local", "src", "home",
            ]);
            dirs.insert(PathBuf::from("/usr/home"), vec!["example", "other"]);
            dirs.insert(PathBuf::from("/usr/home/other"), vec![]);
            dirs.insert(PathBuf::from("/usr/home/example"), vec![
                "src", ".config", ".ssh", ".zshrc", ".socket",
            ]);
            dirs.insert(PathBuf::from("/usr/home/example/.ssh"), vec!["agent.sock"]);
            dirs.insert(PathBuf::from("/usr/home/example/src"), vec![
                "meka", "notes",
            ]);
            dirs.insert(PathBuf::from("/usr/home/example/.config"), vec![
                "meka", "other",
            ]);
            dirs.insert(PathBuf::from("/usr/home/example/src/meka"), vec![
                "src",
                "Cargo.toml",
            ]);
            dirs.insert(PathBuf::from("/usr/home/example/src/notes"), vec![]);
            dirs.insert(PathBuf::from("/usr/home/example/.config/meka"), vec![
                "meka.db",
                "config.toml",
            ]);
            dirs.insert(PathBuf::from("/home"), vec!["example", "other"]);
            dirs.insert(PathBuf::from("/home/example"), vec![
                "src", ".config", ".ssh",
            ]);
            dirs.insert(PathBuf::from("/home/example/src"), vec!["meka", "notes"]);
            dirs.insert(PathBuf::from("/home/example/.config"), vec![
                "meka", "other",
            ]);
            dirs.insert(PathBuf::from("/home/example/src/meka"), vec!["src"]);
            dirs.insert(PathBuf::from("/home/example/src/notes"), vec![]);
            dirs.insert(PathBuf::from("/home/example/.config/meka"), vec!["meka.db"]);
            dirs.insert(PathBuf::from("/var"), vec!["db", "tmp"]);
            dirs.insert(PathBuf::from("/var/tmp"), vec![]);
            dirs.insert(PathBuf::from("/tmp"), vec![]);
            dirs.insert(PathBuf::from("/bin"), vec![]);
            dirs.insert(PathBuf::from("/etc"), vec![]);
            dirs.insert(PathBuf::from("/usr/bin"), vec![]);
            dirs.insert(PathBuf::from("/usr/lib"), vec![]);
            dirs.insert(PathBuf::from("/usr/local"), vec![]);
            dirs.insert(PathBuf::from("/usr/src"), vec![]);
            dirs.insert(PathBuf::from("/var/db"), vec![]);
            links.insert(PathBuf::from("/home"), PathBuf::from("/usr/home"));
            links.insert(
                PathBuf::from("/home/example"),
                PathBuf::from("/usr/home/example"),
            );
            links.insert(
                PathBuf::from("/home/example/src"),
                PathBuf::from("/usr/home/example/src"),
            );
            links.insert(
                PathBuf::from("/home/example/.config"),
                PathBuf::from("/usr/home/example/.config"),
            );
            let mut files = vec![PathBuf::from("/usr/home/example/.zshrc")];
            files.sort();
            // A socket or a device beside real files: the expansion cannot bring it in and says so.
            let others = vec![PathBuf::from("/usr/home/example/.socket")];
            Self {
                dirs,
                files,
                others,
                links,
                mounts: Vec::new(),
            }
        }

        /// The same host with a file system mounted at each of `mounts`, which is what a dataset
        /// under a directory the plan mounts whole looks like from the expansion's side.
        fn with_mounts(mounts: &[&str]) -> Self {
            let mut fixture = Self::host();
            fixture.mounts = mounts.iter().map(PathBuf::from).collect();
            fixture
        }
    }

    impl Tree for Fixture {
        fn children(&self, dir: &Path) -> std::io::Result<Vec<PathBuf>> {
            let names = self.dirs.get(dir).cloned().unwrap_or_default();
            Ok(names.iter().map(|name| dir.join(name)).collect())
        }

        fn resolve(&self, path: &Path) -> std::io::Result<PathBuf> {
            if let Some(target) = self.links.get(path) {
                return Ok(target.clone());
            }
            // Everything below a link is reached through it, exactly as on a host whose `/home` is
            // a link to `usr/home`.
            for (link, target) in &self.links {
                if let Ok(rest) = path.strip_prefix(link) {
                    return Ok(target.join(rest));
                }
            }
            Ok(path.to_path_buf())
        }

        fn node(&self, path: &Path) -> Node {
            if let Some(target) = self.links.get(path) {
                return Node::Symlink {
                    target: target.clone(),
                };
            }
            if self.dirs.contains_key(path) {
                return Node::Directory;
            }
            if self.files.contains(&path.to_path_buf()) {
                return Node::File;
            }
            if self.others.contains(&path.to_path_buf()) {
                return Node::Other;
            }
            Node::Other
        }

        fn mount_points(&self) -> &[PathBuf] {
            &self.mounts
        }
    }

    struct Accounts0;

    impl Accounts for Accounts0 {
        fn user(&self, name: &str) -> Option<(u32, u32)> {
            match name {
                "example" => Some((1001, 1001)),
                "root" => Some((0, 0)),
                _ => None,
            }
        }

        fn group(&self, name: &str) -> Option<u32> {
            match name {
                "wheel" => Some(0),
                _ => None,
            }
        }

        fn name(&self, uid: u32) -> Option<String> {
            match uid {
                1001 => Some("example".to_string()),
                0 => Some("root".to_string()),
                _ => None,
            }
        }
    }

    fn policy(rules: &[(&str, Mode)]) -> Policy {
        Policy::new(
            rules
                .iter()
                .map(|(path, mode)| Rule::new(PathBuf::from(path), *mode))
                .collect(),
        )
    }

    fn mask_spec(path: &str) -> MaskSpec {
        MaskSpec {
            path: PathBuf::from(path),
            mode: "0555".to_string(),
            owner: "root".to_string(),
        }
    }

    fn workspace() -> RunSpec {
        RunSpec {
            id: "6f2c".to_string(),
            level: Level::Workspace,
            cwd: PathBuf::from("/usr/home/example/src/meka"),
            base: PathBuf::from("/"),
            masks: vec![
                MaskSpec {
                    path: PathBuf::from("/tmp"),
                    mode: "1777".to_string(),
                    owner: "example".to_string(),
                },
                MaskSpec {
                    path: PathBuf::from("/var/tmp"),
                    mode: "1777".to_string(),
                    owner: "example".to_string(),
                },
            ],
            writable: vec![PathBuf::from("/usr/home/example/src")],
            hidden: vec![mask_spec("/usr/home/example/.config/meka")],
            env: std::collections::BTreeMap::new(),
            argv: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "make test".to_string(),
            ],
        }
    }

    fn prepare(spec: &RunSpec, policy: &Policy) -> Result<Prepared> {
        Prepared::new(spec, policy, &Accounts0, &Fixture::host())
    }

    /// The read-level plan of the same session. It specifies no writable root and masks nothing.
    fn read() -> RunSpec {
        RunSpec {
            id: "6f2c".to_string(),
            level: Level::Read,
            cwd: PathBuf::from("/usr/home/example/src/meka"),
            base: PathBuf::from("/"),
            masks: Vec::new(),
            writable: Vec::new(),
            hidden: Vec::new(),
            env: std::collections::BTreeMap::new(),
            argv: vec!["/bin/sh".to_string(), "-c".to_string(), "id".to_string()],
        }
    }

    /// The paths of one stage, without the `procfs` the daemon adds on its own.
    fn paths(expansion: &Expansion, stage: Stage) -> Vec<String> {
        expansion
            .entries()
            .iter()
            .filter(|entry| entry.stage == stage && entry.source != Source::Procfs)
            .map(|entry| entry.path.display().to_string())
            .collect()
    }

    #[test]
    fn a_writable_root_is_the_only_thing_covering_its_path() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let prepared = prepare(&workspace(), &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();

        let writable = paths(&expansion, Stage::Writable);
        assert_eq!(writable, vec!["/usr/home/example/src"]);

        // Every ancestor of the writable root is a plain directory in the tree, so nothing mounts
        // over a path that a `nullfs` mount already covers.
        for ancestor in ["/usr", "/usr/home", "/usr/home/example"] {
            assert!(
                !expansion
                    .entries()
                    .iter()
                    .any(|entry| entry.path == Path::new(ancestor)),
                "{ancestor} is mounted, which would make the writable root EDEADLK"
            );
        }
    }

    #[test]
    fn the_siblings_along_the_chain_are_mounted_read_only() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let prepared = prepare(&workspace(), &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();
        let base = paths(&expansion, Stage::Base);

        for expected in [
            "/bin",
            "/etc",
            "/usr/bin",
            "/usr/lib",
            "/usr/local",
            "/usr/src",
            "/usr/home/other",
            "/usr/home/example/.config",
            "/usr/home/example/.ssh",
            "/var",
        ] {
            assert!(
                base.contains(&expected.to_string()),
                "{expected} is missing"
            );
        }
        assert!(!base.contains(&"/usr/home/example/src".to_string()));
        assert!(
            base.contains(&"/usr/home/example/.zshrc".to_string()),
            "a file in a hole is mounted as a file: {base:?}"
        );
        let clipped: Vec<String> = expansion
            .clipped()
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        assert!(
            clipped.contains(&"/usr/home/example/.socket".to_string()),
            "a socket in a hole is left out rather than mounted: {clipped:?}"
        );
        assert!(
            base.contains(&"/home".to_string()),
            "a symlink is reproduced as a link: {base:?}"
        );
    }

    #[test]
    fn the_dev_proc_and_sys_entries_are_left_to_the_daemon() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let expansion = prepare(&workspace(), &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();
        let base = paths(&expansion, Stage::Base);
        assert!(!base.contains(&"/dev".to_string()));
        assert!(!base.contains(&"/sys".to_string()));
        assert!(!base.contains(&"/proc".to_string()));
        let procfs = expansion
            .entries()
            .iter()
            .find(|entry| entry.source == Source::Procfs)
            .expect("the daemon mounts a procfs");
        assert_eq!(procfs.path, Path::new("/proc"));
    }

    #[test]
    fn masks_are_mounted_after_the_base_and_hidden_paths_after_the_roots() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let expansion = prepare(&workspace(), &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();

        assert_eq!(
            paths(&expansion, Stage::Mask),
            vec!["/tmp", "/var/tmp"],
            "the plan's masks are mounted over the base"
        );
        assert_eq!(
            paths(&expansion, Stage::Hidden),
            vec!["/usr/home/example/.config/meka"],
            "the paths hidden last come after the writable roots"
        );
        let stages: Vec<Stage> = expansion
            .entries()
            .iter()
            .map(|entry| entry.stage)
            .collect();
        let last_base = stages
            .iter()
            .rposition(|stage| *stage == Stage::Base)
            .unwrap();
        let first_mask = stages
            .iter()
            .position(|stage| *stage == Stage::Mask)
            .unwrap();
        let writable = stages
            .iter()
            .position(|stage| *stage == Stage::Writable)
            .unwrap();
        let hidden = stages
            .iter()
            .position(|stage| *stage == Stage::Hidden)
            .unwrap();
        assert!(last_base < first_mask && first_mask < writable && writable < hidden);
    }

    #[test]
    fn a_mask_carries_the_mode_and_owner_the_plan_asked_for() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let expansion = prepare(&workspace(), &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();
        let tmp = expansion
            .entries()
            .iter()
            .find(|entry| entry.stage == Stage::Mask && entry.path == Path::new("/tmp"))
            .unwrap();
        assert_eq!(tmp.source, Source::Tmpfs {
            mode: 0o1777,
            uid: 1001,
            gid: 1001
        });
    }

    #[test]
    fn a_working_directory_inside_a_mask_is_mounted_back_by_itself() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.cwd = PathBuf::from("/tmp");
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();
        // A working directory that is the mask does not need a remount: the mask is the directory.
        assert!(paths(&expansion, Stage::Cwd).is_empty());

        let mut spec = workspace();
        spec.cwd = PathBuf::from("/usr/home/example/src/meka");
        spec.masks.push(MaskSpec {
            path: PathBuf::from("/usr/home/example/src"),
            mode: "0555".to_string(),
            owner: "root".to_string(),
        });
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();
        assert_eq!(
            paths(&expansion, Stage::Cwd),
            vec!["/usr/home/example/src/meka"],
            "a working directory under a mask is mounted back read-only"
        );
    }

    #[test]
    fn a_hidden_path_over_the_working_directory_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.hidden.push(mask_spec("/usr/home/example/src/meka"));
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(error.message().contains("the plan hides"), "{error}");
    }

    #[test]
    fn a_denied_path_is_left_out_and_reported() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home", Mode::Denied),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let expansion = prepare(&workspace(), &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();
        let base = paths(&expansion, Stage::Base);
        assert!(!base.contains(&"/usr/home/other".to_string()));
        assert!(!base.contains(&"/usr/home/example/.ssh".to_string()));
        assert!(
            base.contains(&"/usr/bin".to_string()),
            "the rest of /usr is still mounted"
        );
        let clipped: Vec<String> = expansion
            .clipped()
            .iter()
            .map(|path| path.display().to_string())
            .collect();
        assert!(
            clipped.contains(&"/usr/home/other".to_string()),
            "{clipped:?}"
        );
        assert!(
            clipped.contains(&"/usr/home/example/.ssh".to_string()),
            "{clipped:?}"
        );
    }

    #[test]
    fn a_read_plan_that_names_writable_roots_is_refused() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        let mut spec = workspace();
        spec.level = Level::Read;
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(
            error.message().contains("read level mounts nothing"),
            "{error}"
        );
    }

    #[test]
    fn a_workspace_plan_with_no_writable_root_is_refused() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        let mut spec = workspace();
        spec.writable.clear();
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(error.message().contains("workspace level needs"), "{error}");
    }

    #[test]
    fn the_default_policy_refuses_a_writable_root_and_names_the_prefix() {
        let error = prepare(&workspace(), &policy(&[("/", Mode::ReadOnly)])).unwrap_err();
        assert_eq!(error.kind(), Kind::Policy);
        assert!(
            error
                .message()
                .contains("refuses /usr/home/example/src at rw: prefix / grants ro"),
            "{error}"
        );
    }

    #[test]
    fn a_writable_root_over_a_denied_path_is_cut_into_holes() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
            ("/usr/home/example/.ssh", Mode::Denied),
        ]);
        let mut spec = workspace();
        spec.writable = vec![PathBuf::from("/usr/home/example")];
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();

        // The root itself is never mounted. A mount of it would cover the denied path. Its
        // children are, one mount each, and the denied one is a hole.
        assert_eq!(paths(&expansion, Stage::Writable), vec![
            "/usr/home/example/src",
            "/usr/home/example/.config",
            "/usr/home/example/.zshrc"
        ]);
        assert!(
            expansion
                .clipped()
                .contains(&PathBuf::from("/usr/home/example/.ssh")),
            "the client has to be told what its workspace lost: {:?}",
            expansion.clipped()
        );
        assert!(
            expansion
                .entries()
                .iter()
                .filter(|entry| entry.stage == Stage::Writable)
                .all(|entry| entry.source != Source::Nullfs { read_write: false }),
            "every mount a workspace root is expanded into is read-write"
        );
        assert!(
            !paths(&expansion, Stage::Base).contains(&"/usr/home/example".to_string()),
            "and none of them is a read-only mount the base laid down first"
        );
    }

    #[test]
    fn a_narrower_read_write_rule_inside_a_denied_path_stays_writable() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
            ("/usr/home/example/src", Mode::Denied),
            ("/usr/home/example/src/notes", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.writable = vec![PathBuf::from("/usr/home/example")];
        spec.cwd = PathBuf::from("/usr/home/example");
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();

        assert_eq!(
            paths(&expansion, Stage::Writable),
            vec![
                "/usr/home/example/src/notes",
                "/usr/home/example/.config",
                "/usr/home/example/.ssh",
                "/usr/home/example/.zshrc"
            ],
            "an exception carved out of a denied path is mounted read-write, and its siblings are \
             not mounted at all"
        );
        assert!(
            expansion
                .clipped()
                .contains(&PathBuf::from("/usr/home/example/src/meka")),
            "{:?}",
            expansion.clipped()
        );
    }

    #[test]
    fn a_writable_root_with_nothing_left_after_the_denials_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
            ("/usr/home/example/.ssh/agent.sock", Mode::Denied),
        ]);
        let mut spec = workspace();
        spec.writable = vec![PathBuf::from("/usr/home/example/.ssh")];
        spec.cwd = PathBuf::from("/usr/home/example");
        let prepared = prepare(&spec, &policy).unwrap();
        let error = prepared.expand(&Fixture::host()).unwrap_err();
        assert!(
            error
                .message()
                .contains("nothing would be mounted read-write"),
            "{error}"
        );
    }

    #[test]
    fn nested_writable_roots_become_the_outer_one() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.writable = vec![
            PathBuf::from("/usr/home/example/src"),
            PathBuf::from("/usr/home/example"),
        ];
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();
        assert_eq!(paths(&expansion, Stage::Writable), vec![
            "/usr/home/example"
        ]);
    }

    #[test]
    fn a_mask_mode_that_is_not_octal_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.masks[0].mode = "0778".to_string();
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(error.message().contains("is not an octal mode"), "{error}");
    }

    #[test]
    fn an_owner_no_account_has_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.masks[0].owner = "nobody-at-all".to_string();
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(error.message().contains("which no account has"), "{error}");
    }

    #[test]
    fn a_mask_over_a_path_that_does_not_exist_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.masks.push(mask_spec("/nowhere"));
        let error = prepare(&spec, &policy).unwrap_err();
        assert_eq!(error.kind(), Kind::Plan);
        assert!(error.message().contains("/nowhere"), "{error}");
    }

    #[test]
    fn a_plan_with_no_command_is_refused() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        let mut spec = workspace();
        spec.argv.clear();
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(error.message().contains("no command"), "{error}");
    }

    #[test]
    fn the_same_plan_keys_the_same_jail_and_a_changed_one_does_not() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let first = prepare(&workspace(), &policy).unwrap();
        let second = prepare(&workspace(), &policy).unwrap();
        assert_eq!(first.key(), second.key());

        let mut other = workspace();
        other.writable = vec![PathBuf::from("/usr/home/example/src/notes")];
        assert_ne!(first.key(), prepare(&other, &policy).unwrap().key());

        let mut read = workspace();
        read.level = Level::Read;
        read.writable.clear();
        assert_ne!(first.key(), prepare(&read, &policy).unwrap().key());

        // The working directory does not change the tree, so it does not change the key. A
        // path that contains a separator byte cannot blur two plans into one key.
        let mut elsewhere = workspace();
        elsewhere.cwd = PathBuf::from("/usr/home/example/src/notes");
        assert_eq!(first.key(), prepare(&elsewhere, &policy).unwrap().key());
    }

    #[test]
    fn a_read_only_rule_below_a_writable_root_is_not_mounted_read_write() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example", Mode::ReadWrite),
            ("/usr/home/example/src", Mode::ReadOnly),
        ]);
        let mut spec = workspace();
        spec.writable = vec![PathBuf::from("/usr/home/example")];
        spec.cwd = PathBuf::from("/usr/home/example");
        let prepared = prepare(&spec, &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();

        // The root is not mounted whole read-write. That would cover the read-only rule. The
        // read-only subtree itself is mounted read-only.
        assert!(
            !paths(&expansion, Stage::Writable).contains(&"/usr/home/example".to_string()),
            "{:?}",
            paths(&expansion, Stage::Writable)
        );
        let entries: Vec<_> = expansion
            .entries()
            .iter()
            .filter(|entry| entry.path == Path::new("/usr/home/example/src"))
            .collect();
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].source, Source::Nullfs { read_write: false });
    }

    #[test]
    fn a_denied_file_is_left_out_of_a_hole() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
            ("/usr/home/example/.zshrc", Mode::Denied),
        ]);
        let prepared = prepare(&workspace(), &policy).unwrap();
        let expansion = prepared.expand(&Fixture::host()).unwrap();

        assert!(
            !expansion
                .entries()
                .iter()
                .any(|entry| entry.path == Path::new("/usr/home/example/.zshrc")),
            "a denied file inside a descended hole is not mounted: {:?}",
            expansion.entries()
        );
        assert!(
            expansion
                .clipped()
                .contains(&PathBuf::from("/usr/home/example/.zshrc")),
            "{:?}",
            expansion.clipped()
        );
    }

    #[test]
    fn a_base_or_writable_root_that_is_not_a_directory_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.base = PathBuf::from("/usr/home/example/.zshrc");
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(
            error.message().contains("base") && error.message().contains("not a directory"),
            "{error}"
        );

        let mut spec = workspace();
        spec.writable = vec![PathBuf::from("/usr/home/example/.zshrc")];
        spec.cwd = PathBuf::from("/usr/home/example/src/meka");
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(
            error.message().contains("writable root")
                && error.message().contains("not a directory"),
            "{error}"
        );
    }

    #[test]
    fn a_working_directory_outside_the_jails_view_is_refused() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        // A base that does not cover the working directory, a writable root that does not cover it
        // either, and no mask to remount it from: the jail's tree simply does not contain it.
        let mut spec = workspace();
        spec.level = Level::Read;
        spec.writable.clear();
        spec.base = PathBuf::from("/usr/src");
        spec.cwd = PathBuf::from("/usr/home/example/src/meka");
        let error = prepare(&spec, &policy).unwrap_err();
        assert!(
            error.message().contains("not in the jail's view"),
            "{error}"
        );

        // The same working directory inside a writable root is present, and admitted.
        let mut spec = workspace();
        spec.base = PathBuf::from("/usr/src");
        prepare(&spec, &policy).expect("a cwd inside a writable root");
    }

    #[test]
    fn a_narrow_base_is_mounted_whole_when_nothing_is_cut_out_of_it() {
        let policy = policy(&[("/", Mode::ReadOnly)]);
        let mut spec = workspace();
        spec.level = Level::Read;
        spec.writable.clear();
        spec.cwd = PathBuf::from("/usr/src");
        spec.masks.clear();
        spec.hidden.clear();
        spec.base = PathBuf::from("/usr/src");
        let expansion = prepare(&spec, &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();
        assert_eq!(paths(&expansion, Stage::Base), vec!["/usr/src"]);
    }

    #[test]
    fn a_narrow_base_with_a_writable_root_below_it_descends() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let mut spec = workspace();
        spec.base = PathBuf::from("/usr");
        let expansion = prepare(&spec, &policy)
            .unwrap()
            .expand(&Fixture::host())
            .unwrap();
        let base = paths(&expansion, Stage::Base);
        assert!(!base.contains(&"/usr".to_string()));
        assert!(base.contains(&"/usr/home/example/.config".to_string()));
    }

    #[test]
    fn a_plan_of_the_shape_the_parser_carries_is_admitted() {
        workspace().validate().expect("a plan");
    }

    #[test]
    fn a_path_that_is_not_absolute_is_refused_before_anything_else_happens() {
        let mut spec = workspace();
        spec.cwd = PathBuf::from("src/meka");
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("is not absolute"), "{error}");
    }

    #[test]
    fn a_word_carrying_a_nul_is_refused() {
        let mut spec = workspace();
        spec.argv = vec!["/bin/sh".to_string(), "-c".to_string(), "id\0x".to_string()];
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("NUL"), "{error}");
    }

    #[test]
    fn a_request_id_that_could_be_read_as_two_lines_is_refused() {
        let mut spec = workspace();
        spec.id = "6f2c\njailbrokerd: something else".to_string();
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("not a word"), "{error}");
    }

    #[test]
    fn a_list_longer_than_a_request_may_carry_is_refused() {
        let mut spec = workspace();
        spec.writable = (0..=MAX_ROOTS)
            .map(|index| PathBuf::from(format!("/usr/home/example/src/{index}")))
            .collect();
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("writable roots"), "{error}");
    }

    #[test]
    fn an_environment_name_that_already_holds_its_separator_is_refused() {
        let mut spec = workspace();
        spec.env
            .insert("TERM=xterm".to_string(), "xterm".to_string());
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("separates a name"), "{error}");
    }

    #[test]
    fn a_plan_that_is_all_text_and_no_more_refuses_at_the_total() {
        let mut spec = workspace();
        spec.masks = (0..MAX_MASKS)
            .map(|index| MaskSpec {
                path: PathBuf::from(format!("/var/tmp/{index}")),
                mode: "1777".to_string(),
                owner: "root".to_string(),
            })
            .collect();
        // Each mask is small, so the per-field limits pass and the total is what refuses it.
        spec.hidden = (0..MAX_MASKS)
            .map(|index| MaskSpec {
                path: PathBuf::from(format!("/var/db/{index}")),
                mode: "0555".to_string(),
                owner: "root".to_string(),
            })
            .collect();
        spec.argv = (0..MAX_COMMAND_WORDS)
            .map(|index| "a".repeat(900 + index))
            .collect();
        let error = spec.validate().unwrap_err();
        assert!(error.message().contains("of text"), "{error}");
    }

    #[test]
    fn a_mount_point_under_a_whole_mount_is_mounted_on_its_own() {
        // `/var` is mounted whole, and a `nullfs` mount does not cross into what is mounted below
        // it, so `/var/db` has to be mounted by itself or a command reads the directory it covers.
        let fixture = Fixture::with_mounts(&["/var/db"]);
        let prepared = Prepared::new(
            &read(),
            &policy(&[("/", Mode::ReadOnly)]),
            &Accounts0,
            &fixture,
        )
        .unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        assert!(
            !paths(&expansion, Stage::Base).contains(&"/var/db".to_string()),
            "the walk mounts /var whole: {:?}",
            paths(&expansion, Stage::Base)
        );
        assert_eq!(paths(&expansion, Stage::Mount), vec!["/var/db"]);
    }

    #[test]
    fn a_read_write_rule_below_a_read_only_base_stays_read_only_at_read() {
        // A read-write rule below `/var` at a read-only ask. The walk descends through `/var`
        // (the rule below forces it), and mounts `/var/db` read-only. A prefix grants a ceiling.
        // A `read` plan asks for nothing writable, so the grant alone does not make the mount
        // read-write, and the mount-point pass does not mount it a second time.
        let policy = policy(&[("/", Mode::ReadOnly), ("/var/db", Mode::ReadWrite)]);
        let fixture = Fixture::with_mounts(&["/var/db"]);
        let prepared = Prepared::new(&read(), &policy, &Accounts0, &fixture).unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        let mounted: Vec<_> = expansion
            .entries()
            .iter()
            .filter(|entry| entry.path == Path::new("/var/db"))
            .collect();
        assert_eq!(mounted.len(), 1, "mounted once: {:?}", mounted);
        assert_eq!(mounted[0].source, Source::Nullfs { read_write: false });
    }

    #[test]
    fn a_mount_point_under_another_is_mounted_after_it() {
        // The target of the inner one exists only once the outer one is mounted, so the order is
        // shallowest first whatever order the mount table was read in.
        let fixture = Fixture::with_mounts(&["/var/db/mnt", "/var/db"]);
        let prepared = Prepared::new(
            &read(),
            &policy(&[("/", Mode::ReadOnly)]),
            &Accounts0,
            &fixture,
        )
        .unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        assert_eq!(paths(&expansion, Stage::Mount), vec![
            "/var/db",
            "/var/db/mnt"
        ]);
    }

    #[test]
    fn a_mount_point_the_walk_already_reaches_is_not_mounted_twice() {
        // The walk reaches `/var/db` itself. A denial at `/var/tmp` takes it through `/var`,
        // whose children are then mounted one by one. The mount-point pass, which fills in
        // what a whole mount hid, has nothing left to do there and must not mount it twice.
        let policy = policy(&[("/", Mode::ReadOnly), ("/var/tmp", Mode::Denied)]);
        let fixture = Fixture::with_mounts(&["/var/db"]);
        let prepared = Prepared::new(&read(), &policy, &Accounts0, &fixture).unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        assert_eq!(
            paths(&expansion, Stage::Base)
                .iter()
                .filter(|path| *path == "/var/db")
                .count(),
            1,
            "the walk mounts the mount point once: {:?}",
            paths(&expansion, Stage::Base)
        );
        assert!(
            paths(&expansion, Stage::Mount).is_empty(),
            "and the mount-point pass leaves it alone: {:?}",
            paths(&expansion, Stage::Mount)
        );
    }

    #[test]
    fn a_mount_point_inside_a_writable_root_is_writable_too() {
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let fixture = Fixture::with_mounts(&["/usr/home/example/src/data"]);
        let prepared = Prepared::new(&workspace(), &policy, &Accounts0, &fixture).unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        let entry = expansion
            .entries()
            .iter()
            .find(|entry| entry.path == Path::new("/usr/home/example/src/data"))
            .expect("the mount point is mounted");
        assert_eq!(entry.stage, Stage::Mount);
        assert_eq!(entry.source, Source::Nullfs { read_write: true });
        let root = expansion
            .entries()
            .iter()
            .position(|entry| entry.path == Path::new("/usr/home/example/src"))
            .expect("the writable root is mounted");
        let point = expansion
            .entries()
            .iter()
            .position(|entry| entry.path == Path::new("/usr/home/example/src/data"))
            .expect("the mount point is mounted");
        assert!(
            root < point,
            "a mount point inside a writable root is mounted after it"
        );
    }

    #[test]
    fn a_mount_point_under_a_mask_is_left_out() {
        // A mask subtracts, so a mount point below one is not brought in: the mask is what the
        // command sees there.
        let policy = policy(&[
            ("/", Mode::ReadOnly),
            ("/usr/home/example/src", Mode::ReadWrite),
        ]);
        let fixture = Fixture::with_mounts(&["/var/tmp", "/tmp"]);
        let prepared = Prepared::new(&workspace(), &policy, &Accounts0, &fixture).unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        assert!(paths(&expansion, Stage::Mount).is_empty());
    }

    #[test]
    fn a_mount_point_the_jail_replaces_is_left_out() {
        // `/dev` is the jail's own `devfs` and `/proc` the `procfs` the daemon mounts, so neither
        // the base walk nor this pass brings the host's own there.
        let fixture = Fixture::with_mounts(&["/dev/fd", "/proc"]);
        let prepared = Prepared::new(
            &read(),
            &policy(&[("/", Mode::ReadOnly)]),
            &Accounts0,
            &fixture,
        )
        .unwrap();
        let expansion = prepared.expand(&fixture).unwrap();

        assert!(paths(&expansion, Stage::Mount).is_empty());
        assert!(
            expansion
                .entries()
                .iter()
                .all(|entry| entry.stage != Stage::Mount),
            "nothing is mounted for a path the jail has its own view of"
        );
    }
}
