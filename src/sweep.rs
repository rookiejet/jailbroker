//! What the daemon clears before it serves: its own leftovers from a previous run.
//!
//! A killed daemon leaves mounts, jails, and directories behind. Mounts persist after a process
//! exits, but not across a reboot. The sweep uses one fixed order. Jails go first. A jail's tree
//! must exist while the jail exists, and the jail records what it mounted. Next, every mount under
//! the root prefix is removed deepest first. Finally the prefix itself is cleared and a fresh
//! start is prepared.

use std::path::Path;

use crate::{
    config::{Config, RootType},
    error::{Error, Kind, Result},
    log,
    ops::{Ops, ROOT_TMPFS_INODES, ROOT_TMPFS_SIZE},
};

/// Clear the root prefix and leave it ready for sessions.
pub(crate) fn run(config: &Config, ops: &dyn Ops) -> Result<()> {
    for (name, path) in ops.jails_under(config.root())? {
        log::note(format!(
            "sweep: removing the jail {name} at {}",
            path.display()
        ));
        // A leftover jail may still contain the command its doer was running at exit. `jail -r`
        // refuses a jail with processes in it. Stop the jail first, then remove it. A jail with no
        // processes stops nothing and is removed as before.
        ops.stop_jail(&name)?;
        ops.remove_jail(&name)?;
    }
    for target in ops.mounts_under(config.root())? {
        log::note(format!("sweep: unmounting {}", target.display()));
        ops.unmount(&target)?;
    }
    if ops.is_mount_point(config.root())? {
        log::note(format!("sweep: unmounting {}", config.root().display()));
        ops.unmount(config.root())?;
    }

    match config.root_type() {
        RootType::Tmpfs => {
            ops.create_directory(config.root())?;
            ops.mount_tmpfs(
                config.root(),
                0o700,
                0,
                0,
                ROOT_TMPFS_SIZE,
                ROOT_TMPFS_INODES,
            )?;
            log::note(format!(
                "sweep: a fresh tmpfs is mounted at {}",
                config.root().display()
            ));
        }
        RootType::Dir => clear_directory(config.root(), ops)?,
    }
    Ok(())
}

/// Empty a directory-backed root prefix, without ever removing through a mount.
///
/// This is the reason the default is a `tmpfs`. Removing a tree that still has a mount descends
/// into the host's own file system and deletes host files. Each entry is checked first.
fn clear_directory(root: &Path, ops: &dyn Ops) -> Result<()> {
    if ops.dry_run() {
        log::note(format!("dry run: emptying {}", root.display()));
        return Ok(());
    }
    std::fs::create_dir_all(root).map_err(|error| {
        Error::os(
            Kind::Internal,
            format!("creating {}", root.display()),
            error,
        )
    })?;
    let entries = std::fs::read_dir(root)
        .map_err(|error| Error::os(Kind::Internal, format!("reading {}", root.display()), error))?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            Error::os(Kind::Internal, format!("reading {}", root.display()), error)
        })?;
        let path = entry.path();
        let mounts = ops.mounts_under(&path)?;
        if !mounts.is_empty() {
            return Err(Error::new(
                Kind::Mount,
                format!(
                    "{} still has {} mount(s) under it; unmount them before the tree can be removed",
                    path.display(),
                    mounts.len()
                ),
            ));
        }
        log::note(format!("sweep: removing {}", path.display()));
        std::fs::remove_dir_all(&path).map_err(|error| {
            Error::os(
                Kind::Internal,
                format!("removing {}", path.display()),
                error,
            )
        })?;
    }
    Ok(())
}
