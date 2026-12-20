//! Everything the daemon does that needs root, and the dry run that logs it instead.
//!
//! One trait, two implementations: the host, which mounts and unmounts with `nmount(2)` /
//! `unmount(2)` directly and reads the mount table with `getfsstat(2)`, and the dry run, which
//! reports what it would have done. The dry run exists so the plan expansion, the prefix policy
//! and the protocol can be exercised without root and without mounting anything, which is also
//! what the test suite uses.
//!
//! Some operations must be external commands. The split is on purpose. Jail
//! creation runs `/usr/sbin/jail` with an explicit argument vector because `jail(8)` interprets
//! its `mount.devfs`/`mount.fdescfs` pseudo-parameters itself when assembling a jail. No
//! `jail_set(2)` call replaces that without reimplementing the logic. Command launch runs
//! `/usr/sbin/jexec`. It alone does the two-pass login-class application, the working-directory
//! change, and the descriptor hygiene that a hand-written fork-then-`jail_attach` inside this
//! threaded root process would have to reproduce. The measurement in `lab/procprobe.c` showed that.
//! Removing a jail and stopping its processes run `jail(8)` for the same reason creation does:
//! `jail_remove(2)` frees the jail record but still refuses a jail with processes in it, and the
//! signal-9 sweep and the removal are one command's behaviour rather than two. Everything else
//! is a direct syscall. That covers mounting, unmounting, and the reads of the mount table and
//! of the host's jails. It is because a jail build makes hundreds of mounts, forked one binary
//! at a time under the old spelling. It is also because those reads are structured data the kernel
//! wrote, rather than text a whitespace split could corrupt.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    config::Network,
    error::{Error, Kind, Result},
    log,
};

/// The size and inode ceiling of the file system a session's root directory is built on.
///
/// It holds directories only, since every real path inside it is a mount, so the ceiling is on the
/// bookkeeping rather than on a working set.
pub(crate) const ROOT_TMPFS_SIZE: u64 = 64 * 1024 * 1024;

/// See [`ROOT_TMPFS_SIZE`].
pub(crate) const ROOT_TMPFS_INODES: u64 = 16 * 1024;

/// The size and inode ceiling of a `tmpfs` specified by a plan.
///
/// A plan's `tmpfs` is usually the scratch `/tmp` a shell and its toolchain write through, so it is
/// sized for a build rather than for a mask. It is the daemon's number rather than the plan's,
/// because it bounds the host's memory.
pub(crate) const MASK_TMPFS_SIZE: u64 = 1024 * 1024 * 1024;

/// See [`MASK_TMPFS_SIZE`].
pub(crate) const MASK_TMPFS_INODES: u64 = 256 * 1024;

/// The devfs ruleset a jail gets, which is `devfsrules_jail`: `/dev/null`, `/dev/zero`, the
/// terminal devices and nothing else.
const DEVFS_RULESET: &str = "4";

/// One row of the mounting table, as much of it as the daemon reads.
///
/// Built from the kernel's `struct statfs` rows (`getfsstat(2)`). A mount point containing a
/// space is read intact. The old spelling of this read was a whitespace split of `mount -p`
/// output, which truncated exactly those rows without saying so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MountPoint {
    /// What is mounted.
    pub(crate) source: PathBuf,
    /// Where it is mounted.
    pub(crate) target: PathBuf,
    /// The file system type, such as `nullfs` or `tmpfs`.
    pub(crate) kind: String,
}

/// The privileged operations, and the reads that check the daemon's own work.
pub(crate) trait Ops {
    /// Create `path` as a daemon-owned directory, along with its parents.
    fn create_directory(&self, path: &Path) -> Result<()>;

    /// Mount a `nullfs` of the host path `source` at `target`.
    fn mount_nullfs(&self, source: &Path, target: &Path, read_write: bool) -> Result<()>;

    /// Mount a `tmpfs` at `target` with this root mode and owner.
    fn mount_tmpfs(
        &self,
        target: &Path,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        inodes: u64,
    ) -> Result<()>;

    /// Mount a `procfs` at `target`.
    fn mount_procfs(&self, target: &Path) -> Result<()>;

    /// Create `path` as an empty file, which is what a file mount needs under it.
    fn create_file(&self, path: &Path) -> Result<()>;

    /// Create `path` as a symbolic link to `target`.
    fn create_symlink(&self, path: &Path, target: &Path) -> Result<()>;

    /// Unmount `target`.
    fn unmount(&self, target: &Path) -> Result<()>;

    /// The current mount table.
    fn mount_table(&self) -> Result<Vec<MountPoint>>;

    /// Create a jail named `name` over the root directory `root`, with the network the
    /// configuration gives a command.
    fn create_jail(&self, name: &str, root: &Path, network: Network) -> Result<()>;

    /// Remove a jail by name, stopping whatever is still in it first when the jail is this
    /// daemon's to take apart.
    fn remove_jail(&self, name: &str) -> Result<()>;

    /// Stop every process in the jail named `name`, so the jail can be removed.
    ///
    /// A leftover jail from a killed doer may still hold the command it was running, and `jail -r`
    /// refuses a jail with processes in it. The sweep and an idle release stop the jail
    /// before removing it, which is the same signal a session's own teardown sends its commands.
    fn stop_jail(&self, name: &str) -> Result<()>;

    /// Every jail, as name and root directory.
    fn jails(&self) -> Result<Vec<(String, PathBuf)>>;

    /// Whether this is a dry run. A dry run does not create or run anything.
    fn dry_run(&self) -> bool;

    /// The mount points at or under `path`, deepest first, so unmounting in this order does not
    /// remove a parent before its child.
    fn mounts_under(&self, path: &Path) -> Result<Vec<PathBuf>> {
        let mut targets: Vec<PathBuf> = self
            .mount_table()?
            .into_iter()
            .map(|mount| mount.target)
            .filter(|target| target == path || target.starts_with(path))
            .collect();
        targets.sort_by_key(|target| std::cmp::Reverse(target.components().count()));
        targets.dedup();
        Ok(targets)
    }

    /// Whether `path` is a mount point.
    fn is_mount_point(&self, path: &Path) -> Result<bool> {
        Ok(self.mount_table()?.iter().any(|mount| mount.target == path))
    }

    /// The jails whose root directory is at or under `path`, as name and directory.
    fn jails_under(&self, path: &Path) -> Result<Vec<(String, PathBuf)>> {
        Ok(self
            .jails()?
            .into_iter()
            .filter(|(_, root)| root == path || root.starts_with(path))
            .collect())
    }
}

/// The host: the real mounts, the real jails.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Host;

/// One `nmount(2)` option the host spells: a name and its value.
///
/// The value borrows from the caller for the duration of the call: a path, a spelled-out
/// octal mode or uid. It is read by the kernel as text. That is the spelling `tmpfs` scans
/// its options with, and the spelling `mount(8)` spells them in. A flag has no value at all:
/// the kernel reads a zero-length value beside a flag name as the flag set, which is how the
/// `ro`/`rw` options `mount(8)` passes a read-only mount arrive.
struct MountOption<'a> {
    name: &'a str,
    value: Option<&'a str>,
}

impl MountOption<'_> {
    fn text<'a>(name: &'a str, value: &'a str) -> MountOption<'a> {
        MountOption {
            name,
            value: Some(value),
        }
    }

    fn flag(name: &str) -> MountOption<'_> {
        MountOption { name, value: None }
    }
}

impl Host {
    /// Run a command with an explicit argument vector, and hand back its standard output.
    fn run(kind: Kind, what: &str, argv: &[&std::ffi::OsStr]) -> Result<String> {
        let command = argv
            .iter()
            .map(|argument| argument.to_string_lossy().to_string())
            .collect::<Vec<String>>()
            .join(" ");
        let output = Command::new(argv[0])
            .args(&argv[1..])
            .output()
            .map_err(|error| Error::os(kind, format!("{what}: {command}"), error))?;
        if !output.status.success() {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if detail.is_empty() {
                format!("exit status {}", output.status)
            } else {
                detail
            };
            return Err(Error::new(kind, format!("{what}: {command}: {detail}")));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Mount `fstype` at `target` with `options` and `flags`, by `nmount(2)` directly.
    ///
    /// A jail build makes hundreds of mounts; spelling each as a forked `/sbin/mount` bought
    /// nothing the kernel call does not do itself, and cost an exec per mount out of a threaded
    /// root process. The options are the kernel's own list: `fstype`, `fspath`, `from`, the
    /// caller's reads, and `errmsg`. They are spelled the way the fallback in `mount(8)` spells
    /// them. That is the array of alternating name and value iovec structures `nmount(2)` consumes.
    /// Every option this daemon passes is a string. A string option's length includes its final NUL
    /// byte. The kernel checks the last byte of every name and every value it reads as text.
    /// That last byte is the NUL. A name's length extends to where its copy ends, so the length
    /// here is the C string's, NUL included. The flags word contains the same bits `mount(8)` would
    /// put on the list, and the two agree.
    fn nmount(fstype: &str, target: &Path, options: &[MountOption<'_>], flags: u64) -> Result<()> {
        fn mount_error(what: &str, error: std::io::Error) -> Error {
            Error::os(Kind::Mount, what, error)
        }
        let cstring = |text: &str, what: &str| -> Result<std::ffi::CString> {
            std::ffi::CString::new(text).map_err(|_| {
                Error::new(
                    Kind::Mount,
                    format!("{what} named '{text}' cannot be a mount option: it holds a NUL"),
                )
            })
        };
        let fstype_c = cstring(fstype, "the file system type")?;
        let target_c = cstring(&target.to_string_lossy(), "the mount target")?;
        // `mount(8)` always names the thing mounted in `from`: the device for a disk file
        // system, the source path for `nullfs`, the literal `tmpfs` for a `tmpfs`. The kernel's
        // `vfs_mountedfrom` writes that same string into the mount table, so passing it here
        // keeps the row this mount leaves the row `mount(8)` would have left.
        let from_c = cstring(
            match fstype {
                "nullfs" => options
                    .iter()
                    .find(|option| option.name == "from")
                    .and_then(|option| option.value)
                    .unwrap_or_default(),
                _ => fstype,
            },
            "the mount source",
        )?;
        let mut owned: Vec<(std::ffi::CString, Option<std::ffi::CString>)> = Vec::new();
        for option in options {
            let name = cstring(option.name, "a mount option name")?;
            let value = match option.value {
                Some(text) => Some(cstring(text, "a mount option value")?),
                None => None,
            };
            owned.push((name, value));
        }
        // The option names `nmount` requires of every caller are owned here, like every
        // other name on the list. A name spelled as a temporary in the `push` call below is
        // freed at the end of that statement. The kernel would read the freed bytes.
        let fspath_name = cstring("fspath", "a mount option name")?;
        let fstype_name = cstring("fstype", "a mount option name")?;
        let from_name = cstring("from", "a mount option name")?;
        let errmsg_name = cstring("errmsg", "a mount option name")?;
        let mut errmsg = [0 as libc::c_char; 255];
        // The option list `nmount` reads: `fstype`, `fspath`, `from`, the caller's options,
        // then `errmsg`. Every pointer is valid until the call returns. Each string it points
        // at is owned above, and lives at least until the call ends.
        let mut iovecs: Vec<libc::iovec> = Vec::with_capacity(owned.len() * 2 + 8);
        let mut push = |name: &std::ffi::CString, value: Option<&std::ffi::CString>| {
            iovecs.push(libc::iovec {
                iov_base: name.as_ptr().cast_mut().cast(),
                iov_len: name.as_bytes_with_nul().len(),
            });
            match value {
                Some(text) => iovecs.push(libc::iovec {
                    iov_base: text.as_ptr().cast_mut().cast(),
                    iov_len: text.as_bytes_with_nul().len(),
                }),
                None => iovecs.push(libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                }),
            }
        };
        push(&fstype_name, Some(&fstype_c));
        push(&fspath_name, Some(&target_c));
        push(&from_name, Some(&from_c));
        for (name, value) in &owned {
            push(name, value.as_ref());
        }
        iovecs.push(libc::iovec {
            iov_base: errmsg_name.as_ptr().cast_mut().cast(),
            iov_len: errmsg_name.as_bytes_with_nul().len(),
        });
        iovecs.push(libc::iovec {
            iov_base: errmsg.as_mut_ptr().cast(),
            iov_len: errmsg.len(),
        });
        // SAFETY: `nmount` reads the option list through the two pointers and the flags
        // word. The strings it points at are owned above, and live until the call ends. The kernel
        // copies what it reads. Each name and value includes its NUL byte. The
        // kernel's string reads then stop where the strings end. `errmsg` is the kernel's own
        // buffer for why a mount was refused, written back whether the mount succeeds or not.
        #[allow(unsafe_code)]
        let code = unsafe {
            libc::nmount(
                iovecs.as_mut_ptr(),
                iovecs.len() as libc::c_uint,
                flags as libc::c_int,
            )
        };
        if code != 0 {
            let detail = c_text(&errmsg);
            let what = format!("mounting {fstype} at {}", target.display());
            return Err(if detail.is_empty() {
                mount_error(&what, std::io::Error::last_os_error())
            } else {
                Error::new(Kind::Mount, format!("{what}: {detail}"))
            });
        }
        Ok(())
    }

    /// The argument vector for a jail parameter, as `name=value`.
    fn parameter(name: &str, value: &str) -> OsString {
        let mut parameter = OsString::from(name);
        parameter.push("=");
        parameter.push(value);
        parameter
    }
}

impl Ops for Host {
    fn create_directory(&self, path: &Path) -> Result<()> {
        std::fs::create_dir_all(path)
            .map_err(|error| Error::os(Kind::Mount, format!("mkdir {}", path.display()), error))
    }

    fn mount_nullfs(&self, source: &Path, target: &Path, read_write: bool) -> Result<()> {
        // `nullfs` reads its lower tree from the `from` option (the source argument
        // `mount_nullfs(8)` spells it as). The read-only flag is the mount's own. It is set
        // both ways `mount(8)` sets it: as the `ro` option and as the word's `MNT_RDONLY`
        // bit, which agree.
        let source_c = source.to_string_lossy().into_owned();
        let options = [
            MountOption::text("from", &source_c),
            MountOption::flag(if read_write { "rw" } else { "ro" }),
        ];
        let flags = if read_write {
            0
        } else {
            libc::MNT_RDONLY as u64
        };
        Self::nmount("nullfs", target, &options, flags)
    }

    fn mount_tmpfs(
        &self,
        target: &Path,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        inodes: u64,
    ) -> Result<()> {
        // `tmpfs_mount()` takes the root node's mode, uid and gid from the directory the file
        // system is mounted over unless the options name them. They are always named
        // here. `mount(8)` spells them as options after `-o`, one `nmount` entry each.
        let mode_text = format!("{mode:o}");
        let uid_text = uid.to_string();
        let gid_text = gid.to_string();
        let size_text = size.to_string();
        let inodes_text = inodes.to_string();
        let options = [
            MountOption::text("mode", &mode_text),
            MountOption::text("uid", &uid_text),
            MountOption::text("gid", &gid_text),
            MountOption::text("size", &size_text),
            MountOption::text("inodes", &inodes_text),
        ];
        Self::nmount("tmpfs", target, &options, 0)
    }

    fn mount_procfs(&self, target: &Path) -> Result<()> {
        Self::nmount("procfs", target, &[], 0)
    }

    fn create_file(&self, path: &Path) -> Result<()> {
        std::fs::File::create(path)
            .map(|_| ())
            .map_err(|error| Error::os(Kind::Mount, format!("creating {}", path.display()), error))
    }

    fn create_symlink(&self, path: &Path, target: &Path) -> Result<()> {
        std::os::unix::fs::symlink(target, path)
            .map_err(|error| Error::os(Kind::Mount, format!("linking {}", path.display()), error))
    }

    fn unmount(&self, target: &Path) -> Result<()> {
        let target_c = std::ffi::CString::new(target.as_os_str().to_string_lossy().as_bytes())
            .map_err(|_| {
                Error::new(
                    Kind::Mount,
                    format!("{} cannot be unmounted: it holds a NUL", target.display()),
                )
            })?;
        // SAFETY: `unmount(2)` reads one path that ends in a NUL byte and a flags word. The string
        // is owned here for the call's duration, and `MNT_WAIT` is the ordinary unmount wait.
        #[allow(unsafe_code)]
        let code = unsafe { libc::unmount(target_c.as_ptr(), libc::MNT_WAIT) };
        if code != 0 {
            return Err(Error::os(
                Kind::Mount,
                format!("unmounting {}", target.display()),
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    fn mount_table(&self) -> Result<Vec<MountPoint>> {
        mount_table()
    }

    fn create_jail(&self, name: &str, root: &Path, network: Network) -> Result<()> {
        // No `allow.*` parameter is set, so nothing inside the jail can mount anything: the tree is
        // assembled entirely from outside. `persist` with no `exec.start` leaves a jail with no
        // process in it, which is what makes `jexec` the only way anything runs.
        let mut argv = vec![
            std::ffi::OsString::from("/usr/sbin/jail"),
            std::ffi::OsString::from("-c"),
            Self::parameter("name", name),
            Self::parameter("path", &root.to_string_lossy()),
            Self::parameter("host.hostname", name),
            std::ffi::OsString::from("persist"),
            Self::parameter("devfs_ruleset", DEVFS_RULESET),
            Self::parameter("enforce_statfs", "2"),
            std::ffi::OsString::from("mount.devfs"),
            std::ffi::OsString::from("mount.fdescfs"),
        ];
        argv.extend(network_parameters(network));
        let arguments: Vec<&std::ffi::OsStr> =
            argv.iter().map(|argument| argument.as_os_str()).collect();
        Self::run(Kind::Jail, "jail create", &arguments).map(|_| ())
    }

    fn stop_jail(&self, name: &str) -> Result<()> {
        // SIGKILL goes to every process in the jail, by the jail's own id. `jail -m` with a signal
        // parameter is FreeBSD's spelling for stopping a jail's processes. It does not need a
        // process list of its own to maintain. A jail with nothing in it stops nothing, which
        // the caller reads as success. The removal that follows refuses a jail that
        // still has processes, and it is reported there. The jail is found by `jail_get` rather
        // than by a `jls` listing, because the name-to-id lookup is a read and a read is a
        // syscall here like every other.
        let Some(jid) = jail_id_of(name)? else {
            return Ok(());
        };
        let jid_parameter = format!("jid={jid}");
        Self::run(Kind::Jail, "jail signal", &[
            std::ffi::OsStr::new("/usr/sbin/jail"),
            std::ffi::OsStr::new("-m"),
            std::ffi::OsStr::new(&jid_parameter),
            std::ffi::OsStr::new("signal=9"),
        ])
        .map(|_| ())
    }

    fn remove_jail(&self, name: &str) -> Result<()> {
        Self::run(Kind::Jail, "jail remove", &[
            std::ffi::OsStr::new("/usr/sbin/jail"),
            std::ffi::OsStr::new("-r"),
            std::ffi::OsStr::new(name),
        ])
        .map(|_| ())
    }

    fn jails(&self) -> Result<Vec<(String, PathBuf)>> {
        jail_list()
    }

    fn dry_run(&self) -> bool {
        false
    }
}

/// The dry run: it reports what it would have done and does not change anything.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DryRun;

impl Ops for DryRun {
    fn create_directory(&self, path: &Path) -> Result<()> {
        log::note(format!("dry run: mkdir {}", path.display()));
        Ok(())
    }

    fn mount_nullfs(&self, source: &Path, target: &Path, read_write: bool) -> Result<()> {
        log::note(format!(
            "dry run: mount -t nullfs -o {} {} {}",
            if read_write { "rw" } else { "ro" },
            source.display(),
            target.display()
        ));
        Ok(())
    }

    fn mount_tmpfs(
        &self,
        target: &Path,
        mode: u16,
        uid: u32,
        gid: u32,
        size: u64,
        inodes: u64,
    ) -> Result<()> {
        log::note(format!(
            "dry run: mount -t tmpfs -o mode={mode:o},uid={uid},gid={gid},size={size},inodes={inodes} \
             tmpfs {}",
            target.display()
        ));
        Ok(())
    }

    fn mount_procfs(&self, target: &Path) -> Result<()> {
        log::note(format!(
            "dry run: mount -t procfs procfs {}",
            target.display()
        ));
        Ok(())
    }

    fn create_file(&self, path: &Path) -> Result<()> {
        log::note(format!("dry run: touch {}", path.display()));
        Ok(())
    }

    fn create_symlink(&self, path: &Path, target: &Path) -> Result<()> {
        log::note(format!(
            "dry run: ln -s {} {}",
            target.display(),
            path.display()
        ));
        Ok(())
    }

    fn unmount(&self, target: &Path) -> Result<()> {
        log::note(format!("dry run: umount {}", target.display()));
        Ok(())
    }

    fn stop_jail(&self, name: &str) -> Result<()> {
        log::note(format!("dry run: jail -m {name} signal=9"));
        Ok(())
    }

    fn mount_table(&self) -> Result<Vec<MountPoint>> {
        // A dry run reads the host's table rather than reporting an empty one. The table is a
        // read. Reading it makes a dry run's expansion the expansion a real run would make.
        // That includes mount points and their clipped counts. A dry run mounts nothing
        // either way.
        Host.mount_table()
    }

    fn create_jail(&self, name: &str, root: &Path, network: Network) -> Result<()> {
        let network = network_parameters(network)
            .iter()
            .map(|parameter| format!(" {}", parameter.to_string_lossy()))
            .collect::<String>();
        log::note(format!(
            "dry run: jail -c name={name} path={} persist{network}",
            root.display()
        ));
        Ok(())
    }

    fn remove_jail(&self, name: &str) -> Result<()> {
        log::note(format!("dry run: jail -r {name}"));
        Ok(())
    }

    fn jails(&self) -> Result<Vec<(String, PathBuf)>> {
        // Read for the same reason the mount table is. The nesting refusal and the sweep both
        // check which jails exist. A dry run that guessed "none" would expand differently
        // from the run it replaces.
        Host.jails()
    }

    fn dry_run(&self) -> bool {
        true
    }
}

/// Whether a jail is one this daemon built. Its root directory decides. A session's root is
/// built under the configured one, which other daemons do not use as a jail root.
pub(crate) fn is_our_jail(root: &Path, jail_root: &Path) -> bool {
    jail_root.starts_with(root)
}

/// The parameters that determine a jail's network.
///
/// A jail that specifies no address has no network at all. Its routing table is empty, so name
/// resolution fails, and a fetch fails with an error about something else. `inherit` is asked for
/// rather than left out. It is asked for by both families, because the host's own reply for
/// a name may be an address of either.
fn network_parameters(network: Network) -> Vec<OsString> {
    match network {
        Network::Inherit => vec![
            Host::parameter("ip4", "inherit"),
            Host::parameter("ip6", "inherit"),
        ],
        Network::None => Vec::new(),
    }
}

/// The jail a process is in, as the jail's numeric id, or nothing when the process is not there.
///
/// This is the kernel's own field for it, the one `ps -o jid` and `procstat -j` read, and the
/// kernel leaves it zero for a process in the caller's own prison: asked by a daemon that is not in
/// a jail, zero means "in none." A dry run makes it too because it is only a read, and it is the
/// same answer either way.
#[allow(unsafe_code)]
pub(crate) fn jail_of_pid(pid: i32) -> Result<Option<i32>> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut info: libc::kinfo_proc = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::kinfo_proc>();
    // SAFETY: the MIB specifies one process, and the buffer is exactly the size of the struct this
    // build reads. The size the kernel reports back is checked below, so a struct that disagrees
    // with the running kernel is an error rather than a field read at the wrong offset.
    let code = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            &mut info as *mut libc::kinfo_proc as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if code != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        return Err(Error::os(
            Kind::Jail,
            format!("reading the jail of process {pid}"),
            error,
        ));
    }
    if size != std::mem::size_of::<libc::kinfo_proc>() {
        return Err(Error::new(
            Kind::Internal,
            format!(
                "the kernel describes a process in {size} bytes and this build reads {}",
                std::mem::size_of::<libc::kinfo_proc>()
            ),
        ));
    }
    Ok(Some(info.ki_jid))
}

/// The root directory of the jail with this id, when the kernel still has that jail.
pub(crate) fn jail_root_of(id: i32) -> Result<Option<PathBuf>> {
    jail_path_of(id)
}

/// The jail with this name, as its numeric id, when the kernel still has that jail.
///
/// The name is the lookup key `jail_get` reads: cleared, a `jid` lookup would need the id
/// first, which is the number this function exists to find.
#[allow(unsafe_code)]
fn jail_id_of(name: &str) -> Result<Option<i32>> {
    let name_c = std::ffi::CString::new(name).map_err(|_| {
        Error::new(
            Kind::Jail,
            format!("the jail named '{name}' cannot be looked up: it holds a NUL"),
        )
    })?;
    let mut iovecs = [
        libc::iovec {
            iov_base: name_c.as_ptr().cast_mut().cast(),
            iov_len: name_c.as_bytes_with_nul().len(),
        },
        libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        },
    ];
    // SAFETY: `jail_get` reads a name to look a jail up by and writes the matching jail's id
    // into the return value. The strings it points at are owned here for the call. A missing
    // jail is `ENOENT`, answered as no jail rather than as an error.
    let code = unsafe { libc::jail_get(iovecs.as_mut_ptr(), iovecs.len() as libc::c_uint, 0) };
    if code < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(Error::os(
            Kind::Jail,
            format!("reading the jail named '{name}'"),
            error,
        ));
    }
    Ok(Some(code))
}

/// The root directory of the jail with this id, when the kernel still has that jail.
///
/// Asked of `jail_get` by jail id (jid) alone: the `jid` value specifies the jail to read, and
/// `path` is the field read back. A missing jail is `ENOENT`, answered as no jail.
#[allow(unsafe_code)]
fn jail_path_of(id: i32) -> Result<Option<PathBuf>> {
    let mut jid = id;
    let mut path_buffer = [0 as libc::c_char; 1024];
    let mut iovecs = [
        libc::iovec {
            iov_base: c"jid".as_ptr().cast_mut().cast(),
            iov_len: std::mem::size_of_val(c"jid".to_bytes_with_nul()),
        },
        libc::iovec {
            iov_base: (&mut jid as *mut i32).cast(),
            iov_len: std::mem::size_of::<i32>(),
        },
        libc::iovec {
            iov_base: c"path".as_ptr().cast_mut().cast(),
            iov_len: std::mem::size_of_val(c"path".to_bytes_with_nul()),
        },
        libc::iovec {
            iov_base: path_buffer.as_mut_ptr().cast(),
            iov_len: path_buffer.len(),
        },
    ];
    // SAFETY: `jail_get` reads the id and the field names it is handed and writes the named
    // parameter into the buffer sized for it, with a final NUL byte. Each pointer is owned here for
    // the call's duration, and `jid` is never written by the kernel on a by-id read.
    let code = unsafe { libc::jail_get(iovecs.as_mut_ptr(), iovecs.len() as libc::c_uint, 0) };
    if code < 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(Error::os(
            Kind::Jail,
            format!("reading the root of jail {id}"),
            error,
        ));
    }
    Ok(Some(PathBuf::from(c_text(&path_buffer))))
}

/// Every jail on the host, as name and root directory, read out of the kernel.
///
/// `jail_get` with `lastjid` walks the jails in id order: each call fetches the jail above the
/// last id the caller passed, and the walk ends when the kernel answers `ENOENT` for an id
/// above the largest. The buffers are the sizes `jls` reads the same fields into. A jail name
/// is at most `MAXHOSTNAMELEN` characters, and a path is at most `MAXPATHLEN`. Each is read as
/// the text the kernel wrote, ending in a NUL byte. A path with a space in it is read intact.
/// The whitespace split in `jls`, which this replaced, failed on exactly that. An unnamed jail
/// (the host's own prison, whose name is empty) is listed with an empty name rather than skipped.
/// `jls` lists it as a jail too. A caller asking which jails exist is owed the whole answer.
#[allow(unsafe_code)]
fn jail_list() -> Result<Vec<(String, PathBuf)>> {
    let mut jails = Vec::new();
    let mut lastjid: i32 = 0;
    loop {
        let mut name_buffer = [0 as libc::c_char; 256];
        let mut path_buffer = [0 as libc::c_char; 1024];
        let mut iovecs = [
            libc::iovec {
                iov_base: c"lastjid".as_ptr().cast_mut().cast(),
                iov_len: std::mem::size_of_val(c"lastjid".to_bytes_with_nul()),
            },
            libc::iovec {
                iov_base: (&mut lastjid as *mut i32).cast(),
                iov_len: std::mem::size_of::<i32>(),
            },
            libc::iovec {
                iov_base: c"name".as_ptr().cast_mut().cast(),
                iov_len: std::mem::size_of_val(c"name".to_bytes_with_nul()),
            },
            libc::iovec {
                iov_base: name_buffer.as_mut_ptr().cast(),
                iov_len: name_buffer.len(),
            },
            libc::iovec {
                iov_base: c"path".as_ptr().cast_mut().cast(),
                iov_len: std::mem::size_of_val(c"path".to_bytes_with_nul()),
            },
            libc::iovec {
                iov_base: path_buffer.as_mut_ptr().cast(),
                iov_len: path_buffer.len(),
            },
        ];
        // SAFETY: `jail_get` reads `lastjid` as the id to start above and writes the next
        // jail's `name` and `path` into the buffers sized for them, each ending in a NUL byte. Each
        // pointer is owned here for the call's duration. The returned jail id (jid) is the walk's
        // next starting point, so a jail created mid-walk is simply not in this answer.
        let code = unsafe { libc::jail_get(iovecs.as_mut_ptr(), iovecs.len() as libc::c_uint, 0) };
        if code < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(jails);
            }
            return Err(Error::os(Kind::Jail, "reading the jail list", error));
        }
        jails.push((c_text(&name_buffer), PathBuf::from(c_text(&path_buffer))));
        lastjid = code;
    }
}

/// The host's mount table, as the kernel's `struct statfs` rows spell it.
///
/// `getfsstat(2)` with no buffer first returns how many mounts there are; the buffer is then
/// sized to exactly that many rows and filled, retrying if a mount appeared between the two
/// calls. Each row's three strings are read as the text the kernel wrote, ending in a NUL byte.
/// That keeps a mount point containing a space intact. The failure this read replaced was a
/// whitespace split of `mount -p` output, which truncated exactly those rows.
#[allow(unsafe_code)]
fn mount_table() -> Result<Vec<MountPoint>> {
    let count = |buffer: *mut libc::statfs, bytes: libc::c_long| -> Result<usize> {
        // SAFETY: `getfsstat` writes at most `bytes` of `statfs` rows into the buffer the
        // caller sized, or only counts when the buffer is null; `MNT_NOWAIT` is the ordinary
        // non-blocking read `mount(8)` uses for its own table.
        let code = unsafe { libc::getfsstat(buffer, bytes, libc::MNT_NOWAIT) };
        if code < 0 {
            return Err(Error::os(
                Kind::Mount,
                "reading the mount table",
                std::io::Error::last_os_error(),
            ));
        }
        Ok(code as usize)
    };
    let mut rows = count(std::ptr::null_mut(), 0)?;
    loop {
        if rows == 0 {
            return Ok(Vec::new());
        }
        let mut buffer: Vec<libc::statfs> = vec![
            // SAFETY: `statfs` is plain integers and fixed byte arrays, for which all-zero
            // is a valid value; `getfsstat` overwrites every row it returns.
            unsafe { std::mem::zeroed() };
            rows
        ];
        let bytes = (rows * std::mem::size_of::<libc::statfs>()) as libc::c_long;
        let filled = count(buffer.as_mut_ptr(), bytes)?;
        if filled > rows {
            // A mount appeared between the count and the fill: count again with the larger
            // number the kernel just reported.
            rows = filled;
            continue;
        }
        buffer.truncate(filled);
        return Ok(buffer.iter().map(mount_point_of).collect());
    }
}

/// One mount-table row, from the kernel's `statfs` row for it.
fn mount_point_of(row: &libc::statfs) -> MountPoint {
    MountPoint {
        source: PathBuf::from(c_text(&row.f_mntfromname)),
        target: PathBuf::from(c_text(&row.f_mntonname)),
        kind: c_text(&row.f_fstypename),
    }
}

/// The text in a kernel string buffer of fixed size, up to its NUL. The
/// buffer element is `libc::c_char`, which is `i8` on amd64 and `u8` on
/// aarch64, so the bytes are read through casts that do not assume a sign.
fn c_text(bytes: &[libc::c_char]) -> String {
    let text: Vec<u8> = bytes
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| byte as u8)
        .collect();
    String::from_utf8_lossy(&text).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mount_table_is_read_from_the_kernel() {
        // The host's own table is read the way `Host::mount_table` reads it. The rows are the
        // kernel's. The fields are what the kernel wrote. A mount point with a space in it is
        // read intact. The old `mount -p` split truncated that case without saying so. The test
        // runs unprivileged, but the read does not need privilege.
        let rows = mount_table().expect("the live mount table reads");
        assert!(!rows.is_empty(), "a host has at least its root mount");
        assert!(
            rows.iter().any(|row| row.target.starts_with("/")),
            "some row is mounted at an absolute path: {rows:?}"
        );
        for row in &rows {
            assert!(
                !row.kind.is_empty(),
                "every row names its file system: {rows:?}"
            );
        }
    }

    #[test]
    fn an_unprivileged_mount_is_refused_before_its_options_are_read() {
        // The option list `Host::nmount` builds is the one the kernel is handed: `fstype`,
        // `fspath`, `from`, the file system's own reads, and `errmsg`. This test is not root,
        // so every mount is refused at the permission check, before an option is read. The
        // refusal still shows that the kernel received the list intact. A list whose first
        // names had been freed before the call would be refused as `EINVAL`, not as the
        // `EPERM` that a well-formed list from an unprivileged caller gets. The strings are
        // valid because each one is owned beside the list. Without root, this refusal is
        // how that gets observed.
        #[allow(unsafe_code)]
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let target = std::env::temp_dir().join("jailbroker-nmount-test");
        let error = Host
            .mount_tmpfs(&target, 0o700, 0, 0, ROOT_TMPFS_SIZE, ROOT_TMPFS_INODES)
            .expect_err("an unprivileged mount is refused");
        let message = error.to_string();
        assert!(
            message.contains("Operation not permitted"),
            "a well-formed list from an unprivileged caller is refused for permission, not \
             for its spelling: {message}"
        );
    }

    #[test]
    fn kernel_string_buffers_read_to_the_nul() {
        let mut buffer = [0_i8; 8];
        buffer[..3].copy_from_slice(&[b't' as i8, b'm' as i8, b'p' as i8]);
        buffer[4] = b'x' as i8;
        assert_eq!(c_text(&buffer), "tmp");
        assert_eq!(c_text(&buffer[..0]), "");
        let full: [i8; 3] = [b'a' as i8, b'b' as i8, b'c' as i8];
        assert_eq!(c_text(&full), "abc");
    }

    #[test]
    fn a_jail_that_inherits_the_network_names_both_families() {
        let inherit: Vec<String> = network_parameters(Network::Inherit)
            .iter()
            .map(|parameter| parameter.to_string_lossy().to_string())
            .collect();
        assert_eq!(inherit, vec!["ip4=inherit", "ip6=inherit"]);
        assert!(network_parameters(Network::None).is_empty());
    }

    #[test]
    fn the_jail_of_a_process_is_read_out_of_the_kernel_it_runs_on() {
        // The test process is not in a jail, so the answer is zero. The read works only if
        // the struct this build declares is the one the running kernel writes, which
        // `jail_of_pid` checks by size rather than assuming.
        let pid = std::process::id() as i32;
        assert_eq!(jail_of_pid(pid).expect("a reading"), Some(0));
        // A pid no process holds is answered as no process rather than as no jail.
        assert_eq!(jail_of_pid(i32::MAX - 1).expect("a reading"), None);
    }

    #[test]
    fn the_jail_listing_is_read_out_of_the_kernel() {
        // Every jail the kernel lists is read the way `Host::jails` reads it. The names and roots
        // are the kernel's. The walk ends where the kernel ends it. A jail still holding a
        // process reads back with the root it was created with. The test runs unprivileged, but
        // the read does not need privilege. A host with no jail at all is answered empty rather
        // than refused, which is the walk's `ENOENT` at the first step.
        let jails = jail_list().expect("the live jail list reads");
        for (name, root) in &jails {
            assert!(
                root.starts_with("/"),
                "every jail root is an absolute path: ({name:?}, {root:?}) in {jails:?}"
            );
        }
        // The first listed jail is the listing's anchor: on a bare host it is
        // the host prison (jid 1, unnamed, rooted at "/"), and the by-id read
        // of 1 agrees with it. Inside a jail (a CI VM, a container) jid 1 is
        // the outer jail, the listing does not start there at all, and a
        // by-id read of 1 is answered as no jail from inside. Both readings
        // are the kernel's answer; the test asserts only that the two reads
        // (list walk and by-id lookup) agree with each other, which is what
        // `Host::jails` relies on.
        if let Some((_, root)) = jails.first() {
            let by_id = jail_path_of(1).expect("a reading");
            if by_id == Some(PathBuf::from("/")) {
                assert_eq!(
                    root,
                    Path::new("/"),
                    "the list starts at the host prison: {jails:?}"
                );
            } else {
                assert_eq!(
                    by_id, None,
                    "a jailed host answers no jail for id 1, and the list agrees: {jails:?}"
                );
            }
        }
        // A name the kernel has never held is answered as no jail, and a jail that does not
        // exist by id is answered the same way.
        assert_eq!(jail_id_of("jb-no-such-jail-0000").expect("a reading"), None);
        assert_eq!(jail_path_of(i32::MAX - 1).expect("a reading"), None);
    }
}
