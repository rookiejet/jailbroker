//! Capability mode, and the three things done on the way into it.
//!
//! Client bytes go to the daemon's parser. That process must do nothing with them except answer.
//! Limits apply in this order. The account is unprivileged. The descriptor table is restricted
//! to what it serves with. Capability mode then applies. Pathname lookup cannot be expressed in
//! capability mode.
//! Every step is one-way. The steps run once, before any thread starts.

use std::os::fd::RawFd;

use crate::error::{Error, Kind, Result};

/// Read a descriptor.
pub(crate) const READ: u64 = libc::CAP_READ;

/// Write to a descriptor.
pub(crate) const WRITE: u64 = libc::CAP_WRITE;

/// Accept a connection on a listening socket.
pub(crate) const ACCEPT: u64 = libc::CAP_ACCEPT;

/// Ask a socket about itself. Peer credentials for a UNIX socket come from this call.
pub(crate) const GETSOCKOPT: u64 = libc::CAP_GETSOCKOPT;

/// End a connection from either end, which is how a client that has stopped reading is let go.
pub(crate) const SHUTDOWN: u64 = libc::CAP_SHUTDOWN;

/// The rights this daemon names, for a log line and for the tests.
const NAMED: [(u64, &str); 5] = [
    (READ, "read"),
    (WRITE, "write"),
    (ACCEPT, "accept"),
    (GETSOCKOPT, "getsockopt"),
    (SHUTDOWN, "shutdown"),
];

/// Every descriptor this process holds.
///
/// The parser uses this to find what it was handed. Enumerating the full descriptor table in one
/// call is not possible. Probing one descriptor at a time, up to the soft limit, works. This
/// function does that.
#[allow(unsafe_code)]
pub(crate) fn descriptors() -> Vec<RawFd> {
    // SAFETY: getdtablesize(3) reads this process's own descriptor limit and takes no arguments.
    let highest = unsafe { libc::getdtablesize() };
    let mut open = Vec::new();
    for fd in 0..highest {
        // SAFETY: fcntl(2) with F_GETFD has no side effects. It answers about one descriptor.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            open.push(fd);
        }
    }
    open
}

/// Close every descriptor this process holds except the ones it serves with.
#[allow(unsafe_code)]
pub(crate) fn close_all_but(keep: &[RawFd]) -> Result<()> {
    for fd in descriptors() {
        if keep.contains(&fd) {
            continue;
        }
        // SAFETY: close(2) on a descriptor this process holds. A descriptor that cannot be closed
        // would leave the parser retaining something unknown. The daemon stops instead of
        // carrying on.
        if unsafe { libc::close(fd) } != 0 {
            return Err(Error::os(
                Kind::Internal,
                format!("closing descriptor {fd}, which the parser does not serve with"),
                std::io::Error::last_os_error(),
            ));
        }
    }
    Ok(())
}

/// Limit a descriptor to `rights`, and report which rights remained.
///
/// A limit can only narrow. The kernel reports the result, not the request. A caller logging the
/// result logs what the process can actually do. A descriptor that kept an ungranted right stops
/// the daemon. Ruling out that outcome is the purpose of this function.
///
/// The kernel's limit is wider than the rights alone. A set without `CAP_IOCTL` does not allow
/// any `ioctl(2)` command on the descriptor. A set without `CAP_FCNTL` does not allow any
/// `fcntl(2)` command either. This daemon builds neither kind of set. The parser reads, writes,
/// ends connections, and asks a socket about its peer. It does nothing else with a descriptor.
#[allow(unsafe_code)]
pub(crate) fn limit(fd: RawFd, rights: &[u64]) -> Result<Vec<&'static str>> {
    let set = Rights::of(rights);
    // SAFETY: `cap_rights_limit` reads one rights set and narrows one descriptor. `Rights`
    // matches the `cap_rights_t` layout: two 64-bit words, the first with the version in its
    // top bits.
    let code =
        unsafe { libc::cap_rights_limit(fd, &set as *const Rights as *const libc::cap_rights_t) };
    if code != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("limiting descriptor {fd} to {}", Rights::of(rights).names()),
            std::io::Error::last_os_error(),
        ));
    }
    let applied = rights_of(fd)?;
    // A descriptor that kept more than it was given is the dangerous direction. That case is
    // refused. A descriptor that ended up narrower is reported as it stands.
    if (0..2).any(|word| applied.words[word] & !set.words[word] != 0) {
        return Err(Error::new(
            Kind::Internal,
            format!(
                "descriptor {fd} kept rights it was not given: it holds {} and was granted {}",
                applied.names(),
                set.names()
            ),
        ));
    }
    Ok(applied.names_list())
}

/// Enter capability mode, and confirm that the kernel put this process there.
#[allow(unsafe_code)]
pub(crate) fn enter() -> Result<()> {
    // SAFETY: cap_enter(2) takes no arguments and changes this process alone.
    if unsafe { libc::cap_enter() } != 0 {
        return Err(Error::os(
            Kind::Internal,
            "entering capability mode",
            std::io::Error::last_os_error(),
        ));
    }
    if !mode() {
        return Err(Error::new(
            Kind::Internal,
            "the kernel did not put this process in capability mode".to_string(),
        ));
    }
    Ok(())
}

/// Whether this process is in capability mode.
#[allow(unsafe_code)]
pub(crate) fn mode() -> bool {
    // SAFETY: cap_sandboxed(3) reads one property of this process and takes no arguments.
    unsafe { libc::cap_sandboxed() }
}

/// Give up root, and everything a login class would have granted it.
#[allow(unsafe_code)]
pub(crate) fn drop_to(uid: u32, gid: u32) -> Result<()> {
    // SAFETY: setgroups(2) with no list drops every supplementary group. Order matters here.
    // The groups go first, because after setuid(2) this process could not drop them.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(Error::os(
            Kind::Internal,
            "dropping the supplementary groups",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: setgid(2) and setuid(2) set this process's own ids and read nothing else.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("changing to gid {gid}"),
            std::io::Error::last_os_error(),
        ));
    }
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("changing to uid {uid}"),
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: getuid(2) and geteuid(2) read this process's own ids.
    let (real, effective) = unsafe { (libc::getuid(), libc::geteuid()) };
    if real != uid || effective != uid {
        return Err(Error::new(
            Kind::Internal,
            format!("this process is uid {real}/{effective} after asking for uid {uid}"),
        ));
    }
    Ok(())
}

/// The rights a descriptor holds, as the kernel reports them.
#[allow(unsafe_code)]
fn rights_of(fd: RawFd) -> Result<Rights> {
    let mut set = Rights::default();
    // SAFETY: `__cap_rights_get` writes one rights set and reads one descriptor.
    let code = unsafe {
        libc::__cap_rights_get(
            libc::CAP_RIGHTS_VERSION,
            fd,
            &mut set as *mut Rights as *mut libc::cap_rights_t,
        )
    };
    if code != 0 {
        return Err(Error::os(
            Kind::Internal,
            format!("reading the rights of descriptor {fd}"),
            std::io::Error::last_os_error(),
        ));
    }
    Ok(set)
}

/// A rights set, laid out the way the kernel's `cap_rights_t` is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
struct Rights {
    words: [u64; 2],
}

impl Rights {
    /// The set containing exactly these rights.
    ///
    /// Each right's value states its word. Bits above the 57th encode its one-based index.
    /// A right in the first word contributes `1 << 57`. A right in the second contributes
    /// `1 << 58`. The version occupies the top bits of the first word. This encoding matches the
    /// kernel's own. It is written out instead of reached through a variadic C call. A set this
    /// module builds is also one it can read back and compare.
    ///
    /// A word's marker belongs to the word. `cap_rights_is_valid` checks that each word's index
    /// matches its place. An empty second word still has `1 << 58` set.
    fn of(rights: &[u64]) -> Self {
        let mut words = [
            ((libc::CAP_RIGHTS_VERSION as u64) << 62) | (1 << 57),
            1 << 58,
        ];
        for right in rights {
            if let Some(word) = index_of(*right) {
                words[word] |= *right;
            }
        }
        Self { words }
    }

    /// The rights in this set, by name.
    fn names_list(&self) -> Vec<&'static str> {
        NAMED
            .iter()
            .filter(|(right, _)| self.holds(*right))
            .map(|(_, name)| *name)
            .collect()
    }

    /// The rights in this set, as one word for a log line.
    fn names(&self) -> String {
        let names = self.names_list();
        if names.is_empty() {
            return "nothing".to_string();
        }
        names.join("+")
    }

    /// Whether it holds a right.
    fn holds(&self, right: u64) -> bool {
        index_of(right).is_some_and(|word| self.words[word] & right == right)
    }
}

/// Which word of a rights set a right belongs in, zero-based.
fn index_of(right: u64) -> Option<usize> {
    match ((right >> 57) & 0x1F) as usize {
        index @ (1 | 2) => Some(index - 1),
        _ => None,
    }
}

/// A socket pair for tests. Rights on a socket control which operations are permitted on it.
/// That makes limits easy to observe.
#[cfg(test)]
#[allow(unsafe_code)]
fn socketpair() -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    use std::os::fd::FromRawFd;

    let mut descriptors = [0_i32; 2];
    // SAFETY: socketpair(2) writes two descriptors into the array it is handed.
    let code = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM,
            0,
            descriptors.as_mut_ptr(),
        )
    };
    assert_eq!(code, 0, "a socket pair");
    // SAFETY: the call succeeded, so both descriptors are open and owned here.
    unsafe {
        (
            std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from_raw_fd(descriptors[0])),
            std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from_raw_fd(descriptors[1])),
        )
    }
}

/// Wait, through the one call a process in capability mode is allowed to wait with.
///
/// [`std::thread::sleep`] rests on `clock_nanosleep(2)`. Capability mode refuses that call. It
/// returns `ENOTCAPABLE` immediately. A thread here would spin instead of waiting. Where
/// `kern.trap_enotcap` is armed, the refusal raises `SIGTRAP` and ends the process. The same host
/// allows `nanosleep(2)`. That is the same wait without naming a clock.
#[allow(unsafe_code)]
pub(crate) fn sleep(mut duration: std::time::Duration) {
    while !duration.is_zero() {
        let request = libc::timespec {
            tv_sec: duration.as_secs() as libc::time_t,
            tv_nsec: libc::c_long::from(duration.subsec_nanos()),
        };
        let mut left = request;
        // SAFETY: both pointers are `timespec` values owned by this call. The kernel writes the
        // time left into the second one only when a signal ends the wait early.
        if unsafe { libc::nanosleep(&request, &mut left) } == 0 {
            return;
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINTR) {
            // Other outcomes are unexpected here. Waiting anyway would spin.
            crate::log::warn(format!("waiting {} ms: {error}", duration.as_millis()));
            return;
        }
        // A signal cut the wait short, so wait out what is left of it.
        duration = std::time::Duration::from_secs(u64::try_from(left.tv_sec).unwrap_or(0))
            + std::time::Duration::from_nanos(u64::try_from(left.tv_nsec).unwrap_or(0));
    }
}

#[cfg(test)]
mod tests {
    // The tests here fork, which is a syscall, and they check what the kernel does with a rights
    // set rather than what this module believes about one.
    #![allow(unsafe_code)]

    use std::os::fd::AsRawFd;

    use super::*;

    #[test]
    fn a_rights_set_holds_the_rights_it_names_and_no_others() {
        let set = Rights::of(&[READ, WRITE, ACCEPT]);
        assert!(set.holds(READ) && set.holds(WRITE) && set.holds(ACCEPT));
        assert!(!set.holds(SHUTDOWN) && !set.holds(GETSOCKOPT));
        assert_eq!(set.names(), "read+write+accept");
        assert_eq!(Rights::of(&[]).names(), "nothing");
        // The marker of each word is its own index, one-based.
        assert_eq!(Rights::of(&[]).words, [1 << 57, 1 << 58]);
    }

    #[test]
    fn a_right_in_the_second_word_is_a_different_word_from_the_first() {
        // `CAP_EVENT` is index one and `CAP_READ` is index two. A set with both must keep them
        // in separate words. The index bits inside each right encode that separation.
        let set = Rights::of(&[READ, libc::CAP_EVENT]);
        assert!(set.holds(READ));
        assert!(set.holds(libc::CAP_EVENT));
        assert_ne!(set.words[0], set.words[1]);
    }

    #[test]
    fn a_limit_narrows_a_descriptor_and_the_kernel_says_so() {
        let (stream, _other) = socketpair();
        let kept = limit(stream.as_raw_fd(), &[READ]).expect("limiting");
        assert_eq!(kept, vec!["read"]);
        let rights = rights_of(stream.as_raw_fd()).expect("reading the rights back");
        assert!(rights.holds(READ));
        assert!(!rights.holds(WRITE), "{rights:?}");
    }

    #[test]
    fn a_right_the_limit_took_away_is_refused_once_in_capability_mode() {
        // Rights are enforced only in capability mode, and capability mode cannot be undone.
        // The question runs in a child process. After entering, may this descriptor do what it
        // was not granted? Only a fork makes that test possible without confining the runner.
        let (stream, other) = socketpair();
        let fd = stream.as_raw_fd();
        // The nonblocking flag is descriptor state, not a right. Setting it uses an `fcntl`
        // command. A limit removes that command from the descriptor.
        stream.set_nonblocking(true).expect("a nonblocking socket");
        limit(fd, &[READ]).expect("limiting");
        // The kernel's refusal flavor is a host property. It is independent of the limit.
        // Outcomes exclude each other: with `kern.trap_enotcap` set, the violation is a
        // fatal signal instead of `ENOTCAPABLE`. The attempt itself is then the assertion, and
        // the child does not report an outcome afterward. Parent and child both read the tunable,
        // because the parent must know which outcome to expect.
        let trapping = trapping_enotcap();
        // SAFETY: fork(2) takes no arguments. The child touches descriptors it inherited and
        // nothing else.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "forking");
        if pid == 0 {
            let mut byte = [0_u8; 1];
            let entered = unsafe { libc::cap_enter() } == 0;
            // A read is granted, so it fails on having nothing to read rather than on rights.
            let read_ok = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN);
            if !(entered && read_ok) {
                unsafe { libc::_exit(1) };
            }
            if trapping {
                // A write is not granted. The kernel stops the process here. The exit below is
                // reached only if the violation was not trapped.
                let _ = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
                unsafe { libc::_exit(2) };
            }
            let write_denied = unsafe { libc::write(fd, byte.as_ptr().cast(), 1) } == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTCAPABLE);
            drop(other);
            unsafe { libc::_exit(i32::from(!write_denied)) };
        }
        let mut status = 0;
        // SAFETY: waitpid(2) collects the child this test started.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        if trapping {
            assert_eq!(
                status & 0x7f,
                libc::SIGTRAP,
                "with kern.trap_enotcap set, the violation is the signal rather than a return value"
            );
            return;
        }
        assert_eq!(status, 0, "the child reports how the limit behaved");
    }

    /// Whether the host turns a capability violation into a fatal signal rather than `ENOTCAPABLE`.
    ///
    /// `kern.trap_enotcap` is a global tunable, and the lab arms it for the stronger acceptance
    /// check. A host with it set is not a broken limit, so the test that exercises the refusal has
    /// to ask which refusal to expect rather than assume one.
    fn trapping_enotcap() -> bool {
        let name = c"kern.trap_enotcap";
        let mut value: libc::c_int = 0;
        let mut size = std::mem::size_of::<libc::c_int>();
        // SAFETY: `name` is NUL-ended, and `value` and `size` describe a live `c_int`.
        let read = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                (&mut value as *mut libc::c_int).cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        read == 0 && value != 0
    }

    #[test]
    fn a_process_that_entered_capability_mode_says_so() {
        // SAFETY: fork(2) takes no arguments.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "forking");
        if pid == 0 {
            let before = mode();
            let entered = enter().is_ok();
            unsafe { libc::_exit(i32::from(!(!before && entered && mode()))) };
        }
        let mut status = 0;
        // SAFETY: waitpid(2) collects the child this test started.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(
            status, 0,
            "the child reports whether it entered capability mode"
        );
    }

    #[test]
    fn the_descriptors_this_process_holds_are_reported_and_the_standard_three_are_among_them() {
        let open = descriptors();
        assert!(
            open.contains(&0) && open.contains(&1) && open.contains(&2),
            "{open:?}"
        );
    }

    /// A wait inside capability mode must actually wait.
    ///
    /// The parser's idle watcher spends its life asleep. A wait that returns at once means a
    /// spinning thread. The process is in capability mode there. `clock_nanosleep(2)`, which
    /// [`std::thread::sleep`] uses, is refused. A host that arms `kern.trap_enotcap` turns that
    /// refusal into `SIGTRAP` instead, ending the parser at startup. Both outcomes fail this
    /// test. That is the test's purpose.
    #[test]
    fn a_wait_inside_capability_mode_waits() {
        let asked = std::time::Duration::from_millis(150);
        // SAFETY: fork(2) takes no arguments, and the child runs this module's own code and then
        // `_exit`s rather than unwinding through a test harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "forking");
        if pid == 0 {
            if enter().is_err() {
                unsafe { libc::_exit(2) };
            }
            let started = std::time::Instant::now();
            sleep(asked);
            let waited = started.elapsed();
            // Zero only when the wait outlasted what it asked for.
            unsafe { libc::_exit(i32::from(waited < asked)) };
        }
        let mut status = 0;
        // SAFETY: waitpid(2) collects the child this test started.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        let signal = status & 0x7f;
        assert!(
            status == 0,
            "a wait in capability mode has to wait, not return at once (status {status}, signal \
             {signal}{})",
            if signal == libc::SIGTRAP {
                ", a capability violation took the process down"
            } else {
                ""
            }
        );
    }
}
