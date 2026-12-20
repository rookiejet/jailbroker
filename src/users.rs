//! Resolving a user name and a group name, which is how a plan's `owner` becomes a uid and a gid.
//!
//! The lookups go through the system's own name service rather than a file this daemon reads, so a
//! directory served by NSS resolves the way the rest of the system resolves it. The trait exists
//! so plan logic can be tested without the host's passwd file deciding the answer.

use std::ffi::CString;

/// Whether this process is root, which is what decides if it can mount and create jails.
#[allow(unsafe_code)]
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid(2) reads a process property and takes no arguments.
    unsafe { libc::geteuid() == 0 }
}

/// What the plan layer needs to know about names.
pub(crate) trait Accounts {
    /// The uid and primary gid of a user, or nothing when there is no such user.
    fn user(&self, name: &str) -> Option<(u32, u32)>;

    /// The gid of a group, or nothing when there is no such group.
    fn group(&self, name: &str) -> Option<u32>;

    /// The login name of a uid, or nothing when no account has it.
    fn name(&self, uid: u32) -> Option<String>;
}

/// The host's name service.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SystemAccounts;

impl Accounts for SystemAccounts {
    fn user(&self, name: &str) -> Option<(u32, u32)> {
        let name = CString::new(name).ok()?;
        let passwd = lookup_user(&name)?;
        Some((passwd.pw_uid, passwd.pw_gid))
    }

    fn group(&self, name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        lookup_group(&name)
    }

    fn name(&self, uid: u32) -> Option<String> {
        lookup_uid(uid)
    }
}

/// The largest buffer `getpwnam_r` and `getgrnam_r` are given before the lookup is abandoned.
const LOOKUP_BUFFER_MAX: usize = 64 * 1024;

/// The first buffer size. Ordinary passwd entries fit in it.
const LOOKUP_BUFFER_START: usize = 1024;

/// One `getpwnam_r` call, retried at a larger buffer when the name service needs more room.
///
/// The scratch buffer holds `libc::c_char` bytes, not `i8`: `c_char` is
/// signed on amd64 and unsigned on aarch64, and `getpwnam_r`'s prototype
/// names it. Naming `i8` here would break the aarch64 build.
#[allow(unsafe_code)]
fn lookup_user(name: &CString) -> Option<libc::passwd> {
    let mut buffer = vec![0 as libc::c_char; LOOKUP_BUFFER_START];
    loop {
        // SAFETY: `passwd` is plain integers and pointers, for which all-zero is a valid value.
        // The call fills it. `result` points at it after success, or remains null. The buffer is
        // alive for the whole call, as the `_r` form requires.
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let code = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if code == libc::ERANGE {
            if buffer.len() >= LOOKUP_BUFFER_MAX {
                return None;
            }
            buffer.resize(buffer.len() * 4, 0 as libc::c_char);
            continue;
        }
        if code != 0 || result.is_null() {
            return None;
        }
        // The name and home directory pointers point into `buffer`. The
        // buffer drops at the end of this iteration, so only the ids are handed back.
        return Some(passwd);
    }
}

/// The login name of a uid, as the name service has it.
#[allow(unsafe_code)]
fn lookup_uid(uid: u32) -> Option<String> {
    let mut buffer = vec![0 as libc::c_char; LOOKUP_BUFFER_START];
    loop {
        // SAFETY: as in `lookup_user`. The struct is all-zero-valid, and the call fills it. The
        // buffer it points into is alive for the call.
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let code = unsafe {
            libc::getpwuid_r(
                uid,
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if code == libc::ERANGE {
            if buffer.len() >= LOOKUP_BUFFER_MAX {
                return None;
            }
            buffer.resize(buffer.len() * 4, 0 as libc::c_char);
            continue;
        }
        if code != 0 || result.is_null() {
            return None;
        }
        // SAFETY: the call succeeded. `pw_name` points at a NUL-ended string inside the buffer.
        // The buffer is alive here.
        let name = unsafe { std::ffi::CStr::from_ptr(passwd.pw_name) };
        return Some(name.to_string_lossy().to_string());
    }
}

/// One `getgrnam_r` call, retried the way `lookup_user` is.
#[allow(unsafe_code)]
fn lookup_group(name: &CString) -> Option<u32> {
    let mut buffer = vec![0 as libc::c_char; LOOKUP_BUFFER_START];
    loop {
        // SAFETY: as in `lookup_user`. The struct is all-zero-valid, and the call fills it. The
        // buffer it points into is alive for the call.
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let code = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut group,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if code == libc::ERANGE {
            if buffer.len() >= LOOKUP_BUFFER_MAX {
                return None;
            }
            buffer.resize(buffer.len() * 4, 0 as libc::c_char);
            continue;
        }
        if code != 0 || result.is_null() {
            return None;
        }
        return Some(group.gr_gid);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_account_resolves_and_a_missing_one_does_not() {
        let accounts = SystemAccounts;
        assert_eq!(accounts.user("root"), Some((0, 0)));
        assert_eq!(accounts.user("no-such-user-jailbroker"), None);
        assert!(accounts.group("wheel").is_some());
        assert_eq!(accounts.group("no-such-group-jailbroker"), None);
        assert_eq!(accounts.name(0).as_deref(), Some("root"));
        assert_eq!(accounts.name(u32::MAX - 1), None);
    }
}
