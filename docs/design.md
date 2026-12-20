# jailbroker design

The daemon and the lab that measures it are in this repository. The first client, meka, is a
separate project. This document describes the design both follow. `docs/api.md` documents the
protocol as built, and `docs/operator.md` documents the configuration.

The first client is [meka](https://github.com/rookiejet/meka), a fork of
[k4yt3x/meka](https://github.com/k4yt3x/meka), which spawns `shell_execute` itself. On FreeBSD
that command is this daemon. Meka's
`docs/book/src/tools/shell.md` (the `FreeBSD` subsection) describes the jailbroker backend. Its
`read` and `workspace` levels define the request format. Nothing here is meka-specific.

## The gap it fills

On Linux, macOS, and Windows, meka applies the sandbox to the child process from an unprivileged
parent. It needs only the syscalls it already makes. FreeBSD has no equivalent mechanism.
Capability mode removes pathname lookup from the global namespace. A process receives the
resources it is allowed to use. Writes inside those resources are not refused. Creating and
attaching to a jail both require root. A per-command boundary on FreeBSD needs a privileged
actor, and meka is not one.

The available actors today are all borrowed, and each leaves something on the table:

- **A set-user-ID `jexec`** (`sysutils/jailme`) attaches to a jail and drops to the caller's own
  uid, matched by name against the jail's passwd, refusing when they disagree. It is the smallest
  thing that works, and it is enough for a boundary: no root for meka, no daemon, no protocol.
  What it does not do is relate the command to meka's confinement levels, plumb a working
  directory, define the environment, or report anything back about where the command ran.
- **A `doas`/`sudo` rule for `jexec`** is auditable and needs no setuid binary of its own, but the
  rule is coarse: `jexec` without `-u`/`-U` execs as the caller, which for a root-owned helper is
  root inside the jail, so the rule has to pin the user to be equivalent to `jailme`.
- **The jail managers** (Bastille, pot, AppJail, CBSD, `jailmanager`, `jailrc`) are lifecycle
  tools for the operator. They run as root. They do not delegate to an unprivileged caller. The
  in-jail execution commands of Bastille and pot (`bastille cmd`, `pot exec`) wrap `jexec`.
- **`quickjail`** creates a transient jail per command. It is the closest existing thing to a
  per-command sandbox on FreeBSD. It calls `jail_set(2)` itself, so it needs root. Creating and
  destroying a jail for every tool call is expensive for a boundary meant to stop accidents.
- **The OCI runtimes** (`ocijail` behind Podman and Buildah, `runj` behind containerd) are the one
  existing case of a privileged daemon mediating sandboxed execution over a socket. `runj`
  describes itself as an experimental proof of concept that has not been evaluated for its
  security, and socket access to a container daemon is root-equivalent in practice, because a
  container can receive host paths to bind-mount.
- **`jaildaemon`** provides the opposite direction: a fixed command interface from jails to the
  host. **`jailutils`' `injail`** only answers whether the current process is jailed.

A helper meka owned would not replace the jail boundary, which is the kernel's. It would make the
boundary addressable from meka's side of the fence.

## What it offers

The broker is a root daemon on the host. It exposes one UNIX socket, no network socket, one request
per command, and a jail with its own mount set per session.

**The socket.** A fixed path, owned by root, group-restricted to the operators allowed to use the
broker, mode `0660`. Group membership is the entire authorization model. Any member can run any
command in a jail the daemon creates for them. Any path under the configured prefixes can be
mounted for them. The reachable data is exactly what those prefixes admit.

**A jail is not a client.** A command inside a jail this daemon built runs as the caller's own uid,
with the caller's own groups. The credentials the socket reports do not distinguish it
from the client that requested the jail. The jail does. The daemon enforces this rule itself
instead of relying on the plan's mounts. The kernel report for the connection identifies the
process at the other end. The daemon reads that process's prison from the kernel. A request from a
process inside one of this daemon's jails is refused. Without that rule, a client inside a jail
could request a second jail built without the masks its own jail used. Those masks exist to
prevent exactly that. It is a rule about the request
rather than about a path, so it holds however a plan is shaped, whatever the policy admits, and
whether or not the client remembered to hide the socket. A peer that cannot be placed at all,
because the process that opened the connection has gone, is refused too. A connection can remain
open after its opener exits. A pid passed to a successor process does not identify the original
requester. That is the same constraint the "run meka inside a jail" deployment has, and the same one
`jailme` has.

**The requests.** Framed, versioned, one command each:

- `Probe`: version, the levels it can back, and the mount prefixes it will honour, with the mode
  each grants. Meka's startup probe consumes this reply. The warnings meka raises when a level
  cannot be backed also consume it. There is no mask list of the daemon's own: masks are the plan's,
  and the daemon applies the ones it is sent. - `Run`: a command to execute. Fields: working
  directory, environment, mount plan, request id. The daemon streams stdout and stderr back as they
  arrive, then reports the exit status. - `Cancel`: the request id, for a timeout or a Ctrl+C. It
  must signal the command's process group, the way meka's own process-group kill does. A command
  that left its group (by double-forking or starting a new session) escapes the signal, as it does
  everywhere else.

**The wire, concretely.** Newline-delimited JSON both ways, one request per line, output events
correlated by request id. A client does not need a framing library for that. A human can read a
session by hand. The plan below is abbreviated to one entry per kind; meka sends its masks in full.
Mounts are made once per jail rather than once per command, so a client that repeats a plan is
served by the jail it already has, and the events name it so a command can be traced to one.

```
-> {"v":1,"op":"run","id":"6f2c","level":"workspace","cwd":"/usr/home/me/src/meka",
    "base":"/","writable":["/usr/home/me/src/meka"],
    "masks":[{"path":"/tmp","mode":"1777","owner":"me"},
             {"path":"/usr/home/me/.config/meka","mode":"0700","owner":"root"}],
    "argv":["sh","-c","make test"]}
<- {"id":"6f2c","event":"started","jail":"jb-7f31-0","mounts":629,"clipped":[],"dry_run":false}
<- {"id":"6f2c","event":"stdout","data":"..."}
<- {"id":"6f2c","event":"stderr","data":"..."}
<- {"id":"6f2c","event":"exit","status":0,"canceled":false}
-> {"v":1,"op":"cancel","id":"6f2c"}
```

`docs/api.md` is the protocol as built. The exchange above shows its format.

The socket path is the operator's, so meka takes it from config and guesses no default: unset means
no backend, which is today's behaviour. `v` is checked, and a client whose version the server does
not speak gets a refusal rather than a best effort.

**What the server decides, not the client.** This is the part no existing helper does:

- Which jail backs which level. The client asks for `read` or `workspace`. The daemon selects the
  matching mount policy and jail. The client specifies no jail.
- Which uid the command runs as, which must be the caller's own name and uid as the jail's passwd
  has it, so the broker cannot be used to obtain root inside a jail. `jailme` establishes that this
  check is implementable in about a dozen lines.
- Whether the plan is honoured at all. The client sends the plan. The daemon resolves each path in
  it and accepts an entry only if its prefix policy admits it, at the mode requested. Path parity
  is what lets the client send the paths it already has rather than maintain a mapping table.
- The environment. The jail user's login class supplies the base. Meka scrubs its own secrets. A
  secret removed on one side is never passed across to the other.

**The session lifecycle.** A session is one connection. It starts when a client connects. It builds
one jail for each plan it receives. It is dismantled on disconnect. There is no template tree to
clone. Each jail's file system is the host's own, assembled per session as `nullfs` mounts at
parity paths, over a skeleton of empty directories: the plain ancestors the mounts need, created
as each mount is made, plus `dev/` for the jail's own `devfs`. Files are never copied. A narrow
base needs a skeleton only as large as its mounts require. One mount per path is the total, cheap
enough to build per session and per level.

- Create the root directory for the jail and its `dev/` mount point. Every other directory the
  tree needs is created as an ancestor of the mount that needs it, which is also what leaves the
  holes around writable roots and denied paths as plain empty directories.
- Apply the client's mount plan in the order the section below sets out. The read-only base comes
  first, then the system masks, the working directory, the writable roots, and the host's own mount
  points. Meka's own directories are masked last.
- Mount `devfs` with the jail ruleset and `fdescfs` for `dev/fd`, either directly or through
  `jail(8)`'s `mount.devfs` and `mount.fdescfs` parameters.
- Create the jail over that tree with `allow.mount` and every other `allow.*` left off, and run each
  command as the caller's own uid.
- Give the jail a network, or none, from the operator's configuration: `ip4=inherit` and
  `ip6=inherit` for the host's own addresses and routes, or nothing at all for a jail whose routing
  table is empty. A jail without an address has no network. The operator must state the choice
  explicitly. - On session end or idle timeout: destroy the jail and unmount all of its mounts
  before removing the root directory.

Mount targets are paths inside the root directory, never host paths, so the host's own view of `/`
and `usr` is untouched: mounting a read-only `nullfs` of `/usr` at `<root>/usr` is invisible to
everything outside that root. Sessions are isolated from each other for the same reason. Each root
is a separate subtree, and another session's mounts lie outside it. The one configuration that
would break this is a jail rooted at `/`, which the kernel treats as seeing every mount point in the
system; the root directory is what makes the boundary, so it is never `/`.

Roots that nest inside one another do stack, and then the deeper mount is made last and removed
first. A second jail exists when a plan differs from one already built by more than the readable
roots, which is at most two per session in the ordinary case, `read` and `workspace`; a read-only
and a read-write mount of one host path cannot coexist at one jail path, and building the second
tree is a second set of the same mounts.

**The read view is meka's, not the daemon's.** Meka already decides what a sandboxed shell may
read. Every backend provides the same read view:

| Backend | Read view | Hidden |
|---|---|---|
| Bubblewrap | the whole host read-only (`--ro-bind / /`), with a fresh `/dev` and `/proc` | `/tmp`, `/run`, `/var/tmp`, `$XDG_RUNTIME_DIR`, then meka's own directories, masked last with `tmpfs` |
| Seatbelt | `(deny default)` plus `(allow file-read*)`, so everything is readable | meka's own directories, denied last |
| Landlock | everything, since a Landlock ruleset only adds access | nothing, and meka says so at startup |
| Windows | everything the user can read | nothing |

So the client sends the same plan it renders for Bubblewrap, in backend-neutral terms: a read-only
base, the system masks, meka's own directories as masks, the writable roots for the level, and the
working directory. The daemon applies them in the order Bubblewrap uses, which is what makes the
result the same view:

1. The base, read-only. For `/` the daemon expands it into one mount per entry of the host root,
   because `/` cannot be mounted into a subdirectory of itself; `dev`, `proc` and `sys` are skipped,
   and entries that contain a writable root are expanded into their children instead, for the
   `EDEADLK` reason below.
2. The system masks, a private `tmpfs` each.
3. The working directory, read-only, when it is not a masked path.
4. The writable roots, `nullfs` read-write, which the client sends only at `workspace`. A root with
   a denied path below it is mounted as its children instead of whole, one read-write mount each,
   with the denied paths left out and reported as clipped. A denial subtracts from a writable root
   the way it subtracts from the base. The plan itself remains valid.
5. The host's own mount points, `nullfs` read-only, or read-write inside a writable root the plan
   named: a `nullfs` mount does not cross into a file system mounted below the directory it mounts,
   so a path with something mounted on it is mounted on its own rather than read through the mount
   above it. Deepest last, so a mount point under another one has a directory to mount on; a mount
   point the policy denies is clipped and reported like any other path.
6. meka's own directories, masked last, so a writable root at `$HOME` does not hand `~/.config/meka`
   or the store back to the shell.

`read` is that plan without step 4 and `workspace` is the plan with it, which is the whole
difference between the two levels. The platform differences stay where they belong: `/dev` and
`/proc` come from the jail's own `devfs` ruleset and a `procfs` the daemon mounts, `/sys` has no
FreeBSD equivalent and is not asked for, and the socket masks matter less here because the platform
has no D-Bus, though `/run` and `$XDG_RUNTIME_DIR` are masked anyway because the plan says to.

The design has three consequences. Reading the kernel source settled two of them.

First, a jail is keyed by its mount plan (the level and root set), not by the session. A sub-agent
may legitimately have a narrower set of writable roots than its parent. Mounting the parent's
union would give that narrower call a wider shell than its confinement allows.

Second, the base cannot be mounted whole with the writable roots mounted back on top of it. The
other backends express the same view that way. `nullfs_mount` refuses a mount whose target is a
`nullfs` vnode containing exactly the directory being mounted as its lower vnode:

```
	/* Check multi null mount to avoid `lock against myself' panic. */
	if (null_is_nullfs_vnode(mp->mnt_vnodecovered)) {
		nn = VTONULL(mp->mnt_vnodecovered);
		if (nn == NULL || lowerrootvp == nn->null_lowervp) {
			NULLFSDEBUG("nullfs_mount: multi null mount?\n");
			vput(lowerrootvp);
			return (EDEADLK);
		}
	}
```

Under a parity mount the source and the covered directory are the same directory. A writable root
under a read-only base is `EDEADLK`. Mount order does not help. The expansion always cuts holes.
Every ancestor of a writable root stays a real directory in the tree, and the siblings along that
chain are mounted read-only in its place. `tmpfs` is a different file system, so the check does
not apply to it in either direction. A mask inside a read-only mount is allowed. A `nullfs` mount
inside a mask is allowed. A mask never needs a hole cut around it. A mount made inside a mask does
add a name to it, because the mask is empty until something is mounted in it. A writable root under
a masked path adds that name. It does not cause a refusal.

**A mounted directory does not show what is mounted below it.** `null_lookup` resolves a name by
looking it up in the lower tree and wrapping the vnode it finds, and the crossing into a mounted
file system happens in `namei` on the vnode the wrapping is not; a mount below a directory that was
mounted whole is invisible, and the command reads the directory the mount covers, which is usually
empty. Measured on the host this was written on, whose `/data` and each of its children are their
own `ZFS` file systems: inside a jail whose base mounts `/data` whole, `/data/jail_conf` had the
`/data` file system's device and an inode of its own rather than the data set's, and a file in it
did not exist. Deciding which paths a whole mount hides is a read of the host's mount table, which
the doer makes with `getfsstat(2)`. The kernel's own rows mean a mount point containing a space
reads whole. Mounting a mount point of its own is a case `nullfs` accepts. The source is the file
system mounted there. It is not the directory shown by the covering mount. This is what makes the
read view the host's read view, and it is the one part of the cost that scales with the host instead
of with the plan. On the reference host measured for this design, a whole-host `read` plan mounts
629 paths. That count is 599 host mount points (474 of them under `/data`), plus the base's own
entries, masks, and writable roots. A `none` prefix is what keeps a subtree out of every jail's
list. The table is read when a jail is built, so a file system mounted on the host afterwards is not
in that jail; the next session reads the table again, and a plan that changes is served by a tree
built again.

**A mask covers a directory.** It is a file system mounted at a path. The kernel accepts a
non-directory mount point only for a file with one link. `tmpfs` is not such a file
(`vfs_domount`). A plan subtracts a directory. It cannot subtract a file, a socket, or a device.
`nullfs` cannot substitute, because it refuses a lower vnode that is neither a directory nor a
regular file (`nullfs_mount`). A plan hides a directory. Anything else is either brought in with
the directory that contains it, or left out by a `none` prefix. The operator controls that choice.

**A `tmpfs` entry specifies a mode and an owner.** `tmpfs_mount()` takes the root node's mode, uid
and gid from the directory the `tmpfs` is mounted over, and reads them from the mount options only
when they are there:

```
	if (mp->mnt_cred->cr_ruid != 0 ||
	    vfs_scanopt(mp->mnt_optnew, "gid", "%d", &root_gid) != 1)
		root_gid = va.va_gid;
	if (mp->mnt_cred->cr_ruid != 0 ||
	    vfs_scanopt(mp->mnt_optnew, "mode", "%ho", &root_mode) != 1)
		root_mode = va.va_mode;
```

An unstated plan costs exactly that. The mount point directory is created under whatever umask
the mounting process had, so a scratch `tmpfs` arrives with the mode of `mkdir(0777)` minus that
umask. The caller cannot write to its own `/tmp`. It is never the `1777` a scratch directory
requires, because a umask only clears bits and `mkdir(0777)` never sets the sticky bit. Every
`tmpfs` entry in the plan specifies its mode and its owner. The daemon applies both as mount
options. Scratch (`1777`, the caller) and a mask (`0555`, root) are the same mount with a
different mode. The plan states which one an entry is. This removes any ambiguity for the kernel.
Sizes belong
to the daemon, because they bound host memory. A mask or a scratch tree is
1 GiB with 256 thousand inodes. The file
system a session's root directory is built on is 64 MiB, because it holds directories rather than a
working set.

The daemon's policy decides only what it is willing to mount at all, through its configured
prefixes. It never widens what the plan requested. An entry it cannot apply as requested is refused,
not omitted without notice. The dangerous omissions are the masks. A missing mask exposes a
credential to the shell. This design cannot tolerate that failure. The grammar of those prefixes,
the default policy, and the failure a narrower one causes are drafted in `docs/operator.md`.

**The invariants.** These are what keep the socket from being a root primitive, since it now hands
out a jail and the mounts that are its filesystem:

- The client sends the plan. It specifies no jail, template, or uid. The daemon resolves each path
  in the plan and accepts an entry only if the daemon's configuration admits that path at that
  mode, with the read-only or read-write policy stated per prefix. Resolution happens first,
  because an entry that is a symlink to `/` would otherwise be mounted as `/`.
- Only a local UNIX socket, root-owned, mode `0660`, whose group is the whole authorization.
- Privileged operations are checked against the daemon's own tables, never against a value the
  client supplied.
- The plan is applied in full or refused. No entry is omitted without notice, and no entry falls
  back to a wider view. The base is the one field that requests a view instead of a path, since
  the daemon expands it into one mount per entry of the host root. A prefix that denies part of the
  host clips it instead of failing the session. The clip is reported to the client.

**The honest limits.** Taking the host's filesystem as the base closes the feature gap and moves
three limits around rather than removing them:

- Reads inside the shell are as wide as the plan. Meka writes the plan, and the other backends use
  the same format: the host read-only, minus the masks. It is still not "reads everywhere":
  a path the plan does not cover does not exist for a command, and a plan entry the daemon's
  prefixes refuse is a failed command rather than a narrower view.
- The sandbox runs as the caller's own uid, so every file that uid can read is readable inside,
  through whichever mount brings it in. `~/.ssh`, `~/.gnupg`, cloud credentials, browser profiles
  and meka's own store all qualify, and the masks are what keep them out. This is the same problem
  Bubblewrap solves with tmpfs masks, it is why the mask list is part of the plan rather than
  optional, and it is the first thing to get right in the client.
- A mounted host path remains reachable by an escaped process. The mount table defines the damage
  a jail escape can cause. A prepared tree would limit it more. Jails defend against accidents and
  casual attack. Escape flaws are found in the kernel in regular releases. The boundary stops
  accidents. It is not a hardened one. - Every session leaves a mount table of hundreds for as long
  as it lives, and its size is the host's rather than the plan's: the base expands into one mount
  per directory entry around every hole, and each of the host's own mount points is mounted on its
  own (629 mounts for a whole-host `read` on the reference host above). A hole costs its own mounts
  wherever it is cut, whether by a writable root or by a `none` prefix. An operator should measure
  what one directory's denial costs before writing it. A doer that is killed outright leaves the
  mounts and a root directory behind, which is what the start-up sweep clears; anything else that
  ends the daemon, up to and including a parser killed with `SIGKILL`, takes the session apart on
  the way out, because the link between the two processes closing is what stops the doer. - The jail
  cannot read its own mount table. With `enforce_statfs=2` the kernel answers `ENOENT` for every
  mount but the jail's own root (`prison_canseemount`), so `mount` inside prints one line and `df`
  prints `[restricted]` where the mount point would be, though `statfs` still reports the size.
  `enforce_statfs=1` would let a command see the plan's own mounts and nothing else, which is an
  open choice rather than a settled one (the last section). Either way the daemon's table, never the
  jail's view, is what the prefix check and the sweep read.

## Capsicum in the daemon

Capsicum cannot confine the command. A shell names paths from the root, which capability mode
does not allow. It would also retain every descriptor handed to it. It can confine the daemon,
which is the largest new attack surface this design creates. The daemon uses it for exactly that.

FreeBSD's own services use two processes and one socketpair. The daemon follows that structure:

- **The parser**, unprivileged and in capability mode. It retains the listening socket. It closes
  every descriptor it was not handed. It limits each retained descriptor to the rights its work
  needs. It parses the request and validates its fields, refusing anything invalid. Valid requests
  are written to the pair in a fixed format. It cannot open a path. It cannot connect anywhere. It
  runs without privilege, so there is no privilege to lose. - **The doer**, root, with no socket of
  its own and no free-form input. It reads the fixed-format message, resolves the plan's paths, and
  checks them against the same configuration the parser received. It performs the remaining work.
  After creating the root directory and skeleton directories and applying the mounts, it runs
  `jail(8)` create plus `jexec(8)` to place the command in the jail as the caller.

**What the parser needed from Casper is nothing.** All three things the design expected it to reach
a service for are met without one. The configuration is read once before the split, where the daemon
is still root and can open a file. A probe answers out of that configuration rather than from a
`security.jail.*` value. The log is the standard error the process was handed, which the supervisor
already sends to syslog. A name service lookup, which is what `cap_pwd` was for, is not the parser's
to do: the caller's uid comes from the kernel through the socket, and the name it resolves to
belongs to the doer, which is the process that runs the command. So the stop condition the design
expected (Rust bindings for `cap_pwd` and `cap_sysctl`, or a C shim past a few hundred lines) never
came up, and the daemon still depends on `libc` alone for this. The one piece `libc` does not offer
as a value is the encoding of a rights set, which `cap_rights_init` reaches through a variadic C
call; it is written out here as the kernel describes it in `cap_rights_is_valid`, with the version
in the top bits of the first word and each word's own index in the bits above its 57th.

**A process descriptor for a command was measured and refused** (`lab/procprobe.c`). What `pdfork`
was wanted for was supervision that holds no pid and a command tied to the daemon's lifetime.
The measurements below decided against it. The exit status is available either way. `wait4` reaps a
`pdfork`'d child, and `pdwait` exists on 15.1 but not in the `libc` crate. Closing a descriptor
kills the process it names and leaves what that process started running. A death signal the child
arms for itself fires when its parent exits, and also leaves the grandchildren running. `kill(-pid)`
reaches a `pdfork`'d group, though the leader stays a zombie until its status is collected. A
process descriptor buys nothing the process group does not. It would cost a hand-written `fork` and
`exec` inside a threaded root process. The doer spawns the way it did, signals the process group,
and reaches it by the pid the kernel handed it.

**The sessions are supervised by the link.** The doer ignores `SIGTERM`, so a stop cannot catch it
half-way through a mount: what stops it is the parser's end of the link closing, and before it exits
it stops every command, waits for the threads streaming them, unmounts and removes the jails. A
parser that crashed or was killed does not leave a session behind. The start-up sweep handles the
one remaining case: a doer killed outright, with no code left to run.

The tests get their lever from the daemon's log: the parser reports the descriptors it kept and the
rights the kernel confirmed for each of them, so a daemon that grew a descriptor or kept a right
says so in the one place an operator reads. `kern.trap_enotcap=1` makes a capability violation fatal
rather than an error, which is the strongest check that the parser never goes looking for a path;
arming it needs a root shell, which `lab/acceptance.sh` reports and uses when it finds it armed.

## Comparison

| | Needs root at run time | Creates the jail per session | Mounts the roots | Relates to meka's levels | Working directory | Streaming, cancel, exit status | Confines its own daemon |
|---|---|---|---|---|---|---|---|
| No helper (today) | No | No | No | n/a | yes | yes | n/a, and no boundary either |
| meka inside a jail | No | No, the operator does | No, the operator does | levels keep their meaning inside the jail | yes | yes | n/a, meka is unprivileged anyway |
| `jailme` | No, setuid | No | No | No, the client specifies the jail | No, `chdir("/")` | yes | No |
| `doas`/`sudo` + `jexec` | No, a rule | No | No | No | yes, `-d` | yes | No |
| Bastille, pot, AppJail, CBSD | Yes | Yes, from a template | Yes, from an fstab | No | per command | partly | No |
| `quickjail` | Yes | Yes, transient, per command | No | No | per invocation | per invocation | No |
| Podman + `ocijail`, containerd + `runj` | Yes | Yes, per container | Yes, OCI mounts | No | yes, OCI fields | yes | No |
| jailbroker | Yes | Yes, per session, on demand | Yes, the host's own directories at parity paths | Yes, `read` and `workspace` pick between the two jails | yes, validated inside the jail | yes, by design | Yes, a Capsicum parser and a root doer |

The boundary is the same in every row that has one, because the kernel provides it. Several rows
already create jails and mount into them. The new parts are the level mapping, the per-session
window onto the host's file system (so the feature set does not shrink), one auditable place for
mount policy, and a Capsicum compartment around the privileged half. The cost is a root daemon, a
wire protocol, and a mount table that becomes a security boundary.

## What was built

`jailbrokerd` is two processes. The parser drops root for `nobody`. It closes every descriptor it
was not handed. It limits each of the five it keeps to the rights the kernel then confirms. It
enters capability mode. The doer keeps root, has no socket of its own, and reads a fixed-format
message over a socketpair. The process that can mount never receives client bytes. Output travels
in bounded chunks both ways. A client's request line and a command's output do not control
how much memory the daemon holds. A client that stops reading is disconnected instead of queued.

The protocol builds jails, and a plan is the only request it accepts. A plan that requested
another confinement would require a second program behind the same socket. That closes the
earlier open question about a general broker.

The measurements the design turned on, with the kernel source or the probe behind each:

- A parity `nullfs` mount inside a `nullfs` mount of the same directory is refused (`EDEADLK`,
  `null_vfsops.c`), so the read-only base is expanded into one mount per directory entry with a hole
  around every writable root. The count equals the sum, over each root's ancestors, of their child
  counts.
- A `nullfs` mount does not cross into a file system mounted below the directory it mounts
  (`null_vnops.c`'s lookup wraps the lower vnode and leaves the crossing to `namei` on a vnode no
  mount sits on), and a mount of a mount point of its own is accepted where a mount of the covering
  mount's own directory is not. On a host whose `/data` children are separate data sets, a jail
  whose base mounts `/data` whole showed each child as the empty directory the mount covers.
  `/data/jail_conf/provision` did not exist. With each mount point mounted on its own, the jail's
  listing of 25 sampled mount points matches the host's. A write goes to the data set.
- A `tmpfs` mask inside a read-only mount is allowed. A `nullfs` mount inside a mask is allowed. A
  mask costs one mount and never needs a hole.
- `tmpfs_mount()` takes the root mode and owner from the mount point directory unless `mode=`,
  `uid=`, and `gid=` are passed. A plan's mask specifies all three.
- With `enforce_statfs=2`, `prison_canseemount` answers `ENOENT` for every mount but the jail root,
  so the jail's own mount table is hidden while `statfs` still answers. - `accept(2)` gives an
  accepted socket the listening socket's rights, and `cap_rights_limit` also takes away the
  `fcntl(2)` and `ioctl(2)` commands a set does not name. A rights set is refused `EINVAL` unless
  each word contains its own one-based index. - A process descriptor was the candidate for holding a
  running command, and `lab/procprobe.c` refused it: closing one stops the process it names and
  leaves what that process started running. The process group is what a cancel signals. -
  `cap_enter(2)` works for the parser. `cap_pwd` answers only before entering. The caller's name is
  resolved in the doer, and the parser never needs name service.

`lab/acceptance.sh` drives a live daemon through the protocol and checks its invariants. It
verifies the two processes and their uids. It checks the parser's capability mode and retained
descriptors. It runs a session as the caller and confirms that masks and policy denials hold. It
writes to a workspace root (succeeds) and outside one (fails). It checks that a refusal contains
the path. It cancels a command and confirms status 137 with no process remaining. It tears down a
session and confirms that the jail, mounts, and tree are gone. It starts the daemon after a kill
and confirms that the sweep clears the leftovers.

## Open questions

- **A writable scratch directory, and what masking it costs.** The plan handles this. A plan with no
  writable directory apart from its roots breaks `mktemp`, `git`'s index lock, `python`'s
  `tempfile`, `gpg`, and `pip`. That happens before shell confinement matters. Meka masks `/tmp` and
  `/var/tmp` empty and world-writable (`1777`, owned by root) at both levels. A mask specifies its
  mode and its owner, and the protocol does not change for it. It is the same mount as a scratch
  directory with a different mode. The cost is sight of the host's `/tmp`. A file another tool left
  there is invisible at either level, and a `read` command cannot read one. If a session ever needs
  a file from the host's `/tmp` with no other route to it, the choice is a masked `/var/tmp` alone,
  or a per-session directory whose path the client passes in the environment. - **What a command may
  see of its own mount table.** Jails are created with `enforce_statfs=2`. The kernel answers
  `ENOENT` for every mount except the jail's own root. A command cannot read its own mount table at
  all. That is accurate, but hard for any tool that needs its location (`mount` prints one line,
  `df` prints `[restricted]`). `enforce_statfs=1` would show the plan's own mounts and no others.
  Which setting a deployment prefers is open. The operator chooses it, because it is a jail
  parameter. A plan field cannot express it. - **A base of `/` on a host with many mount points.**
  Each mount point is mounted on its own, which is what makes the read view the host's. The count is
  the host's rather than the plan's. A whole-host `read` on the reference host needs several hundred
  mounts (see the measurement above). The alternative considered was to descend wherever a mount
  point lies below, one mount per directory entry in between. That costs the ancestors' child counts
  instead, and reaches thousands on the same host. At what mount count the price stops paying is
  open. A deployment could mount only the trees a command needs, or write `none` prefixes for unread
  subtrees. - **What a client can correlate.** The daemon's record contains the request ids the
  client chose. An operator reading syslog can account for a session from them. Only a client that
  logs its own ids can join a command to whatever it was doing at the time. A broker-side name for
  the client would have to come from somewhere the daemon can trust, and the socket reports a uid
  rather than a purpose. - **What an operator wants beyond syslog.** The record is one line per
  request and one per session, on the stream `daemon(8)` hands to syslog. Whether a long-lived
  deployment needs its own audit file, rotation, or a record per jail rather than per session is
  open. - **What a plan may say about the network.** The configuration grants a jail its network, or
  not. A plan cannot request less than the configuration grants. A client running a command over
  untrusted content might want that one call to have no network access at all. That mirrors `read`
  against `workspace`: a narrower request, admitted because a ceiling permits whatever is under it.
  Clients have not needed it yet. Adding it creates a second place where network reach is decided.
  The choice stays with the operator until a client asks for the other. - **Every socket the base
  brings in.** A directory is mounted whole unless something forces the base to descend into it, so
  any socket inside an admitted directory is reachable from inside a jail and connectable whatever
  the mount's mode is, because a UNIX socket is a file rather than an address. Mounting each host
  mount point on its own exposes sockets that a covering mount previously hid. A socket inside a
  data set the base mounts whole was invisible before. It is reachable now. On this host
  `/var/run/devd.pipe` and `/var/run/devd.seqpacket.pipe` are mode `0666` and belong to `devd`,
  which runs as root. The daemon's own socket was the case that mattered, and it is answered now by
  refusing a request whose peer is inside a jail this daemon built, which no plan and no mount can
  talk it out of. Whether the remaining sockets are a problem is open. Options: a plan specifies a
  socket to leave out. The daemon refuses to import any socket. Or a read-only host view accepts
  that host sockets come with it. Today a client can mask the directory instead. That costs the rest
  of the directory. Masking `/var/run` also hides `ld-elf.so.hints`. Every program from packages
  then fails to start, because the loader cannot find that library.
