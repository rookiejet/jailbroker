# Configuration

The operator's configuration file is `/usr/local/etc/jailbroker.conf`. Only the operator edits it.
It specifies which host paths a plan may name, the mode each may be mounted at, and where the
resulting trees are stored. A client sets none of it. The daemon reads no client configuration.

The file's `prefix` and `root` statements control what the daemon refuses and what the start-up
sweep must undo. Both are settled decisions. Each section below states the decision, the cost of
the alternative, and the line to write. The `idle` statement controls how long the daemon retains
an unused session. The `network` statement controls which addresses a jail command can contact.
A fifth topic, resource limits, is absent from the file entirely. A command runs under its
account's login class. The daemon does not set limits of its own.

## The file

```conf
# /usr/local/etc/jailbroker.conf

socket   /var/run/jailbroker.sock
group    jailbroker

# Where a session's root directory is built. `tmpfs` mounts a fresh file system over the path at
# startup and clears it by remounting; `dir` uses the directory as it stands.
root     /var/db/jailbroker   tmpfs

# What the daemon will mount, and the widest mode it will mount it at. The longest matching prefix
# decides.
prefix   /                    ro
# prefix /srv/work   rw
# prefix /srv/work/.ssh  none

# What a command inside a jail can reach: the host's own addresses and routes, or nothing at all.
# The default is inherit, which is what the same command has on the host.
network  inherit

# Seconds a session may have nothing running, and a connection nothing asked for, before the daemon
# gives back what it is holding. Default 300.
# idle   300
```

One statement per line, whitespace-separated. `#` comments run to the end of the line. The format
has no continuations and no sections. Startup fails on an unrecognized line, with the file and
line number in the error. Security boundary files are not read leniently: a mistyped mode refuses
the run instead of leaving a different policy in force. The operator chooses the file path.
The daemon takes it from its rc script.

## Starting it

`jailbrokerd` needs root, because it creates jails and mounts into them. `--dry-run` does not
need privilege and mounts nothing, so plans can be checked without it. A dry run still reads the
host's mount table and jail list. Its expansion (mount points and clipped counts included) matches
what a
real run would produce for the same plan. The socket's group is the entire authorization model.
The group named by `group` must exist before the daemon starts. Its members are the operators:

```sh
pw groupadd jailbroker            # the group named in the file
pw groupmod jailbroker -m <user> # each operator, once the group exists
service jailbroker onestart       # or jailbroker_enable="YES" in /etc/rc.conf
```

The rc script runs the daemon through `daemon(8)`. That detaches it and sends its
one-line-per-event log to syslog. Nothing that must persist may live under the root prefix.
Started through `sudo`, use `sudo -b service jailbroker start`. Sudo waits for the entire session
of the command it runs. The daemon's supervisor is that session. A plain
`sudo service ... start` would hold the caller until the daemon exits.

**The daemon is two processes.** It forks once at startup, after binding the socket and clearing
its root path. The client-facing process keeps the socket. It drops root for `nobody`. It closes
every descriptor it was not handed. It enters capability mode. The process that mounts and creates
jails keeps root. It has no socket of its own. It reads a fixed-format message from the first
process over a socketpair. `ps` shows both, with the same command line and different users. Each
log line identifies the process that wrote it. The `nobody` account must exist. The daemon refuses
to start instead of serving with the privilege it would otherwise keep.

**Stopping dismantles the sessions.** The service stops both processes with `SIGTERM`. The parser
exits. The doer reads the end of the link. Before exiting, it kills what its sessions were
running. It unmounts their trees and removes their jails. A clean stop leaves the root empty. A
crashed or killed parser also leaves it empty. The start-up sweep covers the remaining case, a
doer killed outright, with no code left to run. Its mounts and jails are cleared at the next start.

A second daemon refuses to start while one holds the socket. That lock is what the sweep depends
on. The first thing a daemon does is clear its own root prefix. A daemon that was killed or
stopped restarts with an empty root. Jails outside that prefix are left untouched.

## 1. The prefix policy

**A prefix grants a mode to a path and to everything under it.** The modes are `ro`, `rw`, and
`none` for a path that never enters a jail. The grant sets a ceiling. An entry is mounted at the
requested mode or refused. It is never mounted at a narrower mode instead. An entry asking `ro`
under a `rw` prefix is admitted, because it asks for less than the policy allows. An entry asking
`rw` under an `ro` prefix is refused, because the daemon does not decide that read-only was meant.

**Paths are resolved before matching.** Symlinks are followed first. An entry that points at `/`
is matched as `/`. The longest matching prefix decides the grant. Prefix coverage is required: a
path outside every prefix is refused. Longest match makes a selective policy
expressible: `prefix / ro` with `prefix /srv/work/.ssh none` keeps that directory out of every
jail while the rest of the host remains readable. A `none` parent with a deeper `rw` admits one
tree out of an otherwise denied subtree.

**The policy checks everything a plan brings in from the host.** That includes the base and each
writable root. During expansion it also includes every entry the walk descends to. A file or
directory below an admitted root is mounted only at a mode its own longest-matching prefix grants.
A `ro` rule below a `rw` root is mounted read-only. A `none` rule naming a file keeps that file
out, exactly as a denied directory is clipped. A narrower grant below a root is honoured per
subtree instead of refused whole. A denial is subtracted instead of failed over, for the same
reason: the grant is the operator's, at every depth. Masks are not checked, because a `tmpfs` mask
only subtracts from the view. A mask whose mount point the plan never created is refused because
the entry cannot be applied as requested. The working directory is checked against the jail's own
mount set rather than against the policy, since the test is whether the tree the jail received
contains it.

**The default is `/` at `ro`, and nothing at `rw`.** A writable root is the operator's to specify,
because only the operator knows which trees a session may write. A default specifying one would
guess at the host's layout. A default granting a home directory `rw` would make `~/.ssh` writable
in every shell. The sample file admits the host read-only. `read` works anywhere on it.
`workspace` is refused everywhere until a tree is specified. The comment in the file shows the
line to add, so widening it is an edit rather than a lookup.

**Effects of a narrow policy.** The daemon refuses. It does not shrink the view.

- **`workspace` at a path the policy does not admit for writing** is refused when the request
  arrives, naming the resolved path, the mode asked, the mode granted and the prefix that decided
  it. The daemon does not create anything. It validates the whole plan before the root directory
  exists.
A refused session has no jail, mount, or directory. `Probe` reports the prefix list verbatim.
A client gets the same fact from the reply. The failure can then be
  predicted and warned about before any command is sent.

- **`read` works under a narrow policy**, minus whatever sits under a `none` prefix. The base
  requests a view, the host read-only as this broker admits it. The daemon clips the base instead
  of refusing it. It reports the clip when the session starts. The reported clip keeps the plan's
  effective view visible. The client has the same prefix list and can reproduce the clip exactly.

- **A writable root that contains a `none` path** is mounted with that path cut out of it, the same
  hole the base cuts, and the start event reports the path as clipped. Refusing instead let one
  denied path below a session's workspace take the whole workspace away: the plan asked to write
  there and the policy granted it, so a narrower item inside it is subtracted rather than failed
  over. A root that *lies inside* a `none` path is still refused, and so is a root whose every path
  is denied: nothing would be left to mount read-write. A `workspace` that runs read-only without
  notice would be a level narrower than the one the client requested.

- **A denial is not free.** The base descends to the denied path's parent and mounts that
  directory's siblings instead. That is the same hole a writable root cuts. A `none` prefix
  requires several mounts. A client-side mask requires one. It is the operator's lever, not the client's.
  Client masks cannot do the same job.

**Mount points are mounted on their own.** A base of `/` needs it. A `nullfs` mount does not cross
into a file system mounted below the directory it mounts. A path with something mounted on it (a
data set, a second file system, a jail's own tree) is mounted by itself: read-only, or read-write
inside a writable root. Without that, a command reads the directory the mount covers. That
directory is usually empty. A workspace that is its own data set would look empty from inside,
while the file tools on the host saw its contents. The count depends on the host, not the plan.
On the reference host, a whole-host `read` plan mounts several hundred paths: the host's mount
points (several hundred there), plus the base's own entries, masks, and writable roots. The host
tree base costs that mount count once per jail. A `none` prefix also keeps a subtree out of every
jail's list.

**The alternatives.** One line, `prefix / rw`, admits every path for writing. The policy binds
nothing, and the jail is the entire boundary. That is defensible on a single-user machine. It is
not the default in the sample file. `prefix <tree> rw` per tree is the middle option, and any
session that writes needs one.

**The daemon's own socket.** A plan cannot mask a socket. A mask is a file system mounted over a
directory. The base brings a directory in whole. `/var/run/jailbroker.sock` is inside
every jail whose base covers `/var/run`. The daemon's own rule stops a command from requesting a
second jail. That rule, not a mount, is the barrier. A request whose peer is a process inside a
jail this daemon built is refused. A peer that cannot be placed at all is refused too, because a
connection can remain open after its opener exits. The rule applies whatever a plan's mounts do.
An operator who wants a second barrier writes the socket's own path as a denial:

```
prefix /var/run/jailbroker.sock  none
```

That makes the base expand `/var/run` one mount per entry instead of one mount for the directory.
On a busy `/var/run` that is dozens of mounts (73 entries on the measurement host) in every plan's
mount list. Write it when the socket path is the only thing in its directory a command should not
reach. Leave it out when the daemon's own refusal is enough.

## 2. The jail root directory

**The root directory is a `tmpfs` the daemon mounts itself.** At startup the daemon mounts a fresh
`tmpfs` over the configured root path, `mode=0700`, owned by root, bounded by `size=` and
`inodes=`. Each session's root directory is built inside it. The operator adds nothing to
`/etc/fstab`. The mount belongs to the daemon. Remounting clears it. A reboot does not cause
operator action.

Why not a plain directory:

- **A crash leaves mounts behind under either design.** Only the `tmpfs` design clears without
  manual deletion. Mounts do not persist across a reboot, but they persist after a process exits.
  After a `SIGKILL`, both designs have live mounts under the root path. Clearing a `tmpfs` is a
  remount.
Unmount what is under the path. Unmount the path. Mount it again. Clearing a directory is an
  `rm -rf` over a tree that may still carry a mount. A mistake there descends through the mount
  into the host's own file system and deletes host files. The only reason to remove the tree is
  that a previous process exited. Prefer the file system that cannot be half-removed.

- **The skeleton is empty directories.** Whatever is under the path when a session starts was put
  there by this daemon. A leftover tree cannot be mistaken for a real one. A reboot takes no
  sweep, because it clears the mount table and the `tmpfs` together.

- **A write that misses a mount does not touch the host.** Every real path inside a session's tree
  is a mount. The directories between them live in the `tmpfs` memory. A command writing to a path
  the plan did not mount writes where the next start discards it.

- **It is bounded and almost empty.** The `tmpfs` contains directories, since the data arrives
  through the mounts. `size=` and `inodes=` cap the bookkeeping rather than a working set.

**The alternative is `dir`.** The path is an ordinary directory on whatever file system holds it.
The daemon creates session trees under it. It removes them at session end, after unmounting. That
buys a tree the operator can inspect after a crash. It costs a sweep whose order matters:
deepest mount first, and no removal while a mount is attached.

**Both keep the root path in the daemon's namespace.** The operator keeps content out of it.
Persistence is not expected there. The daemon may destroy anything under it at startup.

**What this does not decide.** Which mounts and jails the start-up sweep claims as its own (every
mount under the root path, and every jail named for it), and how a second instance is kept out (the
socket itself: a second daemon fails to bind rather than sweeping the first one's mounts away).

## 3. Idle timeouts

**One number, `idle`, in seconds, default 300.** It controls two timeouts. Both release resources
the daemon retained, without changing what a plan means:

- **A session idle for `idle` releases its jails.** The mounts are unmounted and the jails removed.
  The connection remains open. The next request builds a jail again. Since a plan is hundreds of
  mounts, a client that pauses between commands should not retain them.
- **A connection silent for `idle` is closed**, unless a request is in flight. An in-flight request
  suspends the timeout entirely. A command that takes an hour is never cut off. Any request,
  including `probe`, restarts the timer.

**The smallest value is 1 second. The timeout cannot be disabled.** A daemon that retained a
session forever would leak jails. To hold a session longer, set a larger number.

**Logging.** A completed request ends with a log line containing the request id, level, jail, exit
status, duration, and command. A request refused before anything ran ends with a refusal line
stating why, so refusals enter the record. Each session ends with one record containing the uid
it served, its duration, the request ids it ran, the jails it built with their mount counts, the
paths the policy clipped, and the session root directory. Both go to syslog via `daemon(8)`.
`docs/api.md` documents the formats. The recorded command is cut to 512 bytes on one line. A
megabyte of output is not a log entry.

**The root path is resolved once at startup.** The configured `root` is canonicalized before the
sweep runs. Later checks use the physical path. The sweep, the nesting refusal, and the
mount-table lookup each compare textually against that path. The kernel resolves symlinks that
the mount table does not spell. A root reached through a symlinked component would make those
answers disagree with the kernel. Write the physical path, or accept the log line that states
which path every check uses.

## 4. Network access from inside a jail

**One statement, `network`, with two values and a default of `inherit`.** A jail is created with
the network that statement specifies. It is set at creation as a jail parameter. Plan fields
cannot express it, and the daemon cannot change it after the jail exists. Clients do not choose
it.

- **`network inherit`** gives the jail the host's own addresses and routes. A command inside it
  contacts the same addresses it would contact outside. This is the default, so a jailed command
  matches the reach of the same command on the host.
- **`network none`** gives the jail no address and no route. Name resolution and connections both
  fail. A command that required the network fails with an error from `fetch`, `git`, or a
  language HTTP client. That error names something in its own stack, not the empty routing table.

**The default is `inherit`. Its cost is direct.** A command with network access can also send what
it can read. This statement answers whether outbound contact is permitted. The prefix policy
answers what may be read. On a host that restricts reads with a narrow policy and must restrict
outbound contact the same way, write `network none`. Builds inside such a jail then run outside
it.

**Scope.** Host sockets are unaffected. A command contacts host services through the paths a
prefix admits, whatever its network setting, because a UNIX socket is a file rather than an
address. `docs/design.md` records the open question about those.

## 5. Resource limits for commands

**Limits come from the account's login class. The daemon sets none of them.** A command is started
by `jexec -u <caller>`. That resolves the caller against the host's accounts and applies the
account's login class from inside the jail. The command's limits are whatever `/etc/login.conf`
gives its class, with `~/.login_conf` on top. Expected levers that do not exist:

- **The daemon's own rc script does not bound a command at all.** A service's children are
  usually boxed by `rc.subr`'s `limits -C <class>` wrapper; `jailbroker` starts through a custom
  `start_cmd`, which takes the plain-command path and skips that wrapper, so the daemon and
  everything it runs are not held to the `daemon` class. What is left to bind is the account's
  own class.
- **A jail can lower a limit but not raise one.** A command may lower a limit. It may raise its
  soft limit back up to its hard limit. It cannot raise the hard limit, or push the soft limit
  past it. Raising a limit above the current maximum needs a privilege the kernel grants only to
  jail root. The command runs as the caller. The limit arrives as a ceiling the caller
  already had. A jail neither adds one nor relaxes one.

**The warning that follows, and how to read it.** An over-limit `me` class is not silent:

```
jexec[1234]: set class 'me' resource limit memorylocked: Operation not permitted
```

**What it is.** `libutil` reporting that one entry of the `me` class from `~/.login_conf` could
not be applied. The level did not fail, and neither did the request.

**Why it happens.** Limit-setting runs in two passes at different privileges. The account's own
class (`default`, or `root` for uid 0) is applied before `setuid`, while the process is still root
inside the jail and may set anything. The `me` class from `~/.login_conf` is applied afterwards,
as the caller, where the limit already in force is a ceiling. A `me` entry above that ceiling
(`unlimited` most of all, since that is above every finite limit) is warned about and skipped on
that second pass. An entry at or below it, including one that only raises the soft limit back up
to the maximum, applies without a warning. It is one `LOG_WARNING` per request.
`setusercontext` still returns success. The daemon's line for the same request still ends
`exited 0`. Some limits inside a jail are refused for a plainer reason and warn in a way that has
nothing to do with the class: `mlock` and `mlockall` need `allow.mlock`, which this daemon never
sets on a jail. A command that pins memory fails whether or not its own limit would have admitted
it.

**What to do about it.** The operator need not act. The warnings are cosmetic. A jail command
running under the caller's own limits is the intended behavior of this design. The operator sets the
host's limits and the broker preserves them. To stop the warning, set the `me` class to a value
at or below the hard limit the account's class leaves in force, not to `unlimited`. `Unlimited`
can never be applied after the `setuid`. To change the limits themselves, change the account's
class.

**Out of scope.** Class assignment and a possible second, tighter class for accounts that use
this daemon are operator decisions in `/etc/login.conf`. The broker defines no class of its own.
