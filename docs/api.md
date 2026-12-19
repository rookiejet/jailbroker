# The protocol

`jailbrokerd` serves one operation: running a command in a jail built from a plan. This document
covers everything a client writer needs. It is written for anyone other than meka's author.

This daemon builds jails, and a plan is the only request it accepts. A plan that requested another
kind of sandbox would require a second program behind the same socket.

## The socket

The socket path is `/var/run/jailbroker.sock` unless the operator's configuration says otherwise.
It is owned by root, mode `0660`, group `jailbroker` (again, unless configured). A client connects,
sends requests, and reads events on that one connection. There is no session id, so the client
cannot open a second connection and continue the session there; the connection functions as the
session itself.

The kernel reports the client identity for the socket (`LOCAL_PEERCRED`). A request field never
supplies it. A plan cannot request execution as another user. The connection is served with that
uid and the uid's primary gid. The same kernel report identifies the process at the other end by
pid. The daemon compares it against processes inside jails it built, because those processes run
with a client-supplied uid and groups. A request from inside one of its own jails is refused:

- A client's plan is the only request format the daemon accepts. A command inside a jail could
  otherwise send a plan that requests a second jail built without the masks that constrained the
  first jail.
- If the peer process no longer exists, the daemon cannot place the connection. It refuses the
  request. A connection can remain open after the process that opened it has exited.

## Message format

Both directions are newline-delimited JSON: one object per line, UTF-8. A client does not need a
framing library. A person can drive a session by hand (`examples/jbsession`).

- A request is a JSON object with `"v"` (the protocol version, currently `1`) and `"op"`.
- An event is a JSON object with `"event"`.
- An unknown field is **refused**, not ignored. A mistyped plan field could otherwise be dropped
  without notice, producing a jail narrower or wider than the client requested. The same rule
  applies to fields the client does not know. Reading the version first protects against both
  cases.

A request line may be at most 1 MiB. A longer line ends the connection. Command output arrives in
chunks of at most 64 KiB. A chunk ends at a newline when the command printed one.

## Requests

Every request contains `"v": 1`.

### `probe`

Reports what this daemon can do. The reply is generated from the configuration the parser received.
The parser answers without a plan and without privilege.

```json
{"v":1,"op":"probe"}
```

### `run`

Runs one command in a jail built from the plan.

```json
{"v":1,"op":"run","id":"6f2c","level":"workspace","cwd":"/usr/home/me/src/x","base":"/",
 "masks":[{"path":"/var/run","mode":"0755","owner":"root"}],
 "writable":["/usr/home/me/src/x"],
 "hidden":[{"path":"/usr/home/me/.config/meka","mode":"0700","owner":"root"}],
 "env":{"PATH":"/bin:/usr/bin"},
 "argv":["sh","-c","make test"]}
```

| Field | Meaning |
| --- | --- |
| `id` | The client's name for this request, echoed on every event. Letters, digits, `.`, `-`, `_`, `:` and at most 64 bytes. The restriction prevents it from forging a line in the daemon's log. |
| `level` | `read` or `workspace`. A `read` plan does not permit a writable root. A `workspace` plan must specify at least one. |
| `cwd` | The directory in which the command starts. It must exist on the host as a directory. It must also appear in the jail. The base, a writable root, or a mask can each provide it, provided the base does not exclude it through a denial hole. If it is absent, the refusal shows the jail's mount set rather than the policy, because the daemon tests the jail's tree for the directory. |
| `base` | The read-only base, expanded into one mount per directory entry in the base tree. It has a hole around each entry mounted above it, plus one mount of its own for each host mount point below it. A `nullfs` mount does not descend into a file system mounted below the directory it mounts. Without a separate mount, a path with a mount on it would read as the directory the mount covers. |
| `masks` | `tmpfs` mounts applied after the base and before the writable roots. A mask can hide a path the base brought in. Its mount point must already exist in the tree as a directory. A mask only removes paths; it cannot add one, and a file system cannot be mounted over anything else. The daemon does not mount a mount point below a mask, because the mask is what the command sees there. |
| `writable` | The roots mounted read-write, at `workspace` only. A host mount point below one is mounted read-write with it. A branch that is a separate file system becomes writable. Writes through it reach the host file system. |
| `hidden` | `tmpfs` mounts applied **last**, after the writable roots. No later mount can undo them. A client can use one to conceal its own state directory. |
| `env` | The environment for the command, added to what the login class of the account supplies. The daemon's own environment is not passed on. |
| `argv` | The command and its arguments, run without a shell. `execvp` resolves a relative program name inside the jail. |

A mask is `{"path": "/abs/path", "mode": "0755", "owner": "root"}`. The `mode` is the octal mode of
the new file system's root. The `owner` is the account name whose uid and gid own it. A plan may
specify at most 64 masks and 64 writable roots, plus 256 environment variables and 256 command
words. Each string is at most 4096 bytes, and the whole plan at most 256 KiB.

### `cancel`

Stops a running request. The daemon signals the command's whole process group, so processes the
command started are signalled along with it. A command that left its process group (by
double-forking or starting a new session) does not receive the signal, in this jail or anywhere
else. A `cancel` received while the jail is still being built takes effect before the command
runs. The command is never started, and the request ends with an error event.

```json
{"v":1,"op":"cancel","id":"6f2c"}
```

A `cancel` for a request that is not running is answered with an error event that contains that id.
Two `run` requests with the same `id` may not be in flight on one connection concurrently. The
second is refused with an error event, because the daemon indexes requests by the client-chosen id.

## Events

Each event contains the request's `id`. The exception is a `probe` answer, which replies to the
connection instead of to a request.

| `event` | Fields | Meaning |
| --- | --- | --- |
| `started` | `jail`, `mounts`, `clipped`, `dry_run` | The jail exists and the command is about to run. `mounts` counts the mounts used to assemble its file system. `clipped` lists the paths omitted during expansion. The operator's policy excluded some of them. Others cannot be imported (a socket, a device, or a path that does not resolve), and a denial can exclude a host mount point as well. That prevents silent omissions. The list contains at most what fits in one event (4096 entries). Overflow appears as a final `... (N more)` entry. |
| `stdout` | `data` | A piece of standard output, including the newline when the command printed one |
| `stderr` | `data` | A piece of standard error |
| `exit` | `status`, `canceled` | The command finished. `status` is the exit code, or 128 plus the signal that ended it. `canceled` reports whether a `cancel` ended it. |
| `error` | `kind`, `message` | The request was refused, or the daemon failed. `id` is empty when the request itself could not be read. |
| `probe` | `v`, `levels`, `prefixes` | The reply to a `probe` request. It contains the protocol version, the supported levels, and the operator's prefixes in `{"path","mode"}` form. |

`kind` is one of `config`, `plan`, `policy`, `protocol`, `mount`, `jail`, `internal`, or `dry-run`.

A refusal contains the daemon's own text, stating what was refused and why. A client should
display it verbatim instead of paraphrasing. Policy enforcement is in the daemon. A client that
reworded a refusal would state a rule it does not own. The daemon truncates a refusal that is
longer than the link capacity, marking the cut with `...`.

### What ends a request

Each `run` produces exactly one terminal event: `exit` or `error`, with the request's id. Once a
client has sent `run` and awaits output, that request is in flight. The idle timeout measures
in-flight requests this way.

## Reading the events

- Output arrives as pieces, not lines. Each piece ends at a newline when the command printed
  one, and a long line spans several pieces. A piece can end inside a multi-byte character only
  when the command stopped before finishing that character. The daemon replaces that byte. In
  all other cases the piece contains exactly the bytes the command wrote.
- The daemon sends `started` before reading any output. A client can then act on the jail before
  the command produces output.
- A client that stops reading is disconnected once 1024 events await it. The alternative is a queue
  growing at the rate the command writes.

## Timeouts

The operator configures one number, `idle`, in seconds (default 300). It controls two timeouts:

- A connection is closed after `idle` seconds without a request arriving, provided the connection
  has no request in flight. Each in-flight request suspends the timeout for that connection. A slow
  command is never cut off by it. Any request, including a `probe`, resets the timer.
- A session is torn down after `idle` seconds with nothing running. The daemon removes its jails
  and unmounts their file systems, and keeps the connection open. The next `run` on that connection
  builds a jail again. A client that pauses between commands releases all of its mounts for the
  duration of the pause.

## The audit trail

The daemon logs to standard error. The `rc` script directs that stream to syslog. An operator
needs three log lines:

- `session 001a for uid 1001, gid 1001, pid 75574` when a connection is served.
- One line per finished request, written when it ends: `request 6f2c at workspace in jb-001a-1
  exited 0 after 812 ms: sh -c make test`. The command is recorded as the client sent it, on one
  line. The daemon truncates it to 512 bytes and counts the dropped bytes. A request refused before
  anything ran produces `request 6f2c at workspace refused: ...` instead, so refusals enter the
  record. - One line per closed session, containing the uid it served, its duration, the request ids
  it ran, the jails it built with their mount counts, the policy-clipped paths, and the session root
  directory. The line is bounded to at most 16 request ids and 16 clipped paths. Longer lists end in
  `and N more`, with the true total stated.

Each log line is prefixed with the component that wrote it (`parser` or `doer`). Lines written
before the parser/doer split use the marker `startup`. The daemon runs as two processes, and an
operator reads one combined stream.

## Versions

The `"v"` field on each request selects the protocol version. Only one version exists. A client
that does not speak it receives an error containing the version the daemon does speak. The
connection remains open. A change to the request or event format is a new version. A daemon that
speaks two versions is a different daemon. The socket accepts one plan format at a time. That
constraint prevents a client from guessing which variant of a documented field set it is using.
