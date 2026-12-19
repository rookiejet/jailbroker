# Lab

This directory contains the acceptance run, which drives a live daemon through the protocol, and
the probes, which measured the design decisions the daemon is built on.

## The acceptance run

`acceptance.sh` runs the battery against a daemon that is already running as root. It does not
need an installation of its own. The plans are written out in the script. The client is the example
binary below.

```sh
cargo build --release --example jbsession
lab/acceptance.sh                      # or --skip-restart to leave the running daemon alone
lab/acceptance.sh --root /path/to/root # a daemon whose configured root is not the shipped default
```

It checks the probe. It checks the two processes the daemon consists of, and the uid and capability
mode of each. It runs a read session and a workspace session. It checks the host's own view of a
mount point, that a plan the policy refuses is refused, and that a request from inside a jail the
daemon built is refused. It checks a cancel and the teardown a closed connection leaves behind.
Unless `--skip-restart` is given, it also checks that a stop dismantles a session and that the
next start removes a leftover jail. Those last two checks stop and start the daemon. They need the
`service` permission the operator already has. The compartment checks read the process table and
syslog through `sudo`.

The paths the plans name come from the daemon's own prefix list. The configuration belongs to the
operator. A battery that spelled out one host's directories would only fit that host. The battery
needs the checkout admitted read-write. The workspace session writes there. Without that, those two
checks are skipped with a note.

`kern.trap_enotcap=1` makes a capability violation fatal instead of an error. It provides the
strongest check that the client-facing process never accesses a path by name. Every session check
would fail if it did. Arming it needs a root shell. The script reports whether it is armed:

```sh
sudo sysctl kern.trap_enotcap=1
lab/acceptance.sh --skip-restart
sudo sysctl kern.trap_enotcap=0
```

`examples/jbsession.rs` is the client. Subcommands: `probe`, or `run <plan.json>`, which accepts
only the plan's fields. The protocol version and request id are added for you.
`--cancel-after <seconds>` sends a cancel on the same connection while the command runs.

## The probes

Each probe is a small C program that answers one design question. Each is ordinary C. They run
without privilege and without a build system. Only `cc` and the library each names are required.

`capprobe.c` tests what the daemon's compartment rests on. It measures rather than assumes: that
`cap_enter(2)` works, that a pathname `open(2)` fails `ECAPMODE` afterwards, that a fixed-shape
message crosses a socketpair in both directions, that `cap_sysctl` answers from capability mode, and
that `cap_pwd` answers before entering and not after. It confines itself. It must run inside a jail
to test the daemon's own half: the daemon's jail, or any jail you have `jexec` on.

```sh
cc -o /tmp/capprobe lab/capprobe.c -lnv -lcasper -lcap_pwd -lcap_sysctl
```

`procprobe.c` is the measurement the doer's supervision rests on: whether a process descriptor can
hold a running command.

```sh
cc -o /tmp/procprobe lab/procprobe.c && /tmp/procprobe
```

The probe found that closing a descriptor stops the process it names and leaves what that process
started running. A descriptor buys nothing the process group does not. It would cost a
hand-written `fork` and `exec` inside a threaded root process. The doer signals a process group.
