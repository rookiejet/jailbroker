# jailbroker

A privileged broker that runs a command inside a FreeBSD jail on behalf of an unprivileged client.
The client asks for a sandboxed command without holding root or installing a set-user-ID binary of
its own.

`jailbrokerd` is the daemon, the socket is `/var/run/jailbroker.sock`, and the operator's
configuration is `/usr/local/etc/jailbroker.conf`.

## Why

Beyond [chroot](https://man.freebsd.org/cgi/man.cgi?query=chroot&sektion=2), FreeBSD has
[jails](https://docs.freebsd.org/en/books/handbook/jails/) and
[capsicum](https://man.freebsd.org/cgi/man.cgi?query=capsicum&sektion=4) for sandboxing a shell. A
jail needs root to create and to attach to. Capsicum takes pathname lookup out of the global
namespace instead of refusing writes. That does not provide a sandboxed shell. The existing
answers are a set-user-ID `jexec` such as `sysutils/jailme`, or a `doas`/`sudo` rule pinned to it.
Those are deployment rather than software. A broker provides more:

- the client asks for a level instead of a jail;
- one socket is the only authorization interface;
- all policy is in one file.

## How

- **A jail per plan, built from the host's filesystem.** The client sends a level and a mount
  plan. The daemon assembles the jail from `nullfs` mounts at parity paths. The host's own tree is the template.
- **The daemon mounts.** The client specifies what is mounted. The host's own view is untouched.
  Commands inside the jail cannot mount. `allow.mount` stays off.
- **A plan is applied whole or refused.** The daemon checks the plan before creating anything.
  A refusal is returned to the client as the daemon's own text, with nothing created.
- **The daemon is compartmentalized with Capsicum.** The request parser runs unprivileged, in
  capability mode. The retained descriptors are the listening socket and the link to the doer.
  Each descriptor is limited to the rights its work needs. The privileged half performs the root
  directory and skeleton directories, the mounts, the jail creation, and the command launch. It
  works from a fixed-shape message on a socketpair and never reads a client's bytes. Capsicum
  cannot confine the command itself, because capability mode takes pathname lookup out of the
  global namespace. The shell is not what it sandboxes.
- **A jail is not a client.** A command inside a jail built by this daemon runs with the caller's
  own uid and groups. The daemon reads the process at the other end of a connection from the
  kernel. It refuses a request that originates inside one of its own jails. Without that rule, a
  client inside a jail could request a second jail built without the masks the first jail used.
- **Policy, network, and idle timeout belong to the operator.** One configuration file specifies
  which mounts are permitted and which addresses a command can access. It also sets how long a
  session is retained during inactivity.

## Usage

From a release, on FreeBSD 14 or 15:

```sh
fetch https://github.com/rookiejet/jailbroker/releases/download/1.0.0/jailbroker-1.0.0-amd64.pkg
sha256 -c SHA256SUMS   # verify the asset against the release checksums
pkg add jailbroker-1.0.0-amd64.pkg
pw groupmod jailbroker -m <each operator> # membership is the whole authorization model
cp /usr/local/etc/jailbroker.conf.sample /usr/local/etc/jailbroker.conf  # then edit the policy
service jailbroker onestart
```

The amd64 package is built for the FreeBSD 14 ABI and installs on 14 and 15.
The aarch64 package targets the FreeBSD 15 ABI. GitHub attests the build
provenance of every release asset. Verify one with
`gh attestation verify <asset> --repo rookiejet/jailbroker`. The signed
`1.0.0` tag is the release's root of trust: `git tag -v 1.0.0` checks it
against the maintainer key published on the `rookiejet` GitHub account.

From source:

```sh
cargo build --release                         # target/release/jailbrokerd
cargo test                                    # the unit and protocol suites, no root needed

install -m 0755 target/release/jailbrokerd /usr/local/sbin/jailbrokerd
install -m 0755 rc.d/jailbroker /usr/local/etc/rc.d/jailbroker
install -m 0644 jailbroker.conf /usr/local/etc/jailbroker.conf
pw groupadd jailbroker                     # the group named in the file
pw groupmod jailbroker -m <each operator> # membership is the whole authorization model
service jailbroker onestart
```

The daemon needs root. `jailbrokerd --dry-run` needs none and mounts nothing. A plan can be
checked without root this way. It still reads the host's mount table. Its expansion matches a
real run.

`examples/jbsession` is a hand-driven client. `lab/acceptance.sh` drives a live daemon through
the protocol and checks the invariants stated in the design:

```sh
cargo run --example jbsession -- probe
cargo run --example jbsession -- run plan.json
lab/acceptance.sh --skip-restart
```

## Clients

- [meka](https://github.com/k4yt3x/meka), for which this daemon is the FreeBSD shell backend. Its
confinement levels, `read` and `workspace`, define the request format, and its startup probe
consumes the broker's `probe` reply.

## License

ISC. The full text is in [`LICENSE`](LICENSE).
