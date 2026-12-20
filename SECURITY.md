# Security policy

`jailbrokerd` runs as root. It mounts file systems and creates jails on
behalf of unprivileged clients, so a flaw in the daemon or in the handling
of a client request is a privilege-escalation flaw. Reports get read with
that weight.

## Supported versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |
| < 1.0   | :x:                |

Fixes target the newest published release, so older lines receive none.

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability. Email the
maintainer instead:

Mazin Fadl <mazen@illumed.net>

Include the daemon version (`jailbrokerd` release), the FreeBSD version,
the configuration in effect (`jailbroker.conf`), and a request or sequence
that reproduces the problem. A reproducing plan shows the failure directly.
Expect an acknowledgement within a week. The maintainer publishes a fix as
a new attested release. That release's `CHANGELOG.md` entry documents the
disclosure.

## Scope notes

The authorization model is the socket's group. Membership in the group
named by `group` in `jailbroker.conf` is the whole of it. The daemon keeps
a client inside one of its own jails from using the socket to build a
second jail without the first jail's masks. `docs/design.md` documents the
compartment, the doer's fixed-shape messages, and the prefix policy that
checks a plan before the daemon creates anything.
