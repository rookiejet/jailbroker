# Changelog

Newest changes come first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-20

The first published release. `jailbrokerd` is a privileged broker that runs a
command inside a FreeBSD jail for an unprivileged client over a unix socket.

### Added

- The daemon splits in two at startup. An unprivileged parser in capability
  mode faces clients. A root doer mounts and creates jails from fixed-shape
  messages. `docs/design.md` is the design.
- The operator policy file (`jailbroker.conf`) sets prefix grants, network
  inheritance, and idle retention. `docs/operator.md` documents each line.
- A wire protocol (`docs/api.md`), a hand-driven client (`jbsession`), and
  `lab/acceptance.sh`, which drives a live daemon as root.
- Release assets on GitHub. The source tarball is the tagged tree itself. Binary
  tarballs and an installable FreeBSD package cover amd64 (FreeBSD 14 ABI,
  runs on 14 and 15) and aarch64 (FreeBSD 15 ABI). `SHA256SUMS` lists a
  checksum for each asset, and GitHub attests the build provenance of the
  set.
- Dependency hygiene: Dependabot version updates, a weekly scheduled
  `cargo audit` / `cargo-deny` security workflow, and `scripts/check.sh` as
  the local gate (`CONTRIBUTING.md`).

[1.0.0]: https://github.com/rookiejet/jailbroker/releases/tag/1.0.0
