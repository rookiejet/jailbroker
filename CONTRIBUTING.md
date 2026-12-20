# Contributing

`jailbrokerd` is a privileged daemon. It mounts file systems and creates jails
as root. The local gate matches the one CI enforces.

## The local gate

```sh
cargo install cargo-deny cargo-audit --locked   # once
scripts/check.sh
```

`scripts/check.sh` runs the nightly formatting check (`.rustfmt.toml` sets
options that need nightly rustfmt), clippy and documentation with warnings
denied, the test suite against the locked dependency versions, and the
`cargo-deny` advisory, ban, license, and source checks in `deny.toml`.
`cargo audit` joins the run when present. `--skip-audit` drops that step.

The daemon builds for FreeBSD. It calls FreeBSD syscalls directly, so the
full build, lint, and test suite runs in a FreeBSD VM in CI
(`.github/workflows/ci.yaml`). `lab/acceptance.sh` drives a live daemon
installed as root instead. `lab/README.md` says what that run needs.

## Dependencies

Dependabot opens grouped minor/patch update PRs for crates and actions
weekly (`.github/dependabot.yml`). Merges stay manual. A security workflow
(`.github/workflows/security.yaml`) audits the locked tree weekly and on any
change to `Cargo.toml`, `Cargo.lock`, or `deny.toml`.

Do not hand-edit `Cargo.lock` to work around an advisory. Update the crate,
or record the exception in `deny.toml` with its reason and let the review
carry it. New direct dependencies need the same care as new code paths. The
bans check denies duplicate versions and wildcard requirements. The sources
check admits the crates.io registry and nothing else.
