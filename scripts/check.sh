#!/bin/sh
#
# The local gate: the same checks CI runs, over the tree as it stands.
#
# Plain `cargo build` is never enough for a privileged daemon with a locked
# dependency tree. This runs the formatting check (nightly rustfmt, because
# .rustfmt.toml needs nightly options), clippy and documentation with warnings
# denied, the test suite against the locked versions, and the advisory,
# license, and source checks cargo-deny enforces. cargo-audit is run when it
# is installed; the scheduled security workflow always runs it.
#
# Usage: scripts/check.sh [--skip-audit]
#
# --skip-audit drops only the cargo-audit step. Everything else still runs.

set -eu

SKIP_AUDIT=0
while [ $# -gt 0 ]; do
	case "$1" in
	--skip-audit) SKIP_AUDIT=1; shift ;;
	*) printf 'check: unknown argument %s\n' "$1" >&2; exit 2 ;;
	esac
done

fail() {
	printf '\ncheck: %s failed\n' "$1" >&2
	exit 1
}

run() {
	what=$1
	shift
	printf '==> %s\n' "$what"
	"$@" || fail "$what"
}

run "formatting (nightly rustfmt)" cargo +nightly fmt --check
run "clippy" cargo clippy --locked --all-targets -- -D warnings
run "documentation" env RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items
run "tests" cargo test --locked

if command -v cargo-deny >/dev/null 2>&1; then
	run "cargo deny" cargo deny check advisories bans licenses sources
else
	printf '\ncheck: cargo-deny is not installed; the advisories/bans/licenses/sources check was\n'
	printf ' skipped. Install it with: cargo install cargo-deny --locked\n' >&2
	fail "cargo deny (not installed)"
fi

if [ "$SKIP_AUDIT" -eq 0 ]; then
	if command -v cargo-audit >/dev/null 2>&1; then
		run "cargo audit" cargo audit
	else
		printf '\ncheck: cargo-audit is not installed; the advisory check was skipped.\n'
		printf ' Install it with: cargo install cargo-audit --locked\n'
		printf ' Or drop this step explicitly: scripts/check.sh --skip-audit\n'
	fi
fi

printf '\ncheck: all checks passed\n'
