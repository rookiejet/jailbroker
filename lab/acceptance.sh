#!/bin/sh
#
# The acceptance run: drive a live daemon by hand and check what the design says has to hold.
#
# It needs a daemon already running as root over a socket the caller can reach, and it does not build
# one: `docs/operator.md` has the configuration, and the rc script starts it. The plans below are the
# ones a client renders, written out; `jbsession` is the client.
#
# The paths it names come from the daemon's own prefix list, since the configuration is the operator's
# and a battery that spelled out one host's directories would only fit that host. The policy does
# have to admit the checkout read-write, because that is where the workspace session writes; when it
# does not, those checks are skipped with a note rather than failing.
#
# What it checks, in order:
#   the probe                version, levels, prefixes
#   a read-level session     runs as the caller, the base is complete, the masks and the denial hold
#   mount points             a path with something mounted on it is the host's own inside the jail
#   a workspace session      the writable root takes writes, the read-only base does not, no escape
#   a refusal                a writable root the policy does not admit is refused by name
#   a cancel                 the exit status says canceled and no process is left behind
#   teardown                 no jail, no mount and no tree are left once the connection closes
#   the compartment          two processes, the one a client reaches unprivileged and in capability
#                            mode, and the doer holding nothing a client wrote
#   a stop                   the session is taken apart when the daemon is stopped
#   the sweep                a leftover jail is removed by the next start
#
# `kern.trap_enotcap=1` makes a capability violation fatal rather than an error, which is the
# strongest way to check that the process a client reaches never goes looking for a path: it needs a
# root shell to arm, and this script reports whether it is armed. With it armed, every session check
# below would fail if the parser reached outside the descriptors it was handed.
#
# Usage: lab/acceptance.sh [--socket <path>] [--root <path>] [--jbsession <path>] [--skip-restart]
#
# --root names the daemon's configured root prefix, which the teardown and sweep checks read the
# mount table against. It defaults to the shipped file's path; a daemon configured elsewhere
# needs it named, or those checks would read the wrong tree.
#
# The last two checks stop and start the daemon, so they need the service command; --skip-restart
# leaves the running daemon alone. `sudo -b` is used rather than a plain `sudo`: sudo waits for the
# whole session of the command it runs, and the daemon's supervisor is that session, so a plain
# `sudo service jailbroker start` would hold the caller until the daemon exits.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SOCKET=/var/run/jailbroker.sock
JBSESSION=$SCRIPT_DIR/../target/release/examples/jbsession
ROOT=/var/db/jailbroker
SERVICE=jailbroker
WORK=$(mktemp -d /tmp/jailbroker-acceptance.XXXXXX)
FAILURES=0
REPORTED=0

cleanup() {
	status=$?
	if [ "$status" -ne 0 ] && [ "$REPORTED" -eq 0 ]; then
		printf '\nacceptance: aborted with status %s, %s check(s) failed before that\n' \
			"$status" "$FAILURES" >&2
	fi
	rm -rf "$WORK"
	return 0
}
trap cleanup EXIT

pass() { printf 'PASS  %s\n' "$1"; }
fail() {
	printf 'FAIL  %s\n' "$1"
	FAILURES=$((FAILURES + 1))
	REPORTED=1
}

# check <what> <expected substring> <output>
check() {
	what=$1
	expected=$2
	output=$3
	if printf '%s' "$output" | grep -qF -- "$expected"; then
		pass "$what"
	else
		fail "$what"
		printf '        wanted: %s\n' "$expected"
		printf '        got:    %s\n' "$(printf '%s' "$output" | head -20)"
	fi
}

# not_checked <what> <must be absent substring> <output>
not_checked() {
	what=$1
	absent=$2
	output=$3
	if printf '%s' "$output" | grep -qF -- "$absent"; then
		fail "$what"
		printf '        unwanted: %s\n' "$absent"
	else
		pass "$what"
	fi
}

mounts_under() {
	mount -p | awk -v root="$1" 'index($2, root "/") == 1 { print $2 }'
}

while [ $# -gt 0 ]; do
	case "$1" in
	--socket)
		SOCKET=$2
		shift 2
		;;
	--root)
		ROOT=$2
		shift 2
		;;
	--jbsession)
		JBSESSION=$2
		shift 2
		;;
	--skip-restart)
		SKIP_RESTART=1
		shift
		;;
	*) printf 'acceptance: unknown argument %s\n' "$1" >&2; exit 2 ;;
	esac
done

[ -x "$JBSESSION" ] || { printf 'acceptance: no jbsession at %s\n' "$JBSESSION" >&2; exit 2; }
SESSION="$JBSESSION --socket $SOCKET"
CALLER=$(id -un)
CALLER_UID=$(id -u)
# The daemon resolves every path in a plan, so a plan written with a symlinked home arrives there:
# this is the directory the jail's working directory has to be.
CALLER_HOME=$(cd "$(getent passwd "$CALLER_UID" | cut -d: -f6)" && pwd -P)
# The checkout is what the workspace checks write into, and the daemon resolves every path in a plan,
# so the path this script names is the resolved one.
WORKSPACE=$(cd "$SCRIPT_DIR/.." && pwd -P)

printf 'jailbroker acceptance, %s on %s\n' "$CALLER" "$(uname -sr)"
printf 'socket %s, jbsession %s\n\n' "$SOCKET" "$JBSESSION"

# ------------------------------------------------------------------ the probe

step=$(timeout 20 $SESSION probe)
check "the probe reports the version it speaks" '"v":1' "$step"
check "the probe reports both levels" '"levels":["read","workspace"]' "$step"
check "the probe reports the configured prefixes" '"prefixes":' "$step"

# The paths below are the operator's, so the ones this script needs come from the probe's own prefix
# list rather than from the host it happens to run on. `prefixes <mode>` prints each path the probe
# reports at that mode, and the denial check uses the first path the policy denies, if it denies one.
prefixes() {
	printf '%s' "$step" | grep -o "{\"path\":\"[^\"]*\",\"mode\":\"$1\"}" |
		sed "s/^{\"path\":\"//; s/\",\"mode\":\"$1\"}$//"
}

# Whether a path is under a prefix the policy grants read-write, which is the daemon's own test for
# the plan entries below.
admitted_rw() {
	for path in $(prefixes rw); do
		case "$1/" in
		"$path"/*) return 0 ;;
		esac
	done
	return 1
}

denied_path=$(prefixes none | head -1)
denied_paths=$(prefixes none)

# Whether the policy denies a path. A path covered by more than one prefix is decided by the longest
# match, so this is exact only when a single denial covers it, which is what it is used for: a
# candidate that a denial covers is skipped rather than reported.
denied_by_policy() {
	for path in $denied_paths; do
		case "$1/" in
		"$path"/*) return 0 ;;
		esac
	done
	return 1
}

# A path the policy admits read-only rather than read-write, for the refusal check below: the shipped
# policy is not the only one a daemon may be running, so which path that is comes from the probe.
refusal_path() {
	for path in $(prefixes ro); do
		for candidate in "${path%/}/etc" "${path%/}/var"; do
			case "$candidate" in
			/) continue ;;
			esac
			[ -d "$candidate" ] || continue
			denied_by_policy "$candidate" && continue
			admitted_rw "$candidate" && continue
			printf '%s\n' "$candidate"
			return 0
		done
	done
	return 1
}

# ------------------------------------------------------------------ the compartment

# The daemon is two processes, and the one a client reaches must be unable to act on what it reads.
# `ps` is the kernel's answer about who they are; the capability-mode line is the parser's own, and
# it comes from the kernel asking itself whether it entered.
processes=$(sudo -n /bin/ps -o user,pid,args -ax 2>/dev/null | grep '[j]ailbrokerd --config' || true)
count=$(printf '%s\n' "$processes" | grep -c . || true)
if [ "$count" -eq 2 ]; then
	pass "the daemon is two processes"
else
	fail "the daemon is two processes ($count found)"
	printf '        got: %s\n' "$processes"
fi
if printf '%s\n' "$processes" | grep -q '^nobody .*jailbrokerd'; then
	pass "the process a client reaches runs as nobody"
else
	fail "the process a client reaches runs as nobody"
	printf '        got: %s\n' "$processes"
fi
if printf '%s\n' "$processes" | grep -q '^root .*jailbrokerd'; then
	pass "the process that may mount runs as root"
else
	fail "the process that may mount runs as root"
fi

# The daemon's log lines carry the pid of the `daemon(8)` that supervises it, so the lines that
# belong to the daemon running now are the ones carrying today's supervisor. Reading the last few
# lines instead would let a daemon that started hours ago answer for a parser that never came up.
# The `d` is bracketed so the pattern does not match the `sed` running it: that process is in the
# pipeline's own `ps` output, its arguments carry the pattern text, and `head -1` would then take
# its pid instead of the supervisor's — the three capability-mode checks below failed that way.
supervisor=$(sudo -n /bin/ps -o pid,args -ax 2>/dev/null |
	sed -n 's/^[[:space:]]*\([0-9][0-9]*\) .*daemon: .*jailbroker[d].*/\1/p' | head -1)
if [ -n "$supervisor" ]; then
	daemon_log=$(sudo -n /usr/bin/grep -h "jailbroker\[$supervisor\]" /var/log/messages 2>/dev/null || true)
else
	daemon_log=""
	printf '(no daemon(8) supervises this daemon, so there are no log lines to read)\n'
fi
check "the parser says it is in capability mode" 'capability mode with 5 descriptor(s)' "$daemon_log"
check "with the listening socket among its descriptors" '(the listening socket)' "$daemon_log"
check "and the link to the doer among them" '(the link to the doer)' "$daemon_log"

trap_state=$(sysctl -n kern.trap_enotcap 2>/dev/null || echo unknown)
if [ "$trap_state" = 1 ]; then
	printf '(kern.trap_enotcap is armed, so a parser that reached for a path would have died)\n'
else
	printf '(kern.trap_enotcap is %s: a capability violation is an error rather than fatal. Arm it\n' \
		"$trap_state"
	printf ' in a root shell and run this again for the stronger check: sysctl kern.trap_enotcap=1)\n'
fi

# ------------------------------------------------------------------ a read session

cat >"$WORK/read.json" <<EOF
{
  "level": "read",
  "cwd": "$CALLER_HOME",
  "base": "/",
  "masks": [
    {"path": "/tmp", "mode": "1777", "owner": "$CALLER"},
    {"path": "/run", "mode": "0755", "owner": "root"}
  ],
  "writable": [],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin:/usr/local/bin"},
  "argv": ["/bin/sh", "-c", "echo caller=\$(id -un); echo uid=\$(id -u); echo cwd=\$PWD; test -z \"\$(touch /usr/jb-refused 2>&1)\" && echo BASE-WRITABLE || echo base-read-only; touch /tmp/jb-scratch && echo scratch-writable; echo host-tmp:\$(ls /tmp/jb-host-marker 2>&1); echo denied:\$(ls ${denied_path:-/} 2>&1 | head -1); echo mounts:\$(mount | wc -l); echo proc:\$(ls /proc/curproc >/dev/null 2>&1 && echo yes || echo no)"]
}
EOF
printf 'host-tmp-present\n' >/tmp/jb-host-marker
out=$(timeout 120 $SESSION run "$WORK/read.json" 2>&1 || true)
rm -f /tmp/jb-host-marker /tmp/jb-scratch
check "a read session runs as the caller" "caller=$CALLER" "$out"
check "and with the caller's own uid" "uid=$CALLER_UID" "$out"
check "the working directory is the one asked for" "cwd=$CALLER_HOME" "$out"
check "the read-only base refuses a write" "base-read-only" "$out"
check "the masked /tmp is scratch the caller can write" "scratch-writable" "$out"
check "the host's /tmp is not the jail's" "host-tmp:ls: /tmp/jb-host-marker: No such file or directory" "$out"
if [ -n "$denied_path" ]; then
	check "the operator's denied path is absent" "denied:ls: $denied_path: No such file or directory" "$out"
else
	printf '(the policy denies no path, so the denial check was skipped)\n'
fi
check "the jail cannot read its own mount table" "mounts: 1" "$out"
check "the jail has its own procfs" "proc:yes" "$out"

# ------------------------------------------------------------------ mount points

# A `nullfs` mount does not cross into a file system mounted below the directory it mounts, so the
# expansion mounts each such path on its own. What that is worth is checked the only way it can be:
# the host's own listing of a mount point against the jail's. The candidates come from the host's
# mount table, and one the policy denies, one under the daemon's own root, one the jail has a view of
# its own (devfs, procfs), or one that is empty on the host, would prove nothing either way. A file
# system whose listing describes whoever reads it is left out for the same reason: a `procfs` inside
# another jail lists that jail's processes on the host and this one's inside the jail. A plan carries
# 4096 bytes to a string, so a host with several hundred mount points is sampled: every stride-th one,
# which keeps the shallow ones the sample's first entries.
candidates=$(mount -p |
	awk '$2 != "/" && !($3 ~ /^(devfs|fdescfs|procfs|linprocfs|linsysfs)$/) { print $2 }' |
	while IFS= read -r path; do
	case "$path" in
	/dev | /dev/* | /proc | /proc/* | /sys | /sys/*) continue ;;
	esac
	case "$path/" in
	"$ROOT"/*) continue ;;
	esac
	[ -d "$path" ] || continue
	denied_by_policy "$path" && continue
	[ -n "$(ls -A "$path" 2>/dev/null)" ] && printf '%s\n' "$path"
done)
total=$(printf '%s\n' "$candidates" | grep -c . || true)
if [ "$total" -gt 0 ]; then
	stride=$(((total + 24) / 25))
	mount_points=$(printf '%s\n' "$candidates" | awk -v stride="$stride" 'NR % stride == 1' | head -25)
	# One line, because the command below carries them inside a JSON string.
	listed=$(printf '%s\n' "$mount_points" | tr '\n' ' ')
	cat >"$WORK/mounts.json" <<EOF
{
  "level": "read",
  "cwd": "$CALLER_HOME",
  "base": "/",
  "masks": [],
  "writable": [],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin"},
  "argv": ["/bin/sh", "-c", "for d in $listed; do printf '%s: ' \"\$d\"; ls -A \"\$d\" | sort | md5; done"]
}
EOF
	out=$(timeout 120 $SESSION run "$WORK/mounts.json" 2>&1 || true)
	missing=
	for path in $mount_points; do
		want="$(printf '%s: ' "$path"; ls -A "$path" | sort | md5)"
		printf '%s' "$out" | grep -qF -- "$want" || missing="$missing $path"
	done
	if [ -z "$missing" ]; then
		pass "a mount point under a mounted directory is the host's own"
	else
		fail "a mount point under a mounted directory is the host's own"
		printf '        not the host listing:%s\n' "$missing"
		printf '        got: %s\n' "$(printf '%s' "$out" | head -20)"
	fi
	printf '(checked %s of %s mount point(s))
' \
		"$(printf '%s\n' "$mount_points" | grep -c .)" "$total"
else
	printf '(no mount point the policy admits has anything in it, so the mount-point check was skipped)\n'
fi

# ------------------------------------------------------------------ a jail is not a client

# A command inside a jail the daemon built has the caller's uid and groups, so the only thing that
# tells it from a client is the jail, and the daemon refuses a request that comes from inside one.
# The plan below leaves the daemon's socket where the base brought it, which is where a client's plan
# puts it too unless it masks the whole directory, and the command in the jail drives the client at
# the socket. A refusal rather than a second jail is the answer this checks for.
cat >"$WORK/nested.json" <<EOF
{
  "level": "read",
  "cwd": "/",
  "base": "/",
  "masks": [],
  "writable": [],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin"},
  "argv": ["/bin/true"]
}
EOF
cat >"$WORK/nested-outer.json" <<EOF
{
  "level": "read",
  "cwd": "/",
  "base": "/",
  "masks": [],
  "writable": [],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin"},
  "argv": ["/bin/sh", "-c", "$JBSESSION run $WORK/nested.json --socket $SOCKET 2>&1"]
}
EOF
out=$(timeout 120 $SESSION run "$WORK/nested-outer.json" 2>&1 || true)
check "a command inside a jail is not given a second one" "a jail this daemon built" "$out"
check "and the refusal is the daemon's own, by kind" "error: policy: the request came from inside" "$out"

# ------------------------------------------------------------------ a workspace session

# The two checks below need a tree the policy admits read-write and that the caller can write on the
# host, which is what the checkout is. A policy that names no such tree is the operator's answer, so
# the checks are skipped with a note rather than reported as failures of the battery.
if admitted_rw "$WORKSPACE"; then
	cat >"$WORK/workspace.json" <<EOF
{
  "level": "workspace",
  "cwd": "$WORKSPACE",
  "base": "/",
  "masks": [{"path": "/tmp", "mode": "1777", "owner": "$CALLER"}],
  "writable": ["$WORKSPACE"],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin:/usr/local/bin"},
  "argv": ["/bin/sh", "-c", "touch .jb-acceptance && rm .jb-acceptance && echo root-writable; (touch /usr/jb-refused && echo BASE-WRITABLE) 2>&1 | tail -1; (jail -c name=jb-escape path=/ persist && echo JAILED) 2>&1 | tail -1; ls $ROOT 2>&1 | tail -1"]
}
EOF
	out=$(timeout 120 $SESSION run "$WORK/workspace.json" 2>&1 || true)
	check "a workspace session writes in its writable root" "root-writable" "$out"
	check "the read-only base refuses a write there too" "Permission denied" "$out"
	not_checked "the jail cannot create another jail" "JAILED" "$out"
	check "the daemon's own prefix is out of reach" "Permission denied" "$out"
else
	printf '(the policy admits %s at ro only, so the workspace checks were skipped)\n' "$WORKSPACE"
fi

# ------------------------------------------------------------------ a refusal

# A writable root the policy admits read-only rather than read-write: what is asked for is `rw`,
# which the policy refuses, and the refusal has to name the path it refused. The operator's policy
# decides which path that is, so it comes from the probe's prefix list rather than from the sample file.
refused=$(refusal_path || true)
if [ -n "$refused" ]; then
	cat >"$WORK/refused.json" <<EOF
{
  "level": "workspace",
  "cwd": "$WORKSPACE",
  "base": "/",
  "masks": [],
  "writable": ["$refused"],
  "hidden": [],
  "env": {},
  "argv": ["/bin/sh", "-c", "true"]
}
EOF
	out=$(timeout 60 $SESSION run "$WORK/refused.json" 2>&1 || true)
	check "a writable root the policy does not admit is refused by name" \
		"prefix policy refuses $refused at rw" "$out"
	not_checked "the refusal is not a mount" "started:" "$out"
else
	printf '(the policy grants every path it admits read-write, so the refusal check was skipped)\n'
fi

# ------------------------------------------------------------------ a cancel

cat >"$WORK/long.json" <<EOF
{
  "level": "read",
  "cwd": "$CALLER_HOME",
  "base": "/",
  "masks": [],
  "writable": [],
  "hidden": [],
  "env": {"PATH": "/bin:/usr/bin"},
  "argv": ["/bin/sh", "-c", "sleep 300"]
}
EOF
set +e
out=$(timeout 60 $SESSION run "$WORK/long.json" --cancel-after 3 2>&1)
set -e
check "a cancelled request reports the signal" "exit: status 137 (canceled)" "$out"
sleep 1
left=$(sudo -n /bin/ps ax -o args 2>/dev/null | grep -c '[s]leep 300' || true)
if [ "$left" -eq 0 ]; then
	pass "a cancelled request leaves no process behind"
else
	fail "a cancelled request leaves no process behind ($left left)"
fi

# ------------------------------------------------------------------ teardown

sleep 3
jails=$(jls name 2>/dev/null | grep -c '^jb-' || true)
if [ "$jails" -eq 0 ]; then
	pass "no jail is left once the connection closes"
else
	fail "no jail is left once the connection closes ($jails left)"
fi
left=$(mounts_under "$ROOT" | wc -l | tr -d ' ')
if [ "$left" -eq 0 ]; then
	pass "no mount is left under the root prefix"
else
	fail "no mount is left under the root prefix ($left left)"
fi

# ------------------------------------------------------------------ a stop and the sweep

if [ "${SKIP_RESTART:-0}" = 1 ]; then
	printf '\n(the stop and sweep checks were skipped)\n'
else
	# A session left open when the daemon is stopped: the parser dies, the doer reads the end of the
	# link and takes the session apart, so a stop leaves neither a jail nor a mount behind. This used
	# to need the next start to clear; the sweep is for a daemon that was killed outright.
	timeout 120 $SESSION run "$WORK/long.json" >"$WORK/left-behind.out" 2>&1 &
	client=$!
	sleep 12
	before=$(mounts_under "$ROOT" | wc -l | tr -d ' ')
	sudo -n -b service "$SERVICE" onestop >/dev/null 2>&1 || true
	wait "$client" 2>/dev/null || true
	sleep 3
	after=$(mounts_under "$ROOT" | wc -l | tr -d ' ')
	left=$(jls name 2>/dev/null | grep -c '^jb-' || true)
	if [ "$before" -gt 0 ] && [ "$after" -eq 0 ] && [ "$left" -eq 0 ]; then
		pass "a stop takes the session apart ($before mount(s) -> $after, $left jail(s))"
	else
		fail "a stop takes the session apart (before $before, after $after, jails $left)"
	fi

	# What the sweep is for is a daemon that was killed rather than stopped, and the one leftover
	# this battery can plant without a root shell is a jail: `jail` is in the operator's sudo rule,
	# and a jail whose path is under the root prefix is exactly what the sweep looks for.
	if sudo -n /usr/sbin/jail -c name=jb-leftover path="$ROOT" host.hostname=jb-leftover persist \
		2>>"$WORK/plant.out"; then
		sudo -n -b service "$SERVICE" onestart >/dev/null 2>&1 || true
		tries=0
		while [ "$tries" -lt 30 ]; do
			if timeout 5 $SESSION probe >/dev/null 2>&1; then
				break
			fi
			tries=$((tries + 1))
			sleep 1
		done
		swept=$(jls name 2>/dev/null | grep -c '^jb-leftover' || true)
		# The daemon that swept is the one the start above brought up, so its lines are the ones
		# carrying the supervisor that is running now. The `d` is bracketed for the reason the
		# extraction above gives.
		supervisor=$(sudo -n /bin/ps -o pid,args -ax 2>/dev/null |
			sed -n 's/^[[:space:]]*\([0-9][0-9]*\) .*daemon: .*jailbroker[d].*/\1/p' | head -1)
		said=$(sudo -n /usr/bin/grep -h "jailbroker\[$supervisor\]" /var/log/messages 2>/dev/null |
			grep -c 'sweep: removing the jail jb-leftover' || true)
		if [ "$swept" -eq 0 ] && [ "$said" -ge 1 ]; then
			pass "the next start removes a jail the daemon did not build"
		else
			fail "the next start removes a leftover jail (left $swept, mentioned $said)"
		fi
	else
		printf '(the leftover-jail check needs the jail command in the operator sudo rule)\n'
		sed 's/^/        /' "$WORK/plant.out" 2>/dev/null || true
		sudo -n -b service "$SERVICE" onestart >/dev/null 2>&1 || true
		tries=0
		while [ "$tries" -lt 30 ]; do
			if timeout 5 $SESSION probe >/dev/null 2>&1; then
				break
			fi
			tries=$((tries + 1))
			sleep 1
		done
	fi
fi

printf '\n'
if [ "$FAILURES" -eq 0 ]; then
	printf 'acceptance: all checks passed\n'
else
	printf 'acceptance: %s check(s) failed\n' "$FAILURES"
	exit 1
fi
