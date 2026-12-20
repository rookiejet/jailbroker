#!/bin/sh
#
# Stage one release's install tree and write its assets.
#
# Usage: scripts/stage-pkg.sh <version> <abi> <binary> <outdir>
#
#   <version>   package version, without a leading v (1.0.0)
#   <abi>       FreeBSD ABI label for the package manifest (FreeBSD:14:amd64)
#   <binary>    path to the jailbrokerd binary for this ABI
#   <outdir>    directory the .pkg and the binary tarball are written to
#
# The staging directory is laid out like a root file system, because pkg
# create reads paths relative to it. pkg create takes the manifest and the
# plist from a metadata directory; the package name comes from the manifest.
# The configuration ships through @config: the shipped .sample file becomes
# /usr/local/etc/jailbroker.conf on first install, and an upgrade leaves an
# operator's edited file untouched, putting the new default beside it. The
# package script creates the
# jailbroker group when it is missing. The daemon refuses to start without
# that group, so `pkg add` alone should leave a host ready to configure.
# The script runs as root at install time.
#
# pkg create writes jailbroker-<version>.pkg. This script renames it to
# jailbroker-<version>-<arch>.pkg so the x86_64 and aarch64 assets can sit
# side by side in one release without colliding.
#
# Outputs in <outdir>:
#   jailbroker-<version>-<arch>.pkg
#   jailbroker-<version>-freebsd-<arch>.tar.gz

set -eu

VERSION=$1
ABI=$2
BINARY=$3
OUT=$4

ARCH=$(printf '%s' "$ABI" | cut -d: -f3)
case "$ARCH" in
amd64) ;;
aarch64) ;;
*) printf 'stage-pkg: unknown ABI %s\n' "$ABI" >&2; exit 2 ;;
esac

ROOT=$(mktemp -d /tmp/jailbroker-stage.XXXXXX)
META=$(mktemp -d /tmp/jailbroker-meta.XXXXXX)
TARDIR=$(mktemp -d /tmp/jailbroker-tar.XXXXXX)
trap 'rm -rf "$ROOT" "$META" "$TARDIR"' EXIT INT TERM

mkdir -p "$ROOT/usr/local/sbin" "$ROOT/usr/local/etc/rc.d" \
	"$ROOT/usr/local/share/doc/jailbroker/docs" \
	"$META" "$OUT"
install -m 0755 "$BINARY" "$ROOT/usr/local/sbin/jailbrokerd"
install -m 0755 rc.d/jailbroker "$ROOT/usr/local/etc/rc.d/jailbroker"
install -m 0644 jailbroker.conf "$ROOT/usr/local/etc/jailbroker.conf.sample"
install -m 0644 README.md LICENSE "$ROOT/usr/local/share/doc/jailbroker/"
install -m 0644 docs/api.md docs/design.md docs/operator.md \
	"$ROOT/usr/local/share/doc/jailbroker/docs/"

cat >"$META/+MANIFEST" <<EOF
name: jailbroker
version: "$VERSION"
origin: sysutils/jailbroker
comment: "Privileged broker that runs a command in a FreeBSD jail"
desc: "jailbrokerd runs a command inside a FreeBSD jail for an unprivileged client over a unix socket. The client names a confinement level and a mount plan. The daemon checks the plan against the operator policy in jailbroker.conf, builds the jail from nullfs mounts, and runs the command with the caller's own uid and groups."
www: "https://github.com/rookiejet/jailbroker"
maintainer: "Mazin Fadl <mazen@illumed.net>"
abi: "$ABI"
arch: "$ARCH"
prefix: "/usr/local"
licenselogic: "single"
licenses: [ "ISC" ]
EOF

cat >"$META/+plist" <<'EOF'
@config etc/jailbroker.conf.sample
sbin/jailbrokerd
etc/rc.d/jailbroker
share/doc/jailbroker/README.md
share/doc/jailbroker/LICENSE
share/doc/jailbroker/docs/api.md
share/doc/jailbroker/docs/design.md
share/doc/jailbroker/docs/operator.md
EOF

cat >"$META/+scripts" <<'EOF'
#!/bin/sh
case "$2" in
PRE-INSTALL)
	if ! getent group jailbroker >/dev/null; then
		pw groupadd jailbroker || exit 1
	fi
	;;
esac
exit 0
EOF
chmod 0755 "$META/+scripts"

pkg create -r "$ROOT" -m "$META" -p "$META/+plist" -o "$OUT"
mv "$OUT/jailbroker-$VERSION.pkg" "$OUT/jailbroker-$VERSION-$ARCH.pkg"

mkdir -p "$TARDIR/jailbroker-$VERSION"
cp -R "$ROOT/usr" "$TARDIR/jailbroker-$VERSION/"
tar -czf "$OUT/jailbroker-$VERSION-freebsd-$ARCH.tar.gz" -C "$TARDIR" "jailbroker-$VERSION"

printf 'staged jailbroker %s (%s)\n' "$VERSION" "$ABI"
