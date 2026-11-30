#!/usr/bin/env bash
# pkg/deb/build-deb.sh -- turn the release staging tree into a dpkg package.
#
#   pkg/deb/build-deb.sh <version> <deb-arch> <staging-root> <out-dir>
#
# The staging root is what scripts/package-release.sh installs: usr/ and etc/
# as they land under /, with the binaries already stripped. The package does
# not enable or start services; it only reloads systemd when a service file
# changes.
set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "usage: $0 <version> <deb-arch> <staging-root> <out-dir>" >&2
    exit 2
fi

version=$1
deb_arch=$2
root=$3
out=$4

case "$version" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "build-deb.sh: invalid version '$version'" >&2
    exit 2
    ;;
esac
case "$deb_arch" in
amd64 | arm64) ;;
*)
    echo "build-deb.sh: unsupported Debian architecture '$deb_arch'" >&2
    exit 2
    ;;
esac
[ -d "$root/usr/bin" ] || { echo "build-deb.sh: $root/usr/bin is missing" >&2; exit 1; }
[ -d "$root/etc/conf.d" ] || { echo "build-deb.sh: $root/etc/conf.d is missing" >&2; exit 1; }
command -v dpkg-deb >/dev/null || {
    echo "build-deb.sh: dpkg-deb is required (install dpkg)" >&2
    exit 1
}

mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pkg=$work/pkg
cp -a "$root/." "$pkg/"
mkdir -p "$pkg/DEBIAN"

installed_size=$(du -sk "$pkg/usr" "$pkg/etc" | awk '{sum += $1} END {print sum}')

cat > "$pkg/DEBIAN/control" <<EOF
Package: xdp-flowspec
Version: ${version}-1
Architecture: ${deb_arch}
Maintainer: mi2428 <mi2428@users.noreply.github.com>
Installed-Size: ${installed_size}
Depends: libc6 (>= 2.34), libgcc-s1
Suggests: gobgp
Section: net
Priority: optional
Homepage: https://github.com/mi2428/xdp-flowspec
Description: BGP FlowSpec data plane for Linux
 xdp-flowspec enforces RFC 8955 and RFC 8956 FlowSpec routes in XDP
 and TC eBPF programs.
 .
 It ships flowspec-agent, flowspecctl, the gobgpd adapter and the
 Prometheus exporter with their systemd units and /etc/conf.d examples.
EOF

cat > "$pkg/DEBIAN/conffiles" <<'EOF'
/etc/conf.d/flowspec-agent
/etc/conf.d/flowspec-gobgpd
EOF

cat > "$pkg/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl --system daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "$pkg/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
case "$1" in
remove | deconfigure)
    if [ -d /run/systemd/system ]; then
        systemctl --system stop \
            flowspec-agent.service \
            flowspec-gobgpd-adapter.service \
            flowspec-metrics.service \
            >/dev/null 2>&1 || true
    fi
    ;;
esac
exit 0
EOF

cat > "$pkg/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl --system daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$pkg/DEBIAN/postinst" "$pkg/DEBIAN/prerm" "$pkg/DEBIAN/postrm"

(
    cd "$pkg"
    find usr etc -type f -print0 | sort -z | xargs -0 md5sum
) > "$pkg/DEBIAN/md5sums"

deb="$out/xdp-flowspec_${version}-1_${deb_arch}.deb"
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$deb" >/dev/null

[ "$(dpkg-deb --field "$deb" Package)" = xdp-flowspec ] || {
    echo "build-deb.sh: unexpected package name in $deb" >&2
    exit 1
}
[ "$(dpkg-deb --field "$deb" Architecture)" = "$deb_arch" ] || {
    echo "build-deb.sh: unexpected architecture in $deb" >&2
    exit 1
}

echo "$deb"
