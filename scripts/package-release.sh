#!/usr/bin/env bash
# scripts/package-release.sh -- build the release tarball and Debian package.
#
#   scripts/package-release.sh <version> <arch> <deb-arch> <out-dir>
#
# arch is x86_64 or aarch64; deb-arch is amd64 or arm64. The tarball's root is
# usr/ and etc/, so `sudo tar -C / -xzf <tarball>` installs it. The binaries
# are stripped: the workspace release profile keeps debug info, which turns the
# four binaries into roughly 250 MiB.
set -euo pipefail

if [ "$#" -ne 4 ]; then
    echo "usage: $0 <version> <arch> <deb-arch> <out-dir>" >&2
    exit 2
fi

version=$1
arch=$2
deb_arch=$3
out=$4

case "$version" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "package-release.sh: invalid version '$version'" >&2
    exit 2
    ;;
esac
case "$arch:$deb_arch" in
x86_64:amd64 | aarch64:arm64) ;;
*)
    echo "package-release.sh: unsupported arch/deb-arch pair '$arch:$deb_arch'" >&2
    exit 2
    ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
target_dir=${CARGO_TARGET_DIR:-target}
command -v strip >/dev/null || {
    echo "package-release.sh: strip is required (install binutils)" >&2
    exit 1
}

out=$(mkdir -p "$out" && cd "$out" && pwd)
stage=$out/root
rm -rf "$stage"
mkdir -p "$stage/usr/bin" "$stage/usr/lib/systemd/system" "$stage/etc/conf.d"
mkdir -p "$stage/usr/share/doc/xdp-flowspec"

for binary in flowspec-agent flowspecctl flowspec-gobgpd flowspec-metrics; do
    [ -x "$target_dir/release/$binary" ] || {
        echo "package-release.sh: $target_dir/release/$binary is missing; build it first" >&2
        exit 1
    }
    strip -o "$stage/usr/bin/$binary" "$target_dir/release/$binary"
    chmod 0755 "$stage/usr/bin/$binary"
done

for unit in systemd/*.service; do
    install -Dm644 "$unit" "$stage/usr/lib/systemd/system/$(basename "$unit")"
done
for conf in systemd/*.conf; do
    install -Dm644 "$conf" "$stage/etc/conf.d/$(basename "$conf" .conf)"
done

install -Dm644 README.md "$stage/usr/share/doc/xdp-flowspec/README.md"
install -Dm644 LICENSE-MIT "$stage/usr/share/doc/xdp-flowspec/LICENSE-MIT"
install -Dm644 LICENSE-GPL-2.0 "$stage/usr/share/doc/xdp-flowspec/LICENSE-GPL-2.0"
install -Dm644 pkg/deb/copyright "$stage/usr/share/doc/xdp-flowspec/copyright"
gzip -9n -c CHANGELOG.md > "$stage/usr/share/doc/xdp-flowspec/changelog.gz"

tarball=$out/xdp-flowspec-$version-$arch.tar.gz
tar --sort=name \
    --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" \
    -C "$stage" -czf "$tarball" .

bash pkg/deb/build-deb.sh "$version" "$deb_arch" "$stage" "$out"
echo "$tarball"
