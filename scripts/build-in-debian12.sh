#!/usr/bin/env bash
# scripts/build-in-debian12.sh -- the release build environment.
#
# The release workflow runs this as root inside a native debian:12 container on
# each architecture, so the shipped binaries are linked against the Debian 12
# glibc and the build does not depend on the runner's distribution. Everything
# the build needs (the pinned toolchain, rust-src, the static bpf-linker and the
# vendored protoc) is installed here.
set -euo pipefail

: "${VERSION:?VERSION is required}"
: "${ARCH:?ARCH is required}"
: "${DEB_ARCH:?DEB_ARCH is required}"

case "$VERSION" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "build-in-debian12.sh: invalid VERSION '$VERSION'" >&2
    exit 2
    ;;
esac
case "$ARCH:$DEB_ARCH" in
x86_64:amd64 | aarch64:arm64) ;;
*)
    echo "build-in-debian12.sh: unsupported ARCH:DEB_ARCH '$ARCH:$DEB_ARCH'" >&2
    exit 2
    ;;
esac
if [ "$(uname -m)" != "$ARCH" ]; then
    echo "build-in-debian12.sh: container is $(uname -m), expected $ARCH" >&2
    exit 1
fi
if [ "$(dpkg --print-architecture)" != "$DEB_ARCH" ]; then
    echo "build-in-debian12.sh: dpkg architecture is $(dpkg --print-architecture), expected $DEB_ARCH" >&2
    exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
    ca-certificates curl build-essential zstd xz-utils binutils

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs |
    sh -s -- -y --default-toolchain none --profile minimal
# shellcheck disable=SC1091
. "$HOME/.cargo/env"

channel=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
if [ -z "$channel" ]; then
    echo "build-in-debian12.sh: no channel pinned in rust-toolchain.toml" >&2
    exit 1
fi
rustup toolchain install "$channel" --profile minimal --component rust-src

mkdir -p "$HOME/.local/bin" /tmp/bpf-linker
curl -fsSL --retry 5 -o /tmp/bpf-linker.tar.zst \
    "https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-$ARCH-unknown-linux-musl.tar.zst"
case "$ARCH" in
aarch64) bpf_linker_sha=248e25f5c6a7242b054bd8f705470abb7a5a79b2b7c07df347c5d7049b783452 ;;
x86_64) bpf_linker_sha=0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410 ;;
esac
printf '%s  %s\n' "$bpf_linker_sha" /tmp/bpf-linker.tar.zst | sha256sum -c -
tar --zstd -xf /tmp/bpf-linker.tar.zst -C /tmp/bpf-linker
binary=$(find /tmp/bpf-linker -type f -name bpf-linker -print -quit)
if [ -z "$binary" ]; then
    echo "build-in-debian12.sh: the bpf-linker archive has no binary" >&2
    exit 1
fi
install -m 0755 "$binary" "$HOME/.local/bin/bpf-linker"
export PATH="$HOME/.local/bin:$PATH"
bpf-linker --version

export CARGO_TARGET_DIR=/tmp/fs-target
cargo build --release --locked \
    -p flowspec-agent -p flowspec-ctl -p flowspec-gobgp -p flowspec-metrics

bash scripts/package-release.sh "$VERSION" "$ARCH" "$DEB_ARCH" dist

dpkg -i "dist/xdp-flowspec_${VERSION}-1_${DEB_ARCH}.deb"
dpkg-query -W -f='${Package} ${Version} ${Architecture}\n' xdp-flowspec
dpkg-query -W -f='${Conffiles}\n' xdp-flowspec
flowspecctl --version
flowspec-agent --help >/dev/null
flowspec-gobgpd --help >/dev/null
flowspec-metrics --help >/dev/null

max_glibc=$(objdump -T /usr/bin/flowspec-agent |
    grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1)
echo "flowspec-agent requires at most ${max_glibc}"

mkdir -p /tmp/root
tar -C /tmp/root -xzf "dist/xdp-flowspec-${VERSION}-${ARCH}.tar.gz"
test -x /tmp/root/usr/bin/flowspec-agent
test -f /tmp/root/etc/conf.d/flowspec-agent

dpkg -r xdp-flowspec
ls -l dist
