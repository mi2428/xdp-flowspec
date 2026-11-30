#!/usr/bin/env bash
# scripts/aur-publish.sh -- publish xdp-flowspec and xdp-flowspec-bin to the AUR.
#
#   scripts/aur-publish.sh --version 0.9.2 --sums SHA256SUMS [--dry-run]
#
# The release workflow calls this inside an Arch container after the draft
# assets exist. A maintainer can run it from an Arch host after setting
# AUR_SSH_KEY (default: ~/.ssh/aur). The source package points at the git tag;
# the -bin package's checksums come from the release's SHA256SUMS.
#
# Dry run: build both package trees and their .SRCINFO files without touching
# the network or pushing.
set -euo pipefail

usage() {
    local status=${1:-2}
    cat >&2 <<'EOF'
usage: aur-publish.sh --version <version> --sums <SHA256SUMS> [--dry-run] [--work <dir>]
EOF
    exit "$status"
}

version=
sums=
dry_run=0
work=
while [ "$#" -gt 0 ]; do
    case "$1" in
    --version)
        [ "$#" -ge 2 ] || usage
        version=$2
        shift 2
        ;;
    --sums)
        [ "$#" -ge 2 ] || usage
        sums=$2
        shift 2
        ;;
    --dry-run)
        dry_run=1
        shift
        ;;
    --work)
        [ "$#" -ge 2 ] || usage
        work=$2
        shift 2
        ;;
    -h | --help)
        usage 0
        ;;
    *)
        echo "aur-publish.sh: unknown argument '$1'" >&2
        usage
        ;;
    esac
done

[ -n "$version" ] || usage
[ -n "$sums" ] || usage
case "$version" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "aur-publish.sh: invalid version '$version'" >&2
    exit 2
    ;;
esac
[ -f "$sums" ] || {
    echo "aur-publish.sh: $sums is not a file" >&2
    exit 1
}
if [ "$(id -u)" -eq 0 ]; then
    echo "aur-publish.sh: run as a non-root user; makepkg refuses to run as root" >&2
    exit 1
fi
command -v makepkg >/dev/null || {
    echo "aur-publish.sh: makepkg is required (run this in an Arch container)" >&2
    exit 1
}

root=$(cd "$(dirname "$0")/.." && pwd)
[ -f "$root/pkg/PKGBUILD" ] || {
    echo "aur-publish.sh: $root/pkg/PKGBUILD is missing" >&2
    exit 1
}
[ -f "$root/pkg/PKGBUILD-bin.in" ] || {
    echo "aur-publish.sh: $root/pkg/PKGBUILD-bin.in is missing" >&2
    exit 1
}
grep -qx "pkgver=$version" "$root/pkg/PKGBUILD" || {
    echo "aur-publish.sh: pkg/PKGBUILD does not carry pkgver=$version" >&2
    exit 1
}

sum_for() {
    awk -v file="$1" '
        $2 == file { print $1; found = 1 }
        END { if (!found) exit 1 }
    ' "$sums"
}
x86_64_sum=$(sum_for "xdp-flowspec-$version-x86_64.tar.gz") || {
    echo "aur-publish.sh: no x86_64 tarball checksum for $version in $sums" >&2
    exit 1
}
aarch64_sum=$(sum_for "xdp-flowspec-$version-aarch64.tar.gz") || {
    echo "aur-publish.sh: no aarch64 tarball checksum for $version in $sums" >&2
    exit 1
}

created_work=0
if [ -z "$work" ]; then
    work=$(mktemp -d)
    created_work=1
fi
mkdir -p "$work"
cleanup() {
    if [ "$created_work" -eq 1 ]; then
        rm -rf "$work"
    fi
}
trap cleanup EXIT

known_hosts=$work/known_hosts
printf '%s\n' 'aur.archlinux.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEuBKrPzbawxA/k2g6NcyV5jmqwJ2s+zpgZGZ7tpLIcN' > "$known_hosts"

ssh_key=${AUR_SSH_KEY:-}
if [ "$dry_run" -eq 0 ]; then
    [ -n "$ssh_key" ] || {
        echo "aur-publish.sh: set AUR_SSH_KEY (or pass --dry-run)" >&2
        exit 1
    }
    [ -f "$ssh_key" ] || {
        echo "aur-publish.sh: AUR_SSH_KEY=$ssh_key is not a file" >&2
        exit 1
    }
    key_copy=$work/aur_key
    cp "$ssh_key" "$key_copy"
    chmod 600 "$key_copy"
    cat > "$work/ssh_config" <<EOF
Host aur.archlinux.org
    IdentityFile $key_copy
    IdentitiesOnly yes
    BatchMode yes
    ConnectTimeout 15
    StrictHostKeyChecking yes
    UserKnownHostsFile $known_hosts
EOF
    export GIT_SSH_COMMAND="ssh -F $work/ssh_config"
    export GIT_TERMINAL_PROMPT=0
fi

git_name=${AUR_GIT_NAME:-mi2428}
git_email=${AUR_GIT_EMAIL:-mi2428782020@gmail.com}

# prepare_repo <pkgname> <PKGBUILD source>
prepare_repo() {
    local pkgname=$1 source=$2 repo=$work/$1
    if [ "$dry_run" -eq 0 ]; then
        rm -rf "$repo"
        if ! git clone "ssh://aur@aur.archlinux.org/$pkgname.git" "$repo"; then
            echo "aur-publish.sh: creating the AUR repository for $pkgname" >&2
            mkdir -p "$repo"
            git -C "$repo" init -b master
            git -C "$repo" remote add origin "ssh://aur@aur.archlinux.org/$pkgname.git"
        fi
    else
        rm -rf "$repo"
        mkdir -p "$repo"
    fi
    cp "$source" "$repo/PKGBUILD"
    (
        cd "$repo"
        makepkg --printsrcinfo > .SRCINFO
    )
    if [ "$dry_run" -eq 1 ]; then
        echo "dry run: $pkgname at $repo"
        return 0
    fi
    if [ -z "$(git -C "$repo" status --porcelain)" ]; then
        echo "aur-publish.sh: $pkgname is already at $version-1"
        return 0
    fi
    git -C "$repo" add PKGBUILD .SRCINFO
    git -C "$repo" \
        -c "user.name=$git_name" \
        -c "user.email=$git_email" \
        commit -m "upgpkg: $pkgname $version-1"
    git -C "$repo" push origin HEAD:master
    echo "aur-publish.sh: pushed $pkgname $version-1"
}

prepare_repo xdp-flowspec "$root/pkg/PKGBUILD"

bin_pkgbuild=$work/PKGBUILD-bin
sed \
    -e "s/@VERSION@/$version/g" \
    -e "s/@SHA256_X86_64@/$x86_64_sum/g" \
    -e "s/@SHA256_AARCH64@/$aarch64_sum/g" \
    "$root/pkg/PKGBUILD-bin.in" > "$bin_pkgbuild"
prepare_repo xdp-flowspec-bin "$bin_pkgbuild"
