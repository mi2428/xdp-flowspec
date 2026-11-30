#!/usr/bin/env bash
# scripts/aur-in-container.sh -- run aur-publish.sh inside archlinux:base-devel.
#
# The release workflow mounts the checkout at /work and the deploy key at
# /tmp/aur_key, then runs this as root. pacman and makepkg need different
# users, so the script provisions a builder account and delegates the publish.
set -euo pipefail

: "${AUR_VERSION:?AUR_VERSION is required}"
: "${AUR_SUMS:=/work/dist/SHA256SUMS}"
: "${AUR_KEY:=/tmp/aur_key}"
case "$AUR_VERSION" in
[0-9]*.[0-9]*.[0-9]*) ;;
*)
    echo "aur-in-container.sh: invalid AUR_VERSION '$AUR_VERSION'" >&2
    exit 2
    ;;
esac
[ -f "$AUR_KEY" ] || {
    echo "aur-in-container.sh: $AUR_KEY is missing" >&2
    exit 1
}
[ -f "$AUR_SUMS" ] || {
    echo "aur-in-container.sh: $AUR_SUMS is missing" >&2
    exit 1
}

pacman -Syu --noconfirm --needed git openssh >/dev/null
id builder >/dev/null 2>&1 || useradd -m -s /bin/bash builder
install -d -m 700 -o builder -g builder /home/builder/.ssh
install -m 600 -o builder -g builder "$AUR_KEY" /home/builder/.ssh/aur
chown -R builder:builder /work

git_name=${AUR_GIT_NAME:-mi2428}
git_email=${AUR_GIT_EMAIL:-mi2428782020@gmail.com}
su builder -s /bin/bash -c "
    cd /work
    AUR_SSH_KEY=/home/builder/.ssh/aur \
    AUR_GIT_NAME='$git_name' \
    AUR_GIT_EMAIL='$git_email' \
    bash scripts/aur-publish.sh --version '$AUR_VERSION' --sums '$AUR_SUMS'
"
