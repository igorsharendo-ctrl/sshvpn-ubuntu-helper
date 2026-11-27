#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 022
die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run with sudo."
[ "$#" = 1 ] || die "Usage: sudo sh install.sh LOGIN"
login=$1
case "$login" in ''|-*|*[!a-zA-Z0-9_.-]*) die "Invalid login";; esac
uid=$(id -u "$login") || die "Create the SSH account first."
[ "$uid" -ne 0 ] || die "Choose a non-root SSH login for this client mode."
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) die "Supported architectures: amd64 and arm64";; esac
for tool in ip iptables conntrack sudo visudo groupadd usermod flock sha256sum; do
    command -v "$tool" >/dev/null || die "Missing $tool. See README.md for the apt install command."
done
[ -c /dev/net/tun ] || die "Enable TUN on this VPS first."
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
binary=sshvpn-tunnel-v2-linux-$arch
(cd "$here/bin" && sha256sum --check SHA256SUMS)
helper=/usr/local/libexec/sshvpn-tunnel-v2
rule=/etc/sudoers.d/sshvpn-tunnel-v2
group=sshvpn-users
trusted_dir() {
    [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u "$1")" = 0 ] &&
        [ -z "$(find "$1" -maxdepth 0 -perm /022 -print)" ] || die "Unsafe directory: $1"
}
for dir in /usr /usr/local /etc /etc/sudoers.d /run; do trusted_dir "$dir"; done
[ -d /usr/local/libexec ] || install -d -o root -g root -m 0755 /usr/local/libexec
trusted_dir /usr/local/libexec
exec 9>/run/sshvpn-ubuntu-helper-install.lock
flock -x 9
for target in "$helper" "$rule"; do
    [ ! -L "$target" ] || die "Unexpected symlink: $target"
    if [ -e "$target" ]; then
        [ -f "$target" ] && [ "$(stat -c %u "$target")" = 0 ] &&
            [ -z "$(find "$target" -maxdepth 0 -perm /022 -print)" ] || die "Unsafe file: $target"
    fi
done
if [ -e "$helper" ]; then
    grep -aFq 'SSHVPN2 READY slot=' "$helper" || die "Existing file belongs to another program: $helper"
fi
if [ -e "$rule" ]; then
    grep -Eq '^# Installed by (SSH VPN Client v2|sshvpn-ubuntu-helper)$' "$rule" || die "Unexpected sudoers file: $rule"
fi
# Validate the entire configuration's syntax. An unrelated, existing drop-in
# can legitimately have a mode other than 0440 (e.g. a cloud image's runner).
# Ownership and mode of our drop-in are set and verified separately.
visudo -cf /etc/sudoers >/dev/null
# Stage on the target filesystems. sudo ignores sudoers.d names containing dots.
stage=$(mktemp -d /usr/local/libexec/.sshvpn.XXXXXXXX)
stage_rule=$(mktemp /etc/sudoers.d/.sshvpn.XXXXXXXX)
trap 'rm -f -- "$stage/helper" "$stage_rule"; rmdir -- "$stage"' EXIT
install -o root -g root -m 0755 "$here/bin/$binary" "$stage/helper"
wanted=$(awk -v file="$binary" '$2 == file {print $1}' "$here/bin/SHA256SUMS")
[ "$(sha256sum "$stage/helper" | cut -d' ' -f1)" = "$wanted" ] || die "Staged checksum mismatch"
"$stage/helper" --check
printf '%s\n' '# Installed by sshvpn-ubuntu-helper' "Defaults!$helper !use_pty" "%$group ALL=(root) NOPASSWD: NOSETENV: $helper \"\"" > "$stage_rule"
chown root:root "$stage_rule"
chmod 0440 "$stage_rule"
visudo -cf "$stage_rule" >/dev/null
getent group "$group" >/dev/null || groupadd --system "$group"
mv -fT -- "$stage/helper" "$helper"
mv -fT -- "$stage_rule" "$rule"
[ "$(stat -c '%u:%g:%a' "$rule")" = '0:0:440' ] || die "Unexpected installed sudoers mode"
visudo -cf /etc/sudoers >/dev/null
usermod -aG "$group" "$login"
sudo -u "$login" -- /usr/bin/sudo -n -l -- "$helper" >/dev/null
printf 'SSHVPN2 installed. Use a new SSH session as %s.\n' "$login"
