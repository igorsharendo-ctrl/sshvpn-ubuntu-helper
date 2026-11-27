#!/bin/sh
# A short real session tests sudo, TUN, rules, greeting, heartbeat and cleanup.
set -eu
[ "$(id -u)" = 0 ] && [ "$#" = 1 ] || { echo 'Usage: sudo sh verify.sh LOGIN' >&2; exit 1; }
login=$1
case "$login" in ''|-*|*[!a-zA-Z0-9_.-]*) exit 2;; esac
[ "$(id -u "$login")" -ne 0 ] || { echo 'Supply the VPN account' >&2; exit 2; }
helper=/usr/local/libexec/sshvpn-tunnel-v2
"$helper" --check
sudo -u "$login" -- /usr/bin/sudo -n -l -- "$helper" >/dev/null
result=$(mktemp)
trap 'rm -f -- "$result"' EXIT
printf '\000\000\000\000' | timeout -k 20 55 sudo -u "$login" -- /usr/bin/sudo -n -- "$helper" > "$result"
greeting=$(head -n1 "$result")
printf '%s\n' "$greeting" | grep -Eq '^SSHVPN2 READY slot=[1-9][0-9]* ipv6=[01]$'
[ "$(wc -c < "$result")" -eq "$(($(printf '%s\n' "$greeting" | wc -c) + 4))" ]
[ "$(tail -c 4 "$result" | od -An -tx1 | tr -d ' \n')" = 00000000 ]
printf '%s\n' "$greeting" 'OK: sudo, TUN, session startup and binary heartbeat.'
