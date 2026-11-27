#!/bin/bash
set -euo pipefail
# Run the tests in a disposable mount + network namespace.
cd "$(dirname "$0")/.."
if [[ ${SSHVPN_ISOLATED:-} != 1 ]]; then
    [[ $(id -u) == 0 ]]
    exec unshare --mount --net --propagation private env SSHVPN_ISOLATED=1 bash tests/netns.sh
fi
mount -t tmpfs -o mode=0755 tmpfs /run
ip link set lo up
ip netns add peer
ip link add uplink type veth peer name outside
ip link set outside netns peer
ip addr add 192.0.2.2/30 dev uplink
ip link set uplink up
ip -n peer addr add 192.0.2.1/30 dev outside
ip -n peer link set outside up
ip -n peer link set lo up
ip route add default via 192.0.2.1
# No return route to 10.203.0.0/16 on the peer. Echo replies require NAT.
echo 0 > /proc/sys/net/ipv4/conf/uplink/forwarding
export SSHVPN_NETNS_TEST_BINARY="$PWD/bin/sshvpn-tunnel-v2-linux-$(dpkg --print-architecture)"
"$SSHVPN_NETNS_TEST_BINARY" --check
go test -count=1 -timeout=90s -v .
