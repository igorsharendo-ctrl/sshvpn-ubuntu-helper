package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
)

const maxPacket = 65535
const slotCount = 16384

var pool4 = netip.MustParsePrefix("10.203.0.0/16")
var pool6 = netip.MustParsePrefix("fd42:7368:7670::/48")

type subnet struct {
	slot                               int
	server4, client4, server6, client6 netip.Addr
}

func addresses(slot int) subnet {
	v4 := netip.AddrFrom4([4]byte{10, 203, byte(slot >> 6), byte(slot<<2) | 1})
	raw := pool6.Addr().As16()
	binary.BigEndian.PutUint16(raw[6:8], uint16(slot))
	raw[15] = 1
	v6 := netip.AddrFrom16(raw)
	return subnet{slot, v4, v4.Next(), v6, v6.Next()}
}

// Routes can cover multiple slots. Conntrack records are host prefixes.
func reserve(used *[slotCount]bool, p netip.Prefix) {
	if p.Bits() == 0 {
		return
	}
	pool, unit := pool4, 30
	if p.Addr().Is6() {
		pool, unit = pool6, 64
	}
	if !p.Overlaps(pool) {
		return
	}
	first, width := 0, slotCount
	if p.Bits() > pool.Bits() {
		a := p.Masked().Addr()
		if a.Is4() {
			v := a.As4()
			first = int(binary.BigEndian.Uint16(v[2:])) >> 2
		} else {
			v := a.As16()
			first = int(binary.BigEndian.Uint16(v[6:8]))
		}
		width = 1
		if p.Bits() < unit {
			width = 1 << (unit - p.Bits())
		}
	}
	for i := first; i < first+width && i < slotCount; i++ {
		used[i] = true
	}
}

func readFrame(in io.Reader, buf []byte) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(in, head[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size > maxPacket {
		return nil, fmt.Errorf("oversize SSHVPN2 frame: %d", size)
	}
	packet := buf[:size]
	if _, err := io.ReadFull(in, packet); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return packet, nil
}

func allowPacket(p []byte, s subnet, fromClient, ipv6 bool) (bool, error) {
	if len(p) == 0 {
		return false, fmt.Errorf("empty IP packet")
	}
	var src, dst, client netip.Addr
	switch p[0] >> 4 {
	case 4:
		h := int(p[0]&15) * 4
		if len(p) < 20 || h < 20 || h > len(p) || int(binary.BigEndian.Uint16(p[2:4])) != len(p) {
			return false, fmt.Errorf("invalid IPv4 header")
		}
		src, _ = netip.AddrFromSlice(p[12:16])
		dst, _ = netip.AddrFromSlice(p[16:20])
		client = s.client4
		if fromClient && (p[16] == 0 || p[16] == 127 || p[16] >= 224) {
			return false, nil
		}
	case 6:
		if len(p) < 40 || int(binary.BigEndian.Uint16(p[4:6]))+40 != len(p) {
			return false, fmt.Errorf("invalid IPv6 header")
		}
		if !ipv6 {
			return false, nil
		}
		src, _ = netip.AddrFromSlice(p[8:24])
		dst, _ = netip.AddrFromSlice(p[24:40])
		client = s.client6
		if fromClient && (dst.IsMulticast() || dst.IsLinkLocalUnicast()) {
			return false, nil
		}
	default:
		return false, fmt.Errorf("invalid IP version")
	}
	if fromClient {
		return src == client, nil
	}
	return dst == client, nil
}
