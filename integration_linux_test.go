package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type testPeer struct {
	cmd    *exec.Cmd
	in     io.WriteCloser
	out    *bufio.Reader
	slot   int
	closed bool
}

func openPeer(t *testing.T, path string) *testPeer {
	t.Helper()
	p := &testPeer{cmd: exec.Command(path)}
	p.cmd.Stderr = os.Stderr
	var err error
	p.in, err = p.cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	p.out = bufio.NewReader(out)
	if err = p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.close(t) })
	line, err := p.out.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var v6 int
	n, e := fmt.Sscanf(line, "SSHVPN2 READY slot=%d ipv6=%d", &p.slot, &v6)
	if n != 2 || e != nil || p.slot < 1 {
		t.Fatal(line, e)
	}
	return p
}
func (p *testPeer) close(t *testing.T) {
	if p.closed {
		return
	}
	p.closed = true
	p.in.Close()
	if e := p.cmd.Wait(); e != nil {
		t.Error(e)
	}
}
func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
func (p *testPeer) ping(t *testing.T) {
	t.Helper()
	packet := make([]byte, 28)
	packet[0] = 0x45
	packet[8] = 48
	packet[9] = 1
	binary.BigEndian.PutUint16(packet[2:], 28)
	copy(packet[12:], addresses(p.slot).client4.AsSlice())
	copy(packet[16:], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(packet[10:], checksum(packet[:20]))
	packet[20] = 8
	binary.BigEndian.PutUint16(packet[24:], uint16(p.slot))
	binary.BigEndian.PutUint16(packet[22:], checksum(packet[20:]))
	if _, e := p.in.Write(append([]byte{0, 0, 0, 28}, packet...)); e != nil {
		t.Fatal(e)
	}
	reply, e := readFrame(p.out, make([]byte, maxPacket))
	if e != nil {
		t.Fatal(e)
	}
	if len(reply) != 28 || reply[20] != 0 || string(reply[12:16]) != string(packet[16:20]) || string(reply[16:20]) != string(packet[12:16]) {
		t.Fatalf("unexpected ICMP reply %x", reply)
	}
}
func TestTwoLiveTunnels(t *testing.T) {
	path := os.Getenv("SSHVPN_NETNS_TEST_BINARY")
	if path == "" {
		t.Skip("run tests/netns.sh in a disposable Linux network namespace")
	}
	setting := "/proc/sys/net/ipv4/conf/uplink/forwarding"
	original, e := readSetting(setting)
	if e != nil {
		t.Fatal(e)
	}
	for _, reverse := range []bool{false, true} {
		a, b := openPeer(t, path), openPeer(t, path)
		if a.slot == b.slot {
			t.Fatal("duplicate slot")
		}
		a.ping(t)
		b.ping(t)
		if reverse {
			a, b = b, a
		}
		a.close(t)
		b.ping(t)
		b.close(t)
	}
	now, e := readSetting(setting)
	if e != nil || now != original {
		t.Fatal("uplink forwarding", original, now, e)
	}
	out, e := command("iptables-save")
	if e != nil || strings.Contains(string(out), "sshvpn-") {
		t.Fatal("leaked rules", e)
	}
	rows, e := routes("-4", "route", "show", "table", "all")
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range rows {
		if strings.HasPrefix(r.Dev, "sv") {
			t.Fatal("leaked route", r)
		}
	}
}

func TestSharedLease(t *testing.T) {
	if os.Getenv("SSHVPN_NETNS_TEST_BINARY") == "" {
		t.Skip("requires isolated /run")
	}
	file := t.TempDir() + "/value"
	if e := writeSetting(file, "0"); e != nil {
		t.Fatal(e)
	}
	var a, b session
	if e := a.shared(file, "1"); e != nil {
		t.Fatal(e)
	}
	if e := b.shared(file, "1"); e != nil {
		t.Fatal(e)
	}
	if e := a.rollback(0); e != nil {
		t.Fatal(e)
	}
	if v, _ := readSetting(file); v != "1" {
		t.Fatal(v)
	}
	if e := b.rollback(0); e != nil {
		t.Fatal(e)
	}
	if v, _ := readSetting(file); v != "0" {
		t.Fatal(v)
	}
}
