package main

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
)

func TestSlots(t *testing.T) {
	used := [slotCount]bool{true}
	for _, p := range []string{"0.0.0.0/0", "::/0", "10.203.0.0/29", "10.203.0.12/32", "fd42:7368:7670:2::2/128", "192.0.2.1/32"} {
		reserve(&used, netip.MustParsePrefix(p))
	}
	for i, b := range used {
		if b != (i < 4) {
			t.Fatalf("slot %d = %t", i, b)
		}
	}
	reserve(&used, netip.MustParsePrefix("10.0.0.0/8"))
	for i, b := range used {
		if !b {
			t.Fatal(i)
		}
	}
	if s := addresses(16383); s.client4.String() != "10.203.255.254" || s.client6.String() != "fd42:7368:7670:3fff::2" {
		t.Fatal(s)
	}
}
func TestFrame(t *testing.T) {
	buf := make([]byte, maxPacket)
	for _, tc := range []struct {
		b    []byte
		want error
	}{{nil, io.EOF}, {[]byte{0}, io.ErrUnexpectedEOF}, {[]byte{0, 0, 0, 1}, io.ErrUnexpectedEOF}, {[]byte{0, 0, 0, 0}, nil}, {[]byte{0, 0, 0, 1, 123}, nil}} {
		p, e := readFrame(bytes.NewReader(tc.b), buf)
		if e != tc.want {
			t.Fatal(e)
		}
		if len(tc.b) == 5 && !bytes.Equal(p, []byte{123}) {
			t.Fatal(p)
		}
	}
	if _, e := readFrame(bytes.NewReader([]byte{0, 1, 0, 0}), buf); e == nil {
		t.Fatal("oversize")
	}
}
func TestFilter(t *testing.T) {
	s := addresses(1)
	p := make([]byte, 20)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], 20)
	copy(p[12:], s.client4.AsSlice())
	copy(p[16:], []byte{192, 0, 2, 1})
	expect := func(want bool, from bool) {
		t.Helper()
		ok, e := allowPacket(p, s, from, false)
		if e != nil || ok != want {
			t.Fatal(ok, e)
		}
	}
	expect(true, true)
	expect(false, false)
	p[16] = 224
	expect(false, true)
	p[12] = 9
	p[16] = 1
	expect(false, true)
	copy(p[16:], s.client4.AsSlice())
	expect(true, false)
	p = make([]byte, 40)
	p[0] = 0x60
	copy(p[8:], s.client6.AsSlice())
	p[24] = 0x20
	if ok, e := allowPacket(p, s, true, true); !ok || e != nil {
		t.Fatal(ok, e)
	}
	expect(false, true)
	p[24] = 0xff
	if ok, e := allowPacket(p, s, true, true); ok || e != nil {
		t.Fatal(ok, e)
	}
}
