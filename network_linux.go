package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const runtimeDir = "/run/sshvpn-tunnel-v2"

func command(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	data, err := c.Output()
	if err != nil {
		var e *exec.ExitError
		if errors.As(err, &e) {
			return nil, fmt.Errorf("%s %v: %w: %.500s", name, args, err, e.Stderr)
		}
	}
	return data, err
}

type route struct{ Dst, Dev, Type, Prefsrc, Src string }

func routes(args ...string) ([]route, error) {
	data, err := command("ip", append([]string{"-j"}, args...)...)
	if err != nil {
		return nil, err
	}
	var rows []route
	err = json.Unmarshal(data, &rows)
	return rows, err
}
func uplink(family, target string) string {
	r, e := routes(family, "route", "get", target)
	if e != nil || len(r) == 0 {
		return ""
	}
	n := r[0]
	if n.Dev == "" || n.Dev == "lo" || n.Dev == "." || n.Dev == ".." || strings.ContainsAny(n.Dev, "/\x00") || n.Type == "unreachable" || n.Type == "prohibit" || n.Type == "blackhole" {
		return ""
	}
	if family == "-6" {
		a, e := netip.ParseAddr(n.Prefsrc)
		if e != nil {
			a, e = netip.ParseAddr(n.Src)
		}
		if e != nil || !a.Is6() || !a.IsGlobalUnicast() || a.IsPrivate() {
			return ""
		}
	}
	return n.Dev
}

func chooseSlot(ipv6 bool) (subnet, error) {
	used := [slotCount]bool{true}
	for _, f := range []struct {
		af, flag string
		pool     netip.Prefix
	}{{"ipv4", "-4", pool4}, {"ipv6", "-6", pool6}} {
		rows, e := routes(f.flag, "route", "show", "table", "all")
		if e != nil {
			return subnet{}, e
		}
		for _, row := range rows {
			if row.Dst == "" || row.Dst == "default" {
				continue
			}
			p, err := netip.ParsePrefix(row.Dst)
			if err != nil {
				a, e := netip.ParseAddr(row.Dst)
				if e != nil {
					return subnet{}, e
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			reserve(&used, p)
		}
		if f.flag == "-6" && !ipv6 {
			continue
		}
		data, e := command("conntrack", "-L", "-f", f.af, "--orig-src", f.pool.String())
		if e != nil {
			return subnet{}, e
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if line == "" {
				continue
			}
			found := false
			for _, field := range strings.Fields(line) {
				if strings.HasPrefix(field, "src=") {
					a, e := netip.ParseAddr(field[4:])
					if e != nil {
						return subnet{}, e
					}
					reserve(&used, netip.PrefixFrom(a, a.BitLen()))
					found = true
					break
				}
			}
			if !found {
				return subnet{}, fmt.Errorf("unexpected conntrack output")
			}
		}
	}
	for i, b := range used {
		if !b {
			return addresses(i), nil
		}
	}
	return subnet{}, fmt.Errorf("address pool exhausted")
}
func lockedFile(name string) (*os.File, error) {
	return os.OpenFile(filepath.Join(runtimeDir, name), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
}
func updating(fn func() error) error {
	if err := os.Mkdir(runtimeDir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	info, err := os.Lstat(runtimeDir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return fmt.Errorf("unsafe runtime dir")
	}
	g, err := lockedFile("update.lock")
	if err != nil {
		return err
	}
	defer g.Close()
	if err = syscall.Flock(int(g.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	return fn()
}
func readSetting(path string) (string, error) {
	d, e := os.ReadFile(path)
	return strings.TrimSpace(string(d)), e
}
func writeSetting(path, value string) error { return os.WriteFile(path, []byte(value+"\n"), 0600) }
func exclusive(file *os.File) (bool, error) {
	e := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if e == syscall.EWOULDBLOCK {
		return false, nil
	}
	return e == nil, e
}
func savedValues(f *os.File) ([]string, error) {
	d, e := io.ReadAll(io.LimitReader(f, 128))
	return strings.Fields(string(d)), e
}

type session struct {
	name, tag string
	tun       *os.File
	net       subnet
	ipv6      bool
	undo      []func() error
}

func (s *session) rollback(mark int) error {
	// Keep failed actions for a second cleanup attempt.
	var failed []func() error
	var first error
	for i := len(s.undo) - 1; i >= mark; i-- {
		if e := s.undo[i](); e != nil {
			if first == nil {
				first = e
			}
			fmt.Fprintln(os.Stderr, "cleanup:", e)
			failed = append(failed, s.undo[i])
		}
	}
	s.undo = s.undo[:mark]
	for i := len(failed) - 1; i >= 0; i-- {
		s.undo = append(s.undo, failed[i])
	}
	return first
}
func (s *session) shared(path, value string) error {
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(path)))
	var holder *os.File
	err := updating(func() error {
		f, e := lockedFile(key)
		if e != nil {
			return e
		}
		keep := false
		defer func() {
			if !keep {
				f.Close()
			}
		}()
		first, e := exclusive(f)
		if e != nil {
			return e
		}
		cur, e := readSetting(path)
		if e != nil {
			return e
		}
		if first {
			saved, e := savedValues(f)
			if e != nil {
				return e
			}
			original := cur
			if len(saved) == 2 && saved[1] == cur {
				original = saved[0]
			}
			record := []byte(original + " " + value + "\n")
			if _, e = f.WriteAt(record, 0); e != nil {
				return e
			}
			if e = f.Truncate(int64(len(record))); e != nil {
				return e
			}
		}
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_SH); e != nil {
			return e
		}
		if cur != value {
			if e = writeSetting(path, value); e != nil {
				return e
			}
		}
		holder = f
		keep = true
		return nil
	})
	if err != nil {
		return err
	}
	s.undo = append(s.undo, func() error {
		return updating(func() error {
			if holder != nil {
				holder.Close()
				holder = nil
			}
			f, e := lockedFile(key)
			if e != nil {
				return e
			}
			defer f.Close()
			last, e := exclusive(f)
			if e != nil || !last {
				return e
			}
			saved, e := savedValues(f)
			if e != nil {
				return e
			}
			if len(saved) == 2 && saved[0] != saved[1] {
				cur, e := readSetting(path)
				if e != nil {
					return e
				}
				if cur == saved[1] {
					if e = writeSetting(path, saved[0]); e != nil {
						return e
					}
				}
			}
			return f.Truncate(0)
		})
	})
	return nil
}
func (s *session) localSetting(path, value string) error {
	old, e := readSetting(path)
	if e != nil || old == value {
		return e
	}
	if e = writeSetting(path, value); e != nil {
		return e
	}
	s.undo = append(s.undo, func() error {
		cur, e := readSetting(path)
		if e != nil || cur != value {
			return e
		}
		return writeSetting(path, old)
	})
	return nil
}
func (s *session) rule(tool, table, chain string, args ...string) error {
	args = append(args, "-m", "comment", "--comment", s.tag)
	prefix := []string{"-w", "5", "-t", table}
	insert := append([]string{"-I", chain, "1"}, args...)
	if _, e := command(tool, append(prefix, insert...)...); e != nil {
		return e
	}
	s.undo = append(s.undo, func() error {
		del := append([]string{"-D", chain}, args...)
		_, e := command(tool, append(prefix, del...)...)
		return e
	})
	return nil
}
func (s *session) firewall(dev string, v6 bool) error {
	tool, source := "iptables", s.net.client4.String()+"/32"
	if v6 {
		tool, source = "ip6tables", s.net.client6.String()+"/128"
	}
	entries := [][]string{
		{"filter", "INPUT", "-i", s.name, "-j", "DROP"},
		{"filter", "FORWARD", "-i", s.name, "-j", "DROP"},
		{"filter", "FORWARD", "-o", s.name, "-j", "DROP"},
	}
	if !v6 {
		for _, proto := range []string{"udp", "tcp"} {
			entries = append(entries, []string{"nat", "PREROUTING", "-i", s.name, "-s", source, "-d", s.net.server4.String() + "/32", "-p", proto, "--dport", "53", "-j", "DNAT", "--to-destination", "1.1.1.1:53"})
		}
	}
	entries = append(entries,
		[]string{"nat", "POSTROUTING", "-s", source, "-o", dev, "-j", "MASQUERADE"},
		[]string{"filter", "FORWARD", "-i", s.name, "-o", dev, "-s", source, "-j", "ACCEPT"},
		[]string{"filter", "FORWARD", "-i", dev, "-o", s.name, "-d", source, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"})
	for _, r := range entries {
		if e := s.rule(tool, r[0], r[1], r[2:]...); e != nil {
			return e
		}
	}
	return nil
}
func openTun(name string) (*os.File, error) {
	// On Linux amd64 and arm64 ifreq is 40 bytes, flags follow IFNAMSIZ.
	var req struct {
		Name  [16]byte
		Flags uint16
		Pad   [22]byte
	}
	copy(req.Name[:], name)
	req.Flags = 0x0001 | 0x1000 | 0x8000 // IFF_TUN | NO_PI | TUN_EXCL
	fd, e := syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), 0x400454ca, uintptr(unsafe.Pointer(&req)))
	if errno != 0 {
		syscall.Close(fd)
		return nil, errno
	}
	return os.NewFile(uintptr(fd), name), nil
}
func (s *session) setup6(dev string) error {
	base := "/proc/sys/net/ipv6/conf/"
	global, e := readSetting(base + "all/forwarding")
	if e != nil {
		return e
	}
	if global != "1" {
		if e = s.localSetting(base+s.name+"/force_forwarding", "1"); e != nil {
			return e
		}
		if e = s.shared(base+dev+"/force_forwarding", "1"); e != nil {
			return e
		}
	}
	addr := s.net.server6.String() + "/64"
	if _, e = command("ip", "-6", "address", "add", addr, "dev", s.name, "nodad"); e != nil {
		return e
	}
	s.undo = append(s.undo, func() error { _, e := command("ip", "-6", "address", "del", addr, "dev", s.name); return e })
	if e = s.localSetting(base+s.name+"/forwarding", "1"); e != nil {
		return e
	}
	ra, e := readSetting(base + dev + "/accept_ra")
	if e != nil {
		return e
	}
	if ra == "1" || ra == "2" {
		if e = s.shared(base+dev+"/accept_ra", "2"); e != nil {
			return e
		}
	}
	if e = s.shared(base+dev+"/forwarding", "1"); e != nil {
		return e
	}
	return s.firewall(dev, true)
}
func (s *session) setup(v4, v6 string) error {
	var id [12]byte
	if _, e := rand.Read(id[:]); e != nil {
		return e
	}
	s.name = "sv" + hex.EncodeToString(id[:5])
	s.tag = "sshvpn-" + hex.EncodeToString(id[:])
	err := updating(func() error {
		var e error
		if s.net, e = chooseSlot(v6 != ""); e != nil {
			return e
		}
		if s.tun, e = openTun(s.name); e != nil {
			return e
		}
		if _, e = command("ip", "address", "add", s.net.server4.String()+"/30", "dev", s.name); e != nil {
			return e
		}
		_, e = command("ip", "link", "set", "dev", s.name, "mtu", "1400", "up")
		return e
	})
	if err != nil {
		return err
	}
	base := "/proc/sys/net/ipv4/conf/"
	if err = s.localSetting(base+s.name+"/forwarding", "1"); err != nil {
		return err
	}
	if err = s.shared(base+v4+"/forwarding", "1"); err != nil {
		return err
	}
	if err = s.firewall(v4, false); err != nil {
		return err
	}
	if v6 != "" {
		mark := len(s.undo)
		if err = s.setup6(v6); err != nil {
			fmt.Fprintln(os.Stderr, "IPv6 unavailable:", err)
			return s.rollback(mark)
		}
		s.ipv6 = true
	}
	return nil
}
