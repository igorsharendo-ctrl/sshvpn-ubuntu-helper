package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type report struct {
	OK       bool     `json:"ok"`
	Protocol string   `json:"protocol"`
	IPv4     string   `json:"ipv4_interface"`
	IPv6     string   `json:"ipv6_interface,omitempty"`
	Errors   []string `json:"errors"`
}

func inspect(deep bool) report {
	r := report{Protocol: "SSHVPN2", Errors: []string{}}
	if os.Geteuid() != 0 {
		r.Errors = append(r.Errors, "run as root or through the installed sudo rule")
	}
	for _, name := range []string{"ip", "iptables", "conntrack"} {
		if _, e := exec.LookPath(name); e != nil {
			r.Errors = append(r.Errors, name+" unavailable")
		}
	}
	fd, e := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if e != nil {
		r.Errors = append(r.Errors, e.Error())
	} else {
		fd.Close()
	}
	r.IPv4 = uplink("-4", "1.1.1.1")
	if r.IPv4 == "" {
		r.Errors = append(r.Errors, "no IPv4 uplink")
	}
	if _, e := exec.LookPath("ip6tables"); e == nil {
		r.IPv6 = uplink("-6", "2606:4700:4700::1111")
	}
	if deep && len(r.Errors) == 0 {
		if _, e := chooseSlot(r.IPv6 != ""); e != nil {
			r.Errors = append(r.Errors, e.Error())
		}
		if _, e := command("iptables", "-w", "5", "-t", "nat", "-S", "POSTROUTING"); e != nil {
			r.Errors = append(r.Errors, e.Error())
		}
	}
	r.OK = len(r.Errors) == 0
	return r
}

func relay(s *session, signals <-chan os.Signal) error {
	done := make(chan error, 2)
	var mu sync.Mutex
	send := func(frame []byte) error {
		mu.Lock()
		defer mu.Unlock()
		n, e := os.Stdout.Write(frame)
		if e == nil && n != len(frame) {
			return io.ErrShortWrite
		}
		return e
	}
	start := time.Now()
	var last int64
	go func() {
		buf := make([]byte, maxPacket)
		var heartbeat [4]byte
		for {
			packet, e := readFrame(os.Stdin, buf)
			if e != nil {
				if errors.Is(e, io.EOF) {
					e = nil
				}
				done <- e
				return
			}
			atomic.StoreInt64(&last, time.Since(start).Nanoseconds())
			if len(packet) == 0 {
				if e = send(heartbeat[:]); e != nil {
					done <- e
					return
				}
				continue
			}
			ok, e := allowPacket(packet, s.net, true, s.ipv6)
			if e != nil {
				done <- e
				return
			}
			if !ok {
				continue
			}
			n, e := s.tun.Write(packet)
			if e != nil {
				done <- e
				return
			}
			if n != len(packet) {
				done <- io.ErrShortWrite
				return
			}
		}
	}()
	go func() {
		buf := make([]byte, 4+maxPacket)
		for {
			n, e := s.tun.Read(buf[4:])
			if e != nil {
				done <- e
				return
			}
			ok, e := allowPacket(buf[4:4+n], s.net, false, s.ipv6)
			if e != nil {
				done <- e
				return
			}
			if !ok {
				continue
			}
			binary.BigEndian.PutUint32(buf[:4], uint32(n))
			if e = send(buf[:4+n]); e != nil {
				done <- e
				return
			}
		}
	}()
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case e := <-done:
			return e
		case <-signals:
			return nil
		case <-timer.C:
			if time.Since(start)-time.Duration(atomic.LoadInt64(&last)) > 90*time.Second {
				return fmt.Errorf("SSH heartbeat timed out")
			}
		}
	}
}
func run() (err error) {
	os.Clearenv()
	os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	os.Setenv("LC_ALL", "C")
	if err = os.Chdir("/"); err != nil {
		return err
	}
	syscall.Umask(0077)
	check := len(os.Args) == 2 && os.Args[1] == "--check"
	if len(os.Args) != 1 && !check {
		return fmt.Errorf("usage: sshvpn-tunnel-v2 [--check]")
	}
	r := inspect(check)
	if check {
		if e := json.NewEncoder(os.Stdout).Encode(r); e != nil {
			return e
		}
	}
	if !r.OK {
		return fmt.Errorf("preflight: %v", r.Errors)
	}
	if check {
		return nil
	}
	// A sudo pty can corrupt frames. The installer disables use_pty for this command.
	for _, f := range []*os.File{os.Stdin, os.Stdout} {
		if tty(f) {
			return fmt.Errorf("SSHVPN2 requires a channel without a terminal")
		}
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(signals)
	s := new(session)
	defer func() {
		if e := s.rollback(0); e != nil {
			if retry := s.rollback(0); retry != nil && err == nil {
				err = retry
			}
		}
		if s.tun != nil {
			s.tun.Close()
		}
	}()
	if err = s.setup(r.IPv4, r.IPv6); err != nil {
		return err
	}
	select {
	case <-signals:
		return nil
	default:
	}
	flag := 0
	if s.ipv6 {
		flag = 1
	}
	if _, err = fmt.Fprintf(os.Stdout, "SSHVPN2 READY slot=%d ipv6=%d\n", s.net.slot, flag); err != nil {
		return err
	}
	return relay(s, signals)
}

func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "sshvpn:", e)
		os.Exit(1)
	}
}
