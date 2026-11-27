package main

import (
	"os"
	"syscall"
	"unsafe"
)

func tty(f *os.File) bool {
	var term syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&term)))
	return e == 0
}
