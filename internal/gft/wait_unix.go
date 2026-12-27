//go:build unix

package gft

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func waitSocketSupported() bool {
	return true
}

// waitSocketReadable blocks on the Go netpoller until the socket becomes readable,
// closed, or hits its read deadline, without holding a pooled copy buffer or peeking data.
func waitSocketReadable(c syscall.Conn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	asked := false
	_ = raw.Read(func(fd uintptr) bool {
		if asked {
			return true
		}
		asked = true
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 0)
		return n != 0 || err != nil
	})
	return true
}
