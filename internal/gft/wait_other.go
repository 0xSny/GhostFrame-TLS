//go:build !unix

package gft

import "syscall"

func waitSocketSupported() bool {
	return false
}

func waitSocketReadable(_ syscall.Conn) bool {
	return false
}
