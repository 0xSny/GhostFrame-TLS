//go:build !linux

package tproxy

import "net"

func enableUDPPktInfo(_ *net.UDPConn) {}

func extractReplyPktInfoOOB(_ []byte) []byte { return nil }
