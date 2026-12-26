//go:build !linux

package xwan

import "net"

// SendConn wraps a server's UDP socket before quic-go gets it. On Linux it saves system
// calls, see sendconn_linux.go; elsewhere it returns the socket as it is.
func SendConn(conn *net.UDPConn) net.PacketConn { return conn }
