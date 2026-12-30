//go:build !linux || android || (!amd64 && !arm64)

package xwan

import (
	"net"
	"net/netip"
)

type quicUDPReader struct{}

func (f *feedbackConn) readAddrPort(udp *net.UDPConn, p []byte) (int, netip.AddrPort, error) {
	return udp.ReadFromUDPAddrPort(p)
}
