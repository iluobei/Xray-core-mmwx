//go:build !linux

package udp

import "github.com/xtls/xray-core/common/net"

func growReadBuffer(*net.UDPConn, int) {}
