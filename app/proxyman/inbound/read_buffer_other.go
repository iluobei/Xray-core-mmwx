//go:build !linux

package inbound

import "github.com/xtls/xray-core/common/net"

func growReadBuffer(*net.UDPConn, int) {}
