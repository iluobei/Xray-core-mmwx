// Package xwan 是 xwan 的 UDP 混淆,格式见 mmw-d1-v10/xwan/DESIGN.md 的“混淆”。
package xwan

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

func (c *Config) WrapPacketConnClient(conn net.PacketConn, dest *net.Destination, dialer *finalmask.Dialer) (net.PacketConn, error) {
	return engine.ObfsConn(conn, c.Mode, c.Password, true)
}

func (c *Config) WrapPacketConnServer(conn net.PacketConn, addr net.Addr, lc *finalmask.ListenConfig) (net.PacketConn, error) {
	return engine.ObfsConn(conn, c.Mode, c.Password, false)
}
