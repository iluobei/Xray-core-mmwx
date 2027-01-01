// Package xwan 是 xwan 的 UDP 混淆,格式见 mmw-d1-v10/xwan/DESIGN.md 的“混淆”。
package xwan

import (
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
"context"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

func (c *Config) WrapPacketConnClient(_ context.Context,conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return engine.ObfsConn(conn, c.Mode, c.Password, true)
}

func (c *Config) WrapPacketConnServer(_ context.Context,conn net.PacketConn) (net.PacketConn, error) {
	return engine.ObfsConn(conn, c.Mode, c.Password, false)
}
