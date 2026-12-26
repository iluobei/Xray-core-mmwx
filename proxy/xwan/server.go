// Package xwan 是 xwan 协议的入站和出站。协议在 transport/internet/xwan 里,这里只把连接和 UDP 会话接到 Xray 上。
package xwan

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/xwan"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

const protocolName = "xwan"

// Server 是 xwan 入站。用户管理和 hysteria 一样,直接用它的。
type Server struct {
	*hysteria.Server
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	if err := checkTransport(ctx); err != nil {
		return nil, err
	}
	s, err := hysteria.NewServer(ctx, &hysteria.ServerConfig{Users: config.Users})
	if err != nil {
		return nil, err
	}
	return &Server{s}, nil
}

func checkTransport(ctx context.Context) error {
	if s, ok := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig); !ok || s.ProtocolName != protocolName {
		return errors.New(`xwan: streamSettings.network must be "xwan"`)
	}
	return nil
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	inbound := session.InboundFromContext(ctx)
	inbound.Name = protocolName
	inbound.CanSpliceCopy = 3

	switch c := stat.TryUnwrapStatsConn(conn).(type) {
	case *xwan.ServerConn:
		inbound.User = c.User
		inbound.VlessRoute = c.User.Account.(*account.MemoryAccount).VR
		dest, err := net.ParseDestination("tcp:" + c.Addr)
		if err != nil {
			c.Answer(err)
			return errors.New("xwan: invalid target from ", conn.RemoteAddr()).Base(err)
		}
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   conn.RemoteAddr(),
			To:     dest,
			Status: log.AccessAccepted,
			Email:  inbound.User.Email,
		})
		errors.LogInfo(ctx, "tunnelling request to ", dest)
		if err := c.Answer(nil); err != nil {
			return err
		}
		return dispatcher.DispatchLink(ctx, dest, &transport.Link{
			Reader: buf.NewReader(conn),
			Writer: &streamWriter{Writer: buf.NewWriter(conn), conn: c.ServerConn},
		})

	case *xwan.PacketConn:
		inbound.User = c.User
		inbound.VlessRoute = c.User.Account.(*account.MemoryAccount).VR
		reader := &packetReader{conn: c.PacketConn, stats: conn}
		first, err := reader.read()
		if err != nil {
			return err
		}
		reader.first = first
		return dispatcher.DispatchLink(ctx, *first.UDP, &transport.Link{
			Reader: reader,
			Writer: &packetWriter{conn: c.PacketConn, stats: conn, addr: *first.UDP},
		})
	}
	return errors.New("xwan: not a connection of the xwan transport")
}

// streamWriter 让 Xray 能单独结束下载方向。
type streamWriter struct {
	buf.Writer
	conn *engine.ServerConn
}

func (w *streamWriter) Close() error { return w.conn.CloseWrite() }

// Interrupt 用在目标出错时:客户端得到的是错误,不是正常结束。
func (w *streamWriter) Interrupt() { w.conn.Reset() }

func init() {
	common.Must(common.RegisterConfig((*ServerConfig)(nil), func(ctx context.Context, config any) (any, error) {
		return NewServer(ctx, config.(*ServerConfig))
	}))
}
