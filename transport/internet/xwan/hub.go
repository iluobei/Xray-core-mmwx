package xwan

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"net/http"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/tls"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

// ServerConn 是客户端要的一条 TCP 连接,目标在 Addr 里。
type ServerConn struct {
	*engine.ServerConn
	User   *protocol.MemoryUser
	remote net.Addr
}

func (c *ServerConn) RemoteAddr() net.Addr { return c.remote }

// PacketConn 是一个 UDP 会话。它装成 net.Conn 才能走 internet.ConnHandler 和 Dialer,收发只用 ReadPacket 和 WriteTo。
type PacketConn struct {
	*engine.PacketConn
	User          *protocol.MemoryUser
	local, remote net.Addr
}

func (c *PacketConn) Read([]byte) (int, error)  { return 0, io.ErrNoProgress }
func (c *PacketConn) Write([]byte) (int, error) { return 0, io.ErrNoProgress }
func (c *PacketConn) LocalAddr() net.Addr       { return c.local }
func (c *PacketConn) RemoteAddr() net.Addr      { return c.remote }

type listener struct {
	*quic.Listener
	validator *account.Validator
	masq      http.Handler
	params    *internet.QuicParams
	udpIdle   time.Duration
	handler   internet.ConnHandler
	transport *quic.Transport
	socket    net.PacketConn
}

func (l *listener) Close() error {
	return errors.Combine(l.Listener.Close(), l.transport.Close(), l.socket.Close())
}

func (l *listener) accept() {
	for {
		conn, err := l.Accept(context.Background())
		if err != nil {
			if err != quic.ErrServerClosed {
				errors.LogErrorInner(context.Background(), err, "failed to serve xwan")
			}
			return
		}
		go l.serve(conn)
	}
}

func (l *listener) serve(conn *quic.Conn) {
	var remote net.Addr // 认证通过时定下:转发链 UDP 透传时是真实客户端
	server := &engine.Server{
		Authenticate: func(_ net.Addr, password string) (any, bool) {
			user := l.validator.Get(password)
			if user == nil {
				return nil, false
			}
			remote = hysteria.ClientAddr(conn)
			return user, true
		},
		HandleTCP: func(c *engine.ServerConn, user any) {
			l.handler(&ServerConn{ServerConn: c, User: user.(*protocol.MemoryUser), remote: remote})
		},
		HandleUDP: func(c *engine.PacketConn, user any) {
			l.handler(&PacketConn{PacketConn: c, User: user.(*protocol.MemoryUser), local: conn.LocalAddr(), remote: remote})
		},
		Masquerade: l.masq,
		Rate:       int64(l.params.BrutalUp) * 8,
		Accept:     int64(l.params.BrutalDown) * 8,
		UDPIdle:    l.udpIdle,
	}
	err := server.ServeConn(conn)
	errors.LogDebug(context.Background(), conn.RemoteAddr(), " xwan connection ends: ", err)
}

// resetKey 由证书私钥和监听地址推出,重启前后不变:重启后客户端还往旧连接上发,凭它回的重置才认得出是真的,马上重连。
// 每次随机的话客户端认不出,要等 30 秒空闲超时。
func resetKey(config *tls.Config, addr net.Addr) *quic.StatelessResetKey {
	for _, c := range config.Certificate {
		if len(c.Key) > 0 {
			mac := hmac.New(sha256.New, c.Key)
			mac.Write([]byte("xwan stateless reset " + addr.String()))
			key := quic.StatelessResetKey(mac.Sum(nil))
			return &key
		}
	}
	key := new(quic.StatelessResetKey)
	common.Must2(rand.Read(key[:]))
	return key
}

// Listen 只给 xwan 入站用:用户由它校验。
func Listen(ctx context.Context, address net.Address, port net.Port, streamSettings *internet.MemoryStreamConfig, handler internet.ConnHandler) (internet.Listener, error) {
	if address.Family().IsDomain() {
		return nil, errors.New("address is domain")
	}
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("xwan: TLS is required")
	}
	validator := hysteria.ValidatorFromContext(ctx)
	if validator == nil {
		return nil, errors.New("the xwan transport can only be used by the xwan inbound")
	}
	config := streamSettings.ProtocolSettings.(*hysteria.Config)
	masq, err := config.MasqHandler()
	if err != nil {
		return nil, err
	}
	params := streamSettings.QuicParams
	if params == nil {
		params = new(internet.QuicParams)
	}

	addr := &net.UDPAddr{IP: address.IP(), Port: int(port)}
	var socket net.PacketConn
	if streamSettings.FinalMask != nil {
		socket, err = streamSettings.FinalMask.ListenPacket(context.Background(), addr)
	} else {
		socket, err = internet.ListenSystemPacket(context.Background(), addr, streamSettings.SocketSettings)
	}
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: socket, DisableGSO: params.DisableGSO}
	if udp, ok := socket.(*net.UDPConn); ok && !params.DisableGSO {
		transport.Conn = engine.SendConn(udp)
	}
	if !params.DisableStatelessReset {
		transport.StatelessResetKey = resetKey(tlsConfig, addr)
	}
	conf := quicConfig(params)
	conf.AssumePeerMaxDatagramFrameSize = hysteria.MaxDatagramFrameSize
	ln, err := transport.Listen(tlsConfig.GetTLSConfig(tls.WithNextProto("h3")), conf)
	if err != nil {
		transport.Close()
		transport.Conn.Close()
		return nil, err
	}
	l := &listener{Listener: ln, validator: validator, masq: masq, params: params, udpIdle: time.Duration(config.UdpIdleTimeout) * time.Second,
		handler: handler, transport: transport, socket: transport.Conn}
	go l.accept()
	return l, nil
}

func init() {
	common.Must(internet.RegisterTransportListener(protocolName, Listen))
}
