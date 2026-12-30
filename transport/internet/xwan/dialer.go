package xwan

import (
	"context"
	gotls "crypto/tls"
	"reflect"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	quic_congestion "github.com/apernet/quic-go/congestion"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/brutal"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

// client 是到一个服务端的那条 QUIC 连接,断了就在下次用时重连。
type client struct {
	lock     chan struct{} // 拿着才能动 session 和 closed
	instance *core.Instance
	dest     net.Destination
	settings *internet.MemoryStreamConfig
	session  *engine.Client
	closed   bool
}

func (c *client) get(ctx context.Context) (*engine.Client, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.lock <- struct{}{}:
		defer func() { <-c.lock }()
	}
	if c.closed {
		return nil, errors.New("client is closed")
	}
	if c.session != nil && c.session.Context().Err() == nil {
		return c.session, nil
	}
	var err error
	c.session, err = c.dial(ctx)
	return c.session, err
}

func (c *client) dial(ctx context.Context) (*engine.Client, error) {
	params := c.settings.QuicParams
	if params == nil {
		params = new(internet.QuicParams)
	}
	conf := quicConfig(params)
	conf.OmitMaxDatagramFrameSize = true
	conf.ChromeParrot = !params.DisableChromeParrot
	tlsConfig := tls.ConfigFromStreamSettings(c.settings).GetTLSConfig(tls.WithDestination(c.dest))
	if conf.ChromeParrot {
		tlsConfig.GetCertificate = nil
	}
	return engine.NewClient(ctx, engine.ClientConfig{
		Password: c.settings.ProtocolSettings.(*hysteria.Config).Auth,
		Rate:     int64(params.BrutalDown) * 8,
		Congestion: func(conn *quic.Conn, accept int64) quic_congestion.CongestionControlEx {
			if params.BrutalUp == 0 || accept == 0 {
				return congestion.NewBBR(conn, bbr.Profile(params.BbrProfile))
			}
			return brutal.NewBrutalSender(min(params.BrutalUp, uint64(accept)/8), params.BrutalDisableLossCompensation)
		},
	}, tlsConfig, conf, func(ctx context.Context, t *gotls.Config, q *quic.Config) (*quic.Conn, error) {
		socket, addr, err := c.listen(ctx)
		if err != nil {
			return nil, errors.New("failed to dial to dest").Base(err)
		}
		transport := &quic.Transport{Conn: engine.FeedbackConn(socket, 0), DisableGSO: params.DisableGSO}
		if q.ChromeParrot {
			transport.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
		}
		release := func() {
			transport.Close()
			transport.Conn.Close()
		}
		conn, err := transport.DialEarly(ctx, addr, t, q)
		if err != nil {
			release()
			return nil, err
		}
		context.AfterFunc(conn.Context(), release)
		return conn, nil
	})
}

func (c *client) listen(ctx context.Context) (net.PacketConn, net.Addr, error) {
	if c.settings.FinalMask != nil {
		conn, err := c.settings.FinalMask.DialUDP(ctx, c.dest)
		if err != nil {
			return nil, nil, err
		}
		return conn.(*net.PacketConnWrapper).PacketConn, conn.RemoteAddr(), nil
	}
	conn, err := internet.DialSystem(ctx, c.dest, c.settings.SocketSettings)
	if err != nil {
		return nil, nil, err
	}
	switch conn := conn.(type) {
	case *net.PacketConnWrapper:
		return conn.PacketConn, conn.RemoteAddr(), nil
	case *cnc.Connection:
		return &internet.FakePacketConn{Conn: conn}, &net.UDPAddr{IP: []byte{0, 0, 0, 0}}, nil
	default:
		panic(reflect.TypeOf(conn))
	}
}

type clientKey struct {
	net.Destination
	*internet.MemoryStreamConfig
}

var (
	clientsMu sync.Mutex
	clients   = make(map[clientKey]*client)
)

func clientFor(ctx context.Context, dest net.Destination, settings *internet.MemoryStreamConfig) *client {
	clientsMu.Lock()
	defer clientsMu.Unlock()
	key := clientKey{dest, settings}
	c := clients[key]
	if c == nil {
		c = &client{lock: make(chan struct{}, 1), instance: core.FromContext(ctx), dest: dest, settings: settings}
		if len(clients) == 0 {
			go cleanClients()
		}
		clients[key] = c
	}
	return c
}

// cleanClients 关掉已经停止的实例留下的连接,一个不剩时结束。
func cleanClients() {
	for {
		time.Sleep(time.Second)
		clientsMu.Lock()
		for key, c := range clients {
			if c.instance == nil || c.instance.IsRunning() {
				continue
			}
			delete(clients, key)
			go func() {
				c.lock <- struct{}{}
				c.closed = true
				if c.session != nil {
					c.session.Close()
				}
				<-c.lock
			}()
		}
		left := len(clients)
		clientsMu.Unlock()
		if left == 0 {
			return
		}
	}
}

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	if tls.ConfigFromStreamSettings(streamSettings) == nil {
		return nil, errors.New("xwan: TLS is required")
	}
	target, ok := ctx.Value(targetKey{}).(net.Destination)
	if !ok {
		return nil, errors.New("the xwan transport can only be used by the xwan outbound")
	}
	dest.Network = net.Network_UDP
	session, err := clientFor(ctx, dest, streamSettings).get(ctx)
	if err != nil {
		return nil, err
	}
	if target.Network == net.Network_UDP {
		conn, err := session.ListenPacket()
		if err != nil {
			return nil, err
		}
		return &PacketConn{PacketConn: conn, local: session.QUIC().LocalAddr(), remote: session.QUIC().RemoteAddr()}, nil
	}
	return session.Dial(ctx, target.NetAddr())
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
