// Package naive 实现 NaiveProxy(klzgrad/naiveproxy)的服务端:TLS 之上的 HTTP/2 或 HTTP/1.1 CONNECT 代理,
// 外加前几次读写的长度填充。
//
// 每条 CONNECT 单独认证、单独走 dispatcher.Dispatch,所以按用户的统计、限速、连接数、在线 IP 与 anytls 等
// 多路复用协议同一口径:一条 HTTP/2 连接里的每条流算一个连接,在线 IP 随流的结束清掉。
//
// 没有通过认证的请求(包括不是 CONNECT 的)一律交给伪装站(见 fallback.go),从不回 407。
package naive

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

const protocolName = "naive"

// Server 是 naive 入站。
type Server struct {
	policyManager policy.Manager
	userMu        sync.Mutex // 只串行化写侧
	users         atomic.Pointer[userTable]
	decoy         http.Handler
}

// NewServer 从配置构建 naive 入站。
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	users := make([]*protocol.MemoryUser, 0, len(config.Users))
	for _, u := range config.Users {
		mu, err := u.ToMemoryUser()
		if err != nil {
			return nil, errors.New("naive: parse user").Base(err)
		}
		if _, ok := mu.Account.(*MemoryAccount); !ok {
			return nil, errors.New("naive: invalid account type")
		}
		users = append(users, mu)
	}
	if len(users) == 0 {
		return nil, errors.New("naive: no users configured")
	}
	decoy, err := newDecoy(config.Fallback)
	if err != nil {
		return nil, err
	}
	s := &Server{
		policyManager: core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager),
		decoy:         decoy,
	}
	s.users.Store(newUserTable(users))
	return s, nil
}

func (s *Server) Network() []net.Network {
	return []net.Network{net.Network_TCP, net.Network_UNIX}
}

func (s *Server) Process(ctx context.Context, network net.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	timeouts := s.policyManager.ForLevel(0).Timeouts
	tlsConn, ok := stat.TryUnwrapStatsConn(conn).(tls.Interface)
	if !ok {
		// 正常配置走不到这里:infra/conf 在加载时就拒绝了没配 TLS 的 naive 入站。
		return errors.New("naive: inbound requires TLS")
	}
	hctx, cancel := context.WithTimeout(ctx, timeouts.Handshake)
	err := tlsConn.HandshakeContext(hctx)
	cancel()
	if err != nil {
		return errors.New("naive: TLS handshake").Base(err)
	}

	handle := func(w http.ResponseWriter, r *http.Request) { s.handle(ctx, dispatcher, w, r) }
	if tlsConn.NegotiatedProtocol() == "h2" {
		return serveH2(ctx, conn, timeouts.ConnectionIdle, handle)
	}
	serveH1(conn, timeouts.ConnectionIdle, handle)
	return nil
}

// tunnel 是一条认证通过的 CONNECT:HTTP/2 的一条流,或整条 HTTP/1.1 连接。
type tunnel interface {
	Respond(status int, header http.Header) error
	ReadMultiBuffer() (buf.MultiBuffer, error)
	WriteMultiBuffer(mb buf.MultiBuffer) error
	CloseWrite() // 正常结束下行,隧道随之结束
	Abort()      // 异常中止,可以在任何时候从别的 goroutine 调用
}

func (s *Server) handle(ctx context.Context, dispatcher routing.Dispatcher, w http.ResponseWriter, r *http.Request) {
	var user *protocol.MemoryUser
	if r.Method == http.MethodConnect {
		user = s.authenticate(r.Header.Get("Proxy-Authorization"))
	}
	if user == nil {
		s.decoy.ServeHTTP(w, r)
		return
	}

	var t tunnel
	if h2, ok := w.(*h2Response); ok {
		h2.st.openTunnel()
		ctx, t = h2.st.ctx, h2.st
	} else {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			errors.LogWarningInner(ctx, err, "naive: hijack HTTP/1.1 connection")
			return
		}
		defer conn.Close()
		t = newH1Tunnel(conn, rw.Reader)
	}
	if err := s.serveTunnel(ctx, dispatcher, user, r, t); err != nil {
		errors.LogInfoInner(ctx, err, "naive: tunnel ends")
	}
}

// authenticate 由 Proxy-Authorization 找到用户,对不上时返回 nil。
//
// 比较的是整份凭据的 SHA-256:查表的耗时只跟摘要有关,而摘要的前缀对方没法一点点凑,
// 所以不会从时间上漏出「用户名对、密码错」或者对了几个字符。
func (s *Server) authenticate(header string) *protocol.MemoryUser {
	scheme, encoded, _ := strings.Cut(header, " ")
	if !strings.EqualFold(scheme, "Basic") {
		return nil
	}
	credential, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil
	}
	return s.users.Load().byCred[credentialDigest(string(credential))]
}

func init() {
	common.Must(common.RegisterConfig((*ServerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewServer(ctx, config.(*ServerConfig))
	}))
}
