package anytls

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	sessionctx "github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type Server struct {
	sharedHTTP    func(xnet.Conn, []byte)
	policyManager policy.Manager
	users         map[[32]byte]*protocol.MemoryUser
	usersByEmail  map[string]*protocol.MemoryUser
	userMu        sync.RWMutex
	paddingScheme string
}

func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	s := &Server{
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		users:         make(map[[32]byte]*protocol.MemoryUser),
		usersByEmail:  make(map[string]*protocol.MemoryUser),
		paddingScheme: config.PaddingScheme,
	}
	for _, u := range config.Users {
		mu, err := u.ToMemoryUser()
		if err != nil {
			return nil, errors.New("anytls: bad user").Base(err)
		}
		acc, ok := mu.Account.(*MemoryAccount)
		if !ok {
			return nil, errors.New("anytls: user account type")
		}
		sum := sha256.Sum256([]byte(acc.Password))
		s.users[sum] = mu
		s.usersByEmail[mu.Email] = mu
	}
	return s, nil
}

func (s *Server) Network() []xnet.Network {
	return []xnet.Network{xnet.Network_TCP, xnet.Network_UNIX}
}

// HasAnyTLSUser lets the local shared listener distinguish an active AnyTLS
// binary header from an HTTP method. Authentication still happens in Process.
func (s *Server) HasAnyTLSUser(sum [32]byte) bool {
	s.userMu.RLock()
	defer s.userMu.RUnlock()
	return s.users[sum] != nil
}

// SetSharedHTTPFallback is installed once before the listener starts.
func (s *Server) SetSharedHTTPFallback(serve func(xnet.Conn, []byte)) bool {
	s.sharedHTTP = serve
	return true
}

func (s *Server) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	sessPol := s.policyManager.ForLevel(0)
	_ = conn.SetReadDeadline(time.Now().Add(sessPol.Timeouts.Handshake))

	sess := &session{
		isClient:   false,
		server:     s,
		conn:       conn,
		br:         &buf.BufferedReader{Reader: buf.NewReader(conn)},
		bw:         buf.NewBufferedWriter(buf.NewWriter(conn)),
		streams:    make(map[uint32]*stream),
		dispatcher: dispatcher,
	}
	sess.fw = newFrameWriter(sess.bw)
	sess.peerVersion = 1

	// auth header: 32B sha256(password) + 2B padlen
	var h [34]byte
	if n, err := io.ReadFull(sess.br, h[:]); err != nil {
		if s.sharedHTTP != nil && n > 0 {
			s.sharedHTTP(conn, h[:n])
			return nil
		}
		return errors.New("anytls: read auth").Base(err)
	}

	var sum [32]byte
	copy(sum[:], h[:32])
	s.userMu.RLock()
	user := s.users[sum]
	s.userMu.RUnlock()
	if user == nil {
		if s.sharedHTTP != nil {
			// The buffered reader may already hold the rest of the request.
			prefix := make([]byte, len(h)+int(sess.br.BufferedBytes()))
			copy(prefix, h[:])
			sess.br.Buffer.Copy(prefix[len(h):])
			buf.ReleaseMulti(sess.br.Buffer)
			s.sharedHTTP(conn, prefix)
			return nil
		}
		return errors.New("anytls: invalid user")
	}

	padlen := binary.BigEndian.Uint16(h[32:34])
	if padlen > 0 {
		if err := discardBytes(sess.br, int(padlen)); err != nil {
			return errors.New("anytls: read padding0").Base(err)
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	inb := sessionctx.InboundFromContext(ctx)
	inb.Name = protocolName
	inb.User = user
	inb.CanSpliceCopy = 3

	// readLoop 返回后必须收掉整条会话:断网 / 切网 / 客户端直接杀会话时不会逐流发 FIN,
	// 标准 UoT 流的 handleUDPStream 一直卡在读 pipe 上,连同 session、TLS 连接、缓冲区一起
	// 永远留在内存里(限速踢连接、SYNACK 超时都会造成这种断法,开限速后内存只涨不降)。
	err := sess.readLoop(ctx)
	sess.close(err)
	return err
}
