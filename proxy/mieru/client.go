package mieru

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/policy"
	proxymanout "github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	core "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/transport/internet"
)

// Each link owns one session. The Mieru carrier is independent of the
// destination network (CONNECT or UDP ASSOCIATE).
type Client struct {
	dialer  internet.Dialer
	server  *protocol.ServerSpec
	account *MemoryAccount
	policy  *policy.Instance
}

func NewClient(ctx context.Context, c *ClientConfig) (*Client, error) {
	if c == nil || c.Server == nil || c.Server.Port == 0 || c.Server.Port > 65535 {
		return nil, errors.New("mieru: invalid server")
	}
	s, err := protocol.NewServerSpecFromPB(c.Server)
	if err != nil {
		return nil, err
	}
	if s.User == nil {
		return nil, errors.New("mieru: missing user")
	}
	a, ok := s.User.Account.(*MemoryAccount)
	if !ok || a.Username == "" || a.Password == "" {
		return nil, errors.New("mieru: invalid account")
	}
	switch c.Transport {
	case "", "tcp":
	case "udp":
		s.Destination.Network = xnet.Network_UDP
	default:
		return nil, errors.New("mieru: unsupported transport")
	}
	return &Client{dialer: proxymanout.FromContext(ctx), server: s, account: a, policy: core.MustFromContext(ctx).Policy}, nil
}

func (*Client) Name() string { return "mieru" }

func (c *Client) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if ob == nil || !ob.Target.IsValid() {
		return errors.New("mieru: missing target")
	}
	ob.Name = c.Name()
	conn, err := c.dialer.Dial(ctx, c.server.Destination)
	if err != nil {
		return err
	}
	defer conn.Close()
	to := c.policy.ForLevel(c.server.User.Level).Timeouts
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	timer := signal.CancelAfterInactivity(ctx, cancel, to.Handshake)
	s, err := newClientSession(conn, c.account, c.server.Destination.Network == xnet.Network_UDP)
	if err != nil {
		return err
	}
	defer s.close()
	request, err := clientRequest(ob.Target)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close(); s.close() })
	defer stop()
	if err = s.send(protoOpenSessionRequest, request); err != nil {
		return err
	}
	up := func() error {
		defer timer.SetTimeout(to.DownlinkOnly)
		if err := buf.Copy(link.Reader, &clientWriter{s: s, target: ob.Target}, buf.UpdateActivity(timer)); err != nil {
			return err
		}
		return s.send(protoCloseSessionRequest, nil)
	}
	down := func() error {
		defer timer.SetTimeout(to.UplinkOnly)
		r := &clientReader{s: s, udp: ob.Target.Network == xnet.Network_UDP}
		if err := r.handshake(); err != nil {
			return err
		}
		timer.SetTimeout(to.ConnectionIdle)
		return buf.Copy(r, link.Writer, buf.UpdateActivity(timer))
	}
	return task.Run(ctx, up, task.OnSuccess(down, task.Close(link.Writer)))
}

type clientSession struct {
	id      uint32
	conn    net.Conn
	tx      *segmentWriter
	rx      *segmentReader
	seq     uint32
	ack     atomic.Uint32
	arq     *arqSession
	readErr chan error
}

func newClientSession(conn net.Conn, a *MemoryAccount, udp bool) (*clientSession, error) {
	key, err := cachedAEAD(a.hashedPassword, roundedUnixTime(time.Now().Unix()))
	if err != nil {
		return nil, err
	}
	var id [4]byte
	rand.Read(id[:])
	s := &clientSession{conn: conn, id: binary.BigEndian.Uint32(id[:])}
	if s.id == 0 {
		s.id = 1
	}
	if udp {
		s.arq = newDirectionalARQ(s.id, a.Username, key, func(packet []byte) error { _, err := conn.Write(packet); return err }, protoAckClientToServer)
		s.readErr = make(chan error, 1)
		go s.readPackets()
	} else {
		nonce := make([]byte, nonceLen)
		rand.Read(nonce)
		applyUserTag(nonce, a.Username)
		s.tx = newSegmentWriter(conn, key, nonce)
	}
	return s, nil
}

func (s *clientSession) close() {
	if s.arq != nil {
		s.arq.close()
	}
}

func (s *clientSession) readPackets() {
	packet := make([]byte, 65536)
	for {
		n, err := s.conn.Read(packet)
		if err != nil {
			s.readErr <- err
			return
		}
		seg, err := decodeUDPSegment(packet[:n], s.arq.aead)
		if err == nil && seg.sessionID == s.id {
			s.arq.onSegment(seg)
		}
		select {
		case <-s.arq.closed:
			return
		default:
		}
	}
}

func (s *clientSession) receive() (*segment, error) {
	if s.arq != nil {
		select {
		case seg := <-s.arq.delivered:
			s.arq.afterConsume()
			return seg, nil
		case err := <-s.readErr:
			return nil, err
		case <-s.arq.closed:
			return nil, net.ErrClosed
		}
	}
	if s.rx == nil {
		nonce := make([]byte, nonceLen)
		if _, err := io.ReadFull(s.conn, nonce); err != nil {
			return nil, err
		}
		s.rx = newSegmentReader(s.conn, s.tx.aead, nonce)
	}
	for {
		seg, err := s.rx.read()
		if err != nil {
			return nil, err
		}
		if seg.sessionID != s.id {
			return nil, errors.New("mieru: mismatched session")
		}
		if seg.protocolType == protoAckServerToClient {
			continue
		}
		s.ack.Store(seg.seq + 1)
		return seg, nil
	}
}

func (s *clientSession) send(kind uint8, p []byte) error {
	meta := func(seq, ack uint32, window uint16) []byte {
		if isSessionMeta(kind) {
			return sessionMeta{sessionID: s.id, seq: seq, protocolType: kind, payloadLen: uint16(len(p))}.encode()
		}
		return dataMeta{sessionID: s.id, seq: seq, protocolType: kind, unackSeq: ack, window: window, payloadLen: uint16(len(p))}.encode()
	}
	if s.arq != nil {
		return s.arq.sendSegment(meta, p)
	}
	b := meta(s.seq, s.ack.Load(), defaultWindow)
	s.seq++
	return s.tx.write(b, p)
}
