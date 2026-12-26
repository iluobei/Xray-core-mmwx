package xwan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	mrand "math/rand"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

// bubble runs f in virtual time. Its clock starts in 2000, before this process did, where
// quic-go's own one would be negative.
func bubble(t *testing.T, f func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(30 * 365 * 24 * time.Hour)
		f(t)
	})
}

// link is one end of a path that has a delay and a rate and loses packets.
type link struct {
	addr, peer *net.UDPAddr
	in         chan []byte
	other      *link
	mu         sync.Mutex
	rng        *mrand.Rand
	loss       float64
	delay      time.Duration
	bps        int64
	next       time.Time
	packets    int
	closed     chan struct{}
	once       sync.Once
	dead       deadline
}

func newLink(loss float64, rtt time.Duration, bps int64) (server, client *link) {
	mk := func(port int) *link {
		return &link{addr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}, in: make(chan []byte, 1<<14), rng: mrand.New(mrand.NewSource(int64(port))),
			loss: loss, delay: rtt / 2, bps: bps, closed: make(chan struct{})}
	}
	server, client = mk(4001), mk(4002)
	server.other, client.other, server.peer, client.peer = client, server, client.addr, server.addr
	return server, client
}

func (l *link) setLoss(p float64) {
	for _, l := range []*link{l, l.other} {
		l.mu.Lock()
		l.loss = p
		l.mu.Unlock()
	}
}

func (l *link) sent() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.packets
}

func (l *link) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-l.closed:
		return 0, net.ErrClosed
	default:
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.packets++
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	if l.rng.Float64() < l.loss || l.next.Sub(now) > 100*time.Millisecond {
		return len(b), nil
	}
	l.next = l.next.Add(time.Duration(int64(len(b)+28) * 8e9 / l.bps))
	p := append([]byte(nil), b...)
	time.AfterFunc(l.next.Add(l.delay).Sub(now), func() {
		select {
		case l.other.in <- p:
		default:
		}
	})
	return len(b), nil
}

func (l *link) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-l.in:
		return copy(b, p), l.peer, nil
	case <-l.closed:
		return 0, nil, net.ErrClosed
	case <-l.dead.wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (l *link) Close() error                       { l.once.Do(func() { close(l.closed) }); return nil }
func (l *link) LocalAddr() net.Addr                { return l.addr }
func (l *link) SetDeadline(t time.Time) error      { l.dead.set(t); return nil }
func (l *link) SetReadDeadline(t time.Time) error  { l.dead.set(t); return nil }
func (l *link) SetWriteDeadline(t time.Time) error { return nil }
func (l *link) SetReadBuffer(int) error            { return nil }
func (l *link) SetWriteBuffer(int) error           { return nil }

type lab struct {
	server, client *link
	pool           *x509.CertPool
	quic           *quic.Transport
	conns          chan *quic.Conn
}

// serve runs s at one end of a path. wrap, if any, is what both ends put around their sockets.
func serve(t *testing.T, s *Server, loss float64, rtt time.Duration, bps int64, wrap ...func(conn net.PacketConn, client bool) net.PacketConn) *lab {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	l := &lab{pool: x509.NewCertPool(), conns: make(chan *quic.Conn, 256)}
	l.pool.AddCert(cert)
	l.server, l.client = newLink(loss, rtt, bps)
	server, client := net.PacketConn(l.server), net.PacketConn(l.client)
	for _, w := range wrap {
		server, client = w(server, false), w(client, true)
	}
	tr := &quic.Transport{Conn: server}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{http3.NextProtoH3}}, QUICConfig())
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			l.conns <- c
			go s.ServeConn(c)
		}
	}()
	l.quic = &quic.Transport{Conn: FeedbackConn(client, 0)}
	t.Cleanup(func() {
		l.quic.Close()
		tr.Close()
		l.client.Close()
		l.server.Close()
	})
	return l
}

func (l *lab) dialQUIC(ctx context.Context, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
	return l.quic.DialEarly(ctx, l.server.addr, tc, qc)
}

func (l *lab) tls() *tls.Config { return &tls.Config{RootCAs: l.pool, ServerName: "lab"} }

func (l *lab) dial(t *testing.T, cfg ClientConfig) *Client {
	cfg.Congestion = upload
	if cfg.Password == "" {
		cfg.Password = "right"
	}
	c, err := NewClient(context.Background(), cfg, l.tls(), QUICConfig(), l.dialQUIC)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func (l *lab) get(t *testing.T, url string) (int, http.Header) {
	rt := &http3.Transport{TLSClientConfig: l.tls(), Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
		return l.dialQUIC(ctx, tc, qc)
	}}
	defer rt.Close()
	resp, err := (&http.Client{Transport: rt}).Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header
}

func right(_ net.Addr, password string) (any, bool) { return "someone", password == "right" }
