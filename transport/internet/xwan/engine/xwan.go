// Package xwan is a proxy protocol for long and lossy paths. It looks like HTTP/3. What a
// server sends goes through the engine of MMW-D1 v15: symbols in QUIC datagrams, protected by
// a sliding-window code, at a rate that autoRate finds. What a client sends goes in QUIC
// streams. See DESIGN.md.
package xwan

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/http3"
	"github.com/apernet/quic-go/quicvarint"
	qcc "github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

const (
	version = "1"

	authHost  = "xwan"
	authPath  = "/auth"
	statusOK  = 233
	statusOld = 505 // the password is right, but not the version

	headerAuth         = "Xwan-Auth"
	headerVersion      = "Xwan-Version"
	headerRate         = "Xwan-Rate"          // the client: what it wants to be sent, the server: what it takes; bit/s, 0: unknown
	headerWindow       = "Xwan-Window"        // bytes the client takes that have not been read, of all streams
	headerStreamWindow = "Xwan-Stream-Window" // and of one
	headerPadding      = "Xwan-Padding"

	frameConnect = 0x431 // begins the QUIC stream of a connection: address, padding, upload
	frameCredit  = 0x432 // begins the one on which the client allows more: varints, stream + 1 or 0 for all together, and limit

	minWindow     = 64 << 10
	maxWindowSize = (maxWindow - blockSize) * symbolSize
	maxAddress    = 512
	maxPadding    = 512

	maxEarly     = 256              // connections begun by a copy of the request whose stream has not come
	earlyTimeout = 30 * time.Second // when QUIC gives up, too

	closeOK       = 0x100 // of HTTP/3: no error
	closeProtocol = 0x101
)

// Defaults of a Client.
const (
	DefaultWindow       = 48 << 20
	DefaultStreamWindow = 24 << 20
)

// QUICConfig returns the settings the protocol is made for. An application may change timeouts,
// windows (which are for uploads) and the appearance.
func QUICConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams:                true,
		InitialStreamReceiveWindow:     8 << 20,
		MaxStreamReceiveWindow:         8 << 20,
		InitialConnectionReceiveWindow: 20 << 20,
		MaxConnectionReceiveWindow:     20 << 20,
		MaxIncomingStreams:             1024,
		MaxIdleTimeout:                 30 * time.Second,
		KeepAlivePeriod:                15 * time.Second, // a phone's radio must get to rest
		// A NAT may give the client another port at any time. The path manager would then
		// forget our congestion control and the packet size.
		DisablePathManager: true,
	}
}

// Stats counts what a sender has sent, in packets of the engine.
type Stats struct {
	Packets, Repairs, Checks atomic.Int64 // all; sent again for a loss; ahead of one
}

type quicPath struct{ *quic.Conn }

func (p quicPath) RTT() (least, smoothed, deviation time.Duration) {
	s := p.ConnectionStats()
	return s.MinRTT, s.SmoothedRTT, s.MeanDeviation
}

func padding() string {
	b := make([]byte, 64+rand.IntN(maxPadding/2))
	for i := range b {
		b[i] = byte('a' + rand.IntN(26))
	}
	return string(b)
}

// Server serves clients on connections that the application accepts.
type Server struct {
	// Authenticate returns who has that password; whatever user is gets passed on.
	Authenticate func(remote net.Addr, password string) (user any, ok bool)
	HandleTCP    func(c *ServerConn, user any)
	HandleUDP    func(c *PacketConn, user any) // a session, whose packets may go anywhere
	Masquerade   http.Handler                  // for all others; nil: 404
	Rate         int64                         // most to send a client, bit/s; 0: whatever the path carries
	Accept       int64                         // the rate at which a client is asked to send at most; 0: it is not
	UDPIdle      time.Duration                 // after which a UDP session ends; 0: a minute
	Stats        *Stats                        // of all clients; may be nil

	paths memories
}

type serverSession struct {
	*Server
	conn         *quic.Conn
	mu           sync.Mutex
	user         any
	watchUDP     atomic.Bool // observe initial loss until a controller takes over
	pendingPacer *pacer      // installed at the first stream, under mu
	box          *outbox     // nil until the client is authenticated
	udp          *udpMux

	begun [1024]uint64           // at stream number modulo 1024: the last one that has begun, + 1
	early map[uint64]*ServerConn // those whose stream has not come
}

// ServeConn serves one client until its connection ends.
func (s *Server) ServeConn(conn *quic.Conn) error {
	h := &serverSession{Server: s, conn: conn, early: make(map[uint64]*ServerConn)}
	err := (&http3.Server{Handler: h, StreamDispatcher: h.dispatch}).ServeQUICConn(conn)
	conn.CloseWithError(closeOK, "")
	return err
}

func (h *serverSession) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.Host == authHost && r.URL.Path == authPath && h.authenticate(w, r.Header) {
		return
	}
	if h.Masquerade == nil {
		http.NotFound(w, r)
		return
	}
	h.Masquerade.ServeHTTP(w, r)
}

func (h *serverSession) authenticate(w http.ResponseWriter, in http.Header) bool {
	user, ok := h.Authenticate(h.conn.RemoteAddr(), in.Get(headerAuth))
	if !ok {
		return false
	}
	out := w.Header()
	out.Set(headerVersion, version)
	out.Set(headerPadding, padding())
	window, err := strconv.ParseUint(in.Get(headerWindow), 10, 64)
	first, err2 := strconv.ParseUint(in.Get(headerStreamWindow), 10, 64)
	if in.Get(headerVersion) != version || err != nil || err2 != nil || window < minWindow || first < minWindow {
		w.WriteHeader(statusOld)
		return true
	}
	rate, _ := strconv.ParseInt(in.Get(headerRate), 10, 64)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.box == nil {
		h.user = user
		host, _, _ := net.SplitHostPort(h.conn.RemoteAddr().String())
		h.start(max(0, rate), min(window, maxWindowSize), first, memoryKey{in.Get(headerAuth), host})
	}
	out.Set(headerRate, strconv.FormatInt(h.Accept, 10))
	w.WriteHeader(statusOK)
	return true
}

func (h *serverSession) start(rate int64, window, first uint64, who memoryKey) {
	if h.Rate > 0 && (rate == 0 || h.Rate < rate) {
		rate = h.Rate
	}
	pilot, pace := newStreamPacer(h.conn, rate)
	// Pure UDP uses QUIC datagrams. It never starts the reliable sender or
	// feeds its rate estimator, so leave QUIC's ACK-based control in charge
	// until the first stream. Explicit rate settings keep their original path.
	if rate == 0 && h.HandleUDP != nil {
		h.pendingPacer = pace
		h.watchUDP.Store(true)
	} else {
		h.conn.SetCongestionControl(pace)
	}
	// A downstream application can use a QUIC library without this extension.
	if q, ok := any(h.conn).(interface{ EnableDatagramBatching() }); ok {
		q.EnableDatagramBatching()
	}
	if h.HandleUDP != nil {
		enableUDPReceiveYield(h.conn)
	}
	h.box = newOutbox(window, first)
	stats := h.Stats
	if stats == nil {
		stats = new(Stats)
	}
	idle := h.UDPIdle
	if idle <= 0 {
		idle = time.Minute
	}
	h.udp = &udpMux{idle: idle, sessions: make(map[uint32]*PacketConn),
		accept: func(c *PacketConn) { h.HandleUDP(c, h.user) },
		send: func(b []byte) error {
			err := h.conn.SendDatagram(b)
			if err == nil {
				wire := int64(len(b) + 52)
				total := h.box.other.Add(wire)
				// Sample once per 4 KiB rather than on every datagram.
				if total%4096 < wire && h.watchUDP.Load() {
					h.checkUDPLoss()
				}
			}
			return err
		}}
	reports := make(chan []byte, 256)
	ctx := h.conn.Context()
	go func() {
		t := &tx{path: quicPath{h.conn}, gate: pace, rate: pilot, box: h.box, window: int(window / symbolSize), stats: stats, known: h.paths.recall(who)}
		err := t.run(ctx, reports)
		h.paths.keep(who, memory{rate: max(pilot.best[0], pilot.best[1]), loss: t.state.loss, run: t.state.run})
		h.conn.CloseWithError(closeProtocol, "")
		h.box.fail(err)
	}()
	go func() {
		for {
			b, err := h.conn.ReceiveDatagram(ctx)
			if err != nil {
				h.udp.fail(err)
				h.mu.Lock()
				for id := range h.early {
					h.attach(id, nil)
				}
				h.mu.Unlock()
				return
			}
			switch {
			case len(b) == 0:
			case b[0]&kindMask == kindControl:
				select {
				case reports <- b:
				case <-ctx.Done():
				}
			case b[0] == kindRequest:
				h.request(b[1:])
			case b[0] == kindUDP && h.HandleUDP != nil:
				h.udp.take(b)
			}
		}
	}()
}

// A pure datagram responder can stall both reads and writes as losses
// collapse its send window. Keep QUIC's existing controller on clean
// paths. An isolated loss (e.g. an MTU probe) need not change it either.
// Serialize handover against the first stream and simultaneous responders.
func (h *serverSession) checkUDPLoss() {
	if h.conn.ConnectionStats().PacketsLost < 2 || !h.watchUDP.Swap(false) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pendingPacer != nil {
		qcc.UseBBR(h.conn, bbr.ProfileStandard)
	}
}

// dispatch takes the QUIC streams that are not HTTP/3's.
func (h *serverSession) dispatch(kind http3.FrameType, str *quic.Stream, err error) (bool, error) {
	if err != nil || kind != frameConnect && kind != frameCredit {
		return false, nil
	}
	h.mu.Lock()
	box := h.box
	h.mu.Unlock()
	if box == nil {
		return false, nil
	}
	if kind == frameCredit {
		go h.credits(str)
	} else {
		go h.connect(str)
	}
	return true, nil
}

func (h *serverSession) credits(str *quic.Stream) {
	r := quicvarint.NewReader(str)
	quicvarint.Read(r) // the kind of stream
	for {
		id, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		limit, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		h.box.credit(id, limit)
	}
}

func (h *serverSession) connect(str *quic.Stream) {
	str.SetReadDeadline(time.Now().Add(10 * time.Second))
	r := quicvarint.NewReader(str)
	quicvarint.Read(r)
	addr, err := readShort(r, maxAddress)
	if err == nil {
		_, err = readShort(r, maxPadding)
	}
	if err != nil || len(addr) == 0 {
		str.CancelRead(closeProtocol)
		str.CancelWrite(closeProtocol)
		return
	}
	str.SetReadDeadline(time.Time{})
	id := uint64(str.StreamID()) / 4
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.early[id] == nil {
		if h.begun[id%uint64(len(h.begun))] == id+1 { // and has been given up
			str.CancelRead(closeProtocol)
			str.CancelWrite(closeProtocol)
			return
		}
		h.begin(id, string(addr))
	}
	h.attach(id, str)
}

// request takes a copy of what begins a stream.
func (h *serverSession) request(b []byte) {
	r := quicvarint.NewReader(bytes.NewReader(b))
	id, err := quicvarint.Read(r)
	if err != nil {
		return
	}
	addr, err := readShort(r, maxAddress)
	if err != nil || len(addr) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.begun[id%uint64(len(h.begun))] > id || len(h.early) >= maxEarly {
		return
	}
	c := h.begin(id, string(addr))
	time.AfterFunc(earlyTimeout, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.early[id] == c {
			h.attach(id, nil)
			c.out.abort(closeProtocol)
		}
	})
}

// begin starts to serve a connection. Its stream follows with attach.
func (h *serverSession) begin(id uint64, addr string) *ServerConn {
	if h.pendingPacer != nil {
		h.watchUDP.Store(false)
		h.box.other.Store(0) // prior UDP was already paced by QUIC
		h.conn.SetCongestionControl(h.pendingPacer)
		h.pendingPacer = nil
	}
	last := &h.begun[id%uint64(len(h.begun))]
	*last = max(*last, id+1)
	c := &ServerConn{Addr: addr, conn: h.conn, came: make(chan struct{})}
	// The QUIC stream's own way back stays unused. It tells when the client wants no more.
	c.out = h.box.open(id, func() {
		if <-c.came; c.str != nil {
			c.str.Close()
		}
	})
	h.early[id] = c
	go h.HandleTCP(c, h.user)
	return c
}

// attach gives a connection its stream, or nil if that will not come.
func (h *serverSession) attach(id uint64, str *quic.Stream) {
	c := h.early[id]
	delete(h.early, id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.str = str; str != nil {
		str.SetReadDeadline(c.until)
		if c.deaf {
			str.CancelRead(closeOK)
		}
		context.AfterFunc(str.Context(), func() { c.out.drop(net.ErrClosed) })
	}
	close(c.came)
}

func readShort(r quicvarint.Reader, most uint64) ([]byte, error) {
	n, err := quicvarint.Read(r)
	if err != nil {
		return nil, err
	}
	if n > most {
		return nil, errFrame
	}
	b := make([]byte, n)
	_, err = io.ReadFull(r, b)
	return b, err
}

// ServerConn is a connection a client wants to Addr.
type ServerConn struct {
	Addr string
	conn *quic.Conn
	out  *outStream

	came  chan struct{} // closed once str is known
	str   *quic.Stream  // nil if it never came
	mu    sync.Mutex
	until time.Time // the deadline for Read
	dead  deadline  // the same, while the stream has not come
	deaf  bool      // closed for reading
}

// Answer tells the client whether there is a connection. Nothing can be written before.
func (c *ServerConn) Answer(err error) error {
	if err == nil {
		_, err = c.out.Write([]byte{0})
		return err
	}
	_, werr := c.out.Write(append([]byte{1}, err.Error()...))
	c.Close()
	return werr
}

func (c *ServerConn) Read(p []byte) (int, error) {
	select {
	case <-c.came:
	default:
		select {
		case <-c.came:
		case <-c.dead.wait():
			return 0, os.ErrDeadlineExceeded
		}
	}
	if c.str == nil {
		return 0, net.ErrClosed
	}
	return c.str.Read(p)
}

// stopReading tells the client to send no more.
func (c *ServerConn) stopReading() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deaf = true; c.str != nil {
		c.str.CancelRead(closeOK)
	}
}

func (c *ServerConn) Write(p []byte) (int, error) { return c.out.Write(p) }
func (c *ServerConn) CloseWrite() error           { c.out.end(); return nil }

// Close still lets everything out that has been written.
func (c *ServerConn) Close() error {
	c.stopReading()
	c.out.end()
	return nil
}

// Reset is Close for a connection that has failed: the client gets an error, not the end.
func (c *ServerConn) Reset() error {
	c.stopReading()
	c.out.abort(closeOK)
	return nil
}

func (c *ServerConn) LocalAddr() net.Addr                { return plainAddr(c.conn.LocalAddr()) }
func (c *ServerConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ServerConn) SetWriteDeadline(t time.Time) error { c.out.dead.set(t); return nil }
func (c *ServerConn) SetDeadline(t time.Time) error {
	c.out.dead.set(t)
	return c.SetReadDeadline(t)
}

func (c *ServerConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.until = t
	c.dead.set(t)
	if c.str != nil {
		return c.str.SetReadDeadline(t)
	}
	return nil
}

func plainAddr(a net.Addr) net.Addr {
	if f, ok := a.(feedbackAddr); ok {
		return f.Addr
	}
	return a
}

// ClientConfig is what a client needs besides a QUIC connection.
type ClientConfig struct {
	Password             string
	Rate                 int64 // to be sent at, bit/s; 0: as fast as the path goes
	Window, StreamWindow int   // bytes that may wait to be read, of all connections and of one; 0: the defaults
	// Congestion returns the congestion control for uploads. accept is the most the server wants
	// to be sent, bit/s, 0 if it does not say.
	Congestion func(conn *quic.Conn, accept int64) congestion.CongestionControlEx
}

// Client is one connection to a server.
type Client struct {
	conn    *quic.Conn
	box     *inbox
	udp     *udpMux
	credits *quic.Stream
}

// NewClient authenticates on the connection dial makes. dial has to wrap its socket with
// FeedbackConn, and conn is closed if anything fails. dial may be called again while an earlier
// call has not returned.
func NewClient(ctx context.Context, cfg ClientConfig, tlsConfig *tls.Config, quicConfig *quic.Config,
	dial func(context.Context, *tls.Config, *quic.Config) (*quic.Conn, error)) (*Client, error) {
	return race(ctx, func(ctx context.Context) (*Client, error) {
		return newClient(ctx, cfg, tlsConfig, quicConfig, dial)
	})
}

func newClient(ctx context.Context, cfg ClientConfig, tlsConfig *tls.Config, quicConfig *quic.Config,
	dial func(context.Context, *tls.Config, *quic.Config) (*quic.Conn, error)) (*Client, error) {
	window, first := cfg.Window, cfg.StreamWindow
	if window == 0 {
		window = DefaultWindow
	}
	if first == 0 {
		first = min(window, DefaultStreamWindow)
	}
	if window < minWindow || first < minWindow {
		return nil, errors.New("xwan: window too small")
	}
	window = min(window, maxWindowSize)
	var conn *quic.Conn
	rt := &http3.Transport{TLSClientConfig: tlsConfig, QUICConfig: quicConfig,
		Dial: func(ctx context.Context, _ string, t *tls.Config, q *quic.Config) (c *quic.Conn, err error) {
			conn, err = dial(ctx, t, q)
			return conn, err
		}}
	head := http.Header{}
	head.Set(headerAuth, cfg.Password)
	head.Set(headerVersion, version)
	head.Set(headerRate, strconv.FormatInt(cfg.Rate, 10))
	head.Set(headerWindow, strconv.Itoa(window))
	head.Set(headerStreamWindow, strconv.Itoa(first))
	head.Set(headerPadding, padding())
	req := &http.Request{Method: http.MethodPost, URL: &url.URL{Scheme: "https", Host: authHost, Path: authPath}, Header: head}
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		rt.Close()
		if conn != nil {
			conn.CloseWithError(closeProtocol, "")
		}
		return nil, err
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case statusOK:
	case statusOld:
		err = fmt.Errorf("%w: the server speaks version %s, not %s", errRefused, resp.Header.Get(headerVersion), version)
	default:
		err = fmt.Errorf("%w: authentication failed (%d)", errRefused, resp.StatusCode)
	}
	c := &Client{conn: conn, box: newInbox(uint64(window), uint64(first))}
	if err == nil {
		c.credits, err = conn.OpenStream()
	}
	if err != nil {
		rt.Close()
		conn.CloseWithError(closeOK, "")
		return nil, err
	}
	accept, _ := strconv.ParseInt(resp.Header.Get(headerRate), 10, 64)
	conn.SetCongestionControl(&uplink{CongestionControlEx: cfg.Congestion(conn, max(0, accept))})
	c.udp = &udpMux{sessions: make(map[uint32]*PacketConn), send: conn.SendDatagram}
	go c.sendCredits()
	go c.receive()
	return c, nil
}

func (c *Client) sendCredits() {
	b := appendVarint(nil, frameCredit)
	for {
		if _, err := c.credits.Write(b); err != nil {
			return
		}
		for b = b[:0]; len(b) == 0; b = c.box.granted(b) {
			select {
			case <-c.box.wake:
			case <-c.conn.Context().Done():
				return
			}
		}
	}
}

func (c *Client) receive() {
	ctx := c.conn.Context()
	// Go ignores nested modules' replace directives. Keep downstream builds
	// compatible with the unmodified QUIC library as well.
	q, recycle := any(c.conn).(interface{ SetDatagramAllocator(func(int) []byte) })
	if recycle {
		q.SetDatagramAllocator(allocateDatagram)
	}
	input := make(chan arrival, 4096)
	done := ctx.Done()
	r := newRx(quicPath{c.conn}, c.box.symbol)
	epoch := r.track.start
	go func() {
		r.recycle, r.dec.recycle = recycle, recycle
		if recycle {
			r.inbox = c.box
		}
		err := r.run(ctx, input)
		if recycle {
			r.dec.clearBefore(r.high)
			if r.dec.rows != 0 {
				r.dec.forget()
			}
		}
		c.conn.CloseWithError(closeProtocol, "")
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		c.box.fail(err)
	}()
	// Datagrams are taken off the connection as they come in. quic-go keeps 128 and drops the
	// rest, which at 200 Mbps is 7 ms: decoding must not hold it up, and a packet that waits
	// here must not look as if it had waited on the path.
	sock := new(feedbackConn)
	if a, ok := c.conn.LocalAddr().(feedbackAddr); ok {
		sock = a.conn
	}
	if q, ok := any(c.conn).(backlogReader); ok {
		sock.backlog.Store(&q)
		defer sock.backlog.Store(nil)
	}
	sock.queued.Store(0)
	defer sock.queued.Store(notQueued)
	for {
		sock.waiting.Store(true)
		b, err := c.conn.ReceiveDatagram(ctx)
		sock.waiting.Store(false)
		if err != nil {
			c.udp.fail(err)
			return
		}
		if len(b) > 0 && b[0]&kindMask == kindUDP {
			c.udp.take(b)
		} else {
			in := arrival{b, time.Since(epoch)}
			// Only this goroutine sends to input, and it is never closed.
			// When there is room, a plain send cannot block.
			if len(input) < cap(input) {
				select {
				case <-done:
				default:
					input <- in
				}
			} else {
				select {
				case input <- in:
				case <-done:
				}
			}
		}
		sock.took()
	}
}

type arrival struct {
	data  []byte
	since time.Duration // relative to the receiver start, no wall clock per queue slot
}

// Context ends with the connection.
func (c *Client) Context() context.Context { return c.conn.Context() }

// QUIC returns the connection below.
func (c *Client) QUIC() *quic.Conn { return c.conn }

func (c *Client) Close() error { return c.conn.CloseWithError(closeOK, "") }

// Dial asks for a connection to addr, a host name or IP address with a port. It does not wait
// for the answer: data may be written at once, and a failure shows in Read or Answer.
func (c *Client) Dial(ctx context.Context, addr string) (*ClientConn, error) {
	if len(addr) > maxAddress {
		return nil, errTooLong
	}
	str, err := c.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	id := uint64(str.StreamID()) / 4
	cc := &ClientConn{conn: c.conn, str: str, in: c.box.open(id)}
	b := appendVarint(nil, frameConnect)
	for _, s := range [...]string{addr, padding()} {
		b = append(appendVarint(b, uint64(len(s))), s...)
	}
	if _, err := str.Write(b); err != nil {
		cc.Close()
		return nil, err
	}
	// If the packet with the request gets lost, QUIC waits for a timeout, up to three round
	// trips. Copies in packets of their own make that rare.
	again := appendRequest(nil, id, addr)
	for _, after := range [...]time.Duration{5 * time.Millisecond, 15 * time.Millisecond, 35 * time.Millisecond} {
		time.AfterFunc(after, func() {
			if cc.in.silent() {
				c.conn.SendDatagram(again)
			}
		})
	}
	return cc, nil
}

func appendRequest(b []byte, id uint64, addr string) []byte {
	b = appendVarint(append(b, kindRequest), id)
	return append(appendVarint(b, uint64(len(addr))), addr...)
}

// Only opt in on connections serving UDP. Other QUIC implementations
// can continue to use their default receive scheduling.
func enableUDPReceiveYield(c *quic.Conn) {
	if q, ok := any(c).(interface{ EnableDatagramReceiveYield() }); ok {
		q.EnableDatagramReceiveYield()
	}
}

// ListenPacket begins a UDP session.
func (c *Client) ListenPacket() (*PacketConn, error) {
	enableUDPReceiveYield(c.conn)
	return c.udp.dial()
}

// ClientConn is a connection through the server.
type ClientConn struct {
	conn    *quic.Conn
	str     *quic.Stream
	in      *inStream
	writing sync.Mutex
}

// Answer waits until the server has connected, and returns its error if it could not.
func (c *ClientConn) Answer() error {
	s := c.in
	s.answering.Lock()
	defer s.answering.Unlock()
	if s.answered {
		return nil
	}
	var b [512]byte
	if _, err := io.ReadFull(s, b[:1]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if b[0] == 0 {
		s.answered = true
		return nil
	}
	n, _ := io.ReadFull(s, b[:])
	err := fmt.Errorf("xwan: the server could not connect: %q", b[:n])
	s.box.mu.Lock()
	s.ready.reset()
	s.ended, s.err = false, err
	s.box.mu.Unlock()
	return err
}

func (c *ClientConn) Read(p []byte) (int, error) {
	if err := c.Answer(); err != nil {
		return 0, err
	}
	return c.in.Read(p)
}

func (c *ClientConn) Write(p []byte) (int, error) {
	c.writing.Lock()
	defer c.writing.Unlock()
	return c.str.Write(p)
}

func (c *ClientConn) CloseWrite() error {
	c.writing.Lock()
	defer c.writing.Unlock()
	return c.str.Close()
}

func (c *ClientConn) Close() error {
	c.str.CancelRead(closeOK)
	c.in.close()
	if !c.writing.TryLock() {
		c.str.CancelWrite(closeOK) // a write hangs
		return nil
	}
	defer c.writing.Unlock()
	return c.str.Close()
}

func (c *ClientConn) LocalAddr() net.Addr                { return plainAddr(c.conn.LocalAddr()) }
func (c *ClientConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *ClientConn) SetReadDeadline(t time.Time) error  { c.in.dead.set(t); return nil }
func (c *ClientConn) SetWriteDeadline(t time.Time) error { return c.str.SetWriteDeadline(t) }
func (c *ClientConn) SetDeadline(t time.Time) error {
	c.in.dead.set(t)
	return c.str.SetWriteDeadline(t)
}
