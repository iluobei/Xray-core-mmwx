// h2.go:naive 入站的 HTTP/2 服务端连接。
//
// 帧编解码和 HPACK 用 x/net/http2 的 Framer,流、窗口和写出自己管。不直接用 net/http 的 HTTP/2 服务端,
// 是因为它的接收窗口是写死的,下面三件事没法同时满足:
//
//  1. 高延迟线路上传要跑满:单流 1 MiB 的窗口在 200 ms 往返下最多 42 Mbps;
//  2. 流之间不能互相堵死:连接窗口要等 handler 读走才归还,几条没人读的流就能占光它,同一连接上
//     其它流全部停住。要躲开只能把连接窗口配成「单流窗口 × 最大流数」;
//  3. 内存有上限:而那样配以后,没有通过认证的人开满流狂发请求体,一条连接就能占掉几百 MiB。
//
// 这里的做法:没认证的请求沿用 Go 的默认值(单流、整条连接都是 1 MiB,读走才归还);认证通过的隧道
// 才把连接窗口放大、改成收到就归还,单流窗口从 1 MiB 起,只在「消费方跟得上、确实是窗口在限速」时
// 才翻倍。被限速的流消费不动,窗口就一直停在 1 MiB。
//
// 对外的样子(SETTINGS 的内容和顺序、连接窗口)与 Go 1.27 net/http 的默认服务端一致,TestH2LooksLikeGoServer
// 拿真的 net/http 服务端逐字节对照:TLS 本来就是 Go 的 crypto/tls,HTTP/2 层再摆出别家的特征反而显眼。
package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	// 以下几项是 Go net/http 服务端的默认值,会写进 SETTINGS / WINDOW_UPDATE 被对端看见。
	h2MaxStreams        = 250
	h2MaxReadFrame      = 1 << 20
	h2AdvertisedHeaders = 1<<20 + 320
	h2HeaderTableSize   = 4096
	h2StreamWindow      = 1 << 20
	h2ConnWindow        = 1 << 20

	// h2MaxStreamWindow 是单流窗口翻倍的上限:16 MiB 在 250 ms 往返下是 530 Mbps,再往上瓶颈是系统的
	// TCP 接收缓冲(Linux 默认最大 6 MiB,一条连接上所有流共用)。
	h2MaxStreamWindow = 16 << 20
	// h2TunnelConnWindow 是有隧道之后的连接窗口,收到就归还,只需要盖住一个往返的在途数据:
	// 1 Gbps × 250 ms ≈ 31 MB。
	h2TunnelConnWindow = 32 << 20
	// h2UnreadLimit:一条连接上所有流收到、还没被消费的数据超过它,连接窗口就改回「读走才归还」。
	// 与上一项合起来,一条连接最多压 64 MiB;流之间在堆到这个量之前互不影响。
	h2UnreadLimit = 32 << 20

	// h2ReadChunk 是一次从流里取走的上限,免得消费方手里再攥一整个窗口的数据。
	h2ReadChunk = 128 << 10
	// h2WriteChunk 是一条流每次占用写锁最多写的数据量,写完让给别的流。
	h2WriteChunk = 64 << 10
	h2MaxFrame   = 16 << 10
	// h2FrameHeader 是帧头长度。
	h2FrameHeader = 9

	// h2MaxHeaderBytes 是实际肯收的请求头大小(超出回 431)。宣告的是 Go 的默认 1 MiB,但请求头要一直
	// 留到请求结束,250 条流都带 1 MiB 的头就是 250 MiB。
	h2MaxHeaderBytes = 64 << 10
	// h2MaxQueuedControl 是排队等写的控制帧总字节数上限。对端狂发 PING / SETTINGS 又不收应答时关掉连接。
	h2MaxQueuedControl = 256 << 10

	// requestTimeout:握手后多久内必须发来第一个请求头(HTTP/2 是连接前言和 SETTINGS)。
	requestTimeout = 10 * time.Second
)

var (
	errH2ConnClosed = errors.New("naive: http2 connection closed")
	errH2ClientDone = errors.New("naive: client no longer wants the response")
)

// outPool 装一次写出的数据:排队的控制帧 + h2WriteChunk 的数据 + 帧头。
var outPool = sync.Pool{New: func() any {
	b := make([]byte, 0, h2WriteChunk+4<<10)
	return &b
}}

type h2Conn struct {
	conn   net.Conn
	ctx    context.Context
	cancel context.CancelFunc
	idle   time.Duration
	handle func(w http.ResponseWriter, r *http.Request)

	framer *http2.Framer // 只读帧,只在读循环里用

	// 写出:wmu 保证帧不交错、HPACK 的编码顺序等于发送顺序。持锁期间可能卡在 TCP 写上,
	// 所以读循环绝不拿它 —— 读循环要发的帧都进 ctrl 队列,由 controlLoop 或下一个写数据的流捎出去。
	wmu        sync.Mutex
	henc       *hpack.Encoder
	hbuf       bytes.Buffer
	deadlineAt time.Time

	ctrlMu     sync.Mutex
	ctrl       bytes.Buffer
	ctrlFramer *http2.Framer
	ctrlKick   chan struct{}

	mu            sync.Mutex
	sendCond      *sync.Cond // 发送窗口变大、流或连接结束时广播
	streams       map[uint32]*h2Stream
	maxStreamID   uint32
	handlers      int
	closed        bool
	tunnels       bool // 认证通过过,连接窗口已放大
	sendWindow    int64
	peerWindow    int64 // 对端宣告的单流初始窗口
	recvWindow    int64 // 对端还能在这条连接上发多少
	recvUnacked   int64 // 已经消费、还没用 WINDOW_UPDATE 归还的
	recvWindowMax int64
	idleTimer     *time.Timer

	unread     atomic.Int64
	rtt        atomic.Int64 // 纳秒;发出 SETTINGS 到收到 ACK 的时间
	peerTable  atomic.Uint32
	lastActive atomic.Int64

	wg sync.WaitGroup
}

// serveH2 在一条已完成 TLS 握手的连接上跑 HTTP/2,返回时所有请求的 handler 都已退出。
func serveH2(ctx context.Context, conn net.Conn, idle time.Duration, handle func(http.ResponseWriter, *http.Request)) error {
	c := &h2Conn{
		conn:          conn,
		idle:          idle,
		handle:        handle,
		streams:       make(map[uint32]*h2Stream),
		sendWindow:    65535,
		peerWindow:    65535,
		recvWindow:    h2ConnWindow,
		recvWindowMax: h2ConnWindow,
		ctrlKick:      make(chan struct{}, 1),
	}
	c.ctx, c.cancel = context.WithCancel(ctx)
	c.sendCond = sync.NewCond(&c.mu)
	c.henc = hpack.NewEncoder(&c.hbuf)
	c.ctrlFramer = http2.NewFramer(&c.ctrl, nil)
	c.peerTable.Store(h2HeaderTableSize)

	c.framer = http2.NewFramer(nil, conn)
	c.framer.SetMaxReadFrameSize(h2MaxReadFrame)
	c.framer.SetReuseFrames()
	c.framer.ReadMetaHeaders = hpack.NewDecoder(h2HeaderTableSize, nil)
	c.framer.MaxHeaderListSize = h2MaxHeaderBytes

	err := c.serve()
	c.close()
	c.wg.Wait()
	return err
}

func (c *h2Conn) serve() error {
	settingsAt := time.Now()
	c.queue(func(f *http2.Framer) {
		f.WriteSettings(
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: h2MaxReadFrame},
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: h2MaxStreams},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: h2AdvertisedHeaders},
			http2.Setting{ID: http2.SettingHeaderTableSize, Val: h2HeaderTableSize},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: h2StreamWindow},
			http2.Setting{ID: http2.SettingNoRFC7540Priorities, Val: 1},
		)
	})
	c.wg.Add(1)
	go c.controlLoop()

	_ = c.conn.SetReadDeadline(time.Now().Add(requestTimeout))
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(c.conn, preface); err != nil {
		return errors.New("naive: read http2 preface").Base(err)
	}
	if string(preface) != http2.ClientPreface {
		return errors.New("naive: bad http2 preface")
	}
	// net/http 也是等客户端开口之后才发这一帧。
	c.queue(func(f *http2.Framer) { f.WriteWindowUpdate(0, h2ConnWindow-65535) })

	c.touch()
	sawSettings := false
	for {
		frame, err := c.framer.ReadFrame()
		if err == nil && !sawSettings {
			// 握手后的第一帧必须是 SETTINGS。
			if f, ok := frame.(*http2.SettingsFrame); !ok || f.IsAck() {
				err = http2.ConnectionError(http2.ErrCodeProtocol)
			} else {
				sawSettings = true
				_ = c.conn.SetReadDeadline(time.Time{})
				c.mu.Lock()
				c.idleTimer = time.AfterFunc(c.idle, c.checkIdle)
				c.mu.Unlock()
			}
		}
		if err == nil {
			err = c.onFrame(frame, settingsAt)
		}
		if err == nil {
			continue
		}
		if se, ok := err.(http2.StreamError); ok {
			c.resetByID(se.StreamID, se.Code)
			continue
		}
		if ce, ok := err.(http2.ConnectionError); ok {
			c.goAway(http2.ErrCode(ce))
			return errors.New("naive: http2 connection error").Base(err)
		}
		if err == http2.ErrFrameTooLarge {
			c.goAway(http2.ErrCodeFrameSize)
			return err
		}
		if err == io.EOF {
			return nil
		}
		return err
	}
}

func (c *h2Conn) touch() { c.lastActive.Store(time.Now().UnixNano()) }

// checkIdle 关掉空闲连接:没有隧道在跑(隧道的闲置由 Server.tunnel 自己计时),也太久没有请求和数据往来。
func (c *h2Conn) checkIdle() {
	left := c.idle - time.Duration(time.Now().UnixNano()-c.lastActive.Load())
	c.mu.Lock()
	for _, st := range c.streams {
		if st.isTunnel {
			left = c.idle
			break
		}
	}
	if left > 0 && !c.closed {
		c.idleTimer.Reset(left)
	}
	c.mu.Unlock()
	if left > 0 {
		return
	}
	c.goAway(http2.ErrCodeNo)
	_ = c.conn.Close()
}

// onFrame 处理一帧。返回 http2.StreamError 只重置那一条流,其它错误结束整条连接。
func (c *h2Conn) onFrame(frame http2.Frame, settingsAt time.Time) error {
	switch f := frame.(type) {
	case *http2.DataFrame:
		return c.onData(f)
	case *http2.MetaHeadersFrame:
		return c.onHeaders(f)
	case *http2.WindowUpdateFrame:
		return c.onWindowUpdate(f)
	case *http2.RSTStreamFrame:
		c.mu.Lock()
		idle := f.StreamID%2 == 0 || f.StreamID > c.maxStreamID
		st := c.streams[f.StreamID]
		c.mu.Unlock()
		if idle {
			return http2.ConnectionError(http2.ErrCodeProtocol)
		}
		if st != nil {
			st.resetByClient(f.ErrCode)
		}
	case *http2.SettingsFrame:
		if f.IsAck() {
			c.rtt.CompareAndSwap(0, int64(time.Since(settingsAt)))
			return nil
		}
		if err := f.ForeachSetting(c.onSetting); err != nil {
			return err
		}
		c.queue(func(f *http2.Framer) { f.WriteSettingsAck() })
	case *http2.PingFrame:
		if !f.IsAck() {
			data := f.Data
			c.queue(func(f *http2.Framer) { f.WritePing(true, data) })
		}
	case *http2.PushPromiseFrame:
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	// 其余(PRIORITY、GOAWAY、未知类型)不需要做什么:客户端发 GOAWAY 只是说它不再收服务端推送。
	return nil
}

func (c *h2Conn) onSetting(s http2.Setting) error {
	if err := s.Valid(); err != nil {
		return err
	}
	switch s.ID {
	case http2.SettingInitialWindowSize:
		c.mu.Lock()
		defer c.mu.Unlock()
		delta := int64(s.Val) - c.peerWindow
		c.peerWindow = int64(s.Val)
		for _, st := range c.streams {
			if st.sendWindow += delta; st.sendWindow > 1<<31-1 {
				return http2.ConnectionError(http2.ErrCodeFlowControl)
			}
		}
		c.sendCond.Broadcast()
	case http2.SettingHeaderTableSize:
		c.peerTable.Store(min(s.Val, h2HeaderTableSize)) // 下一次编码响应头时生效
	}
	return nil
}

func (c *h2Conn) onWindowUpdate(f *http2.WindowUpdateFrame) error {
	c.touch()
	c.mu.Lock()
	defer c.mu.Unlock()
	if f.StreamID == 0 {
		if c.sendWindow += int64(f.Increment); c.sendWindow > 1<<31-1 {
			return http2.ConnectionError(http2.ErrCodeFlowControl)
		}
		c.sendCond.Broadcast()
		return nil
	}
	if f.StreamID%2 == 0 || f.StreamID > c.maxStreamID {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	if st := c.streams[f.StreamID]; st != nil {
		if st.sendWindow += int64(f.Increment); st.sendWindow > 1<<31-1 {
			return http2.StreamError{StreamID: f.StreamID, Code: http2.ErrCodeFlowControl}
		}
		c.sendCond.Broadcast()
	}
	return nil
}

func (c *h2Conn) onData(f *http2.DataFrame) error {
	c.touch()
	n := int64(f.Length) // 填充也占窗口
	c.mu.Lock()
	if f.StreamID%2 == 0 || f.StreamID > c.maxStreamID {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	if n > c.recvWindow {
		c.mu.Unlock()
		return http2.ConnectionError(http2.ErrCodeFlowControl)
	}
	c.recvWindow -= n
	st := c.streams[f.StreamID]
	c.mu.Unlock()
	if st == nil {
		// 流已经结束,这是还在路上的数据:丢掉,只归还连接窗口。
		c.refund(n)
		return nil
	}
	return st.receive(f.Data(), n, f.StreamEnded())
}

func (c *h2Conn) onHeaders(f *http2.MetaHeadersFrame) error {
	c.touch()
	id := f.StreamID
	if id%2 == 0 {
		return http2.ConnectionError(http2.ErrCodeProtocol)
	}
	c.mu.Lock()
	if id <= c.maxStreamID {
		st := c.streams[id]
		c.mu.Unlock()
		if st == nil {
			// 流刚被我方重置,对端的帧还在路上。
			return nil
		}
		// 请求体后面的 trailer:内容用不上,只当作请求结束。
		if !f.StreamEnded() || len(f.PseudoFields()) > 0 {
			return http2.StreamError{StreamID: id, Code: http2.ErrCodeProtocol}
		}
		return st.receive(nil, 0, true)
	}
	c.maxStreamID = id
	// 流数和 handler 数都要限:客户端开了流马上 RST(rapid reset)时流已不在表里,handler 还没退完。
	if len(c.streams) >= h2MaxStreams || c.handlers >= 2*h2MaxStreams {
		c.mu.Unlock()
		return http2.StreamError{StreamID: id, Code: http2.ErrCodeRefusedStream}
	}
	st := newH2Stream(c, id, c.peerWindow)
	c.streams[id] = st
	c.handlers++
	c.wg.Add(1)
	c.mu.Unlock()

	req, err := st.newRequest(f)
	if err != nil {
		st.remove(err)
		c.handlerDone()
		return http2.StreamError{StreamID: id, Code: http2.ErrCodeProtocol}
	}
	if f.StreamEnded() {
		_ = st.receive(nil, 0, true)
	}
	go c.runHandler(st, req, f.Truncated)
	return nil
}

func (c *h2Conn) handlerDone() {
	c.mu.Lock()
	c.handlers--
	c.mu.Unlock()
	c.wg.Done()
}

func (c *h2Conn) runHandler(st *h2Stream, req *http.Request, headersTooLarge bool) {
	defer c.handlerDone()
	w := &h2Response{st: st, req: req, header: make(http.Header)}
	defer func() {
		if r := recover(); r != nil {
			if r != http.ErrAbortHandler {
				errors.LogError(c.ctx, "naive: panic serving http2 request: ", r)
			}
			st.reset(http2.ErrCodeInternal)
		} else {
			w.finish()
		}
		// 流可能早被 resetByClient 摘掉了,ctx 和没读完的请求体在这里收尾。
		st.cancel()
		st.closeRead(errH2ConnClosed)
	}()
	if headersTooLarge {
		w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
		return
	}
	c.handle(w, req)
}

// refund 归还连接窗口。攒够四分之一个窗口才发一次 WINDOW_UPDATE。
func (c *h2Conn) refund(n int64) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.recvUnacked += n
	grant := int64(0)
	if c.recvUnacked >= c.recvWindowMax/4 {
		grant = c.recvUnacked
		c.recvUnacked = 0
		c.recvWindow += grant
	}
	c.mu.Unlock()
	if grant > 0 {
		c.queue(func(f *http2.Framer) { f.WriteWindowUpdate(0, uint32(grant)) })
	}
}

// openTunnelWindow 在第一条隧道通过认证时把连接窗口放大(见文件头)。
func (c *h2Conn) openTunnelWindow() {
	c.mu.Lock()
	if c.tunnels {
		c.mu.Unlock()
		return
	}
	c.tunnels = true
	c.recvWindowMax = h2TunnelConnWindow
	c.recvWindow += h2TunnelConnWindow - h2ConnWindow
	c.mu.Unlock()
	c.queue(func(f *http2.Framer) { f.WriteWindowUpdate(0, h2TunnelConnWindow-h2ConnWindow) })
}

// queue 把控制帧排进队列,不阻塞。
func (c *h2Conn) queue(write func(f *http2.Framer)) {
	c.ctrlMu.Lock()
	write(c.ctrlFramer)
	tooMany := c.ctrl.Len() > h2MaxQueuedControl
	c.ctrlMu.Unlock()
	if tooMany {
		errors.LogWarning(c.ctx, "naive: too many queued http2 control frames, closing connection")
		_ = c.conn.Close()
		return
	}
	select {
	case c.ctrlKick <- struct{}{}:
	default:
	}
}

func (c *h2Conn) controlLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.ctrlKick:
		}
		if c.flushControl() != nil {
			return
		}
	}
}

func (c *h2Conn) flushControl() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	out := outPool.Get().(*[]byte)
	defer outPool.Put(out)
	b := c.takeControl((*out)[:0])
	if len(b) == 0 {
		return nil
	}
	return c.write(b)
}

// takeControl 把排队的控制帧接到 b 后面。调用方持有 wmu。
func (c *h2Conn) takeControl(b []byte) []byte {
	c.ctrlMu.Lock()
	b = append(b, c.ctrl.Bytes()...)
	c.ctrl.Reset()
	c.ctrlMu.Unlock()
	return b
}

// write 把 b 写到连接上,调用方持有 wmu。写不动超过闲置时间就出错、关连接,不让持锁的 goroutine 永远卡着。
func (c *h2Conn) write(b []byte) error {
	// 每次都重设截止时间太浪费,留 10 秒余量隔一阵设一次。
	if now := time.Now(); now.After(c.deadlineAt) {
		c.deadlineAt = now.Add(10 * time.Second)
		_ = c.conn.SetWriteDeadline(now.Add(c.idle + 10*time.Second))
	}
	if _, err := c.conn.Write(b); err != nil {
		_ = c.conn.Close()
		return err
	}
	return nil
}

// goAway 尽力把 GOAWAY(连同排队的控制帧)发出去,最多等 1 秒。之后调用方会关连接。
func (c *h2Conn) goAway(code http2.ErrCode) {
	c.mu.Lock()
	last := c.maxStreamID
	c.mu.Unlock()
	c.queue(func(f *http2.Framer) { f.WriteGoAway(last, code, nil) })
	// 别的流可能正持着写锁卡在 TCP 写上,到点关连接把它打断。
	giveUp := time.AfterFunc(time.Second, func() { _ = c.conn.Close() })
	defer giveUp.Stop()
	_ = c.flushControl()
}

func (c *h2Conn) close() {
	c.mu.Lock()
	c.closed = true
	if c.idleTimer != nil {
		c.idleTimer.Stop()
	}
	streams := make([]*h2Stream, 0, len(c.streams))
	for _, st := range c.streams {
		streams = append(streams, st)
	}
	c.mu.Unlock()
	c.cancel()
	_ = c.conn.Close()
	for _, st := range streams {
		st.remove(errH2ConnClosed)
	}
}

func (c *h2Conn) resetByID(id uint32, code http2.ErrCode) {
	c.mu.Lock()
	if id%2 == 1 && id > c.maxStreamID {
		// 请求头本身就不合法,没走到 onHeaders。
		c.maxStreamID = id
	}
	st := c.streams[id]
	c.mu.Unlock()
	if st != nil {
		st.reset(code)
		return
	}
	c.queue(func(f *http2.Framer) { f.WriteRSTStream(id, code) })
}

// h2Stream 是一条流(一个请求)。
type h2Stream struct {
	c      *h2Conn
	id     uint32
	ctx    context.Context
	cancel context.CancelFunc

	// 以下由 c.mu 保护。
	sendWindow int64
	removed    bool
	clientDone bool // 被摘掉的原因是客户端发完请求后不要响应了
	isTunnel   bool

	// 接收侧。
	rmu      sync.Mutex
	rcond    *sync.Cond
	in       buf.MultiBuffer
	inLen    int64
	inErr    error // 数据取完后返回:io.EOF = 客户端正常结束;其它 = 流已中止(in 已清空)
	ended    bool  // 收到过 END_STREAM
	eager    bool  // 隧道:连接窗口收到就归还
	owed     int64 // 收到、但连接窗口还没归还的字节数
	window   int64 // 当前单流窗口
	avail    int64 // 对端还能在这条流上发多少
	unacked  int64
	epoch    time.Time // 调窗的计量起点
	epochLen int64
}

func newH2Stream(c *h2Conn, id uint32, sendWindow int64) *h2Stream {
	st := &h2Stream{c: c, id: id, sendWindow: sendWindow, window: h2StreamWindow, avail: h2StreamWindow, epoch: time.Now()}
	st.rcond = sync.NewCond(&st.rmu)
	st.ctx, st.cancel = context.WithCancel(c.ctx)
	return st
}

// receive 收下一段请求体。total 是占窗口的字节数(含帧填充)。
func (st *h2Stream) receive(data []byte, total int64, end bool) error {
	st.rmu.Lock()
	if st.ended || st.inErr != nil {
		ended := st.ended
		st.rmu.Unlock()
		st.c.refund(total)
		if ended && total > 0 {
			return http2.StreamError{StreamID: st.id, Code: http2.ErrCodeStreamClosed}
		}
		return nil
	}
	if total > st.avail {
		st.rmu.Unlock()
		st.c.refund(total)
		return http2.StreamError{StreamID: st.id, Code: http2.ErrCodeFlowControl}
	}
	st.avail -= total
	// MergeBytes 先填满队尾的缓冲:客户端狂发 1 字节的帧时,实际占用仍与数据量相当。
	st.in = buf.MergeBytes(st.in, data)
	n := int64(len(data))
	st.inLen += n
	unread := st.c.unread.Add(n)
	refund := total - n // 帧填充没人会读,现在就还
	st.unacked += total - n
	if st.eager && unread <= h2UnreadLimit {
		refund += n
	} else {
		st.owed += n
	}
	if end {
		st.ended = true
		st.inErr = io.EOF
	}
	st.rmu.Unlock()
	st.rcond.Broadcast()
	st.c.refund(refund)
	return nil
}

// ReadMultiBuffer 取走收到的请求体。客户端正常结束时返回 io.EOF。
func (st *h2Stream) ReadMultiBuffer() (buf.MultiBuffer, error) {
	st.rmu.Lock()
	for st.inLen == 0 && st.inErr == nil {
		st.rcond.Wait()
	}
	if st.inLen == 0 {
		err := st.inErr
		st.rmu.Unlock()
		return nil, err
	}
	var mb buf.MultiBuffer
	if st.inLen <= h2ReadChunk {
		mb, st.in = st.in, nil
	} else {
		st.in, mb = buf.SplitSize(st.in, h2ReadChunk)
	}
	n := int64(mb.Len())
	st.inLen -= n
	st.c.unread.Add(-n)
	refund := min(n, st.owed)
	st.owed -= refund
	grant := st.grantLocked(n)
	st.rmu.Unlock()

	st.c.refund(refund)
	if grant > 0 {
		st.c.queue(func(f *http2.Framer) { f.WriteWindowUpdate(st.id, uint32(grant)) })
	}
	return mb, nil
}

// grantLocked 记下刚消费的 n 字节,返回该归还给对端的单流窗口(0 = 还不用发)。
//
// 顺便决定要不要把窗口翻倍:消费完一整个窗口的数据只用了不到两个往返,说明消费方跟得上,是窗口在限速。
// 被限速或出站慢的流消费不了这么快,窗口不会变大;往返时间很短的线路同理,本来也用不着大窗口。
func (st *h2Stream) grantLocked(n int64) int64 {
	if st.ended {
		return 0
	}
	st.unacked += n
	if st.eager {
		if st.epochLen += n; st.epochLen >= st.window {
			now := time.Now()
			if st.window < h2MaxStreamWindow && now.Sub(st.epoch) < 2*time.Duration(st.c.rtt.Load()) {
				st.unacked += st.window
				st.window *= 2
			}
			st.epoch, st.epochLen = now, 0
		}
	}
	if st.unacked < st.window/4 {
		return 0
	}
	grant := st.unacked
	st.unacked = 0
	st.avail += grant
	return grant
}

// openTunnel 把这条流切换成隧道:此后收到的数据立刻归还连接窗口。
func (st *h2Stream) openTunnel() {
	st.c.openTunnelWindow()
	st.c.mu.Lock()
	st.isTunnel = true
	st.c.mu.Unlock()
	st.rmu.Lock()
	st.eager = true
	refund := st.owed
	st.owed = 0
	st.rmu.Unlock()
	st.c.refund(refund)
}

// closeRead 丢掉还没读的请求体,之后收到的也直接丢。
func (st *h2Stream) closeRead(err error) {
	st.rmu.Lock()
	in, n, refund := st.in, st.inLen, st.owed
	st.in, st.inLen, st.owed = nil, 0, 0
	if st.inErr == nil || st.inErr == io.EOF {
		st.inErr = err
	}
	st.rmu.Unlock()
	st.rcond.Broadcast()
	buf.ReleaseMulti(in)
	st.c.unread.Add(-n)
	st.c.refund(refund)
}

// detach 把流从连接上摘掉,叫醒等发送窗口的 goroutine。幂等,返回是不是这一次摘掉的。
func (st *h2Stream) detach() bool {
	c := st.c
	c.mu.Lock()
	if st.removed {
		c.mu.Unlock()
		return false
	}
	st.removed = true
	delete(c.streams, st.id)
	c.mu.Unlock()
	c.touch()
	c.sendCond.Broadcast()
	return true
}

// remove 摘掉流并中止它的两个方向。
func (st *h2Stream) remove(err error) bool {
	if !st.detach() {
		return false
	}
	st.cancel()
	st.closeRead(err)
	return true
}

// resetByClient 处理客户端发来的 RST_STREAM。
//
// 官方客户端关一条隧道时先发一个带填充的 END_STREAM DATA 帧、紧接着发 RST_STREAM(README 的
// 「H2 RST_STREAM frame padding」)。应用「写完就关」时,RST 前面的数据是完整的一份上行,
// 还没送到目标的不能跟着丢;这时只是不要响应了,之后写下行得到 errH2ClientDone(处理见 serveTunnel)。
// 这两帧可能在 handler 启动之前就到齐(客户端不等响应就发数据),所以响应头发不出去不算错。
func (st *h2Stream) resetByClient(code http2.ErrCode) {
	st.rmu.Lock()
	ended := st.ended
	st.rmu.Unlock()
	if ended {
		st.c.mu.Lock()
		st.clientDone = true
		st.c.mu.Unlock()
		st.detach()
		return
	}
	st.remove(errors.New("naive: stream reset by client: ", code))
}

// reset 由本端中止流。
func (st *h2Stream) reset(code http2.ErrCode) {
	if st.remove(errors.New("naive: stream reset: ", code)) {
		st.c.queue(func(f *http2.Framer) { f.WriteRSTStream(st.id, code) })
	}
}

// reserve 等到发送窗口,返回这次能发多少(不超过 want 和 h2WriteChunk)。
func (st *h2Stream) reserve(want int64) (int64, error) {
	c := st.c
	c.mu.Lock()
	defer c.mu.Unlock()
	var stall *time.Timer
	for {
		if st.clientDone && !c.closed {
			return 0, errH2ClientDone
		}
		if c.closed || st.removed {
			return 0, errH2ConnClosed
		}
		if want == 0 {
			return 0, nil // 只发 END_STREAM,不占窗口
		}
		if n := min(want, h2WriteChunk, st.sendWindow, c.sendWindow); n > 0 {
			st.sendWindow -= n
			c.sendWindow -= n
			return n, nil
		}
		if stall == nil {
			// 对端一直不给窗口:不能让 handler 无限期等下去。
			stall = time.AfterFunc(c.idle, func() { st.reset(http2.ErrCodeCancel) })
			defer stall.Stop()
		}
		c.sendCond.Wait()
	}
}

// WriteMultiBuffer 发送响应体。
func (st *h2Stream) WriteMultiBuffer(mb buf.MultiBuffer) error {
	return st.writeData(mb, false)
}

func (st *h2Stream) writeData(mb buf.MultiBuffer, end bool) error {
	defer func() { buf.ReleaseMulti(mb) }()
	left := int64(mb.Len())
	for {
		n, err := st.reserve(left)
		if err != nil {
			return err
		}
		left -= n
		if mb, err = st.writeFrames(mb, n, end && left == 0); err != nil {
			return err
		}
		if left == 0 {
			return nil
		}
	}
}

// writeFrames 把 mb 的前 n 字节编成 DATA 帧,连同排队的控制帧一次写出。
func (st *h2Stream) writeFrames(mb buf.MultiBuffer, n int64, end bool) (buf.MultiBuffer, error) {
	c := st.c
	c.wmu.Lock()
	defer c.wmu.Unlock()
	out := outPool.Get().(*[]byte)
	defer outPool.Put(out)
	// 先取控制帧再看流的状态:流若已被重置,RST_STREAM 要么在这批控制帧里、要么还没入队,
	// 两种情况下 DATA 都不会排到它后面。
	b := c.takeControl((*out)[:0])
	c.mu.Lock()
	removed, clientDone := st.removed, st.clientDone && !c.closed
	if removed {
		c.sendWindow += n // 预留的连接窗口没用上
	}
	c.mu.Unlock()
	if removed {
		c.sendCond.Broadcast()
		if len(b) > 0 {
			_ = c.write(b)
		}
		if clientDone {
			return mb, errH2ClientDone
		}
		return mb, errH2ConnClosed
	}
	for first := true; first || n > 0; first = false {
		size := min(n, h2MaxFrame)
		n -= size
		var flags http2.Flags
		if end && n == 0 {
			flags = http2.FlagDataEndStream
		}
		b = appendFrameHeader(b, int(size), http2.FrameData, flags, st.id)
		at := len(b)
		b = slices.Grow(b, int(size))[:at+int(size)]
		mb, _ = buf.SplitBytes(mb, b[at:])
	}
	return mb, c.write(b)
}

func appendFrameHeader(b []byte, size int, t http2.FrameType, flags http2.Flags, id uint32) []byte {
	b = append(b, byte(size>>16), byte(size>>8), byte(size), byte(t), byte(flags))
	return binary.BigEndian.AppendUint32(b, id)
}

// writeHeaders 发送响应头。fields 按顺序编码。
func (st *h2Stream) writeHeaders(fields []hpack.HeaderField, end bool) error {
	c := st.c
	c.wmu.Lock()
	defer c.wmu.Unlock()
	out := outPool.Get().(*[]byte)
	defer outPool.Put(out)
	b := c.takeControl((*out)[:0])
	c.mu.Lock()
	removed, clientDone := st.removed, st.clientDone && !c.closed
	c.mu.Unlock()
	if removed {
		if len(b) > 0 {
			_ = c.write(b)
		}
		if clientDone {
			return nil
		}
		return errH2ConnClosed
	}

	c.hbuf.Reset()
	if table := c.peerTable.Load(); table != c.henc.MaxDynamicTableSize() {
		c.henc.SetMaxDynamicTableSize(table)
	}
	for _, f := range fields {
		_ = c.henc.WriteField(f) // 写进 bytes.Buffer,不会失败
	}
	block := c.hbuf.Bytes()
	for first := true; first || len(block) > 0; first = false {
		frag := block[:min(len(block), h2MaxFrame)]
		block = block[len(frag):]
		t, flags := http2.FrameContinuation, http2.Flags(0)
		if first {
			t = http2.FrameHeaders
			if end {
				flags |= http2.FlagHeadersEndStream
			}
		}
		if len(block) == 0 {
			flags |= http2.FlagHeadersEndHeaders // 与 CONTINUATION 的同值
		}
		b = appendFrameHeader(b, len(frag), t, flags, st.id)
		b = append(b, frag...)
	}
	return c.write(b)
}

// finish 在响应的 END_STREAM 发出之后调用。客户端还没发完请求时,按 RFC 9113 8.1 用 NO_ERROR 请它停下。
func (st *h2Stream) finish() {
	st.rmu.Lock()
	ended := st.ended
	st.rmu.Unlock()
	if ended {
		st.remove(errH2ConnClosed)
		return
	}
	st.reset(http2.ErrCodeNo)
}

// CloseWrite 正常结束下行。
func (st *h2Stream) CloseWrite() {
	if st.writeData(nil, true) == nil {
		st.finish()
	}
}

// Abort 中止隧道(目标连不上、连接被重置、闲置超时),按 RFC 9113 8.5 用 CONNECT_ERROR。
func (st *h2Stream) Abort() {
	st.reset(http2.ErrCodeConnect)
}

// Respond 发送隧道的响应头,之后就能收发数据。
func (st *h2Stream) Respond(status int, header http.Header) error {
	return st.writeHeaders(responseFields(status, header, ""), false)
}
