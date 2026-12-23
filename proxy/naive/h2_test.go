package naive

import (
	"bytes"
	"context"
	gotls "crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// rawH2 直接收发帧。
type rawH2 struct {
	*http2.Framer
	conn io.ReadWriteCloser
	enc  *hpack.Encoder
	hbuf bytes.Buffer
}

func (s *testServer) raw(t *testing.T) *rawH2 {
	t.Helper()
	conn := s.dial(t, "h2")
	r := &rawH2{Framer: http2.NewFramer(conn, conn), conn: conn}
	r.enc = hpack.NewEncoder(&r.hbuf)
	r.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	io.WriteString(conn, http2.ClientPreface)
	r.WriteSettings()
	return r
}

func (r *rawH2) headers(id uint32, end bool, kv ...string) {
	r.hbuf.Reset()
	for i := 0; i < len(kv); i += 2 {
		r.enc.WriteField(hpack.HeaderField{Name: kv[i], Value: kv[i+1]})
	}
	r.WriteHeaders(http2.HeadersFrameParam{StreamID: id, BlockFragment: r.hbuf.Bytes(), EndHeaders: true, EndStream: end})
}

func (r *rawH2) connect(id uint32) {
	r.headers(id, false, ":method", "CONNECT", ":authority", "example.com:443", "proxy-authorization", basic("alice", "secret"))
}

// until 读帧直到 match 返回 true。
func (r *rawH2) until(t *testing.T, match func(http2.Frame) bool) http2.Frame {
	t.Helper()
	for {
		f, err := r.ReadFrame()
		if err != nil {
			t.Fatal("读帧:", err)
		}
		if match(f) {
			return f
		}
	}
}

// TestH2LooksLikeGoServer:连接开头的字节要与同版本 net/http 的服务端完全一样。
// 升级 Go 后这里失败,说明 net/http 换了默认值,照着改 h2.go 的常量即可。
func TestH2LooksLikeGoServer(t *testing.T) {
	ref := httptest.NewUnstartedServer(http.NotFoundHandler())
	ref.EnableHTTP2 = true
	ref.StartTLS()
	defer ref.Close()
	refServer := &testServer{addr: ref.Listener.Addr().String()}
	refServer.roots = ref.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	s := start(t, newTestServer(), &testDispatcher{serve: echo})

	greeting := func(s *testServer) string {
		conn := s.dial(t, "h2")
		// 客户端不说话时服务端先不先开口,也要一样。
		conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		b := make([]byte, 9+6*6+13)
		silent, _ := io.ReadFull(conn, b)
		conn = s.dial(t, "h2")
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, http2.ClientPreface)
		if n, err := io.ReadFull(conn, b); err != nil {
			t.Fatalf("%d 字节 %x: %v", n, b[:n], err)
		}
		return strconv.Itoa(silent) + " " + string(b)
	}
	if got, want := greeting(s), greeting(refServer); got != want {
		t.Fatalf("开头与 net/http 不同\n得到 %x\n应为 %x", got, want)
	}

	response := func(s *testServer, kv ...string) string {
		r := s.raw(t)
		r.headers(1, true, kv...)
		var out strings.Builder
		r.until(t, func(f http2.Frame) bool {
			switch f := f.(type) {
			case *http2.MetaHeadersFrame:
				for _, h := range f.Fields {
					if h.Name == "date" {
						h.Value = ""
					}
					out.WriteString(h.Name + "=" + h.Value + "\n")
				}
				return f.StreamEnded()
			case *http2.DataFrame:
				out.WriteString(string(f.Data()))
				return f.StreamEnded()
			case *http2.RSTStreamFrame:
				out.WriteString("rst " + f.ErrCode.String())
				return true
			}
			return false
		})
		return out.String()
	}
	for _, request := range [][]string{
		{":method", "GET", ":scheme", "https", ":authority", "naive.test", ":path", "/"},
		{":method", "HEAD", ":scheme", "https", ":authority", "naive.test", ":path", "/x"},
		{":method", "CONNECT", ":authority", "example.com:443"},
		{":method", "CONNECT", ":authority", "example.com:443", ":path", "/", ":scheme", "https"},
		{":method", "GET", ":scheme", "https", ":authority", "naive.test"},
		{":method", "GET", ":scheme", "https", ":authority", "naive.test", ":path", "/", "x-big", strings.Repeat("x", 100)},
	} {
		if got, want := response(s, request...), response(refServer, request...); got != want {
			t.Errorf("%v\n得到 %q\n应为 %q", request, got, want)
		}
	}
}

// TestH2StalledStreams:一批流的目标完全不读,同一连接上别的流照常收发,堆积的内存有上限。
func TestH2StalledStreams(t *testing.T) {
	release := make(chan struct{})
	d := &testDispatcher{serve: func(ctx context.Context, dest xnet.Destination, link *transport.Link) {
		if dest.Address.String() == "stuck.test" {
			select {
			case <-release:
			case <-ctx.Done():
			}
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
			return
		}
		echo(ctx, dest, link)
	}}
	c := start(t, newTestServer(), d).h2(t)
	const stuck = 16
	var accepted [stuck]int
	var wg sync.WaitGroup
	for i := range stuck {
		st, _ := c.mustConnect(t, "stuck.test:443", auth())
		wg.Add(1)
		go func() {
			defer wg.Done()
			chunk := make([]byte, 64<<10)
			for {
				n, err := st.Write(chunk)
				accepted[i] += n
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(300 * time.Millisecond) // 等它们把各自的窗口塞满

	st, _ := c.mustConnect(t, "example.com:443", auth())
	done := make(chan struct{})
	go func() { roundTrip(t, st, 8<<20); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("没人读的流把同一连接上别的流堵死了")
	}
	close(release)
	wg.Wait()
	for i, n := range accepted {
		// 1 MiB 单流窗口 + 管道 64 KiB + 路上的几块;窗口没有因为堆积而变大。
		if n > 1<<20+512<<10 {
			t.Errorf("第 %d 条没人读的流收下了 %d 字节", i, n)
		}
	}
}

// TestH2TinyFrames:1 字节的帧不能一帧占一个 8 KiB 缓冲。
func TestH2TinyFrames(t *testing.T) {
	st := newH2Stream(&h2Conn{ctx: context.Background(), recvWindowMax: h2ConnWindow}, 1, 0)
	for range 100000 {
		if err := st.receive([]byte{1}, 1, false); err != nil {
			t.Fatal(err)
		}
	}
	var held int32
	for _, b := range st.in {
		held += b.Cap()
	}
	if held > 100000+8192 {
		t.Fatalf("100000 字节占了 %d 字节内存", held)
	}
	st.closeRead(io.ErrClosedPipe)
	if n := st.c.unread.Load(); n != 0 {
		t.Fatalf("丢弃后 unread 还剩 %d", n)
	}
}

// TestH2WindowGrows:消费方跟得上、往返时间长时单流窗口要变大;消费方慢时不变。
func TestH2WindowGrows(t *testing.T) {
	for _, slow := range []bool{false, true} {
		c := &h2Conn{ctx: context.Background(), recvWindowMax: h2TunnelConnWindow, recvWindow: h2TunnelConnWindow}
		c.ctrlFramer = http2.NewFramer(&c.ctrl, nil)
		c.ctrlKick = make(chan struct{}, 1)
		c.rtt.Store(int64(50 * time.Millisecond))
		st := newH2Stream(c, 1, 0)
		st.eager = true
		chunk := make([]byte, 128<<10)
		var granted int64
		for range 512 {
			if st.receive(chunk, int64(len(chunk)), false) != nil {
				t.Fatal("超出窗口")
			}
			if slow {
				st.epoch = st.epoch.Add(-20 * time.Millisecond) // 相当于这一块花了 20 ms 才被消费
			}
			before := st.avail
			st.ReadMultiBuffer()
			granted += st.avail - before
			c.ctrl.Reset()
		}
		want := int64(h2MaxStreamWindow)
		if slow {
			want = h2StreamWindow
		}
		if st.window != want {
			t.Errorf("slow=%v: 窗口 %d,应为 %d", slow, st.window, want)
		}
		if outstanding := st.avail + st.unacked; outstanding != st.window {
			t.Errorf("slow=%v: 窗口账目不平:avail+unacked=%d window=%d", slow, outstanding, st.window)
		}
		if owed := c.recvWindowMax - c.recvWindow - c.recvUnacked; owed != -512*128<<10 {
			// 这里没走 onData,连接窗口只加不减:归还的总量应当正好等于收到的总量。
			t.Errorf("slow=%v: 连接窗口账目不平:%d", slow, owed)
		}
	}
}

// TestH2ResetAfterEnd:官方客户端关隧道时先发 END_STREAM 再发 RST_STREAM,前面的上行数据不能丢,
// 不管目标是不是正在往回发数据、RST 是不是比 handler 启动还早;之后流的 ctx、缓冲都要收干净。
func TestH2ResetAfterEnd(t *testing.T) {
	type result struct {
		n   int
		ctx context.Context
	}
	var results [20]chan result
	for i := range results {
		results[i] = make(chan result, 1)
	}
	d := &testDispatcher{serve: func(ctx context.Context, dest xnet.Destination, link *transport.Link) {
		i := int(dest.Port) - 1000
		if i%2 == 1 {
			link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("banner")))
		}
		time.Sleep(200 * time.Millisecond) // 目标读得慢,RST 早就到了
		total := 0
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			total += int(mb.Len())
			buf.ReleaseMulti(mb)
			if err != nil {
				if err != io.EOF {
					total = -1
				}
				break
			}
		}
		results[i] <- result{total, ctx}
		common.Close(link.Writer)
	}}
	s := start(t, newTestServer(), d)
	for i := range results {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			const size = 256 << 10
			r := s.raw(t)
			r.headers(1, false, ":method", "CONNECT", ":authority", "example.com:"+strconv.Itoa(1000+i), "proxy-authorization", basic("alice", "secret"))
			for range size / (16 << 10) {
				if err := r.WriteData(1, false, make([]byte, 16<<10)); err != nil {
					t.Fatal(err)
				}
			}
			r.WriteDataPadded(1, true, nil, make([]byte, 60))
			r.WriteRSTStream(1, http2.ErrCodeCancel)
			select {
			case got := <-results[i]:
				if got.n != size {
					t.Fatalf("目标收到 %d 字节,应为 %d", got.n, size)
				}
				select {
				case <-got.ctx.Done():
				case <-time.After(5 * time.Second):
					t.Fatal("ctx 没有取消")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("目标没有等到上行结束")
			}
		})
	}
}

// TestH2ErrorHandling:协议错误按 RFC 9113 收场,只影响该影响的范围。
func TestH2ErrorHandling(t *testing.T) {
	d := &testDispatcher{serve: func(ctx context.Context, dest xnet.Destination, link *transport.Link) {
		if dest.Port == 1 { // 目标连不上
			common.Interrupt(link.Reader)
			common.Interrupt(link.Writer)
			return
		}
		echo(ctx, dest, link)
	}}
	s := start(t, newTestServer(), d)
	r := s.raw(t)

	r.headers(1, false, ":method", "CONNECT", ":authority", "example.com:1", "proxy-authorization", basic("alice", "secret"))
	f := r.until(t, func(f http2.Frame) bool { _, ok := f.(*http2.RSTStreamFrame); return ok }).(*http2.RSTStreamFrame)
	if f.StreamID != 1 || f.ErrCode != http2.ErrCodeConnect {
		t.Fatalf("目标连不上时收到 %v", f)
	}

	// 流已结束后还在路上的数据:丢掉,连接照常。
	r.WriteData(1, false, make([]byte, 1000))
	r.connect(3)
	r.WriteData(3, true, []byte("ping"))
	data := r.until(t, func(f http2.Frame) bool { _, ok := f.(*http2.DataFrame); return ok }).(*http2.DataFrame)
	if data.StreamID != 3 || string(data.Data()) != "ping" {
		t.Fatalf("收到 %v", data)
	}

	// 单流窗口写超:只重置那条流。
	for name, send := range map[string]func(r *rawH2){
		"DATA 发到没开过的流": func(r *rawH2) { r.WriteData(99, false, []byte("x")) },
		"偶数流号":         func(r *rawH2) { r.connect(2) },
		"PUSH_PROMISE": func(r *rawH2) {
			r.WriteRawFrame(http2.FramePushPromise, http2.FlagPushPromiseEndHeaders, 1, []byte{0, 0, 0, 2, 0x82})
		},
		"初始窗口溢出": func(r *rawH2) { r.WriteWindowUpdate(0, 1<<31-1) },
	} {
		r := s.raw(t)
		r.connect(1)
		send(r)
		for {
			f, err := r.ReadFrame()
			if err != nil {
				t.Errorf("%s: 没有收到 GOAWAY: %v", name, err)
				break
			}
			if g, ok := f.(*http2.GoAwayFrame); ok {
				if g.ErrCode == http2.ErrCodeNo {
					t.Errorf("%s: GOAWAY %v", name, g.ErrCode)
				}
				break
			}
		}
	}

	// PING 要原样应答。
	r = s.raw(t)
	r.WritePing(false, [8]byte{1, 2, 3})
	r.until(t, func(f http2.Frame) bool {
		p, ok := f.(*http2.PingFrame)
		return ok && p.IsAck() && p.Data == [8]byte{1, 2, 3}
	})
}

// hangUp 不发 close_notify 直接断开。先发 FIN 再关:有没读的数据时 Close 只发一个 RST,
// macOS 的回环在多个测试进程同时跑时会把它丢掉,服务端就一直不知道对端没了。
func hangUp(conn *gotls.Conn) {
	conn.NetConn().(*net.TCPConn).CloseWrite()
	conn.NetConn().Close()
}

// TestNoLeak:正常结束、客户端重置、连接直接断、目标先断、慢消费中断开之后,都不能留下 goroutine。
func TestNoLeak(t *testing.T) {
	d := &testDispatcher{serve: func(ctx context.Context, dest xnet.Destination, link *transport.Link) {
		switch dest.Address.String() {
		case "close.test": // 目标收一点就断
			mb, _ := link.Reader.ReadMultiBuffer()
			link.Writer.WriteMultiBuffer(mb)
			common.Close(link.Writer)
		case "slow.test": // 像被限速:读一点停很久,只认 ctx
			for {
				if _, err := link.Reader.ReadMultiBuffer(); err != nil {
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Hour):
				}
			}
		default:
			echo(ctx, dest, link)
		}
	}}
	s := start(t, newTestServer(), d)
	base := runtime.NumGoroutine()
	for round := range 3 {
		c := s.h2(t)
		var wg sync.WaitGroup
		for i := range 60 {
			target := []string{"echo.test:1", "close.test:1", "slow.test:1"}[i%3]
			extra := []string{}
			if i%2 == 0 {
				extra = []string{"Padding", "~~~~"}
			}
			st, resp := c.mustConnect(t, target, auth(extra...))
			var rw io.ReadWriter = st
			if resp.Header.Get("Padding") != "" {
				rw = &paddedClient{r: st, w: st}
			}
			go rw.Write(make([]byte, 700<<10))
			if i%3 == 2 {
				if i%4 == 0 {
					st.reset()
				}
				continue // slow.test 不回数据
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				io.ReadFull(rw, make([]byte, 1000))
				if i%4 == 0 {
					st.reset()
				}
			}()
		}
		if round != 1 {
			wg.Wait()
		}
		hangUp(c.conn) // 不逐条收尾,直接断
	}
	for _, padded := range []bool{false, true} {
		conn := s.dial(t, "http/1.1")
		extra := ""
		if padded {
			extra = "Padding: ~~~~\r\n"
		}
		io.WriteString(conn, "CONNECT slow.test:1 HTTP/1.1\r\nHost: slow.test:1\r\nProxy-Authorization: "+basic("alice", "secret")+"\r\n"+extra+"\r\n")
		conn.Read(make([]byte, 100))
		hangUp(conn)
	}
	d.mu.Lock()
	contexts := d.contexts
	d.mu.Unlock()
	for i, ctx := range contexts {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			stack := make([]byte, 1<<20)
			t.Fatalf("第 %d 条流的 ctx 没有取消\n%s", i, stack[:runtime.Stack(stack, true)])
		}
	}
	var now int
	for range 100 {
		if now = runtime.NumGoroutine(); now <= base+2 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	stack := make([]byte, 1<<20)
	t.Fatalf("goroutine 从 %d 涨到 %d\n%s", base, now, stack[:runtime.Stack(stack, true)])
}

// TestIdle:没有流的连接到点收到 GOAWAY 关掉;有隧道时不关,闲置的隧道自己结束。
func TestIdle(t *testing.T) {
	t.Parallel()
	server := newTestServer()
	server.policyManager = testPolicy{idle: 400 * time.Millisecond}
	d := &testDispatcher{serve: echo}
	s := start(t, server, d)
	r := s.raw(t)
	r.connect(1)
	stop := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(stop) {
		if err := r.WriteData(1, false, []byte("keep")); err != nil {
			t.Fatal("隧道在用时连接被关:", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	sawReset := false
	r.until(t, func(f http2.Frame) bool {
		if rst, ok := f.(*http2.RSTStreamFrame); ok && rst.StreamID == 1 {
			sawReset = true
		}
		g, ok := f.(*http2.GoAwayFrame)
		return ok && g.ErrCode == http2.ErrCodeNo
	})
	if !sawReset {
		t.Fatal("闲置的隧道没有结束就关了连接")
	}
	select {
	case <-d.contexts[0].Done():
	case <-time.After(5 * time.Second):
		t.Fatal("ctx 没有取消")
	}
}
