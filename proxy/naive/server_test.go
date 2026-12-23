package naive

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/tls"
	"github.com/xtls/xray-core/transport/pipe"
	"golang.org/x/net/http2"
)

// testDispatcher 把每次 Dispatch 交给 serve,两端各是一根管道(与真的 dispatcher 一样)。
type testDispatcher struct {
	serve func(ctx context.Context, dest xnet.Destination, link *transport.Link)

	mu       sync.Mutex
	contexts []context.Context
	dests    []xnet.Destination
	err      error
}

func (*testDispatcher) Type() interface{} { return nil }
func (*testDispatcher) Start() error      { return nil }
func (*testDispatcher) Close() error      { return nil }
func (*testDispatcher) DispatchLink(context.Context, xnet.Destination, *transport.Link) error {
	return nil
}

func (d *testDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	d.mu.Lock()
	d.contexts = append(d.contexts, ctx)
	d.dests = append(d.dests, dest)
	err := d.err
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	upR, upW := pipe.New(pipe.WithSizeLimit(64 << 10))
	downR, downW := pipe.New(pipe.WithSizeLimit(64 << 10))
	go d.serve(ctx, dest, &transport.Link{Reader: upR, Writer: downW})
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

// echo 原样送回,上行结束就结束下行。
func echo(_ context.Context, _ xnet.Destination, link *transport.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			if err == io.EOF {
				common.Close(link.Writer)
			} else {
				common.Interrupt(link.Writer)
			}
			return
		}
		if link.Writer.WriteMultiBuffer(mb) != nil {
			common.Interrupt(link.Reader)
			return
		}
	}
}

func testUser(username, password, email string) *protocol.MemoryUser {
	return &protocol.MemoryUser{
		Email:   email,
		Account: common.Must2((&Account{Username: username, Password: password}).AsAccount()),
	}
}

type testServer struct {
	*Server
	addr  string
	roots *x509.CertPool
}

type testPolicy struct {
	policy.DefaultManager
	idle time.Duration
}

func (p testPolicy) ForLevel(level uint32) policy.Session {
	s := p.DefaultManager.ForLevel(level)
	if p.idle > 0 {
		s.Timeouts.ConnectionIdle = p.idle
	}
	return s
}

func newTestServer(users ...*protocol.MemoryUser) *Server {
	if len(users) == 0 {
		users = []*protocol.MemoryUser{testUser("alice", "secret", "alice@x")}
	}
	s := &Server{policyManager: testPolicy{}, decoy: http.NotFoundHandler()}
	s.users.Store(newUserTable(users))
	return s
}

// start 在回环上真的跑起这个入站(TLS + Process)。
func start(t *testing.T, s *Server, d *testDispatcher, alpn ...string) *testServer {
	t.Helper()
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}
	key := common.Must2(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"naive.test"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der := common.Must2(x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key))
	roots := x509.NewCertPool()
	roots.AddCert(common.Must2(x509.ParseCertificate(der)))
	config := &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   alpn,
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				conn := tls.Server(raw, config)
				defer conn.Close()
				cctx, done := context.WithCancel(ctx)
				defer done()
				cctx = session.ContextWithInbound(cctx, &session.Inbound{
					Source: xnet.DestinationFromAddr(raw.RemoteAddr()), Conn: conn, Tag: "naive-in",
				})
				cctx = session.ContextWithContent(cctx, &session.Content{})
				_ = s.Process(cctx, xnet.Network_TCP, conn, d)
			}()
		}
	}()
	t.Cleanup(func() {
		cancel()
		l.Close()
		http.DefaultTransport.(*http.Transport).CloseIdleConnections()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			buf := make([]byte, 1<<20)
			t.Errorf("Process 没有退出:\n%s", buf[:runtime.Stack(buf, true)])
		}
	})
	return &testServer{Server: s, addr: l.Addr().String(), roots: roots}
}

func (s *testServer) dial(t *testing.T, alpn ...string) *gotls.Conn {
	t.Helper()
	conn, err := gotls.Dial("tcp", s.addr, &gotls.Config{RootCAs: s.roots, NextProtos: alpn})
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(30 * time.Second)) // 出错时别一直卡着
	t.Cleanup(func() { conn.Close() })
	return conn
}

func basic(username, password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))
}

// h2Client 用 x/net 的客户端开隧道。
type h2Client struct {
	*http2.ClientConn
	conn *gotls.Conn
}

func (s *testServer) h2(t *testing.T) *h2Client {
	t.Helper()
	conn := s.dial(t, "h2")
	cc, err := (&http2.Transport{MaxHeaderListSize: 1 << 20}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	return &h2Client{cc, conn}
}

// connect 发 CONNECT;返回的 stream 写 = 上行,读 = 下行。
func (c *h2Client) connect(ctx context.Context, target string, header http.Header) (*h2ClientStream, *http.Response, error) {
	pr, pw := io.Pipe()
	req := (&http.Request{
		Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: target}, Host: target,
		Header: header, Body: pr, ContentLength: -1,
	}).WithContext(ctx)
	resp, err := c.RoundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	return &h2ClientStream{Reader: resp.Body, PipeWriter: pw, body: resp.Body}, resp, nil
}

type h2ClientStream struct {
	io.Reader
	*io.PipeWriter
	body io.Closer
}

func (s *h2ClientStream) reset() { s.body.Close() }

func (c *h2Client) mustConnect(t *testing.T, target string, header http.Header) (*h2ClientStream, *http.Response) {
	t.Helper()
	st, resp, err := c.connect(context.Background(), target, header)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	return st, resp
}

func auth(extra ...string) http.Header {
	h := http.Header{"Proxy-Authorization": {basic("alice", "secret")}}
	for i := 0; i < len(extra); i += 2 {
		h.Set(extra[i], extra[i+1])
	}
	return h
}

func roundTrip(t *testing.T, rw io.ReadWriter, size int) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	go rw.Write(data)
	got := make([]byte, size)
	if _, err := io.ReadFull(rw, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, got) {
		t.Fatal("回显数据不一致")
	}
}

func TestH2Connect(t *testing.T) {
	d := &testDispatcher{serve: echo}
	s := start(t, newTestServer(), d)
	st, resp := s.h2(t).mustConnect(t, "example.com:443", auth())
	if resp.Header.Get("Padding") != "" || resp.Header.Get("Padding-Type-Reply") != "" {
		t.Fatalf("没带填充头的请求收到了填充头: %v", resp.Header)
	}
	roundTrip(t, st, 3<<20)

	// 半关:上行结束后下行还能收完。
	go func() { st.Write([]byte("tail")); st.PipeWriter.Close() }()
	rest, err := io.ReadAll(st)
	if err != nil || string(rest) != "tail" {
		t.Fatalf("半关之后读到 %q, %v", rest, err)
	}

	if len(d.dests) != 1 || d.dests[0].String() != "tcp:example.com:443" {
		t.Fatalf("目标 %v", d.dests)
	}
	inbound := session.InboundFromContext(d.contexts[0])
	if inbound.User == nil || inbound.User.Email != "alice@x" || inbound.Name != "naive" || inbound.Tag != "naive-in" {
		t.Fatalf("inbound %+v", inbound)
	}
	// 流结束后它的 ctx 必须取消:dispatcher 靠它清在线 IP。
	select {
	case <-d.contexts[0].Done():
	case <-time.After(5 * time.Second):
		t.Fatal("流结束后 ctx 没有取消")
	}
}

func TestH1Connect(t *testing.T) {
	for _, padded := range []bool{false, true} {
		s := start(t, newTestServer(), &testDispatcher{serve: echo})
		conn := s.dial(t, "http/1.1")
		request := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: " + basic("alice", "secret") + "\r\n"
		if padded {
			request += "Padding: xxxxxxxxxxxxxxxx\r\nPadding-Type-Request: 1, 0\r\n"
		}
		// 不等响应就跟着发数据。
		early := []byte("early data")
		if padded {
			early = append([]byte{0, 10, 3}, append(early, 0, 0, 0)...)
		}
		if _, err := conn.Write(append([]byte(request+"\r\n"), early...)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != 200 {
			t.Fatal(resp, err)
		}
		if got := resp.Header.Get("Padding-Type-Reply"); (got == "1") != padded {
			t.Fatalf("padded=%v 收到 Padding-Type-Reply %q", padded, got)
		}
		var rw io.ReadWriter = struct {
			io.Reader
			io.Writer
		}{br, conn}
		if padded {
			rw = &paddedClient{r: br, w: conn, written: 1}
		}
		got := make([]byte, 10)
		if _, err := io.ReadFull(rw, got); err != nil || string(got) != "early data" {
			t.Fatalf("%q %v", got, err)
		}
		roundTrip(t, rw, 1<<20)
	}
}

// TestDecoy:没认证的请求看到的都是伪装站,一点代理的痕迹都没有。
func TestDecoy(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Padding") != "" {
			t.Errorf("凭据 / 填充头漏给了伪装站: %v", r.Header)
		}
		w.Header().Set("Server", "decoy")
		body, _ := io.ReadAll(r.Body)
		io.WriteString(w, r.Method+" "+r.Host+" "+r.URL.String()+" "+string(body))
	}))
	defer site.Close()
	fallback := common.Must2(newDecoy(&Fallback{Url: site.URL}))

	for _, alpn := range []string{"h2", "http/1.1"} {
		for _, withSite := range []bool{false, true} {
			d := &testDispatcher{serve: echo}
			server := newTestServer()
			if withSite {
				server.decoy = fallback
			}
			s := start(t, server, d)
			client := &http.Client{Transport: s.transport(alpn)}

			do := func(method, path, authorization, body string) (int, http.Header, string) {
				req, _ := http.NewRequest(method, "https://naive.test"+path, strings.NewReader(body))
				if authorization != "" {
					req.Header.Set("Proxy-Authorization", authorization)
				}
				req.Header.Set("Padding", "~~~~")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(alpn, withSite, method, err)
				}
				defer resp.Body.Close()
				got, _ := io.ReadAll(resp.Body)
				if resp.StatusCode == http.StatusProxyAuthRequired || resp.Header.Get("Proxy-Authenticate") != "" || resp.Header.Get("Padding") != "" {
					t.Errorf("%s: 响应暴露了代理: %d %v", alpn, resp.StatusCode, resp.Header)
				}
				return resp.StatusCode, resp.Header, string(got)
			}

			wantGet, wantPost := "404 page not found\n", "404 page not found\n"
			wantStatus := 404
			if withSite {
				wantStatus, wantGet, wantPost = 200, "GET naive.test /a?b=c ", "POST naive.test /p hello"
			}
			for _, authorization := range []string{"", basic("alice", "secret")} { // 带了对的凭据的 GET 也是伪装站
				if status, _, body := do("GET", "/a?b=c", authorization, ""); status != wantStatus || body != wantGet {
					t.Errorf("%s site=%v GET: %d %q", alpn, withSite, status, body)
				}
			}
			if status, _, body := do("POST", "/p", "", "hello"); status != wantStatus || body != wantPost {
				t.Errorf("%s site=%v POST: %d %q", alpn, withSite, status, body)
			}
			if status, header, body := do("HEAD", "/", "", ""); status != wantStatus || body != "" || header.Get("Content-Length") == "0" {
				t.Errorf("%s site=%v HEAD: %d %q %v", alpn, withSite, status, body, header)
			}
			for _, authorization := range []string{"", basic("alice", "wrong"), basic("bob", "secret"), "Basic ???", "Bearer x"} {
				status := s.rawConnect(t, alpn, authorization)
				want := 404
				if withSite {
					want = 405 // 伪装站对 CONNECT 回了 200,要改掉
				}
				if status != want {
					t.Errorf("%s site=%v 没认证的 CONNECT(%q)回了 %d", alpn, withSite, authorization, status)
				}
			}
			if len(d.dests) != 0 {
				t.Errorf("没认证的请求进了 dispatcher: %v", d.dests)
			}
			client.CloseIdleConnections()
		}
	}
}

// 伪装站要真的收到 CONNECT,它拒绝时的状态码、头和正文原样转回去。
func TestDecoyConnectPassthrough(t *testing.T) {
	var got string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Method + " " + r.Host
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, "bad request page")
	}))
	defer site.Close()
	decoy := common.Must2(newDecoy(&Fallback{Url: site.URL}))

	w := httptest.NewRecorder()
	decoy.ServeHTTP(w, httptest.NewRequest(http.MethodConnect, "example.com:443", nil))
	if got != "CONNECT example.com:443" {
		t.Errorf("伪装站收到的是 %q", got)
	}
	if w.Code != http.StatusBadRequest || w.Header().Get("Server") != "nginx" || w.Body.String() != "bad request page" {
		t.Errorf("伪装站的回应没有原样转回: %d %v %q", w.Code, w.Header(), w.Body)
	}
}

func (s *testServer) transport(alpn string) http.RoundTripper {
	config := &gotls.Config{RootCAs: s.roots, ServerName: "naive.test", NextProtos: []string{alpn}}
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&gotls.Dialer{Config: config}).DialContext(ctx, network, s.addr)
	}
	if alpn == "h2" {
		return &http2.Transport{DialTLSContext: func(ctx context.Context, network, addr string, _ *gotls.Config) (net.Conn, error) {
			return dial(ctx, network, addr)
		}}
	}
	return &http.Transport{DialTLSContext: dial}
}

func (s *testServer) rawConnect(t *testing.T, alpn, authorization string) int {
	header := http.Header{}
	if authorization != "" {
		header.Set("Proxy-Authorization", authorization)
	}
	if alpn == "h2" {
		c := s.h2(t)
		defer c.conn.Close()
		_, resp, err := c.connect(context.Background(), "example.com:443", header)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	conn := s.dial(t, alpn)
	defer conn.Close()
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Opaque: "example.com:443"}, Host: "example.com:443", Header: header}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// TestDispatchRejected:分发被拒(连接数超限等)时回普通错误状态,带上协商头,不漏内部错误文本。
func TestDispatchRejected(t *testing.T) {
	d := &testDispatcher{serve: echo, err: io.ErrUnexpectedEOF}
	c := start(t, newTestServer(), d).h2(t)
	_, resp, err := c.connect(context.Background(), "example.com:443", auth("Padding", "~~~~", "Padding-Type-Request", "1, 0"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 503 || len(body) != 0 || resp.Header.Get("Padding-Type-Reply") != "1" {
		t.Fatalf("%d %q %v", resp.StatusCode, body, resp.Header)
	}
	d.mu.Lock()
	d.err = nil
	d.mu.Unlock()
	st, _ := c.mustConnect(t, "example.com:443", auth())
	roundTrip(t, st, 1000)
}
