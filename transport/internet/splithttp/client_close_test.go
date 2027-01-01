package splithttp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/http2"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

func TestRetiredClientDrainsXHTTP(t *testing.T) {
	dest := xnet.TCPDestination(xnet.LocalHostIP, 8443)
	cfg := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
	raw, err := NewDialer(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := raw.(*dialer)
	_, x, err := d.getHTTPClient(t.Context(), dest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	x.AddRunning()
	_, y, err := d.getHTTPClient(t.Context(), dest, cfg)
	if err != nil {
		t.Fatal(err)
	}
	y.AddRunning()
	if x == nil || x != y || x.Running.Load() != 2 {
		t.Fatal("cache did not reuse active client")
	}
	d.Close()
	x.DoneRunning()
	if y.XmuxConn.IsClosed() {
		t.Fatal("interrupted active transfer")
	}
	y.DoneRunning()
	if !x.XmuxConn.IsClosed() {
		t.Fatal("did not close after last stream")
	}
	if c, _, err := d.getHTTPClient(t.Context(), dest, cfg); c != nil || err == nil {
		t.Fatal("recreated after Close")
	}
	if len(d.xmux) != 0 {
		t.Fatal("leaked XHTTP manager")
	}
}

func TestConcurrentHTTP1PoolRetirement(t *testing.T) {
	c := &DefaultDialerClient{client: &http.Client{Transport: &http.Transport{}}, transportConfig: &Config{}}
	var wg sync.WaitGroup
	for range 32 {
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		wg.Go(func() { c.putUpload(NewH1Conn(a)) })
	}
	wg.Go(func() { c.Close() })
	wg.Wait()
	if len(c.idleUploads) != 0 {
		t.Fatal("raw upload sockets survived shutdown")
	}
}

// With automatic ALPN the HTTP/1.1 dialer lives on the negotiated transport.
// No static dialUploadConn is installed on the XHTTP client in this case.
func TestPacketUpNegotiatedHTTP1(t *testing.T) {
	body := make(chan string, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		body <- string(data)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tlsCfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.NextProtos = []string{"http/1.1"}
	tr := &http2.ALPNTransport{ClientConfig: http2.ClientConfig{Dial: func(ctx context.Context) (net.Conn, error) {
		return (&tls.Dialer{Config: tlsCfg}).DialContext(ctx, "tcp", server.Listener.Addr().String())
	}}}
	c := &DefaultDialerClient{ctx: ctx, client: &http.Client{Transport: tr}, transportConfig: &Config{}}
	defer c.Close()
	payload := buf.New()
	_, _ = payload.Write([]byte("packet"))
	if err := c.PostPacket(ctx, server.URL+"/", "sid", "0", buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-body:
		if got != "packet" {
			t.Fatalf("unexpected body %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
