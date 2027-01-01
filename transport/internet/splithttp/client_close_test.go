package splithttp

import (
	"net"
	"net/http"
	"sync"
	"testing"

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
