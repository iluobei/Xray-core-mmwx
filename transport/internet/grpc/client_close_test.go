package grpc

import (
	"net"
	"testing"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	g "google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
)

func TestOutboundGRPCCacheLifetime(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := g.NewServer()
	go srv.Serve(l)
	defer srv.Stop()
	dest := xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(l.Addr().(*net.TCPAddr).Port))
	a := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
	b := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
	defer b.CloseDialers()
	dial := func(s *internet.MemoryStreamConfig) *pooledClient {
		c, err := getGrpcClient(t.Context(), dest, s)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first, second, other := dial(a), dial(a), dial(b)
	if first != second || other == first {
		t.Fatal("unexpected cache scope")
	}
	first.release()
	other.release()
	a.CloseDialers()
	a.CloseDialers()
	if second.GetState() == connectivity.Shutdown || other.GetState() == connectivity.Shutdown {
		t.Fatal("live stream or sibling closed")
	}
	second.release()
	if second.GetState() != connectivity.Shutdown {
		t.Fatal("retired gRPC channel still open")
	}
	if late, err := getGrpcClient(t.Context(), dest, a); late != nil || err == nil {
		t.Fatal("recreated retired channel")
	}
	b.CloseDialers()
	if other.GetState() != connectivity.Shutdown {
		t.Fatal("sibling did not close")
	}
	globalDialerAccess.Lock()
	defer globalDialerAccess.Unlock()
	for k := range globalDialerMap {
		if k.MemoryStreamConfig == a || k.MemoryStreamConfig == b {
			t.Fatal("leaked config")
		}
	}
}
