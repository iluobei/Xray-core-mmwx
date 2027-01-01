package grpc

import (
	"github.com/xtls/xray-core/transport/internet"
	"testing"
)

// Each handler owns its transport. Closing one must not cancel the next
// generation even when both were built from the same stream settings.
func TestOutboundGRPCCacheLifetime(t *testing.T) {
	cfg := &internet.MemoryStreamConfig{ProtocolSettings: &Config{}}
	makeDialer := func() *dialer {
		d, err := NewDialer(t.Context(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		return d.(*dialer)
	}
	a, b := makeDialer(), makeDialer()
	defer b.Close()
	if a.transport == b.transport {
		t.Fatal("transport shared by handlers")
	}
	a.Close()
	a.Close()
	if a.ctx.Err() == nil || b.ctx.Err() != nil {
		t.Fatal("retired wrong handler")
	}
	b.Close()
	if b.ctx.Err() == nil {
		t.Fatal("second handler still active")
	}
}
