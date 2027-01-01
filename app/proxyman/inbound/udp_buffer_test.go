package inbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/net"

	"github.com/xtls/xray-core/transport/internet/stat"
)

type plainInbound struct{}

func (plainInbound) Network() []net.Network { return nil }
func (plainInbound) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}

type sizedInbound struct {
	plainInbound
	n int32
}

func (s sizedInbound) UDPConnBufferSize() int32 { return s.n }

// 每来源的待读缓冲:入站没要求就是默认 16KB;要得更大才放大,要得更小不生效。
func TestUDPConnBufferSize(t *testing.T) {
	if got := udpConnBufferSize(plainInbound{}); got != defaultUDPConnBuffer {
		t.Fatalf("默认 = %d, want %d", got, defaultUDPConnBuffer)
	}
	if got := udpConnBufferSize(sizedInbound{n: 1 << 20}); got != 1<<20 {
		t.Fatalf("入站要 1MB,得到 %d", got)
	}
	if got := udpConnBufferSize(sizedInbound{n: 100}); got != defaultUDPConnBuffer {
		t.Fatalf("比默认小的要求不该生效,得到 %d", got)
	}
}
