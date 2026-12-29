package inbound

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/mieru"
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

// mieru 的 UDP 传输对端成批发段(实测一批十几到上百个 1.4KB 的包),默认缓冲只装得下 12 个,
// 其余在入站读到之前被丢,上传掉到每秒几十 KB。钉住它确实要了更大的缓冲。
func TestMieruAsksForLargerUDPBuffer(t *testing.T) {
	got := udpConnBufferSize(&mieru.Server{})
	if got < 200*1400 {
		t.Fatalf("mieru 的待读缓冲 = %d 字节,至少要放得下 200 个满载的包", got)
	}
}

func TestMieruHubBurstOptIn(t *testing.T) {
	for _, p := range []proxy.Inbound{plainInbound{}, sizedInbound{n: defaultUDPConnBuffer}} {
		if len(udpHubOptions(p)) != 0 {
			t.Fatal("unexpected change to a default UDP listener")
		}
	}
	if len(udpHubOptions(&mieru.Server{})) == 0 {
		t.Fatal("Mieru must opt in to upstream receive buffers")
	}
}
