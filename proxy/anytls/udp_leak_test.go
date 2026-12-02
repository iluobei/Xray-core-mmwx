package anytls

// #1962:UDP 流(UoT full-cone 的 udpDownlink、fork 客户端 raw UDP 的 pumpDownlink)结束后,
// 读下行的 goroutine 必须由入站自己叫醒退出,不能等出站关下行 pipe。
// 这里 link 用真实的 transport/pipe(没有 Close,只有 Interrupt);出站一侧照 sniffing 改写目标
// (routeOnly=false)时的 outbound handler 用 EndpointOverrideReader/Writer 包着,并且收完上行后
// 一直不关下行(freedom 在空闲计时器到点前就是这样;修复前包装层也吞掉了它的 Close)。
// 旧测试的 link 用带 Close 的 blockingReader,所以从没暴露这个泄漏。

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// pipeDispatcher 每次 Dispatch 建一对真实 pipe,出站端包上 EndpointOverride 交给 idle 出站:
// 只把上行读到出错为止,从不主动关下行。
type pipeDispatcher struct {
	mu        sync.Mutex
	outbounds []*transport.Link
}

func (*pipeDispatcher) Type() interface{} { return nil }
func (*pipeDispatcher) Start() error      { return nil }
func (*pipeDispatcher) Close() error      { return nil }
func (d *pipeDispatcher) Dispatch(ctx context.Context, dest xnet.Destination) (*transport.Link, error) {
	upR, upW := pipe.New()
	downR, downW := pipe.New()
	sniffed := xnet.DomainAddress("sniffed.example")
	ob := &transport.Link{
		Reader: &buf.EndpointOverrideReader{Reader: upR, Dest: sniffed, OriginalDest: dest.Address},
		Writer: &buf.EndpointOverrideWriter{Writer: downW, Dest: sniffed, OriginalDest: dest.Address},
	}
	d.mu.Lock()
	d.outbounds = append(d.outbounds, ob)
	d.mu.Unlock()
	go func() {
		for {
			mb, err := ob.Reader.ReadMultiBuffer()
			buf.ReleaseMulti(mb)
			if err != nil {
				return
			}
		}
	}()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}
func (d *pipeDispatcher) DispatchLink(ctx context.Context, dest xnet.Destination, link *transport.Link) error {
	return nil
}

func (d *pipeDispatcher) outbound(t *testing.T) *transport.Link {
	t.Helper()
	var ob *transport.Link
	waitFor(t, 2*time.Second, "dispatch", func() bool {
		d.mu.Lock()
		defer d.mu.Unlock()
		if len(d.outbounds) > 0 {
			ob = d.outbounds[0]
		}
		return ob != nil
	})
	return ob
}

// goroutinesIn 数当前停在 fn 里的 goroutine。
func goroutinesIn(fn string) int {
	b := make([]byte, 1<<20)
	for {
		n := runtime.Stack(b, true)
		if n < len(b) {
			b = b[:n]
			break
		}
		b = make([]byte, 2*len(b))
	}
	return strings.Count(string(b), "proxy/anytls.(*session)."+fn+"(")
}

func writeDownlink(t *testing.T, ob *transport.Link, payload string) {
	t.Helper()
	b := buf.New()
	b.WriteString(payload)
	src := xnet.UDPDestination(xnet.ParseAddress("8.8.8.8"), 53)
	b.UDP = &src
	if err := ob.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		t.Fatalf("outbound downlink write: %v", err)
	}
}

func expectPayload(t *testing.T, p *holPeer, sid uint32, payload string) {
	t.Helper()
	f, ok := p.next(cmdPSH, sid, 2*time.Second)
	if !ok || !bytes.Contains(f.data, []byte(payload)) {
		t.Fatalf("downlink %q not delivered to the client (got %v %q)", payload, ok, f.data)
	}
}

func TestUoTDownlinkExitsAfterStreamFIN(t *testing.T) {
	base := goroutinesIn("udpDownlink")
	d := &pipeDispatcher{}
	_, p, _ := startHOLSessionWith(t, d, "v=2\nclient=mihomo/test\npadding-md5=00")

	p.sendAsync(holUoTOpen(t, 1, "8.8.8.8:53", 1)...)
	if !p.expect(cmdSYNACK, 1, 2*time.Second) {
		t.Fatal("no SYNACK for UoT stream")
	}
	ob := d.outbound(t)
	waitFor(t, 2*time.Second, "udpDownlink to start", func() bool { return goroutinesIn("udpDownlink") > base })

	// 流还活着时下行照常送达。
	writeDownlink(t, ob, "pong-1")
	expectPayload(t, p, 1, "pong-1")

	p.sendAsync(holFrame(cmdFIN, 1, nil))
	waitFor(t, 2*time.Second, "udpDownlink to exit after the client FIN'd the UoT stream (outbound never closes downlink)", func() bool {
		return goroutinesIn("udpDownlink") <= base
	})
}

func TestUoTDownlinkExitsOnSessionClose(t *testing.T) {
	base := goroutinesIn("udpDownlink")
	d := &pipeDispatcher{}
	_, p, exited := startHOLSessionWith(t, d, "v=2\nclient=mihomo/test\npadding-md5=00")

	p.sendAsync(holUoTOpen(t, 1, "8.8.8.8:53", 1)...)
	if !p.expect(cmdSYNACK, 1, 2*time.Second) {
		t.Fatal("no SYNACK for UoT stream")
	}
	d.outbound(t)
	waitFor(t, 2*time.Second, "udpDownlink to start", func() bool { return goroutinesIn("udpDownlink") > base })

	p.conn.Close()
	waitClosed(t, exited, 2*time.Second, "readLoop to exit")
	waitFor(t, 2*time.Second, "udpDownlink to exit after the session closed", func() bool {
		return goroutinesIn("udpDownlink") <= base
	})
}

// fork 自身客户端(client=xray)的 raw UDP 流走 pumpDownlink,同样要在流结束时退出。
func TestRawUDPDownlinkExitsAfterStreamFIN(t *testing.T) {
	base := goroutinesIn("pumpDownlink")
	d := &pipeDispatcher{}
	_, p, _ := startHOLSessionWith(t, d, "v=2\nclient=xray\npadding-md5=00")

	var req bytes.Buffer
	if err := uot.WriteRequest(&req, uot.Request{Destination: M.ParseSocksaddr("8.8.8.8:53")}); err != nil {
		t.Fatalf("encode uot request: %v", err)
	}
	p.sendAsync(
		holFrame(cmdSYN, 1, nil),
		holFrame(cmdPSH, 1, holAddr(t, "sp.v2.udp-over-tcp.arpa:0")),
		holFrame(cmdPSH, 1, req.Bytes()),
		holFrame(cmdPSH, 1, []byte("ping")),
	)
	if !p.expect(cmdSYNACK, 1, 2*time.Second) {
		t.Fatal("no SYNACK for raw UDP stream")
	}
	ob := d.outbound(t)
	waitFor(t, 2*time.Second, "pumpDownlink to start", func() bool { return goroutinesIn("pumpDownlink") > base })

	writeDownlink(t, ob, "pong-1")
	expectPayload(t, p, 1, "pong-1")

	p.sendAsync(holFrame(cmdFIN, 1, nil))
	waitFor(t, 2*time.Second, "pumpDownlink to exit after the client FIN'd the raw UDP stream", func() bool {
		return goroutinesIn("pumpDownlink") <= base
	})
}
