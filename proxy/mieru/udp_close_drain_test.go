package mieru

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// downlinkDispatcher 拨号后把落地方向的写端交给测试,测试自己写响应、自己关。
type downlinkDispatcher struct {
	mu   sync.Mutex
	down *pipe.Writer
}

func (d *downlinkDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *downlinkDispatcher) Start() error      { return nil }
func (d *downlinkDispatcher) Close() error      { return nil }
func (d *downlinkDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}

func (d *downlinkDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	_, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	d.mu.Lock()
	d.down = downW
	d.mu.Unlock()
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

// 落地发完数据就关了(Connection: close),但发出的段客户端还没确认(路上丢了要重传):
// 会话不能当场拆掉;关闭请求要等数据全部确认后再发,发了也要等它被确认。从前当场拆,有丢包时下载少最后一截。
func TestUDPSessionRemoteCloseWaitsForAcks(t *testing.T) {
	key, _ := deriveKey(hashPassword("alice", "secret123"), timeSalt(1784817120))
	aead, _ := newAEAD(key)
	disp := &downlinkDispatcher{}
	var mu sync.Mutex
	var sent []*segment
	writePkt := func(pkt []byte) error {
		if seg, err := decodeUDPSegment(pkt, aead); err == nil {
			mu.Lock()
			sent = append(sent, seg)
			mu.Unlock()
		}
		return nil
	}
	sentCount := func(typ uint8) int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, s := range sent {
			if s.protocolType == typ {
				n++
			}
		}
		return n
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("等不到:%s", what)
			}
		}
	}

	user := &protocol.MemoryUser{Email: "alice"}
	us := newUDPServerSession(context.Background(), 9, user, "alice", aead, writePkt, nil, disp)
	defer us.shutdown()
	go us.consume()

	connect := []byte{socks5Version, socks5CmdConnect, 0x00, socks5ATYPIPv4, 1, 2, 3, 4, 0x00, 0x50}
	us.arq.onSegment(&segment{protocolType: protoOpenSessionRequest, sessionID: 9, seq: 0, payload: connect})
	waitFor("拨号", func() bool { disp.mu.Lock(); defer disp.mu.Unlock(); return disp.down != nil })

	disp.mu.Lock()
	down := disp.down
	disp.mu.Unlock()
	if err := down.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes([]byte("response body"))}); err != nil {
		t.Fatal(err)
	}
	down.Close()                                                                    // 落地关闭
	waitFor("发出数据", func() bool { return sentCount(protoDataServerToClient) >= 2 }) // socks5 应答 + 响应

	// 客户端一个都没确认:会话要留着继续重传,关闭请求也先不发(mihomo 收到就关,不管前面的缺口)。
	time.Sleep(700 * time.Millisecond)
	select {
	case <-us.ctx.Done():
		t.Fatal("落地一关就拆了会话,客户端没确认的段再也不会重传 —— 有丢包时下载少最后一截")
	default:
	}
	if sentCount(protoCloseSessionRequest) != 0 {
		t.Fatal("数据还没确认完就发了关闭请求")
	}
	if sentCount(protoDataServerToClient) < 3 {
		t.Fatal("没确认的数据段应该被重传")
	}

	ackAll := func() {
		us.arq.sndMu.Lock()
		next := us.arq.sndNext
		us.arq.sndMu.Unlock()
		us.arq.onSegment(&segment{protocolType: protoAckClientToServer, sessionID: 9, unackSeq: next, window: arqWindow})
	}
	// 数据全部确认后才发关闭请求;关闭请求也被确认后会话随即拆掉。
	ackAll()
	waitFor("数据确认完后发关闭请求", func() bool { return sentCount(protoCloseSessionRequest) > 0 })
	ackAll()
	waitFor("全部确认后拆掉会话", func() bool {
		select {
		case <-us.ctx.Done():
			return true
		default:
			return false
		}
	})
}
