package anytls

import (
	"bytes"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// 帧长是 16 位,设置帧可以超过单个池缓冲(8192):会话照常,不能退出进程。
func TestLargeSettingsFrame(t *testing.T) {
	for _, n := range []int{8192, 8193, 65535} {
		s, p, _ := startHOLSessionWith(t, &holDispatcher{}, "v=2\nclient=mihomo/test\npadding-md5=00")
		p.sendAsync(holFrame(cmdSettings, 0, bytes.Repeat([]byte("a"), n)), holFrame(cmdHeartRequest, 0, nil))
		if !p.expect(cmdHeartResponse, 0, 2*time.Second) {
			t.Fatalf("%d 字节的设置帧之后会话没有回应", n)
		}
		s.close(nil)
	}
}

func streamCount(s *session) int {
	s.streamsMu.Lock()
	defer s.streamsMu.Unlock()
	return len(s.streams)
}

// 只开流不发首帧的流到点结束并告诉客户端;已经发了首帧的流不受影响。
func TestPendingStreamExpires(t *testing.T) {
	old := pendingStreamTimeout
	pendingStreamTimeout = 300 * time.Millisecond
	t.Cleanup(func() { pendingStreamTimeout = old })

	one := newGateWriter()
	one.release()
	oneLink, _ := gateLink(one)
	s, p, exited := startHOLSession(t, &holDispatcher{links: map[xnet.Port]*transport.Link{1001: oneLink}})
	p.sendAsync(
		holFrame(cmdSYN, 1, nil),
		holFrame(cmdPSH, 1, holAddr(t, "1.1.1.1:1001")),
		holFrame(cmdSYN, 2, nil),
	)
	ack, ok := p.next(cmdSYNACK, 2, 2*time.Second)
	if !ok || len(ack.data) == 0 {
		t.Fatalf("没发首帧的流到点应收到带错误的 SYNACK (ok=%v)", ok)
	}
	if !p.expect(cmdFIN, 2, 2*time.Second) {
		t.Fatal("没发首帧的流到点应收到 FIN")
	}
	time.Sleep(400 * time.Millisecond)
	p.sendAsync(holFrame(cmdPSH, 2, []byte("late")), holFrame(cmdPSH, 1, []byte("one")))
	waitFor(t, 2*time.Second, "stream 1 still carrying data", func() bool {
		d, _ := one.snapshot()
		return string(d) == "one"
	})
	if n := streamCount(s); n != 1 {
		t.Fatalf("会话上应只剩 1 条流,实际 %d", n)
	}
	select {
	case <-exited:
		t.Fatal("会话不该因为一条流到点而结束")
	default:
	}
}

// 一条会话上的流数有上限:超出的新流被拒,腾出位置后又能开。
func TestSessionStreamLimit(t *testing.T) {
	s, p, _ := startHOLSession(t, &holDispatcher{})
	frames := make([][]byte, 0, maxSessionStreams+1)
	for i := 1; i <= maxSessionStreams+1; i++ {
		frames = append(frames, holFrame(cmdSYN, uint32(i), nil))
	}
	p.sendAsync(frames...)
	ack, ok := p.next(cmdSYNACK, maxSessionStreams+1, 5*time.Second)
	if !ok || len(ack.data) == 0 {
		t.Fatalf("超出上限的流应被拒绝 (ok=%v)", ok)
	}
	if n := streamCount(s); n != maxSessionStreams {
		t.Fatalf("流数 %d,应为上限 %d", n, maxSessionStreams)
	}
	p.sendAsync(holFrame(cmdFIN, 1, nil), holFrame(cmdSYN, 5000, nil), holFrame(cmdHeartRequest, 0, nil))
	if !p.expect(cmdHeartResponse, 0, 2*time.Second) {
		t.Fatal("会话没有回应")
	}
	s.streamsMu.Lock()
	_, opened := s.streams[5000]
	s.streamsMu.Unlock()
	if !opened {
		t.Fatal("腾出位置后新流应能打开")
	}
}
