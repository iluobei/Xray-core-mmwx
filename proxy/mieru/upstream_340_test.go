package mieru

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// 对齐上游 mieru v3.36 ~ v3.40.0 期间服务端行为的回归测试。协议线格式这段时间没有变化
// (docs/protocol.md 自低熵扩展之后未改),对的都是行为:
//   - v3.39.0(issue #317):没有会话的空闲 TCP 底层连接由服务端回收;
//   - v3.40.0(issue #334):UDP 收包循环不能被某一个会话的积压卡住;
//   - v3.40.0(issue #329):UDP 上开会话应答必须排在该会话任何数据之前;
//   - v3.38.0:UDP 会话空闲时不空转;
//   - v3.40.0:socks5 UDP ASSOCIATE 里的空载荷包不能弄坏整条关联。

// 会话队列满了,收包方(整条底层连接共用的那个循环)也必须立刻返回;没收下的段不推进确认水位,
// 腾出位置后不靠对端重传就能接着交付。
func TestARQFullQueueNeverBlocksReceiver(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	total := arqRecvQueue + 50

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < total; i++ {
			a.onSegment(dataSeg(uint32(i), "x"))
		}
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("没人取数据时 onSegment 卡住了 —— 同一条 UDP 底层连接上的其它会话会一起停摆")
	}

	a.rcvMu.Lock()
	next, queued, held := a.rcvNext, len(a.delivered), len(a.reorder)
	a.rcvMu.Unlock()
	if queued != arqRecvQueue || next != arqRecvQueue {
		t.Fatalf("队列里 %d 段、确认水位 %d,都应停在 %d(放不下的不能算收到)", queued, next, arqRecvQueue)
	}
	if held != 50 {
		t.Fatalf("放不下的 50 段应留在乱序缓存里等位置,实际 %d", held)
	}
	if w := a.rcvWindow(); w != arqMinWindow {
		t.Fatalf("队列满时广告窗口 = %d, want %d(收紧但不到 0)", w, arqMinWindow)
	}

	// 会话逻辑开始取:每取一个就把缓存里接得上的补进来,最后一个不少、顺序不乱。
	for i := 0; i < total; i++ {
		select {
		case seg := <-a.delivered:
			if seg.seq != uint32(i) {
				t.Fatalf("第 %d 个交付的是 seq %d", i, seg.seq)
			}
			a.afterConsume()
		case <-time.After(2 * time.Second):
			t.Fatalf("只交付了 %d/%d 段:腾出位置后缓存里的段没有补进队列", i, total)
		}
	}
	a.rcvMu.Lock()
	next = a.rcvNext
	a.rcvMu.Unlock()
	if next != uint32(total) {
		t.Fatalf("确认水位 = %d, want %d", next, total)
	}
	if w := a.rcvWindow(); w != arqWindow {
		t.Fatalf("队列清空后广告窗口 = %d, want %d", w, arqWindow)
	}
}

// 乱序缓存有上限:超出接收窗口的远期序号不收,乱发序号吃不掉内存。
func TestARQReorderBufferBounded(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	a.onSegment(dataSeg(arqRecvQueue+10, "far"))
	a.onSegment(dataSeg(3, "near"))
	a.rcvMu.Lock()
	_, far := a.reorder[arqRecvQueue+10]
	_, near := a.reorder[3]
	a.rcvMu.Unlock()
	if far || !near {
		t.Fatalf("far=%v near=%v:窗口外的不该缓存,窗口内的要缓存", far, near)
	}
}

// 积压后腾出一半位置,要主动补发一次窗口更新(对端不必等重传超时才知道可以继续发)。
func TestARQSendsWindowUpdateAfterDrain(t *testing.T) {
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	var mu sync.Mutex
	var windows []uint16
	a := newARQSession(1, "u", aead, func(pkt []byte) error {
		if seg, err := decodeUDPSegment(pkt, aead); err == nil && seg.protocolType == protoAckServerToClient {
			mu.Lock()
			windows = append(windows, seg.window)
			mu.Unlock()
		}
		return nil
	})
	defer a.close()
	for i := 0; i < arqRecvQueue; i++ {
		a.onSegment(dataSeg(uint32(i), "x"))
	}
	mu.Lock()
	tight := windows[len(windows)-1]
	windows = nil
	mu.Unlock()
	if tight >= arqWindow {
		t.Fatalf("队列满时最后一个确认广告的窗口 = %d,应已收紧", tight)
	}
	for i := 0; i < arqRecvQueue/2+1; i++ {
		<-a.delivered
		a.afterConsume()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(windows) != 1 || windows[0] != arqWindow {
		t.Fatalf("腾出一半后应补发恰好一次窗口更新(窗口 %d),实际 %v", arqWindow, windows)
	}
}

// 空闲会话的重传循环睡着不计时;之后再发的段照样会被重传(循环被叫醒了)。
func TestARQRetransmitLoopWakesAfterIdle(t *testing.T) {
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	var writes atomic.Int32
	a := newARQSession(1, "u", aead, func([]byte) error { writes.Add(1); return nil })
	defer a.close()

	time.Sleep(2 * arqInitRTO) // 什么都没发:循环应一直睡着
	if n := writes.Load(); n != 0 {
		t.Fatalf("空闲时不该发任何包,发了 %d 个", n)
	}
	send := func() {
		if err := a.sendSegment(func(seq, unack uint32, win uint16) []byte {
			return dataMeta{protocolType: protoDataServerToClient, sessionID: 1, seq: seq, unackSeq: unack, window: win, payloadLen: 1}.encode()
		}, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	send()
	deadline := time.Now().Add(3 * time.Second)
	for writes.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("发出的段没人确认却没被重传(共写 %d 次)—— 重传循环没被叫醒", writes.Load())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// 确认掉 → 再次空闲 → 再发一个,仍然会重传
	a.applyAck(1, arqWindow, true)
	time.Sleep(arqInitRTO)
	base := writes.Load()
	send()
	for deadline = time.Now().Add(3 * time.Second); writes.Load() < base+2; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("第二次空闲之后发的段没被重传(写 %d 次,基数 %d)", writes.Load(), base)
		}
	}
}

// instantDispatcher 拨号立刻成功,而且落地马上就有数据回来 —— 上游 issue #329 的触发条件:
// 服务端在把开会话应答排进发送队列之前,应用层已经读到请求并写回了数据。
type instantDispatcher struct{}

func (instantDispatcher) Type() interface{} { return routing.DispatcherType() }
func (instantDispatcher) Start() error      { return nil }
func (instantDispatcher) Close() error      { return nil }
func (instantDispatcher) DispatchLink(context.Context, net.Destination, *transport.Link) error {
	return nil
}
func (instantDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	_, upW := pipe.New(pipe.WithoutSizeLimit())
	downR, downW := pipe.New(pipe.WithoutSizeLimit())
	_ = downW.WriteMultiBuffer(bytesToMultiBuffer([]byte("answer already waiting")))
	return &transport.Link{Reader: downR, Writer: upW}, nil
}

// UDP 上官方客户端(v3.39 及更早)在收到开会话应答之前不确认任何数据:应答要是排在数据后面,
// 服务端发满初始窗口就等确认、客户端等应答,两边互等到超时。所以开会话应答必须拿到 seq 0,
// socks5 回复与落地数据只能排在它后面 —— 落地答得再快也一样。
func TestUDPOpenResponseAlwaysPrecedesData(t *testing.T) {
	key, _ := deriveKey(hashPassword("alice", "secret123"), timeSalt(1784817120))
	aead, _ := newAEAD(key)
	for round := 0; round < 50; round++ {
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
		us := newUDPServerSession(context.Background(), 9, &protocol.MemoryUser{Email: "alice"}, "alice", aead, writePkt, nil, instantDispatcher{})
		go us.consume()
		open := append(append([]byte(nil), socks5ConnectRequest...), []byte("GET /")...)
		us.arq.onSegment(&segment{protocolType: protoOpenSessionRequest, sessionID: 9, seq: 0, payload: open})

		deadline := time.Now().Add(2 * time.Second)
		for {
			mu.Lock()
			var seqd []*segment
			for _, s := range sent {
				if s.protocolType != protoAckServerToClient {
					seqd = append(seqd, s)
				}
			}
			mu.Unlock()
			if len(seqd) >= 3 { // 应答 + socks5 回复 + 至少一段落地数据
				bySeq := map[uint32]uint8{}
				for _, s := range seqd {
					bySeq[s.seq] = s.protocolType
				}
				if bySeq[0] != protoOpenSessionResponse {
					t.Fatalf("第 %d 轮:seq 0 是类型 %d,必须是 openSessionResponse", round, bySeq[0])
				}
				for seq, typ := range bySeq {
					if seq > 0 && typ == protoOpenSessionResponse {
						t.Fatalf("第 %d 轮:openSessionResponse 排到了 seq %d", round, seq)
					}
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("第 %d 轮:2 秒内只发出 %d 个带序号的段", round, len(seqd))
			}
			time.Sleep(2 * time.Millisecond)
		}
		us.shutdown()
	}
}

// TCP 底层连接:会话还活着时再久也不关;最后一个会话关掉、空闲超时一过,服务端主动断开。
func TestMieruReclaimsIdleUnderlay(t *testing.T) {
	const idle = 150 * time.Millisecond
	srv := &Server{
		policyManager: policy.DefaultManager{},
		underlayIdle:  idle,
		users:         []*protocol.MemoryUser{mieruUser(t, "alice@x", "alice", "secret123")},
	}
	addr, stop := startMieruServer(t, srv)
	defer stop()

	ms, err := dialMieru(addr, "alice", "secret123")
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()

	// ① 会话活着、但一个字节都不传:过了好几个空闲超时也不能被关
	time.Sleep(4 * idle)
	if _, err := ms.Write([]byte("still here")); err != nil {
		t.Fatalf("会话还在,连接却被关了: %v", err)
	}
	_ = ms.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	if n, err := ms.Read(buf); err != nil || string(buf[:n]) != "still here" {
		t.Fatalf("会话还在时回显 = %q, %v", buf[:n], err)
	}

	// ② 关掉唯一的会话:底层连接上再没有会话,空闲超时后服务端应主动断开
	ms.seq++
	if err := ms.sw.write(sessionMeta{protocolType: protoCloseSessionRequest, sessionID: ms.sid, seq: ms.seq}.encode(), nil); err != nil {
		t.Fatal(err)
	}
	_ = ms.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	for {
		_, err := ms.sr.read()
		if err == nil {
			continue // closeSessionResponse 等
		}
		if ne, ok := err.(interface{ Timeout() bool }); ok && ne.Timeout() {
			t.Fatal("没有会话的空闲底层连接 5 秒后仍未被服务端回收")
		}
		if err != io.EOF && time.Since(start) < idle/2 {
			t.Fatalf("连接断得太早(%v): %v", time.Since(start), err)
		}
		break
	}
}

// 空载荷的 socks5 UDP 包(上游 v3.40.0 起客户端会发):xray 内部管道带不了零长度数据报,这个包只能丢,
// 但不能把关联弄坏 —— 紧跟其后的正常包必须照常往返。
func TestMieruUDPAssociateToleratesEmptyPayload(t *testing.T) {
	srv := &Server{policyManager: policy.DefaultManager{}, users: []*protocol.MemoryUser{mieruUser(t, "alice@x", "alice", "secret123")}}
	addr, stop := startMieruServer(t, srv)
	defer stop()

	ms, err := dialMieruWith(addr, "alice", "secret123", socks5AssociateRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer ms.Close()

	empty := socks5UDPPacket([4]byte{8, 8, 8, 8}, 53, nil)
	real := socks5UDPPacket([4]byte{1, 1, 1, 1}, 443, []byte("after empty"))
	if _, err := ms.Write(append(encodeUDPFrame(empty), encodeUDPFrame(real)...)); err != nil {
		t.Fatal(err)
	}
	_ = ms.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var got []byte
	buf := make([]byte, 4096)
	for {
		n, err := ms.Read(buf)
		if err != nil {
			t.Fatalf("空载荷包之后关联断了: %v", err)
		}
		got = append(got, buf[:n]...)
		frames, rest, ferr := splitUDPFrames(got)
		if ferr != nil {
			t.Fatal(ferr)
		}
		got = rest
		if len(frames) > 0 {
			if string(frames[0]) != string(real) {
				t.Fatalf("回来的第一个包不是空包之后的那个: %x", frames[0])
			}
			return
		}
	}
}
