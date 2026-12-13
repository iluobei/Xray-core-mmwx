package mieru

import (
	"math/rand"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 发送侧的往返时间估计与拥塞控制:两端都用 arqSession,中间是一条带延迟、可丢包的模拟链路。
// 本机回环不丢包也没有延迟,这些路径只有真实网络才走得到 —— 从前固定 256 段窗口 + 固定 200ms 超时,
// 延迟 150ms 的线路下载封顶约 1.8MB/s,往返超过 200ms 时每个段都会被多发一遍。
//
// 同一条模拟链路上从前那套的成绩(6000 段;最后一行 800 段;两种接收端差不多),下面的断言按它留余量:
//
//	往返 300ms 不丢包   7.1 秒,多发 96%      往返 150ms 不丢包   3.6 秒,多发 0
//	往返 150ms 丢 0.2%  4.7 秒,多发 20%      往返 150ms 丢 1%    7.6 秒,多发 65~70%
//	往返 50ms 丢 0.5%   4.4~5.2 秒,多发 40%  往返 50ms 丢 2%     6.8~7.3 秒,多发 80%
//	往返 40ms 丢 10%    2~3 秒,多发 160~190%
//
// 真机(服务端 → 官方 3.40.0 客户端,往返 143ms,客户端入向按概率丢包)下载速度,从前 → 现在:
// 不丢 1.9 → 10~12MB/s(60MB;同线路走 TCP 传输是 17MB/s);0.2% 1.3 → 1.5~2.3;0.5% 1.0 → 1.3;2% 0.65 → 0.7。

// simLink 一个方向的模拟链路:固定延迟、按概率丢包、**保序**(同一条路径上的包一般不乱序;
// 用各自的定时器投递会把一批包完全打乱,接收方回一串重复确认,测到的就不是拥塞控制本身了)。
type simLink struct {
	delay time.Duration
	loss  float64
	mu    sync.Mutex
	rng   *rand.Rand
	q     chan simPkt
	// 瓶颈(可选,simBottleneckPPS > 0 时):每秒最多送出这么多个包,排队超过 simQueuePkts 个就尾丢 ——
	// 浅队列的真实线路上,成批突发会被成串丢掉。
	pps      float64
	queue    int
	nextFree time.Time
}

// 模拟链路的瓶颈设置(0 = 不限速)。只在不并行的测试里改。
var (
	simBottleneckPPS float64
	simQueuePkts     int
)

type simPkt struct {
	due time.Time
	pkt []byte
}

func newSimLink(delay time.Duration, loss float64, seed int64, to func([]byte), done <-chan struct{}) *simLink {
	l := &simLink{delay: delay, loss: loss, rng: rand.New(rand.NewSource(seed)), q: make(chan simPkt, 1<<16), pps: simBottleneckPPS, queue: simQueuePkts}
	go func() {
		for {
			select {
			case <-done:
				return
			case p := <-l.q:
				if d := time.Until(p.due); d > 0 {
					time.Sleep(d)
				}
				to(p.pkt)
			}
		}
	}()
	return l
}

func (l *simLink) send(pkt []byte) {
	now := time.Now()
	due := now.Add(l.delay)
	l.mu.Lock()
	drop := l.loss > 0 && l.rng.Float64() < l.loss
	if !drop && l.pps > 0 {
		gap := time.Duration(float64(time.Second) / l.pps)
		if l.nextFree.Before(now) {
			l.nextFree = now
		}
		if l.nextFree.Sub(now) > time.Duration(l.queue)*gap {
			drop = true // 队列满,尾丢
		} else {
			l.nextFree = l.nextFree.Add(gap)
			due = l.nextFree.Add(l.delay)
		}
	}
	l.mu.Unlock()
	if drop {
		return
	}
	select {
	case l.q <- simPkt{due: due, pkt: append([]byte(nil), pkt...)}:
	default: // 队列爆了当丢包
	}
}

type simResult struct {
	elapsed   time.Duration
	dataSent  int64 // 发送方发出的数据段总数(含重传)
	delivered int
	inOrder   bool
	srtt      time.Duration // 发送方估出来的往返时间
}

// batchAckPeer 按官方客户端的节奏回确认的接收端(黑盒观测:数据在到的时候大约每 1~2 毫秒回一个纯确认,
// 一个确认覆盖二十来个段,窗口恒为 4096;乱序的先存着)。发送侧不能假设「一个确认对应收到一个段」,
// 所以每个场景两种接收端都要跑。
type batchAckPeer struct {
	mu      sync.Mutex
	rcvNext uint32
	ooo     map[uint32]bool
	dirty   bool
	shrink  bool // 广告的窗口 = 4096 - 存着的乱序段数(官方客户端的实际行为);false = 恒 4096
}

func (p *batchAckPeer) onData(seq uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dirty = true
	switch {
	case seq == p.rcvNext:
		p.rcvNext++
		for p.ooo[p.rcvNext] {
			delete(p.ooo, p.rcvNext)
			p.rcvNext++
		}
	case seq > p.rcvNext && seq-p.rcvNext < 4096:
		p.ooo[seq] = true
	}
}

// runARQTransferBatchAck 同 runARQTransfer,但接收端换成 batchAckPeer(窗口恒 4096)。
func runARQTransferBatchAck(t *testing.T, n int, oneWay time.Duration, loss float64, timeout time.Duration) simResult {
	t.Helper()
	return runARQTransferBatch(t, n, oneWay, loss, timeout, false)
}

// runARQTransferOfficialAck 接收端按官方客户端的方式回确认:成批回,窗口随存着的乱序段数缩小。
func runARQTransferOfficialAck(t *testing.T, n int, oneWay time.Duration, loss float64, timeout time.Duration) simResult {
	t.Helper()
	return runARQTransferBatch(t, n, oneWay, loss, timeout, true)
}

func runARQTransferBatch(t *testing.T, n int, oneWay time.Duration, loss float64, timeout time.Duration, shrink bool) simResult {
	t.Helper()
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	done := make(chan struct{})
	defer close(done)
	var a *arqSession
	var dataSent atomic.Int64
	peer := &batchAckPeer{ooo: map[uint32]bool{}, shrink: shrink}
	toB := newSimLink(oneWay, loss, 7, func(p []byte) {
		if seg, err := decodeUDPSegment(p, aead); err == nil && seg.protocolType == protoDataServerToClient {
			peer.onData(seg.seq)
		}
	}, done)
	toA := newSimLink(oneWay, loss, 11, func(p []byte) {
		if seg, err := decodeUDPSegment(p, aead); err == nil {
			a.onSegment(seg)
		}
	}, done)
	a = newARQSession(1, "u", aead, func(pkt []byte) error {
		dataSent.Add(1)
		toB.send(pkt)
		return nil
	})
	defer a.close()
	go func() { // 攒一批回一个确认
		tick := time.NewTicker(1500 * time.Microsecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			peer.mu.Lock()
			dirty, next := peer.dirty, peer.rcvNext
			win := uint16(4096)
			if peer.shrink {
				win -= uint16(len(peer.ooo))
			}
			peer.dirty = false
			peer.mu.Unlock()
			if !dirty {
				continue
			}
			meta := dataMeta{protocolType: protoAckClientToServer, sessionID: 1, unackSeq: next, window: win}.encode()
			if pkt, err := encodeUDPSegment(meta, nil, aead, "u"); err == nil {
				toA.send(pkt)
			}
		}
	}()

	payload := make([]byte, 1000)
	start := time.Now()
	go func() {
		for i := 0; i < n; i++ {
			if err := a.sendSegment(func(seq, unack uint32, win uint16) []byte {
				return dataMeta{protocolType: protoDataServerToClient, sessionID: 1, seq: seq, unackSeq: unack, window: win, payloadLen: uint16(len(payload))}.encode()
			}, payload); err != nil {
				return
			}
		}
	}()
	res := simResult{inOrder: true}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		peer.mu.Lock()
		res.delivered = int(peer.rcvNext)
		peer.mu.Unlock()
		if res.delivered >= n {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	res.elapsed = time.Since(start)
	res.dataSent = dataSent.Load()
	a.sndMu.Lock()
	res.srtt = a.srtt
	a.sndMu.Unlock()
	t.Logf("发送方 %s", a.stats())
	return res
}

// runARQTransfer 从 A 经模拟链路向 B 发 n 个段,返回耗时与发包数。
func runARQTransfer(t *testing.T, n int, oneWay time.Duration, loss float64, timeout time.Duration) simResult {
	t.Helper()
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	done := make(chan struct{})
	defer close(done)
	var a, b *arqSession
	var dataSent atomic.Int64
	toB := newSimLink(oneWay, loss, 7, func(p []byte) {
		if seg, err := decodeUDPSegment(p, aead); err == nil {
			b.onSegment(seg)
		}
	}, done)
	toA := newSimLink(oneWay, loss, 11, func(p []byte) {
		if seg, err := decodeUDPSegment(p, aead); err == nil {
			a.onSegment(seg)
		}
	}, done)
	a = newARQSession(1, "u", aead, func(pkt []byte) error {
		dataSent.Add(1)
		toB.send(pkt)
		return nil
	})
	b = newARQSession(1, "u", aead, func(pkt []byte) error {
		toA.send(pkt)
		return nil
	})
	defer a.close()
	defer b.close()

	payload := make([]byte, 1000)
	start := time.Now()
	go func() {
		for i := 0; i < n; i++ {
			if err := a.sendSegment(func(seq, unack uint32, win uint16) []byte {
				return dataMeta{protocolType: protoDataServerToClient, sessionID: 1, seq: seq, unackSeq: unack, window: win, payloadLen: uint16(len(payload))}.encode()
			}, payload); err != nil {
				return
			}
		}
	}()

	res := simResult{inOrder: true}
	deadline := time.After(timeout)
	for res.delivered < n {
		select {
		case seg := <-b.delivered:
			if seg.seq != uint32(res.delivered) {
				res.inOrder = false
			}
			res.delivered++
			b.afterConsume()
		case <-deadline:
			res.elapsed = time.Since(start)
			res.dataSent = dataSent.Load()
			return res
		}
	}
	res.elapsed = time.Since(start)
	res.dataSent = dataSent.Load()
	a.sndMu.Lock()
	res.srtt = a.srtt
	a.sndMu.Unlock()
	t.Logf("发送方 %s;接收方队列满 %d 次", a.stats(), b.nRecvFull.Load())
	return res
}

// simReceivers 每个场景都按两种接收端各跑一遍:自己的接收侧(每收到一个段回一个确认)、
// 按官方客户端节奏成批回确认的。
var simReceivers = []struct {
	name string
	run  func(*testing.T, int, time.Duration, float64, time.Duration) simResult
}{
	{"逐段确认", runARQTransfer},
	{"成批确认", runARQTransferBatchAck},
	{"官方客户端", runARQTransferOfficialAck},
}

// 往返 300ms、不丢包:一个段都不该重传(从前超时固定 200ms,每个段都会被多发一遍),
// 而且窗口要涨得起来 —— 固定 256 段窗口发 6000 段要 23 个往返(7 秒),现在 6~7 个往返(2 秒)。
func TestARQNoSpuriousRetransmitOnSlowPath(t *testing.T) {
	const n = 6000
	for _, rc := range simReceivers {
		t.Run(rc.name, func(t *testing.T) {
			res := rc.run(t, n, 150*time.Millisecond, 0, 30*time.Second)
			if res.delivered != n || !res.inOrder {
				t.Fatalf("交付 %d/%d,有序=%v", res.delivered, n, res.inOrder)
			}
			if extra := res.dataSent - n; extra > n/100 {
				t.Fatalf("往返 300ms 不丢包,却多发了 %d 个段(共发 %d)—— 重传超时没跟上真实往返时间", extra, res.dataSent)
			}
			if res.elapsed > 4*time.Second {
				t.Fatalf("6000 段用了 %v:窗口没涨起来(正常 2 秒,固定 256 段要 7 秒)", res.elapsed)
			}
			t.Logf("不丢包、往返 300ms:%d 段用时 %v,多发 %d 段", n, res.elapsed, res.dataSent-n)
		})
	}
}

// 丢包 2%、往返 50ms:全部按序送达,比从前快(从前约 7 秒),多发量和从前一个量级(从前 80% 上下);
// 估出来的往返时间不能被「等缺口补上」的时间带偏 —— 带偏过一次,估成 250ms、超时 1 秒,同样的量传了 34 秒。
func TestARQRecoversFromLoss(t *testing.T) {
	const n = 6000
	for _, rc := range simReceivers {
		t.Run(rc.name, func(t *testing.T) {
			res := rc.run(t, n, 25*time.Millisecond, 0.02, 40*time.Second)
			if res.delivered != n || !res.inOrder {
				t.Fatalf("丢包 2%% 时只交付 %d/%d(有序=%v,耗时 %v)", res.delivered, n, res.inOrder, res.elapsed)
			}
			if res.elapsed > 5500*time.Millisecond {
				t.Fatalf("丢包 2%% 时 6000 段用了 %v,不比从前的固定窗口(约 7 秒)快", res.elapsed)
			}
			if ratio := float64(res.dataSent-n) / n; ratio > 1.3 {
				t.Fatalf("丢包 2%% 却多发了 %.0f%% 的段(共发 %d)—— 重传成了风暴(从前 80%% 上下)", ratio*100, res.dataSent)
			}
			if res.srtt < 40*time.Millisecond || res.srtt > 90*time.Millisecond {
				t.Fatalf("往返 50ms 的线路估成了 %v:补缺口后确认号跳过的段不该拿来取样", res.srtt)
			}
			t.Logf("2%% 丢包:%d 段用时 %v,多发 %d 段", n, res.elapsed, res.dataSent-n)
		})
	}
}

// 丢包很轻(0.2%)、往返 150ms:和从前差不多快(从前 4.7 秒;真机上是 1.3 → 1.65MB/s),多发的段不比从前多(从前 20%)。
func TestARQLightLoss(t *testing.T) {
	const n = 6000
	for _, rc := range simReceivers {
		t.Run(rc.name, func(t *testing.T) {
			res := rc.run(t, n, 75*time.Millisecond, 0.002, 40*time.Second)
			if res.delivered != n || !res.inOrder {
				t.Fatalf("丢包 0.2%% 时只交付 %d/%d(有序=%v,耗时 %v)", res.delivered, n, res.inOrder, res.elapsed)
			}
			if res.elapsed > 7*time.Second {
				t.Fatalf("丢包 0.2%% 时 6000 段用了 %v(正常 4~5 秒,从前 4.7 秒)", res.elapsed)
			}
			if extra := res.dataSent - n; extra > n*30/100 {
				t.Fatalf("丢包 0.2%% 却多发了 %d 个段(共发 %d),比从前(20%%)还多", extra, res.dataSent)
			}
			t.Logf("0.2%% 丢包:%d 段用时 %v,多发 %d 段", n, res.elapsed, res.dataSent-n)
		})
	}
}

// 丢包很重(10%)也要能传完,不能卡死。
func TestARQSurvivesHeavyLoss(t *testing.T) {
	const n = 800
	for _, rc := range simReceivers {
		t.Run(rc.name, func(t *testing.T) {
			res := rc.run(t, n, 20*time.Millisecond, 0.10, 60*time.Second)
			if res.delivered != n || !res.inOrder {
				t.Fatalf("丢包 10%% 时只交付 %d/%d(有序=%v,耗时 %v)", res.delivered, n, res.inOrder, res.elapsed)
			}
			if res.elapsed > 10*time.Second {
				t.Fatalf("丢包 10%% 时 800 段用了 %v(从前 2~3 秒)", res.elapsed)
			}
			t.Logf("10%% 丢包:%d 段用时 %v,多发 %d 段", n, res.elapsed, res.dataSent-n)
		})
	}
}

// 往返时间估计:样本稳定时超时收敛到「平滑值 + 4 × 偏差」并受上下限约束;重传过的段不取样。
func TestARQRTTEstimator(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	a.sndMu.Lock()
	for i := 0; i < 30; i++ {
		a.observeRTT(150 * time.Millisecond)
	}
	srtt, rto := a.srtt, a.rto
	a.observeRTT(time.Microsecond)
	for i := 0; i < 60; i++ {
		a.observeRTT(time.Millisecond)
	}
	low := a.rto
	a.sndMu.Unlock()
	if srtt < 140*time.Millisecond || srtt > 160*time.Millisecond {
		t.Fatalf("srtt = %v, want ≈150ms", srtt)
	}
	if rto < 150*time.Millisecond || rto > 400*time.Millisecond {
		t.Fatalf("rto = %v,应略高于 150ms", rto)
	}
	if low != arqMinRTO {
		t.Fatalf("往返极短时超时应停在下限 %v,得到 %v", arqMinRTO, low)
	}

	// Karn:重传过的段被确认,不更新估计
	b := newTestARQ(t)
	defer b.close()
	b.sndMu.Lock()
	b.sndNext = 1
	b.unacked[0] = &unackedSeg{pkt: []byte{1}, lastSent: time.Now().Add(-3 * time.Second), retx: true}
	b.sndMu.Unlock()
	b.applyAck(1, arqWindow, true)
	b.sndMu.Lock()
	defer b.sndMu.Unlock()
	if b.srtt != 0 {
		t.Fatalf("重传过的段不该取样,srtt = %v", b.srtt)
	}
}

// 对端上传时每个数据段都捎带同一个确认号 —— 那不是重复确认,不能触发快速重传、不能砍窗口。
func TestARQDataSegmentsAreNotDupAcks(t *testing.T) {
	var writes atomic.Int32
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	a := newARQSession(1, "u", aead, func([]byte) error { writes.Add(1); return nil })
	defer a.close()
	a.sndMu.Lock()
	a.sndNext = 5
	for i := uint32(0); i < 5; i++ {
		a.unacked[i] = &unackedSeg{pkt: []byte{byte(i)}, lastSent: time.Now()}
	}
	a.cwnd = 300
	a.sndMu.Unlock()

	for i := 0; i < 10; i++ { // 带数据的段,确认号一直是 0
		a.applyAck(0, arqWindow, false)
	}
	a.sndMu.Lock()
	cw, rec := a.cwnd, a.recovering
	a.sndMu.Unlock()
	if rec || cw != 300 || writes.Load() != 0 {
		t.Fatalf("数据段捎带的确认被当成重复确认了:recovering=%v cwnd=%v 重发=%d", rec, cw, writes.Load())
	}

	for i := 0; i < 3; i++ { // 三个纯确认段,确认号不动:快速重传最老的那个,窗口收缩
		a.applyAck(0, arqWindow, true)
	}
	a.sndMu.Lock()
	cw, rec = a.cwnd, a.recovering
	a.sndMu.Unlock()
	if !rec || cw != arqMinCwnd || writes.Load() != 1 {
		t.Fatalf("三个重复确认后应快速重传一次、窗口收缩但不低于 %d:recovering=%v cwnd=%v 重发=%d", arqMinCwnd, rec, cw, writes.Load())
	}
}

// 各种线路下的耗时与多发量(只打印,用来和从前的固定窗口 + 固定超时对比;-run TestARQScenarios -v)。
func TestARQScenarios(t *testing.T) {
	if testing.Short() {
		t.Skip("对比用,耗时较长")
	}
	for _, c := range []struct {
		name   string
		n      int
		oneWay time.Duration
		loss   float64
		pps    float64
		queue  int
	}{
		{"160ms/0.5%/瓶颈1500包每秒队列64", 6000, 80 * time.Millisecond, 0.005, 1500, 64},
		{"160ms/0%/瓶颈1500包每秒队列64", 6000, 80 * time.Millisecond, 0, 1500, 64},
		{"300ms/0%", 6000, 150 * time.Millisecond, 0, 0, 0},
		{"150ms/0%", 6000, 75 * time.Millisecond, 0, 0, 0},
		{"150ms/0.2%", 6000, 75 * time.Millisecond, 0.002, 0, 0},
		{"150ms/1%", 6000, 75 * time.Millisecond, 0.01, 0, 0},
		{"50ms/0.5%", 6000, 25 * time.Millisecond, 0.005, 0, 0},
		{"50ms/2%", 6000, 25 * time.Millisecond, 0.02, 0, 0},
		{"40ms/10%", 800, 20 * time.Millisecond, 0.10, 0, 0},
	} {
		if f := os.Getenv("MIERU_SIM"); f != "" && !strings.Contains(c.name, f) {
			continue
		}
		simBottleneckPPS, simQueuePkts = c.pps, c.queue
		for _, rc := range simReceivers {
			res := rc.run(t, c.n, c.oneWay, c.loss, 120*time.Second)
			t.Logf("%-11s %s 交付 %d/%d 用时 %6.2fs 多发 %5d (%.0f%%)", c.name, rc.name, res.delivered, c.n, res.elapsed.Seconds(), res.dataSent-int64(c.n), float64(res.dataSent-int64(c.n))*100/float64(c.n))
		}
		simBottleneckPPS, simQueuePkts = 0, 0
	}
}

// newCountingARQ 一条会话,数它往外发了多少个包。
func newCountingARQ() (*arqSession, *atomic.Int32) {
	writes := new(atomic.Int32)
	key, _ := deriveKey(hashPassword("u", "p"), timeSalt(roundedUnixTime(1700000000)))
	aead, _ := newAEAD(key)
	return newARQSession(1, "u", aead, func([]byte) error { writes.Add(1); return nil }), writes
}

// 官方客户端存着乱序段时广告的窗口会跟着变小:窗口每次都不一样的纯确认也算重复确认。
func TestARQDupAcksWithChangingWindow(t *testing.T) {
	a, writes := newCountingARQ()
	defer a.close()
	a.sndMu.Lock()
	a.sndNext = 5
	for i := uint32(0); i < 5; i++ {
		a.unacked[i] = &unackedSeg{pkt: []byte{byte(i)}, lastSent: time.Now()}
	}
	a.sndMu.Unlock()
	for i := 0; i < 3; i++ {
		a.applyAck(0, uint16(4096-i*20), true)
	}
	a.sndMu.Lock()
	defer a.sndMu.Unlock()
	if !a.recovering || writes.Load() != 1 {
		t.Fatalf("窗口在变的重复确认没触发重发:recovering=%v 重发=%d", a.recovering, writes.Load())
	}
}

// 最老的段才刚发出去(不到一个往返)时来的重复确认不是在说它 —— 多半是对端收到了多发的段回的,不重发。
func TestARQDupAcksTooEarlyAreIgnored(t *testing.T) {
	a, writes := newCountingARQ()
	defer a.close()
	a.sndMu.Lock()
	for i := 0; i < 20; i++ {
		a.observeRTT(200 * time.Millisecond)
	}
	a.sndNext = 3
	for i := uint32(0); i < 3; i++ {
		a.unacked[i] = &unackedSeg{pkt: []byte{byte(i)}, lastSent: time.Now()}
	}
	a.sndMu.Unlock()
	for i := 0; i < 6; i++ {
		a.applyAck(0, arqWindow, true)
	}
	a.sndMu.Lock()
	rec := a.recovering
	a.unacked[0].lastSent = time.Now().Add(-300 * time.Millisecond) // 发出已超过一个往返
	a.sndMu.Unlock()
	if rec || writes.Load() != 0 {
		t.Fatalf("最老的段刚发出就按重复确认重发了:recovering=%v 重发=%d", rec, writes.Load())
	}
	a.applyAck(0, arqWindow, true)
	if writes.Load() != 1 {
		t.Fatalf("发出满一个往返后的重复确认应触发重发,重发=%d", writes.Load())
	}
}

// 补上一个缺口后确认号停在下一个段上,而它比那次补发更早发出:它也丢了,立刻重发,不等重复确认。
// 确认号停在比补发更晚发出的段上(它的确认还在路上)则不动。
func TestARQRepairAckRevealsNextHole(t *testing.T) {
	for _, tc := range []struct {
		name       string
		nextSentAt time.Duration // 下一个段是多久以前发的(补发是 200ms 以前)
		want       int32
	}{
		{"比补发更早发出", 500 * time.Millisecond, 1},
		{"比补发更晚发出", 50 * time.Millisecond, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, writes := newCountingARQ()
			defer a.close()
			now := time.Now()
			a.sndMu.Lock()
			for i := 0; i < 20; i++ {
				a.observeRTT(200 * time.Millisecond)
			}
			a.sndNext = 10
			for i := uint32(0); i < 10; i++ {
				a.unacked[i] = &unackedSeg{pkt: []byte{byte(i)}, lastSent: now.Add(-500 * time.Millisecond)}
			}
			a.unacked[0].retx, a.unacked[0].lastSent = true, now.Add(-200*time.Millisecond) // 缺口 0 在一个往返前补发过
			a.unacked[4].lastSent = now.Add(-tc.nextSentAt)
			a.recovering, a.recoverSeq = true, 9
			a.sndMu.Unlock()

			a.applyAck(4, arqWindow, true) // 0 补上了,1~3 早就到了,确认号停在 4
			if writes.Load() != tc.want {
				t.Fatalf("重发了 %d 次,期望 %d 次", writes.Load(), tc.want)
			}
		})
	}
}

// 恢复期内确认号卡着不动,新数据照样按「每个往返一个窗口」的速度发,在途的攒到 arqFlightMult 个窗口为止;
// 不靠重复确认的个数放行(对端成批回确认时个数对不上)。
func TestARQKeepsSendingDuringRecovery(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	now := time.Now()
	a.sndMu.Lock()
	defer a.sndMu.Unlock()
	for i := 0; i < 20; i++ {
		a.observeRTT(100 * time.Millisecond)
	}
	a.cwnd = 256
	a.sndNext = 256 // 在途已满一个窗口,都是一个往返以前发的
	if a.canSend(now) {
		t.Fatal("平时在途满一个窗口就不能再发")
	}
	a.recovering = true
	if !a.canSend(now) {
		t.Fatal("恢复期内最近一个往返没发过东西,应能继续发新段")
	}
	for i := 0; i < 256; i++ { // 这个往返的额度用完
		a.noteTx(now)
	}
	if a.canSend(now) {
		t.Fatal("恢复期内一个往返最多发一个窗口")
	}
	if !a.canSend(now.Add(150 * time.Millisecond)) {
		t.Fatal("过了一个往返额度应恢复")
	}
	a.sndNext = 256 * arqFlightMult
	if a.canSend(now.Add(150 * time.Millisecond)) {
		t.Fatalf("在途攒到 %d 个窗口后不能再发新段", arqFlightMult)
	}
}

// 浅队列瓶颈(每秒 1500 包、排队 64 个就尾丢)+ 0.5% 随机丢包、往返 160ms:匀速发送、按对端窗口看出的
// 乱序段数只补真缺的那个,要比从前(整窗突发 + 卡住就把超时的段全部重发)快一倍以上、多发少得多。
// 从前在这条模拟链路上:13~23 秒,多发 120%~190%;现在 5~6 秒,多发 20%~35%。
func TestARQShallowQueuePath(t *testing.T) {
	simBottleneckPPS, simQueuePkts = 1500, 64
	defer func() { simBottleneckPPS, simQueuePkts = 0, 0 }()
	const n = 6000
	for _, rc := range simReceivers {
		t.Run(rc.name, func(t *testing.T) {
			res := rc.run(t, n, 80*time.Millisecond, 0.005, 60*time.Second)
			if res.delivered != n || !res.inOrder {
				t.Fatalf("交付 %d/%d,有序=%v,耗时 %v", res.delivered, n, res.inOrder, res.elapsed)
			}
			if res.elapsed > 10*time.Second {
				t.Fatalf("浅队列线路 6000 段用了 %v(从前 13~23 秒,现在应在 5~6 秒)", res.elapsed)
			}
			if ratio := float64(res.dataSent-n) / n; ratio > 0.7 {
				t.Fatalf("浅队列线路多发了 %.0f%%(从前 120%%~190%%,现在应在 20%%~35%%)", ratio*100)
			}
			t.Logf("浅队列 + 0.5%% 丢包:%d 段用时 %v,多发 %d 段", n, res.elapsed, res.dataSent-n)
		})
	}
}

// 对端窗口随乱序段数缩小时:看得出它已经存下缺口后面 3 个以上的段,最老的段就是丢了,当场补
// (不用等它发出满一个往返);窗口不变的对端仍按老规则等。
func TestARQPeerBufferedRevealsLoss(t *testing.T) {
	for _, tc := range []struct {
		name    string
		windows []uint16
		want    int32
	}{
		{"窗口缩小 4 段", []uint16{4096, 4092}, 1},
		{"窗口缩小 2 段", []uint16{4096, 4094}, 0},
		{"窗口不变", []uint16{4096, 4096}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, writes := newCountingARQ()
			defer a.close()
			now := time.Now()
			a.sndMu.Lock()
			for i := 0; i < 20; i++ {
				a.observeRTT(200 * time.Millisecond)
			}
			a.sndNext = 10
			for i := uint32(0); i < 10; i++ {
				a.unacked[i] = &unackedSeg{pkt: []byte{byte(i)}, lastSent: now.Add(-150 * time.Millisecond)}
			}
			a.sndMu.Unlock()
			for _, w := range tc.windows {
				a.applyAck(0, w, true)
			}
			if got := writes.Load(); got != tc.want {
				t.Fatalf("重发了 %d 次,期望 %d 次", got, tc.want)
			}
		})
	}
}

// 对端窗口看得出存下了多少乱序段时,它们不算「还在路上」:缺口在补的时候新数据照常按拥塞窗口发。
func TestARQPipeExcludesPeerBuffered(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	now := time.Now()
	a.sndMu.Lock()
	defer a.sndMu.Unlock()
	a.cwnd = 256
	a.maxPeerWin, a.peerShrinks = 4096, true
	a.sndNext = 600 // 待确认 600 段,超过拥塞窗口
	a.peerWin = 4096
	if a.canSend(now) {
		t.Fatal("对端没存乱序段时,待确认超过拥塞窗口不能再发")
	}
	a.peerWin = 4096 - 400 // 对端存下了缺口后面的 400 段:真正在路上的约 200 段
	if !a.canSend(now) {
		t.Fatal("对端已存下的段不该算在途,应能继续发")
	}
	a.sndNext = uint32(a.flightLimit())
	if a.canSend(now) {
		t.Fatal("待确认攒到上限后不能再发")
	}
}

// 匀速发送:间隔 = 往返时间 ÷ (拥塞窗口 × 增益),额度最多攒 arqPaceBurst 个段。
func TestARQPacing(t *testing.T) {
	a := newTestARQ(t)
	defer a.close()
	a.sndMu.Lock()
	defer a.sndMu.Unlock()
	if a.paceInterval() != 0 {
		t.Fatal("没有往返时间样本时不限速")
	}
	a.srtt, a.cwnd, a.ssthresh = 200*time.Millisecond, 100, 50 // 已过慢启动:增益 1.25
	if iv := a.paceInterval(); iv != 1600*time.Microsecond {
		t.Fatalf("间隔 = %v, want 1.6ms", iv)
	}
	now := time.Now()
	for i := 0; i < arqPaceBurst+3; i++ {
		a.notePaced(now)
	}
	if d := a.paceNext.Sub(now); d != 3*1600*time.Microsecond {
		t.Fatalf("连发 %d 个之后要等 %v, want %v(只攒 %d 个的额度)", arqPaceBurst+3, d, 3*1600*time.Microsecond, arqPaceBurst)
	}
}
