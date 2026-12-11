// arq.go:mieru UDP underlay 的**每会话可靠传输**(ARQ)。UDP 不保证送达/顺序,mieru 用
// seq/ack/window 自建可靠层(累积确认,类 TCP)。语义(黑盒观测,见 [[mieru-port-cleanroom]]):
//   - seq:每方向每会话的段序号,从 0(openSession)起逐段 +1(会话控制段与数据段共享 seq 空间)。
//   - unAckSeq:累积确认——"我下一个期望收到的 seq"(即已收到 unAckSeq-1 及之前的全部)。
//   - ack 段(8/9,seq=0 不占序号)或数据段上捎带 unAckSeq。
//   - window:接收方广告窗口;发送方未确认段数不得超过它。
//
// 互通只要求:正确累积确认 + 重传未确认段 + 乱序重排/去重;发多快、多久重传是发送方自己的事,
// 规范没有规定。这里发送侧按 TCP 的老办法做(自己写的,不依据任何实现):
//   - 往返时间估计(RFC 6298 的平滑值与偏差):只用没重传过的段取样(Karn);
//   - 拥塞窗口:从 64 段起,没丢过包之前每个往返翻倍(慢启动),丢过之后每个往返加 32 段,上限 2048 段;
//   - 丢包的三种发现办法,从快到慢:
//     1. 确认号停住后又来 3 个确认号不变的确认、且最老的段发出已满一个往返 → 立刻重发它;
//     2. 补上一个缺口后确认号停在下一个段上,而它比那次补发更早发出 → 它也丢了,立刻重发;
//     3. 每个段自己计时兜底:发出后超过「两个半往返 + 4 × 偏差」(不低于 200ms)还没被确认就重发。
//   - 发现丢包后(恢复期)不再等确认号前进才发新数据,改成按「每个往返最多发一个窗口」的速度继续发,
//     在途的最多攒到三个窗口。只有累积确认、没有选择确认,缺口只能一个往返发现一个:
//     缺口不多时就这么一个个补(不多发);攒满了说明缺口来得比补得快,这时才让第 3 条对排在后面的段生效,
//     把超时的段并行补上(代价是其中已经到了的段也被多发一遍),重发和新数据共用同一个发送额度。
//
// 对端回确认的方式规范没规定,不能假设「一个确认对应收到一个段」:官方客户端(黑盒观测)是攒一批回一个,
// 数据在到的时候大约每 1~2 毫秒一个、每个确认覆盖二十来个段。所以这里不拿重复确认的个数去估对端收到了多少段。
//
// 从前是固定 256 段窗口 + 固定 200ms 超时:延迟 150ms 的线路下载封顶约 1.8MB/s,
// 往返超过 200ms 的线路上每个段都会被多发一遍。
//
// 对丢包故意不像 TCP 那样退让:丢一次只收到七成,而且不低于从前的固定窗口(256 段)。
// 走 UDP 传输的多半是有丢包的跨境线路,按标准的「丢包减半」2% 丢包时每个往返只发得出八九个段,
// 比从前还慢得多;这里保证有丢包时不比从前差,没丢包时窗口能涨到 2048 段。
package mieru

import (
	"crypto/cipher"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
)

var errClosed = errors.New("mieru: arq session closed")

const (
	arqMaxRetry   = 12   // 最老未确认段的最大重传次数,超则放弃会话
	udpMaxPayload = 1100 // 每数据段 payload 上限(MTU1400 - nonce24 - meta32 - tag16 - tag16 - 余量)

	arqInitRTO   = 400 * time.Millisecond // 还没有往返时间样本时的重传超时
	arqMinRTO    = 200 * time.Millisecond // 重传超时下限(= 从前的固定值)
	arqMaxRTO    = 4 * time.Second
	arqMaxWait   = 8 * time.Second       // 同一个段退避后单次最长等这么久
	arqTick      = 20 * time.Millisecond // 有待确认段时检查超时的间隔
	arqTickRetx  = 64                    // 一次检查最多重发这么多个超时的段(约 3.5MB/s),整条线路断一下再通时不一口气全部重发
	arqMarkEvery = 4 * time.Millisecond  // 发包计数每隔这么久记一个点(算「最近一个往返发了多少」用)

	arqInitCwnd   = 64   // 初始拥塞窗口(段);从前一上来就按 256 段发,起步那一批容易把对端的收包缓冲冲掉
	arqMinCwnd    = 256  // 丢包收缩的下限 = 从前的固定窗口,有丢包时不比从前慢
	arqMaxCwnd    = 2048 // 拥塞窗口上限(官方客户端广告的接收窗口是 4096)
	arqGrowth     = 32   // 丢过包之后每个往返加这么多段,不再翻倍
	arqMaxFlight  = 2048 // 在途段数(也就是缓存的待确认段)的硬上限,约 2.5MB
	arqFlightMult = 3    // 恢复期内在途的最多攒到这么多个拥塞窗口
	arqLossFactor = 0.7  // 丢一次窗口收到原来的七成

	// arqRecvQueue 每会话已排好序、等会话逻辑取走的段数上限(乱序缓存也按它封顶)。
	// 收包循环是整条底层连接共用的,绝不能因为某一个会话取得慢而停下(否则同一客户端的其它会话
	// 连确认都收不到,一起卡死 —— 与上游 issue #334 同一类问题):队列满了就不收这个段,
	// 不推进确认水位,等对端重传。
	arqRecvQueue = 1024
	// arqWindow 队列宽裕时广告的接收窗口(与从前一致);积压过半后改报真实余量,让对端慢下来。
	// 余量再少也不报到 arqMinWindow 以下:对端靠少量在途段的重传当探测,不依赖窗口更新包一定送达。
	arqWindow    = 4096
	arqMinWindow = 16
)

// txMark 某个时刻之前一共发过多少个包。
type txMark struct {
	at    time.Time
	count uint64
}

// unackedSeg 是一个已发送但未被确认的段(用于重传)。
type unackedSeg struct {
	pkt      []byte
	lastSent time.Time
	retries  int  // 重发过几次(含快速重传),超过 arqMaxRetry 放弃会话
	timeouts int  // 其中计时器到点重发的次数:决定下次等多久(指数退避)
	retx     bool // 重传过:它的确认不能用来取往返时间样本
}

// arqSession 提供一条会话的可靠、有序字节流(over UDP)。
// 接收:按 seq 重排后经 delivered 通道有序交付 *segment。
// 发送:sendSegment 分配 seq、缓存待确认、按对端 window 限流,retransmitLoop 负责重传。
type arqSession struct {
	id        uint32
	username  string
	aead      cipher.AEAD
	writePkt  func([]byte) error // 发一个 UDP 包(调用方串行化)
	closeOnce sync.Once
	closed    chan struct{}

	// 接收侧
	rcvMu     sync.Mutex
	rcvNext   uint32              // 下一个期望 seq
	reorder   map[uint32]*segment // 乱序缓存
	delivered chan *segment       // 有序交付给会话逻辑

	// 发送侧
	sndMu    sync.Mutex
	sndNext  uint32                 // 下一个分配的 seq
	sndUnack uint32                 // 最老未确认 seq
	peerWin  uint16                 // 对端广告窗口
	unacked  map[uint32]*unackedSeg // seq → 待确认段

	// 拥塞控制与重传计时(sndMu 保护)
	cwnd       float64       // 拥塞窗口(段)
	ssthresh   float64       // 慢启动门限
	srtt       time.Duration // 平滑往返时间,0 = 还没有样本
	rttvar     time.Duration
	rto        time.Duration
	dupSince   int    // 确认号上次前进之后收到的重复确认数:满 3 个才认定最老的段丢了
	recovering bool   // 丢包恢复中(一次丢包事件只收一次窗口)
	recoverSeq uint32 // 进入恢复时已发出的最大 seq;确认越过它才算恢复完
	// lastNew 上一次发出新段(不是重传)的时刻。新数据还在不停地发时,排在缺口后面的段先不靠计时器重发
	// (它们多半已经到了,只是确认号被缺口卡着),缺口一个往返补一个;发不动了(在途的攒满了窗口,
	// 或者没有数据要发)才把超时的段全部补发。
	lastNew time.Time
	// 发包计数(新段 + 重发都算)与时间点:恢复期内按「最近一个往返发了多少」限速。
	txCount uint64
	txMarks []txMark
	sndCond *sync.Cond    // 窗口有空位时唤醒发送方
	sndKick chan struct{} // 有新的待确认段:叫醒空闲中的重传循环

	winLow atomic.Bool // 上次广告的是收紧后的窗口;队列腾出来后要补发一次窗口更新

	// 计数(调试日志与测试用):快速重传次数、计时器到点重发的段数、接收队列满而没能当场交付的次数。
	nFastRetx, nTimeout, nRecvFull atomic.Uint64
}

func newARQSession(id uint32, username string, aead cipher.AEAD, writePkt func([]byte) error) *arqSession {
	s := &arqSession{
		id:        id,
		username:  username,
		aead:      aead,
		writePkt:  writePkt,
		closed:    make(chan struct{}),
		reorder:   make(map[uint32]*segment),
		delivered: make(chan *segment, arqRecvQueue),
		peerWin:   arqWindow,
		unacked:   make(map[uint32]*unackedSeg),
		cwnd:      arqInitCwnd,
		ssthresh:  arqMaxCwnd, // 没丢过包之前一直慢启动(每个往返翻倍)
		rto:       arqInitRTO,
		sndKick:   make(chan struct{}, 1),
	}
	s.sndCond = sync.NewCond(&s.sndMu)
	go s.retransmitLoop()
	return s
}

// onSegment 处理一个刚解出的收到段:更新发送侧确认 + 接收侧重排 + 回 ack。
func (s *arqSession) onSegment(seg *segment) {
	// 数据/ack 段捎带对端的 window 与对我方段的累积确认(unackSeq)。
	if isDataMeta(seg.protocolType) {
		pure := seg.protocolType == protoAckClientToServer || seg.protocolType == protoAckServerToClient
		s.applyAck(seg.unackSeq, seg.window, pure)
	}
	// ack 段(8/9)只用于确认,不进接收流。
	if seg.protocolType == protoAckClientToServer || seg.protocolType == protoAckServerToClient {
		return
	}
	s.recvInOrder(seg)
}

// recvInOrder 按 seq 重排交付;去重、缓存乱序;交付后回累积 ack。
func (s *arqSession) recvInOrder(seg *segment) {
	s.rcvMu.Lock()
	if seg.seq < s.rcvNext {
		// 重复段:对端可能没收到我的 ack,补发一次 ack。
		s.rcvMu.Unlock()
		s.sendAck()
		return
	}
	if seg.seq > s.rcvNext {
		// 乱序缓存按接收队列封顶:超出窗口的远期段不收(否则乱发序号能把内存吃干)。
		if _, ok := s.reorder[seg.seq]; !ok && seg.seq-s.rcvNext < arqRecvQueue && len(s.reorder) < arqRecvQueue {
			s.reorder[seg.seq] = seg
		}
		s.rcvMu.Unlock()
		s.sendAck() // 触发对端快速重传缺口
		return
	}
	// seg.seq == rcvNext:有序交付,并连带已缓存的后续段。只交付队列放得下的:放不下的不收、
	// 不推进确认水位(当作没收到,对端会重传),收包循环不等会话逻辑。
	// 入队在 rcvMu 里做,生产方被这把锁串行化,先看余量再非阻塞入队就不会失败。
	for cap(s.delivered)-len(s.delivered) > 0 {
		select {
		case s.delivered <- seg:
		default:
			s.rcvMu.Unlock()
			s.sendAck()
			return
		}
		s.rcvNext++
		next, ok := s.reorder[s.rcvNext]
		if !ok {
			break
		}
		delete(s.reorder, s.rcvNext)
		seg = next
	}
	if seg.seq == s.rcvNext {
		s.nRecvFull.Add(1)
		// 队列满了,这个(已从乱序缓存取出的)段没能交付:放回去,等腾出位置后由下一个到达的段带出,
		// 或由对端重传。到达时队列就已经满的段同样先放进缓存(缓存也满了才丢)。
		if len(s.reorder) < arqRecvQueue {
			s.reorder[seg.seq] = seg
		}
	}
	s.rcvMu.Unlock()
	s.sendAck()
}

// afterConsume 会话逻辑每取走一个段后调用:先把乱序缓存里已经接得上的段补进队列,
// 再在「之前报过收紧的窗口、现在队列已腾出一半」时补发一次窗口更新,对端不用等重传超时。
func (s *arqSession) afterConsume() {
	s.rcvMu.Lock()
	moved := false
	for cap(s.delivered)-len(s.delivered) > 0 {
		next, ok := s.reorder[s.rcvNext]
		if !ok {
			break
		}
		select {
		case s.delivered <- next:
		default:
			ok = false
		}
		if !ok {
			break
		}
		delete(s.reorder, s.rcvNext)
		s.rcvNext++
		moved = true
	}
	roomy := len(s.delivered) <= cap(s.delivered)/2
	s.rcvMu.Unlock()
	if moved || (roomy && s.winLow.CompareAndSwap(true, false)) {
		s.sendAck()
	}
}

// applyAck 处理对端对我方发送段的累积确认:释放 seq < unackSeq 的待确认段,更新窗口、往返时间与拥塞窗口。
// pure = 这是个纯确认段(不带数据);只有它才可能算重复确认 —— 对端上传时每个数据段都捎带同一个确认号,
// 那不是丢包的信号。
func (s *arqSession) applyAck(unackSeq uint32, window uint16, pure bool) {
	now := time.Now()
	var resend []byte
	s.sndMu.Lock()
	if window > 0 {
		s.peerWin = window
	}
	switch {
	case unackSeq > s.sndNext:
		// 确认了还没发过的序号:坏包,不理
	case unackSeq > s.sndUnack:
		acked := float64(unackSeq - s.sndUnack)
		// 确认号是被最老的那个段卡住的,它往前走说明这个段到了。它要是重发过、而且重发到现在够一个往返,
		// 到的就是那次重发;比那次重发更早发出的段如果也到了,确认号不会停在它前面(同一条路上先发的先到)。
		var repairSent time.Time
		if u := s.unacked[s.sndUnack]; u != nil && u.retx && s.srtt > 0 && now.Sub(u.lastSent) >= s.srtt*3/4 {
			repairSent = u.lastSent
		}
		// 往返时间样本取这次确认的最新一个段。这一批里有重传过的段就不取(Karn):那多半是补上了一个缺口、
		// 确认号一下子跳过后面早就到了的段,那些段「发出到被确认」的时间里含着等缺口的时间,不是往返时间
		// (拿它取样的话,有丢包的线路上估出来的往返时间会是真实值的好几倍,超时跟着变得很长)。
		var sample time.Duration
		clean := true
		for seq := s.sndUnack; seq < unackSeq; seq++ {
			if u := s.unacked[seq]; u != nil {
				if u.retx {
					clean = false
				}
				sample = now.Sub(u.lastSent)
				delete(s.unacked, seq)
			}
		}
		if clean && sample > 0 {
			s.observeRTT(sample)
		}
		s.sndUnack = unackSeq
		s.dupSince = 0
		if s.recovering && unackSeq > s.recoverSeq {
			s.recovering = false // 进入恢复时在途的段都确认完了
		}
		if u := s.unacked[s.sndUnack]; u != nil && !repairSent.IsZero() && u.lastSent.Before(repairSent) {
			// 补上一个缺口后确认号停在了下一个段上,而它比那次补发更早发出:它也丢了,立刻补,
			// 不用再等 3 个重复确认。
			if !s.recovering {
				s.enterRecovery()
			}
			s.nFastRetx.Add(1)
			resend = s.markResent(u, now)
		} else if !s.recovering {
			if s.cwnd < s.ssthresh {
				s.cwnd = minFloat(s.cwnd+acked, arqMaxCwnd) // 慢启动
			} else {
				s.cwnd = minFloat(s.cwnd+arqGrowth*acked/s.cwnd, arqMaxCwnd) // 之后每个往返加 arqGrowth 段
			}
		}
	case pure && unackSeq == s.sndUnack && s.sndNext != s.sndUnack:
		// 重复确认:对端又收到了东西,但还缺 sndUnack 这一个。不看窗口变没变 ——
		// 官方客户端存着乱序段时广告的窗口会跟着变小,每个确认的窗口都不一样。
		s.dupSince++
		// 确认号停住之后来了 3 个,而且最老的段发出已经超过一个往返(留一点余量),才认定它丢了:
		// 对端收到多发的段也会回一个确认号不变的确认,那时最老的段才刚发出去,它自己的确认还在路上。
		// 补发又丢了的缺口按同一条规则再发(重发过的多等半个往返)。
		if u := s.unacked[s.sndUnack]; s.dupSince >= 3 && u != nil {
			need := s.srtt + maxDuration(s.srtt/8, 4*s.rttvar)
			if u.retx {
				need += s.srtt / 2
			}
			if now.Sub(u.lastSent) >= need {
				if !s.recovering {
					s.enterRecovery()
				}
				s.nFastRetx.Add(1)
				resend = s.markResent(u, now)
			}
		}
	}
	s.sndCond.Broadcast()
	s.sndMu.Unlock()
	if resend != nil {
		_ = s.writePkt(resend)
	}
}

// enterRecovery 发现丢包:窗口收到七成(不低于 arqMinCwnd),恢复完之前不再收第二次。调用方持 sndMu。
func (s *arqSession) enterRecovery() {
	s.ssthresh = maxFloat(s.cwnd*arqLossFactor, arqMinCwnd)
	s.cwnd = s.ssthresh
	s.recovering = true
	s.recoverSeq = s.sndNext - 1
}

// markResent 记一次重传并返回要发的包(调用方持 sndMu,出锁后再写)。
func (s *arqSession) markResent(u *unackedSeg, now time.Time) []byte {
	u.retx = true
	u.retries++
	u.lastSent = now
	s.noteTx(now)
	return u.pkt
}

// noteTx 记一次发包(新段或重发)。调用方持 sndMu。
func (s *arqSession) noteTx(now time.Time) {
	if n := len(s.txMarks); n == 0 || now.Sub(s.txMarks[n-1].at) >= arqMarkEvery {
		// 只留最近两个往返的点
		horizon := now.Add(-2 * s.rttOrDefault())
		drop := 0
		for drop < len(s.txMarks) && s.txMarks[drop].at.Before(horizon) {
			drop++
		}
		if drop > 0 && drop >= len(s.txMarks)/2 {
			s.txMarks = append(s.txMarks[:0], s.txMarks[drop:]...)
		}
		s.txMarks = append(s.txMarks, txMark{at: now, count: s.txCount})
	}
	s.txCount++
}

// sentWithin 最近 d 这段时间里发了多少个包(按 arqMarkEvery 的粒度估)。调用方持 sndMu。
func (s *arqSession) sentWithin(now time.Time, d time.Duration) uint64 {
	since := now.Add(-d)
	i := sort.Search(len(s.txMarks), func(i int) bool { return !s.txMarks[i].at.Before(since) })
	if i == len(s.txMarks) {
		return 0
	}
	return s.txCount - s.txMarks[i].count
}

// rttOrDefault 平滑往返时间;还没有样本时按初始超时的一半算。调用方持 sndMu。
func (s *arqSession) rttOrDefault() time.Duration {
	if s.srtt > 0 {
		return s.srtt
	}
	return arqInitRTO / 2
}

// observeRTT 用一个往返时间样本更新平滑值与重传超时(RFC 6298)。调用方持 sndMu。
func (s *arqSession) observeRTT(sample time.Duration) {
	if s.srtt == 0 {
		s.srtt, s.rttvar = sample, sample/2
	} else {
		diff := s.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		s.rttvar = (3*s.rttvar + diff) / 4
		s.srtt = (7*s.srtt + sample) / 8
	}
	// 两个半往返 + 4 × 偏差:排在一个缺口后面的段要等缺口补上(发现一个往返多一点、补上再一个往返)
	// 才会被确认,超时比这短的话,缺口后面已经到了的段会全部被多发一遍。
	rto := 2*s.srtt + s.srtt/2 + 4*s.rttvar
	if rto < arqMinRTO {
		rto = arqMinRTO
	}
	if rto > arqMaxRTO {
		rto = arqMaxRTO
	}
	s.rto = rto
}

// flightCap 在途段数的上限。平时就是拥塞窗口;恢复期内放到 arqFlightMult 个窗口(确认号被缺口卡着,
// 在途的里面大半其实已经到了)。都不超过对端广告的窗口。调用方持 sndMu。
func (s *arqSession) flightCap() uint32 {
	win := uint32(s.cwnd)
	if win < 1 {
		win = 1
	}
	if s.recovering {
		win *= arqFlightMult
	}
	if win > arqMaxFlight {
		win = arqMaxFlight
	}
	if pw := uint32(s.peerWin); pw < win {
		win = pw
	}
	return win
}

// canSend 现在能不能再发一个新段。平时看在途段数(确认回来一个放一个);
// 恢复期内确认号卡着不动,改成按速度放:最近一个往返里发出的包(含重发)不超过一个拥塞窗口。调用方持 sndMu。
func (s *arqSession) canSend(now time.Time) bool {
	if s.sndNext-s.sndUnack >= s.flightCap() {
		return false
	}
	if !s.recovering {
		return true
	}
	return s.sentWithin(now, s.rttOrDefault()) < uint64(s.cwnd)
}

// sendSegment 分配 seq、封包、缓存待确认、发出。窗口满则阻塞等待确认。
// metaFactory 用分配到的 seq + 当前累积 ack(rcvNext)构造 32B 元数据。
func (s *arqSession) sendSegment(metaFactory func(seq, unackSeq uint32, window uint16) []byte, payload []byte) error {
	s.sndMu.Lock()
	for {
		if s.canSend(time.Now()) {
			break
		}
		select {
		case <-s.closed:
			s.sndMu.Unlock()
			return errClosed
		default:
		}
		s.sndCond.Wait()
	}
	seq := s.sndNext
	s.sndNext++
	s.sndMu.Unlock()

	s.rcvMu.Lock()
	unackSeq := s.rcvNext
	s.rcvMu.Unlock()

	pkt, err := encodeUDPSegment(metaFactory(seq, unackSeq, s.rcvWindow()), payload, s.aead, s.username)
	if err != nil {
		return err
	}
	s.sndMu.Lock()
	now := time.Now()
	s.unacked[seq] = &unackedSeg{pkt: pkt, lastSent: now}
	s.lastNew = now
	s.noteTx(now)
	s.sndMu.Unlock()
	select {
	case s.sndKick <- struct{}{}:
	default:
	}
	return s.writePkt(pkt)
}

// sendAck 发一个纯 ack 段(累积确认对端到 rcvNext)。
func (s *arqSession) sendAck() {
	s.rcvMu.Lock()
	unackSeq := s.rcvNext
	s.rcvMu.Unlock()
	meta := dataMeta{
		protocolType: protoAckServerToClient,
		sessionID:    s.id,
		seq:          0,
		unackSeq:     unackSeq,
		window:       s.rcvWindow(),
	}.encode()
	pkt, err := encodeUDPSegment(meta, nil, s.aead, s.username)
	if err == nil {
		_ = s.writePkt(pkt)
	}
}

// rcvWindow 返回我方广告的接收窗口(单位:段)。队列宽裕时报固定的大窗口,不拖慢上传;
// 积压过半后报真实余量(不低于 arqMinWindow),让对端慢下来而不是靠丢包重传。
func (s *arqSession) rcvWindow() uint16 {
	used := len(s.delivered)
	if used <= cap(s.delivered)/2 {
		return arqWindow
	}
	s.winLow.Store(true)
	free := cap(s.delivered) - used
	if free < arqMinWindow {
		free = arqMinWindow
	}
	return uint16(free)
}

// retransmitLoop 每个待确认段各自计时兜底:发出后超过重传超时(每超时一次翻倍)还没被确认就重发。
// 一次检查最多重发 arqTickRetx 个,从最老的开始;排在最老段后面的只有新数据发不动了才重发。
// 没有待确认段时不计时,睡到下一次发送再醒:空闲的会话(长连接挂着不传数据)不空转
// (上游 v3.38.0 修的也是 UDP 会话空闲时的 CPU 占用)。
func (s *arqSession) retransmitLoop() {
	timer := time.NewTimer(arqTick)
	defer timer.Stop()
	for {
		s.sndMu.Lock()
		idle := len(s.unacked) == 0
		s.sndMu.Unlock()
		if idle {
			select {
			case <-s.closed:
				return
			case <-s.sndKick:
			}
			continue
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(arqTick)
		select {
		case <-s.closed:
			return
		case <-timer.C:
		}
		now := time.Now()
		var resend [][]byte
		give := false
		s.sndMu.Lock()
		rtt := s.rttOrDefault()
		// 排在最老段后面的段多半已经到了(只是确认号被缺口卡着),新数据还发得动时不靠计时器重发它们;
		// 发不动了 —— 在途的攒满了,或者一个往返没有新数据可发 —— 才补,和新数据共用恢复期的发送额度。
		stuck := s.sndNext-s.sndUnack >= s.flightCap() || now.Sub(s.lastNew) >= maxDuration(rtt, 2*arqTick)
		budget := arqTickRetx
		if s.recovering {
			if left := int(s.cwnd) - int(s.sentWithin(now, rtt)); left < budget {
				budget = left
			}
		}
		for seq := s.sndUnack; seq != s.sndNext; seq++ {
			if seq != s.sndUnack && (!stuck || len(resend) >= budget) {
				break
			}
			u := s.unacked[seq]
			if u == nil {
				continue
			}
			wait := s.rto << minInt(u.timeouts, 5)
			if wait > arqMaxWait {
				wait = arqMaxWait
			}
			if now.Sub(u.lastSent) < wait {
				continue
			}
			if u.retries >= arqMaxRetry {
				give = true
				break
			}
			u.timeouts++
			resend = append(resend, s.markResent(u, now))
		}
		if len(resend) > 0 && !give {
			s.nTimeout.Add(uint64(len(resend)))
			if !s.recovering {
				s.enterRecovery()
			}
		}
		if s.recovering {
			s.sndCond.Broadcast() // 恢复期按速度放行新段,要靠这里的节拍叫醒在等的发送方
		}
		s.sndMu.Unlock()
		if give {
			s.close()
			return
		}
		for _, pkt := range resend {
			_ = s.writePkt(pkt)
		}
	}
}

// stats 这条会话发送侧的概况(调试日志用):发了多少段、重传几次、估出来的往返时间与当前窗口。
func (s *arqSession) stats() string {
	s.sndMu.Lock()
	defer s.sndMu.Unlock()
	return fmt.Sprintf("sent=%d fast_retx=%d timeout_retx=%d srtt=%v rto=%v cwnd=%.0f peer_win=%d",
		s.sndNext, s.nFastRetx.Load(), s.nTimeout.Load(), s.srtt.Round(time.Millisecond), s.rto.Round(time.Millisecond), s.cwnd, s.peerWin)
}

func (s *arqSession) close() {
	s.closeOnce.Do(func() {
		close(s.closed)
		s.sndMu.Lock()
		s.sndCond.Broadcast()
		s.sndMu.Unlock()
	})
}

// bytesToUDPFragments 把字节流切成 ≤udpMaxPayload 的片。
func bytesToUDPFragments(b []byte) [][]byte {
	var out [][]byte
	for len(b) > 0 {
		n := len(b)
		if n > udpMaxPayload {
			n = udpMaxPayload
		}
		chunk := make([]byte, n)
		copy(chunk, b[:n])
		out = append(out, chunk)
		b = b[n:]
	}
	return out
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// mbToBytes 把 MultiBuffer 拼成连续字节(会释放 mb)。
func mbToBytes(mb buf.MultiBuffer) []byte {
	var out []byte
	for _, b := range mb {
		out = append(out, b.Bytes()...)
	}
	buf.ReleaseMulti(mb)
	return out
}
