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
//     慢启动时某一轮的最小往返时间比见过的最小值高出一截(瓶颈队列开始堆了)就提前结束慢启动;
//   - 匀速发送:一个往返发出拥塞窗口的 1.25 倍(慢启动时 2 倍),最多攒 8 个段连发。浅队列的线路上
//     整窗突发会被成串丢掉,只有累积确认时成串的缺口要很久才补得完;
//   - 丢包的发现办法,从快到慢:
//     1. 对端窗口看得出它已经存下缺口后面 3 个以上的段(见下)→ 最老的段丢了,立刻重发;
//     2. 确认号停住后又来 3 个确认号不变的确认、且最老的段发出已满一个往返 → 立刻重发它;
//     3. 补上一个缺口后确认号停在下一个段上,而它比那次补发更早发出 → 它也丢了,立刻重发;
//     4. 计时兜底:发出后超过「两个半往返 + 4 × 偏差」(不低于 200ms)还没被确认就重发。
//
// 对端回确认的方式规范没规定,不能假设「一个确认对应收到一个段」:官方客户端(黑盒观测)是攒一批回一个,
// 数据在到的时候大约每 1~2 毫秒一个、每个确认覆盖二十来个段。所以这里不拿重复确认的个数去估对端收到了多少段。
// 但官方客户端广告的窗口 = 4096 减去它乱序缓存里存着的段数(12/13 真机追踪:缺口后面发了 538 段,
// 窗口小了 536),确认号卡在缺口上时「见过的最大窗口 - 当前窗口」就是缺口后面已经到了的段数 ——
// 一个只有个数、没有位置的选择确认。对这样的对端:
//   - 已经到了的段不算在途,缺口在补的时候新数据照常按拥塞窗口发(待确认的最多 2048 段);
//   - 「早该到了的段 - 已经到了的」就是缺口之外还丢了几个。只多一两个时计时器只补最老的那个,
//     其余的靠第 3 条一个往返发现一个,不把已经到了的段再发一遍;缺口多到逐个补要好几个往返、
//     待确认的攒满、没有新数据可发了还有缺口、或者一个重传超时都没收到确认时,才把超时的段并行补上
//     (位置不知道,只能连同已经到了的一起发),这时补缺口优先,新数据等一等。
//
// 窗口恒定的对端(看不出乱序段数)仍按老办法:发现丢包后(恢复期)按「每个往返最多发一个窗口」的速度
// 继续发,在途的最多攒到三个窗口,攒满了才让第 4 条对排在后面的段生效,把超时的段并行补上。
//
// 从前是固定 256 段窗口 + 固定 200ms 超时:延迟 150ms 的线路下载封顶约 1.8MB/s,
// 往返超过 200ms 的线路上每个段都会被多发一遍。
//
// 对丢包故意不像 TCP 那样退让:丢一次只收到七成,而且不低于从前的固定窗口(256 段)。
// 走 UDP 传输的多半是有丢包的跨境线路,按标准的「丢包减半」2% 丢包时每个往返只发得出八九个段,
// 比从前还慢得多;这里保证有丢包时不比从前差,没丢包时窗口能涨到 2048 段。
package mieru

import (
	"context"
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
	arqPaceBurst  = 8    // 匀速发送允许攒着连发的段数

	// arqRecvQueue 每会话已排好序、等会话逻辑取走的段数上限。
	// 收包循环是整条底层连接共用的,绝不能因为某一个会话取得慢而停下(否则同一客户端的其它会话
	// 连确认都收不到,一起卡死 —— 与上游 issue #334 同一类问题):队列满了就不收这个段,
	// 不推进确认水位,等对端重传。
	arqRecvQueue = 1024
	// arqWindow 队列宽裕时广告的接收窗口(与从前一致),也是乱序缓存的上限(对端在途最多这么多,缓存放得下);
	// 积压过半后改报真实余量,让对端慢下来。余量再少也不报到 arqMinWindow 以下:对端靠少量在途段的重传当探测,
	// 不依赖窗口更新包一定送达。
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
	ackType   uint8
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
	sndNext  uint32 // 下一个分配的 seq
	sndUnack uint32 // 最老未确认 seq
	peerWin  uint16 // 对端广告窗口
	// maxPeerWin 对端广告过的最大窗口(它的接收缓冲总量)。peerShrinks:对端存着乱序段时窗口会跟着变小
	// (官方客户端是这样),确认号卡在缺口上时,maxPeerWin - peerWin 就是它已经收下的、缺口后面的段数 ——
	// 相当于一个只有个数的选择确认。窗口恒定的对端(包括我们自己的接收侧)没有这个信号,走老办法。
	maxPeerWin  uint16
	peerShrinks bool
	unacked     map[uint32]*unackedSeg // seq → 待确认段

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
	// lastAckAt 最近一次收到确认的时刻(判断哪些段「早该到了」用)。
	lastAckAt time.Time
	// 慢启动按排队延迟提前结束:minRTT 见过的最小往返时间;每个往返(确认号越过 roundEnd 算一轮)
	// 取这一轮的最小样本,比 minRTT 高出一截说明瓶颈的队列开始堆了,再翻倍就要成串丢包。
	minRTT       time.Duration
	roundEnd     uint32
	roundMin     time.Duration
	roundSamples int
	// 发包计数(新段 + 重发都算)与时间点:恢复期内按「最近一个往返发了多少」限速。
	txCount  uint64
	txMarks  []txMark
	paceNext time.Time // 匀速发送:下一个段最早什么时候发
	// repairBacklog 计时器要并行补的超时段这一拍没补完(额度用光了):先补缺口,新数据等一等
	// (否则新数据一直占着额度,缺口越积越多)。
	repairBacklog bool
	sndCond       *sync.Cond    // 窗口有空位时唤醒发送方
	sndKick       chan struct{} // 有新的待确认段:叫醒空闲中的重传循环

	winLow atomic.Bool // 上次广告的是收紧后的窗口;队列腾出来后要补发一次窗口更新

	// 计数(调试日志与测试用):快速重传次数、计时器到点重发的段数、接收队列满而没能当场交付的次数。
	nFastRetx, nTimeout, nRecvFull atomic.Uint64
	nRecv, nRecvDup, nRecvOOO      atomic.Uint64
}

func newARQSession(id uint32, username string, aead cipher.AEAD, writePkt func([]byte) error) *arqSession {
	return newDirectionalARQ(id, username, aead, writePkt, protoAckServerToClient)
}

func newDirectionalARQ(id uint32, username string, aead cipher.AEAD, writePkt func([]byte) error, ackType uint8) *arqSession {
	s := &arqSession{ackType: ackType,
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
	s.nRecv.Add(1)
	if seg.seq < s.rcvNext {
		s.nRecvDup.Add(1)
		// 重复段:对端可能没收到我的 ack,补发一次 ack。
		s.rcvMu.Unlock()
		s.sendAck()
		return
	}
	if seg.seq > s.rcvNext {
		// 乱序缓存按接收队列封顶:超出窗口的远期段不收(否则乱发序号能把内存吃干)。
		if _, ok := s.reorder[seg.seq]; ok {
			s.nRecvDup.Add(1)
		} else {
			s.nRecvOOO.Add(1)
		}
		if _, ok := s.reorder[seg.seq]; !ok && seg.seq-s.rcvNext < arqWindow && len(s.reorder) < arqWindow {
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
		if len(s.reorder) < arqWindow {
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
	s.lastAckAt = now
	if window > 0 {
		s.peerWin = window
		if window > s.maxPeerWin {
			s.maxPeerWin = window
		} else if window < s.maxPeerWin {
			s.peerShrinks = true
		}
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
			s.slowStartDelayCheck(sample, unackSeq)
		}
		s.sndUnack = unackSeq
		if s.sndUnack == s.sndNext {
			// 全部确认后重传循环会休眠，不能再等它清除上轮的补发限流。
			s.repairBacklog = false
		}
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
		u := s.unacked[s.sndUnack]
		if u == nil {
			break
		}
		// 对端窗口里看得出它已经存下缺口后面至少 3 个段:同一条路上先发的先到,最老的段丢了,立刻补
		// (不用等它发出满一个往返;只对第一次发的段这样认,补发出去的要等下面的时间条件)。
		lost := !u.retx && s.peerBuffered() >= 3 && now.Sub(u.lastSent) >= s.srtt/2
		// 否则:确认号停住之后来了 3 个,而且最老的段发出已经超过一个往返(留一点余量),才认定它丢了:
		// 对端收到多发的段也会回一个确认号不变的确认,那时最老的段才刚发出去,它自己的确认还在路上。
		// 补发又丢了的缺口按同一条规则再发(重发过的多等半个往返)。
		if !lost && s.dupSince >= 3 {
			need := s.srtt + maxDuration(s.srtt/8, 4*s.rttvar)
			if u.retx {
				need += s.srtt / 2
			}
			lost = now.Sub(u.lastSent) >= need
		}
		if lost {
			if !s.recovering {
				s.enterRecovery()
			}
			s.nFastRetx.Add(1)
			resend = s.markResent(u, now)
			s.dupSince = 0 // 补发之后重新数:再要重发它得等之后的确认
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
	s.notePaced(now)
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

// slowStartDelayCheck 慢启动时每一轮看一次排队延迟:这一轮的最小往返时间比见过的最小值高出
// max(4ms, 1/8) 就结束慢启动(之后按每个往返 +arqGrowth 涨)。不这样的话窗口一直翻倍到瓶颈队列溢出,
// 一个往返里成串丢掉几百个段,只有累积确认时要很久才补得完。调用方持 sndMu。
func (s *arqSession) slowStartDelayCheck(sample time.Duration, unackSeq uint32) {
	if s.minRTT == 0 || sample < s.minRTT {
		s.minRTT = sample
	}
	if s.cwnd >= s.ssthresh {
		return
	}
	if s.roundMin == 0 || sample < s.roundMin {
		s.roundMin = sample
	}
	s.roundSamples++
	if unackSeq <= s.roundEnd {
		return
	}
	if s.roundSamples >= 8 && s.roundMin >= s.minRTT+maxDuration(4*time.Millisecond, s.minRTT/8) {
		s.ssthresh = s.cwnd
	}
	s.roundEnd, s.roundMin, s.roundSamples = s.sndNext, 0, 0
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

// peerBuffered 对端已经收下、存在乱序缓存里的段数(都在缺口后面),从它窗口的缩小量推出来。
// 对端的应用读得慢时窗口也会变小,那时会多估(最多当成待确认的全到了):多发的量仍受 flightLimit
// 与对端的空余窗口约束,对端的乱序缓存放得下。调用方持 sndMu。
func (s *arqSession) peerBuffered() uint32 {
	out := s.sndNext - s.sndUnack
	if !s.peerShrinks || out == 0 || s.peerWin >= s.maxPeerWin {
		return 0
	}
	b := uint32(s.maxPeerWin - s.peerWin)
	if b >= out {
		b = out - 1 // 至少缺口那一个没到
	}
	return b
}

// extraHoles 缺口之外还丢了几个段(估计):缺口后面早该到了的段(最后一次发出早于最近一次确认前
// 一个多往返)减去对端窗口里看得出已经存下的。对端窗口不随乱序缩小时返回 0。调用方持 sndMu。
func (s *arqSession) extraHoles() int {
	// 定时器等候期间最后一个 ACK 可能已清空窗口。用无符号距离判断，
	// 否则空窗从 sndUnack+1 扫到 sndNext 要持锁绕完一圈。
	if !s.peerShrinks || s.sndNext-s.sndUnack <= 1 {
		return 0
	}
	rtt := s.rttOrDefault() // 丢包很重时可能一直没有干净的往返时间样本
	cut := s.lastAckAt.Add(-(rtt + rtt/8))
	k := 0
	for seq := s.sndUnack + 1; seq != s.sndNext; seq++ {
		if u := s.unacked[seq]; u != nil && !u.lastSent.After(cut) {
			k++
		}
	}
	return k - int(s.peerBuffered())
}

// flightLimit 待确认段数的硬上限:不超过对端的接收缓冲总量,也不超过 arqMaxFlight(缓存的待确认段占内存)。
// 调用方持 sndMu。
func (s *arqSession) flightLimit() uint32 {
	lim := uint32(arqMaxFlight)
	if s.maxPeerWin > 0 && uint32(s.maxPeerWin) < lim {
		lim = uint32(s.maxPeerWin)
	}
	return lim
}

// canSend 现在能不能再发一个新段。
//   - 对端窗口能看出它收下了多少乱序段时:真正还在路上的 = 待确认的 - 对端已存下的,它不超过拥塞窗口
//     (也不超过对端的空余缓冲)就能发。缺口在补的时候新数据照常按拥塞窗口发,不用攒在途也不用整窗重发。
//   - 否则平时看在途段数(确认回来一个放一个);恢复期内确认号卡着不动,改成按速度放:
//     最近一个往返里发出的包(含重发)不超过一个拥塞窗口。
//
// 调用方持 sndMu。
func (s *arqSession) canSend(now time.Time) bool {
	out := s.sndNext - s.sndUnack
	if s.peerShrinks {
		if out >= s.flightLimit() {
			return false
		}
		win := uint32(s.cwnd)
		if win < 1 {
			win = 1
		}
		if pw := uint32(s.peerWin); pw < win {
			win = pw
		}
		return !s.repairBacklog && out-s.peerBuffered() < win
	}
	if out >= s.flightCap() {
		return false
	}
	if !s.recovering {
		return true
	}
	return s.sentWithin(now, s.rttOrDefault()) < uint64(s.cwnd)
}

// paceInterval 匀速发送时相邻两个段的间隔:一个往返发出拥塞窗口的 1.25 倍(慢启动时 2 倍)。
// 还没有往返时间样本时不限速(初始窗口本来就小)。调用方持 sndMu。
func (s *arqSession) paceInterval() time.Duration {
	if s.srtt == 0 || s.cwnd < 1 {
		return 0
	}
	gain := 1.25
	if s.cwnd < s.ssthresh {
		gain = 2
	}
	return time.Duration(float64(s.srtt) / (s.cwnd * gain))
}

// notePaced 记一次发包占用的匀速额度(新段、重发都算;最多攒 arqPaceBurst 个段的额度连发)。调用方持 sndMu。
func (s *arqSession) notePaced(now time.Time) {
	iv := s.paceInterval()
	if iv == 0 {
		return
	}
	next := s.paceNext
	if floor := now.Add(-arqPaceBurst * iv); next.Before(floor) {
		next = floor
	}
	s.paceNext = next.Add(iv)
}

// sendSegment 分配 seq、封包、缓存待确认、发出。窗口满则阻塞等待确认;按往返时间与拥塞窗口匀速发,
// 不一口气把整个窗口压出去(浅队列的线路上成批突发会被成串丢掉,只有累积确认时成串的缺口要一个往返补一个)。
// metaFactory 用分配到的 seq + 当前累积 ack(rcvNext)构造 32B 元数据。
func (s *arqSession) sendSegment(metaFactory func(seq, unackSeq uint32, window uint16) []byte, payload []byte) error {
	s.sndMu.Lock()
	for {
		select {
		case <-s.closed:
			s.sndMu.Unlock()
			return errClosed
		default:
		}
		now := time.Now()
		if !s.canSend(now) {
			s.sndCond.Wait()
			continue
		}
		if d := s.paceNext.Sub(now); d > 0 {
			s.sndMu.Unlock()
			time.Sleep(d)
			s.sndMu.Lock()
			continue
		}
		break
	}
	seq := s.sndNext
	s.sndNext++
	s.notePaced(time.Now())
	s.sndMu.Unlock()

	s.rcvMu.Lock()
	unackSeq, window := s.rcvNext, s.rcvWindowLocked()
	s.rcvMu.Unlock()

	pkt, err := encodeUDPSegment(metaFactory(seq, unackSeq, window), payload, s.aead, s.username)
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
	unackSeq, window := s.rcvNext, s.rcvWindowLocked()
	s.rcvMu.Unlock()
	meta := dataMeta{
		protocolType: s.ackType,
		sessionID:    s.id,
		seq:          0,
		unackSeq:     unackSeq,
		window:       window,
	}.encode()
	pkt, err := encodeUDPSegment(meta, nil, s.aead, s.username)
	if err == nil {
		_ = s.writePkt(pkt)
	}
}

// rcvWindow 返回我方广告的接收窗口(单位:段)。
func (s *arqSession) rcvWindow() uint16 {
	s.rcvMu.Lock()
	defer s.rcvMu.Unlock()
	return s.rcvWindowLocked()
}

// rcvWindowLocked 队列宽裕时报固定的大窗口,不拖慢上传;积压过半后报队列余量(不低于 arqMinWindow),
// 让对端慢下来而不是靠丢包重传。乱序缓存存着的段不从窗口里扣:实测 mihomo 把窗口当成在途上限,
// 扣了它上传慢一半(y1 → AgentB 5MB:1.6 → 0.45~0.9MB/s)。调用方持 rcvMu。
func (s *arqSession) rcvWindowLocked() uint16 {
	win := arqWindow
	if used := len(s.delivered); used > cap(s.delivered)/2 {
		s.winLow.Store(true)
		if free := cap(s.delivered) - used; free < win {
			win = free
		}
	}
	if win < arqMinWindow {
		win = arqMinWindow
	}
	return uint16(win)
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
		if s.peerShrinks {
			// 对端窗口看得出缺口后面收下了多少:缺口之外没别的丢包(或只多一两个)时,计时器只管最老的那一个,
			// 其余的由「补上一个、确认号停在下一个」逐个发现,不把已经到了的段再发一遍;
			// 缺口多到逐个补要好几个往返、待确认的攒到上限、或者没有新数据可发了还有缺口,才按老办法把超时的段并行补上。
			// 一个重传超时都没收到确认(补发的也全没回音)时手里没有新信息,同样按老办法。
			extra := s.extraHoles()
			stuck = s.sndNext-s.sndUnack >= s.flightLimit() || extra >= 3 ||
				(extra >= 1 && now.Sub(s.lastNew) >= maxDuration(rtt, 2*arqTick)) ||
				now.Sub(s.lastAckAt) >= s.rto
		}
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
		s.repairBacklog = stuck && len(resend) >= budget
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

// waitDrained 等发出去的段全部被确认;会话关了、ctx 结束或过了 max 就不等了。返回是否全部确认。
func (s *arqSession) waitDrained(ctx context.Context, max time.Duration) bool {
	deadline := time.Now().Add(max)
	tick := time.NewTicker(arqTick)
	defer tick.Stop()
	for {
		s.sndMu.Lock()
		done := len(s.unacked) == 0
		s.sndMu.Unlock()
		if done {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-s.closed:
			return false
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
	}
}

// stats 这条会话发送侧的概况(调试日志用):发了多少段、重传几次、估出来的往返时间与当前窗口。
func (s *arqSession) stats() string {
	s.sndMu.Lock()
	defer s.sndMu.Unlock()
	return fmt.Sprintf("recv=%d recv_dup=%d recv_ooo=%d sent=%d fast_retx=%d timeout_retx=%d srtt=%v rto=%v cwnd=%.0f peer_win=%d",
		s.nRecv.Load(), s.nRecvDup.Load(), s.nRecvOOO.Load(), s.sndNext, s.nFastRetx.Load(), s.nTimeout.Load(), s.srtt.Round(time.Millisecond), s.rto.Round(time.Millisecond), s.cwnd, s.peerWin)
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
