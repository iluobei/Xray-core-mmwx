// server.go:mieru 入站(proxy.Inbound)。一条 TCP underlay = 一个已认证用户,其上多路复用多个会话。
// 认证:读 24B nonce → 末 4 字节 userTag 定位候选用户 → 3 个 timeSalt 试解首段元数据(AEAD tag 即认证)。
// 认证后 setInbound(ctx,user) + dispatcher.Dispatch,统计/限速/限连接数与 snell 同源自动生效。
package mieru

import (
	"bufio"
	"context"
	"crypto/cipher"
	crand "crypto/rand"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

// Server 是 mieru 入站处理器。
type Server struct {
	// userMu 只保护 users。users 是 copy-on-write 的:写侧(user.go 的 AddUser/RemoveUser)
	// 永远新建一份 slice 再整体替换,绝不原地 append/删除;读侧因此只需在 RLock 里复制一次
	// slice header 就能出锁,之后遍历的是一份再也不会被改写的快照(见 snapshotUsers)。
	userMu sync.RWMutex
	users  []*protocol.MemoryUser

	policyManager policy.Manager

	// replay 记认证通过的握手 nonce(TCP 首段 / UDP 开会话包),拒绝原样重放。
	replay *replayFilter

	// underlayIdle TCP 底层连接上没有任何活跃会话、也没有数据往来超过这么久就由服务端关掉。
	// 0 = 取策略里的连接空闲超时(默认 300 秒)。只有测试会直接设它。
	underlayIdle time.Duration
}

// defaultUnderlayIdle 策略没给连接空闲超时时用的值。
const defaultUnderlayIdle = 300 * time.Second

// underlayIdleTimeout 这位用户的 TCP 底层连接空闲多久回收。
func (s *Server) underlayIdleTimeout(level uint32) time.Duration {
	if s.underlayIdle > 0 {
		return s.underlayIdle
	}
	if s.policyManager != nil {
		if d := s.policyManager.ForLevel(level).Timeouts.ConnectionIdle; d > 0 {
			return d
		}
	}
	return defaultUnderlayIdle
}

// NewServer 从配置构建 mieru 入站。
func NewServer(ctx context.Context, config *ServerConfig) (*Server, error) {
	v := core.MustFromContext(ctx)
	s := &Server{
		policyManager: v.GetFeature(policy.ManagerType()).(policy.Manager),
		replay:        newReplayFilter(5 * time.Minute),
	}
	for _, u := range config.Users {
		mu, err := u.ToMemoryUser()
		if err != nil {
			return nil, errors.New("mieru: parse user").Base(err)
		}
		if _, ok := mu.Account.(*MemoryAccount); !ok {
			return nil, errors.New("mieru: invalid account type")
		}
		s.users = append(s.users, mu)
	}
	if len(s.users) == 0 {
		return nil, errors.New("mieru: no users configured")
	}
	return s, nil
}

func (s *Server) Network() []xnet.Network {
	return []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}
}

// resolveUser 读出 24B nonce,定位用户 + timeSalt,返回派生的 AEAD 与 nonce。
// br 会被推进 24 字节(nonce);首段元数据仅 Peek 试解、不消费,交给 segmentReader 正式读。
func (s *Server) resolveUser(br *bufio.Reader) (*protocol.MemoryUser, cipher.AEAD, []byte, error) {
	nonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(br, nonce); err != nil {
		return nil, nil, nil, err
	}
	encMeta, err := br.Peek(metadataLen + aeadTagLen)
	if err != nil {
		return nil, nil, nil, err
	}
	salts := candidateRoundedTimes(time.Now().Unix())
	// 先试 userTag 命中的用户,未命中再兜底试全部(tag 仅为加速)。
	tryUser := func(u *protocol.MemoryUser) (cipher.AEAD, bool) {
		acc := u.Account.(*MemoryAccount)
		for _, r := range salts {
			aead, aerr := cachedAEAD(acc.hashedPassword, r)
			if aerr != nil {
				continue
			}
			n := make([]byte, nonceLen)
			copy(n, nonce)
			if _, oerr := aead.Open(nil, n, encMeta, nil); oerr == nil {
				return aead, true
			}
		}
		return nil, false
	}
	users := s.snapshotUsers()
	for _, u := range users {
		if nonceMatchesUser(u.Account.(*MemoryAccount).Username, nonce) {
			if aead, ok := tryUser(u); ok {
				return u, aead, nonce, nil
			}
		}
	}
	for _, u := range users { // 兜底:tag 未命中也全试一遍
		if aead, ok := tryUser(u); ok {
			return u, aead, nonce, nil
		}
	}
	return nil, nil, nil, errors.New("mieru: no user matched handshake")
}

// replayed 报告握手 nonce 是否是重放(测试里直接构造的 Server 没有过滤器,视为不检查)。
func (s *Server) replayed(nonce []byte) bool {
	return s.replay != nil && s.replay.seen(nonce)
}

func (s *Server) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	if network == xnet.Network_UDP {
		return s.processUDP(ctx, conn, dispatcher)
	}

	sessPolicy := s.policyManager.ForLevel(0)
	_ = conn.SetReadDeadline(time.Now().Add(sessPolicy.Timeouts.Handshake))

	br := bufio.NewReader(conn)
	user, aead, nonce, err := s.resolveUser(br)
	if err != nil {
		return errors.New("mieru: handshake").Base(err)
	}
	if s.replayed(nonce) {
		return errors.New("mieru: replayed handshake rejected")
	}
	_ = conn.SetReadDeadline(time.Time{})
	username := user.Account.(*MemoryAccount).Username

	// 出站(server→client)方向:同一 key,新 nonce(末 4 字节带 userTag,与观测一致)。
	outNonce := make([]byte, nonceLen)
	_, _ = crand.Read(outNonce)
	applyUserTag(outNonce, username)
	writer := &lockedWriter{w: newSegmentWriter(conn, aead, outNonce)}
	reader := newSegmentReader(br, aead, nonce)

	// 每会话 Inbound 继承 proxyman 的 source/gateway/tag,并带上认证用户(统计/限速/限连接数依据)。
	base := session.InboundFromContext(ctx)

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	var mu sync.Mutex
	sessions := make(map[uint32]*serverSession)
	// pending:已经收到 openSessionRequest、但 socks5 请求字节还没到齐的会话。
	// HANDSHAKE_NO_WAIT 的客户端手上没有应用数据时就是这样开会话的(#673)。
	pending := make(map[uint32]*pendingOpen)
	closeAll := func() {
		mu.Lock()
		for _, ss := range sessions {
			ss.interrupt()
		}
		sessions = map[uint32]*serverSession{}
		mu.Unlock()
	}
	defer closeAll()

	// 空闲回收:客户端可以一直握着一条已经没有会话的底层连接(探测型客户端每次测延迟都可能新开一条),
	// 从前服务端不管,连接的寿命完全由客户端决定,空连接越积越多。现在没有活跃会话、也没有任何段
	// 往来超过空闲超时,就由服务端关掉(与上游 mita v3.39.0 起的行为一致);客户端下次用时自会重连。
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	idle := s.underlayIdleTimeout(user.Level)
	go func() {
		tick := idle / 4
		if tick > 15*time.Second {
			tick = 15 * time.Second
		}
		if tick <= 0 {
			tick = time.Millisecond
		}
		ticker := time.NewTicker(tick)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
			}
			mu.Lock()
			live := false
			for _, ss := range sessions {
				if !ss.closed.Load() {
					live = true
					break
				}
			}
			mu.Unlock()
			if live {
				lastActive.Store(time.Now().UnixNano())
				continue
			}
			if time.Since(time.Unix(0, lastActive.Load())) > idle {
				errors.LogInfo(ctx, "mieru: closing idle underlay connection of ", username)
				_ = conn.Close() // 读循环随之返回
				return
			}
		}
	}()

	for {
		seg, rerr := reader.read()
		if rerr != nil {
			return nil // 连接结束/客户端关闭
		}
		lastActive.Store(time.Now().UnixNano())
		switch seg.protocolType {
		case protoOpenSessionRequest:
			opened, needMore := s.handleOpen(connCtx, base, user, username,
				seg.sessionID, seg.seq, seg.payload, dispatcher, writer, &mu, sessions)
			if !opened && needMore {
				// socks5 请求还没到齐(NO_WAIT 客户端的空 openSessionRequest 就是
				// 这种)。留着攒后续 data 段,别像以前那样静默丢掉整条会话。
				pending[seg.sessionID] = &pendingOpen{
					seq: seg.seq,
					buf: append([]byte(nil), seg.payload...),
				}
			}
		case protoDataClientToServer:
			mu.Lock()
			ss := sessions[seg.sessionID]
			mu.Unlock()
			if ss != nil {
				// 先推进累积确认水位,再喂数据:后面任何一个出站段都会把它捎带回去。
				// 不捎带的话客户端流控永远不滑动,窗口填满即僵死。
				ss.noteClientSeq(seg.seq)
				if ferr := ss.feed(seg.payload); ferr != nil {
					ss.interrupt()
				}
				break
			}
			// 还没建起来的会话:继续攒 socks5 请求
			po := pending[seg.sessionID]
			if po == nil {
				break // 既不是已知会话也不是待定会话 → 忽略(原行为)
			}
			po.seq = seg.seq
			po.buf = append(po.buf, seg.payload...)
			if len(po.buf) > maxPendingSocks5Bytes {
				// 攒到这个量还没解出 socks5,基本可以断定不是我们认识的东西。
				// 不设上限的话,一条乱发数据的连接能把内存吃干。
				delete(pending, seg.sessionID)
				break
			}
			opened, needMore := s.handleOpen(connCtx, base, user, username,
				seg.sessionID, po.seq, po.buf, dispatcher, writer, &mu, sessions)
			if opened || !needMore {
				delete(pending, seg.sessionID)
			}
		case protoCloseSessionRequest:
			delete(pending, seg.sessionID)
			mu.Lock()
			ss := sessions[seg.sessionID]
			delete(sessions, seg.sessionID)
			mu.Unlock()
			if ss != nil {
				_ = ss.writeControl(protoCloseSessionResponse)
				ss.interrupt()
			}
		case protoCloseSessionResponse:
			delete(pending, seg.sessionID)
			mu.Lock()
			ss := sessions[seg.sessionID]
			delete(sessions, seg.sessionID)
			mu.Unlock()
			if ss != nil {
				ss.interrupt()
			}
		default:
			// ack 段(8/9)等:TCP underlay 下无需处理,忽略
		}
	}
}

// accessLogCtx 给**这一个会话**挂上访问日志,返回会话内局部 ctx。
//
// mieru 是多路复用的:一条底层连接上跑 N 个会话,各有各的目标。所以只能挂在
// 会话自己的 ctx 上,不能改共享 ctx —— 否则所有会话共用一条 AccessMessage,日志会串。
//
// 传进来的 ctx 必须是已经 ContextWithInbound 过的那个(带 Source 与认证用户),
// 这样 From/Email 直接从 ctx 取,不必把连接对象一路传下来。
func accessLogCtx(ctx context.Context, dest xnet.Destination) context.Context {
	inb := session.InboundFromContext(ctx)
	if inb == nil || !inb.Source.IsValid() {
		return ctx
	}
	email := ""
	if inb.User != nil {
		email = inb.User.Email
	}
	return log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   inb.Source,
		To:     dest,
		Status: log.AccessAccepted,
		Reason: "",
		Email:  email,
	})
}

// pendingOpen 是一条「已开会话、socks5 请求还没到齐」的暂存:攒字节 + 记最新 seq。
type pendingOpen struct {
	seq uint32
	buf []byte
}

// maxPendingSocks5Bytes 是攒 socks5 请求的上限。socks5 CONNECT 头最长也就 262 字节,
// 给足余量即可 —— 上限的意义是防止乱发数据的连接把内存吃干。
const maxPendingSocks5Bytes = 8 * 1024

// handleOpen 用累积到的 payload 尝试开一个会话:解析 socks5 目标 → dispatch →
// 回 openSessionResponse + socks5 成功回复 → 写初始数据 → 启动 pump。
//
// payload 不一定来自 openSessionRequest 本身 —— HANDSHAKE_NO_WAIT 的客户端在还
// 没有应用数据时,会先发一个空 payload 的 openSessionRequest,把 socks5 请求放进
// 随后的第一个 data 段(#673)。所以这里接受调用方攒起来的字节,并用返回值告诉
// 调用方「还差字节,继续攒」还是「这不是 socks5,别攒了」。
//
// 返回 needMore=true 表示字节还没到齐;opened=true 表示会话已建立。
func (s *Server) handleOpen(ctx context.Context, base *session.Inbound, user *protocol.MemoryUser, username string,
	sessionID, clientSeq uint32, payload []byte, dispatcher routing.Dispatcher, writer *lockedWriter,
	mu *sync.Mutex, sessions map[uint32]*serverSession) (opened bool, needMore bool) {

	dest, cmd, consumed, perr := parseSocks5Request(payload)
	if perr != nil {
		return false, perr == errSocks5Incomplete
	}
	switch cmd {
	case socks5CmdConnect, socks5CmdUDPAssociate:
	default:
		// BIND 等:回 socks5「命令不支持」并关会话。以前静默忽略,客户端那条会话一直挂到超时。
		rejectSocks5Command(writer, sessionID, clientSeq)
		return false, false
	}

	// 每会话独立 Inbound(带认证用户),供 dispatcher 归属统计/限速/限连接数。
	ib := session.Inbound{}
	if base != nil {
		ib = *base
	}
	ib.User = user
	ib.Name = "mieru"
	ib.CanSpliceCopy = 3
	sctx, cancel := context.WithCancel(session.ContextWithInbound(ctx, &ib))

	var link *transport.Link
	if cmd == socks5CmdUDPAssociate {
		link = newUDPAssociateLink(sctx, dispatcher)
	} else {
		var derr error
		link, derr = dispatcher.Dispatch(accessLogCtx(sctx, dest), dest)
		if derr != nil {
			cancel()
			return false, false
		}
	}

	ss := &serverSession{id: sessionID, link: link, writer: writer, cancel: cancel}
	// 已经收到的客户端段都要确认掉 —— 紧接着发出的 socks5 成功回复是本会话第一个
	// 出站段,它捎带的水位必须已经包含这些。
	ss.noteClientSeq(clientSeq)
	mu.Lock()
	sessions[sessionID] = ss
	mu.Unlock()

	// openSessionResponse(seq 0)+ socks5 成功回复(首个 data 段,seq 1)
	if err := ss.writeControl(protoOpenSessionResponse); err != nil {
		ss.interrupt()
		return false, false
	}
	if err := ss.writeData(socks5SuccessReplyIPv4); err != nil {
		ss.interrupt()
		return false, false
	}
	// socks5 请求之后紧跟的初始应用数据 → 写给落地
	if consumed < len(payload) {
		if err := ss.feed(payload[consumed:]); err != nil {
			ss.interrupt()
			return false, false
		}
	}
	go ss.pump()
	return true, false
}

// rejectSocks5Command 回 openSessionResponse + socks5 REP=7 + closeSessionRequest,不建会话。
func rejectSocks5Command(writer *lockedWriter, sessionID, clientSeq uint32) {
	_ = writer.write(sessionMeta{protocolType: protoOpenSessionResponse, sessionID: sessionID, seq: 0}.encode(), nil)
	_ = writer.write(dataMeta{
		protocolType: protoDataServerToClient,
		sessionID:    sessionID,
		seq:          1,
		unackSeq:     clientSeq + 1,
		window:       defaultWindow,
		payloadLen:   uint16(len(socks5ReplyCommandNotSupported)),
	}.encode(), socks5ReplyCommandNotSupported)
	_ = writer.write(sessionMeta{protocolType: protoCloseSessionRequest, sessionID: sessionID, seq: 2}.encode(), nil)
}

func init() {
	common.Must(common.RegisterConfig((*ServerConfig)(nil), func(ctx context.Context, config interface{}) (interface{}, error) {
		return NewServer(ctx, config.(*ServerConfig))
	}))
}
