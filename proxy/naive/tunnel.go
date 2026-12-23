// tunnel.go:一条认证通过的 CONNECT 与 dispatcher 之间的双向转发。
package naive

import (
	"context"
	"net/http"
	"strings"
	"sync"

	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

func (s *Server) serveTunnel(ctx context.Context, dispatcher routing.Dispatcher, user *protocol.MemoryUser, r *http.Request, t tunnel) error {
	header := make(http.Header)
	padded, ok := negotiatePadding(r.Header, header)
	if !ok {
		return reject(t, http.StatusBadRequest, header, errors.New("naive: unsupported padding types"))
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		return reject(t, http.StatusBadRequest, header, errors.New("naive: invalid CONNECT target ", r.Host).Base(err))
	}
	portNumber, err := net.PortFromString(port)
	if err != nil || host == "" {
		return reject(t, http.StatusBadRequest, header, errors.New("naive: invalid CONNECT target ", r.Host))
	}
	dest := net.TCPDestination(net.ParseAddress(host), portNumber)

	// 每条隧道有自己的 Inbound / Outbound / Content 和可取消的 ctx:同一条 HTTP/2 连接上的流不会互相
	// 覆盖目标,流一结束在线 IP 就清掉(理由同 anytls 的 streamContext)。
	inbound := &session.Inbound{}
	if base := session.InboundFromContext(ctx); base != nil {
		*inbound = *base
	}
	inbound.Name = protocolName
	inbound.User = user
	inbound.CanSpliceCopy = 3
	sessionPolicy := s.policyManager.ForLevel(user.Level)
	ctx = session.ContextWithInbound(session.SubContextFromMuxInbound(ctx), inbound)
	ctx = policy.ContextWithBufferPolicy(ctx, sessionPolicy.Buffer)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// 隧道结束的唯一出口是 cancel:它中止 t 和 link,叫醒两个方向上不管卡在哪里的 goroutine。
	defer context.AfterFunc(ctx, t.Abort)()
	timer := signal.CancelAfterInactivity(ctx, cancel, sessionPolicy.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)

	var up buf.Reader = t
	var down buf.Writer = t
	if padded {
		up, down = &paddingReader{Reader: t}, &paddingWriter{Writer: t}
	}

	if version := uotVersion(dest); version != 0 {
		if err := t.Respond(http.StatusOK, header); err != nil {
			return err
		}
		return serveUoT(ctx, cancel, timer, dispatcher, version, up, down)
	}

	link, err := dispatch(ctx, dispatcher, dest)
	if err != nil {
		// 错误文本里可能带 email,只进本地日志。
		return reject(t, http.StatusServiceUnavailable, header, err)
	}
	stop := interruptOnDone(ctx, link)
	defer stop()
	if err := t.Respond(http.StatusOK, header); err != nil {
		return err
	}

	uplink := make(chan struct{})
	go func() {
		defer close(uplink)
		if buf.Copy(up, link.Writer, buf.UpdateActivity(timer)) != nil {
			cancel()
			return
		}
		common.Close(link.Writer) // 客户端半关:目标那边也半关,下行照常
		// 客户端多半是整个走了(HTTP/1.1 分不出来),目标又未必会跟着关,不能等到闲置超时。
		timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
	}()
	err = buf.Copy(link.Reader, down, buf.UpdateActivity(timer))
	if err == nil {
		t.CloseWrite()
	} else if errors.Cause(err) == errH2ClientDone {
		// 只是下行没人要了,上行还没全送到目标:等它送完,由上面的 DownlinkOnly 计时收尾。
		<-ctx.Done()
	}
	// 下行结束整条隧道就结束(HTTP/2 的响应发完后不能再收请求体;同 anytls、mieru)。
	cancel()
	stop()
	<-uplink
	return err
}

// reject 给已经通过认证的客户端回一个错误响应。
//
// 协商头要照样带上:官方客户端从每个响应里记住服务端的填充能力,下一条流据此在收到响应之前就开始发数据,
// 这里漏了它就会改发不带填充的数据,而我们仍按填充解码。
func reject(t tunnel, status int, header http.Header, reason error) error {
	header.Set("Content-Length", "0")
	if err := t.Respond(status, header); err == nil {
		t.CloseWrite()
	}
	return reason
}

func dispatch(ctx context.Context, dispatcher routing.Dispatcher, dest net.Destination) (*transport.Link, error) {
	inbound := session.InboundFromContext(ctx)
	if inbound.Source.IsValid() {
		ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
			From:   inbound.Source,
			To:     dest,
			Status: log.AccessAccepted,
			Email:  inbound.User.Email,
		})
	}
	link, err := dispatcher.Dispatch(ctx, dest)
	if err != nil {
		return nil, errors.New("naive: failed to dispatch request to ", dest).Base(err)
	}
	return link, nil
}

// interruptOnDone 在 ctx 结束时中断 link 的两端,叫醒卡在上面的读写。返回的函数立即中断,只会执行一次。
func interruptOnDone(ctx context.Context, link *transport.Link) func() {
	interrupt := sync.OnceFunc(func() {
		common.Interrupt(link.Reader)
		common.Interrupt(link.Writer)
	})
	context.AfterFunc(ctx, interrupt)
	return interrupt
}

// uotVersion 识别 sing 的 UDP over TCP 魔术域名,返回协议版本;普通目标返回 0。
func uotVersion(dest net.Destination) int {
	if !dest.Address.Family().IsDomain() {
		return 0
	}
	switch strings.ToLower(dest.Address.Domain()) {
	case uot.MagicAddress:
		return uot.Version
	case uot.LegacyMagicAddress:
		return uot.LegacyVersion
	}
	return 0
}
