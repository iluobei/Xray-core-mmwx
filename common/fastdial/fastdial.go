// Package fastdial 给「每条入站连接都要拨一次的固定目标」加拨号超时和快速失败:
// REALITY 的伪装目标(dest)、VLESS / Trojan 的回落目标。
//
// 这几处原来都用零值 net.Dialer:目标不回 SYN 时,一次拨号要等系统把 SYN 重传完(约 127 秒、
// 共 7 个 SYN)才放弃。入站每来一条连接(正常用户、扫描器、主动探测)就多一条这样的拨号,
// 回落外面还包了 5 次重试 —— 节点每秒进来几十条连接,就是每秒几百个 SYN 打向一个不回应的目标。
//
// 现在每次拨号最多 Timeout;某个目标拨号超时后 Window 内,拨同一目标直接返回 ErrFastFail;
// 窗口过了只放一条去试(把失败时刻刷新成现在,并发的其它拨号仍快速失败),拨通就解除。
// 只认超时:目标拒绝(RST)本来就立刻返回、不会堆积,不必拦,免得一次偶发拒绝让所有连接陪着失败。
package fastdial

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// Timeout 单次拨号上限。伪装目标 / 回落目标正常都在一两秒内握手。
	Timeout = 8 * time.Second
	// Window 某目标拨号超时后,这么久内拨它直接失败。
	Window = 2 * time.Second
)

// ErrFastFail 目标刚拨超时,这次没去拨。
var ErrFastFail = errors.New("fastdial: destination timed out recently, not dialing")

// Guard 按 network+地址记每个目标最近一次拨号超时的时刻。
type Guard struct {
	timeout time.Duration
	window  time.Duration
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	now     func() time.Time

	targets sync.Map // network + "|" + addr -> *target
}

type target struct {
	failAt atomic.Int64 // 最近一次超时的 UnixNano;0 = 没有
}

// New 建一个 Guard。
func New(timeout, window time.Duration) *Guard {
	var d net.Dialer
	return &Guard{timeout: timeout, window: window, dial: d.DialContext, now: time.Now}
}

// Default 进程内共用的 Guard。
var Default = New(Timeout, Window)

// DialContext 用 Default 拨号,签名同 net.Dialer.DialContext。
func DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return Default.DialContext(ctx, network, addr)
}

// DialContext 拨 addr;目标刚超时过就直接返回 ErrFastFail。
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	t := g.target(network, addr)
	if !t.allow(g.now().UnixNano(), int64(g.window)) {
		return nil, ErrFastFail
	}
	dctx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel() // 只管建连阶段:连上之后 ctx 结束不影响连接
	conn, err := g.dial(dctx, network, addr)
	if err != nil {
		// 调用方自己的 ctx 先结束(客户端走了)不算目标的错
		if ctx.Err() == nil && isTimeout(err) {
			t.failAt.Store(g.now().UnixNano())
		}
		return nil, err
	}
	if t.failAt.Load() != 0 {
		t.failAt.Store(0) // 拨通了:解除快速失败
	}
	return conn, nil
}

func (g *Guard) target(network, addr string) *target {
	key := network + "|" + addr
	if v, ok := g.targets.Load(key); ok {
		return v.(*target)
	}
	v, _ := g.targets.LoadOrStore(key, &target{})
	return v.(*target)
}

// allow 上次超时后 window 内不放行;窗口过了只放一条(CAS 刷新失败时刻),其余仍快速失败。
func (t *target) allow(now, window int64) bool {
	at := t.failAt.Load()
	if at == 0 {
		return true
	}
	if now-at < window {
		return false
	}
	return t.failAt.CompareAndSwap(at, now)
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
