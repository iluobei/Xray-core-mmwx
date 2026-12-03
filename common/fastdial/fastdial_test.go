package fastdial

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeGuard 拨号行为由 behave 决定;clock 手动推进。
func fakeGuard(t *testing.T, behave func(ctx context.Context) (net.Conn, error)) (*Guard, *atomic.Int32, *time.Time) {
	t.Helper()
	calls := &atomic.Int32{}
	now := time.Unix(1_000_000, 0)
	g := New(50*time.Millisecond, 2*time.Second)
	g.now = func() time.Time { return now }
	g.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		calls.Add(1)
		return behave(ctx)
	}
	return g, calls, &now
}

// 黑洞:一直等到拨号超时
func blackhole(ctx context.Context) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func okConn(context.Context) (net.Conn, error) {
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

// 目标不回应:第一次等到超时,窗口内后续拨号不再真的去拨;窗口过了只放一条去试。
func TestTimeoutThenFastFail(t *testing.T) {
	g, calls, now := fakeGuard(t, blackhole)
	ctx := context.Background()

	start := time.Now()
	if _, err := g.DialContext(ctx, "tcp", "192.0.2.1:443"); err == nil || errors.Is(err, ErrFastFail) {
		t.Fatalf("第一次应该是真实的超时错误, got %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("拨号没有按超时返回: %v", d)
	}
	for i := 0; i < 100; i++ {
		if _, err := g.DialContext(ctx, "tcp", "192.0.2.1:443"); !errors.Is(err, ErrFastFail) {
			t.Fatalf("窗口内第 %d 次应快速失败, got %v", i, err)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("窗口内只应真实拨 1 次, got %d", n)
	}

	*now = now.Add(2*time.Second + time.Millisecond) // 窗口过了
	if _, err := g.DialContext(ctx, "tcp", "192.0.2.1:443"); errors.Is(err, ErrFastFail) {
		t.Fatal("窗口过后应放一条去试")
	}
	if _, err := g.DialContext(ctx, "tcp", "192.0.2.1:443"); !errors.Is(err, ErrFastFail) {
		t.Fatalf("试探又超时后应重新计窗, got %v", err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("应共真实拨 2 次, got %d", n)
	}
}

// 窗口过后只放一条:并发的其它拨号仍快速失败(试探那条还在拨)。
func TestOnlyOneProbeAfterWindow(t *testing.T) {
	g, _, now := fakeGuard(t, blackhole)
	tg := g.target("tcp", "x:1")
	tg.failAt.Store(now.UnixNano())
	later := now.Add(3 * time.Second).UnixNano()
	if !tg.allow(later, int64(2*time.Second)) {
		t.Fatal("第一条应放行")
	}
	if tg.allow(later, int64(2*time.Second)) {
		t.Fatal("同一时刻第二条不应放行")
	}
}

// 目标拨通后解除快速失败。
func TestSuccessClears(t *testing.T) {
	fail := atomic.Bool{}
	fail.Store(true)
	g, _, now := fakeGuard(t, func(ctx context.Context) (net.Conn, error) {
		if fail.Load() {
			return blackhole(ctx)
		}
		return okConn(ctx)
	})
	ctx := context.Background()
	_, _ = g.DialContext(ctx, "tcp", "a:443")
	fail.Store(false)
	*now = now.Add(3 * time.Second)
	c, err := g.DialContext(ctx, "tcp", "a:443")
	if err != nil {
		t.Fatalf("目标恢复后应拨通: %v", err)
	}
	_ = c.Close()
	c, err = g.DialContext(ctx, "tcp", "a:443") // 同一时刻再拨:已解除,不该快速失败
	if err != nil {
		t.Fatalf("拨通后应解除快速失败: %v", err)
	}
	_ = c.Close()
}

// 拒绝(RST)立刻返回,不触发快速失败:偶发一次拒绝不能让所有连接陪着失败。
func TestRefusedDoesNotFastFail(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
	g, calls, _ := fakeGuard(t, func(context.Context) (net.Conn, error) { return nil, refused })
	for i := 0; i < 5; i++ {
		if _, err := g.DialContext(context.Background(), "tcp", "a:443"); errors.Is(err, ErrFastFail) {
			t.Fatalf("拒绝不应触发快速失败(第 %d 次)", i)
		}
	}
	if n := calls.Load(); n != 5 {
		t.Fatalf("每次都应真实拨号, got %d", n)
	}
}

// 调用方自己的 ctx 先结束(客户端走了)不算目标超时。
func TestCallerCancelNotCounted(t *testing.T) {
	g, calls, _ := fakeGuard(t, blackhole)
	g.timeout = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := g.DialContext(ctx, "tcp", "a:443"); err == nil {
		t.Fatal("应返回取消错误")
	}
	g.timeout = 10 * time.Millisecond
	if _, err := g.DialContext(context.Background(), "tcp", "a:443"); errors.Is(err, ErrFastFail) {
		t.Fatal("调用方取消不应触发快速失败")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("应真实拨 2 次, got %d", n)
	}
}

// 不同目标互不影响;network 不同也算不同目标。
func TestTargetsIndependent(t *testing.T) {
	g, _, _ := fakeGuard(t, blackhole)
	_, _ = g.DialContext(context.Background(), "tcp", "a:443")
	if _, err := g.DialContext(context.Background(), "tcp", "a:443"); !errors.Is(err, ErrFastFail) {
		t.Fatal("a 应快速失败")
	}
	g.timeout = time.Millisecond
	if _, err := g.DialContext(context.Background(), "tcp", "b:443"); errors.Is(err, ErrFastFail) {
		t.Fatal("b 不应受 a 影响")
	}
	if _, err := g.DialContext(context.Background(), "unix", "a:443"); errors.Is(err, ErrFastFail) {
		t.Fatal("network 不同应是不同目标")
	}
}

// 真实网络:本机一个 accept 正常的监听,经 Default 拨得通。
func TestDefaultRealDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
	}()
	c, err := DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("拨本机监听失败: %v", err)
	}
	_ = c.Close()
}
