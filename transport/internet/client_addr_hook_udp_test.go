package internet

import (
	"net"
	"testing"
)

type fakeUDPAddrHook struct{ calls int }

func (f *fakeUDPAddrHook) ResolveUDP(remote *net.UDPAddr, localPort int) (*net.UDPAddr, bool) {
	f.calls++
	if remote.Port == 40000 && localPort == 443 {
		return &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 54321}, true
	}
	return nil, false
}

func TestResolveUDPClientAddr(t *testing.T) {
	prev := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 40000}
	// 没注册钩子
	RegisterUDPClientAddrHook(nil)
	if _, ok := ResolveUDPClientAddr(prev, 443); ok {
		t.Fatal("没有钩子时不该查到")
	}
	h := &fakeUDPAddrHook{}
	RegisterUDPClientAddrHook(h)
	defer RegisterUDPClientAddrHook(nil)
	a, ok := ResolveUDPClientAddr(prev, 443)
	if !ok || a.String() != "198.51.100.7:54321" {
		t.Fatalf("应查到真实客户端: %v %v", a, ok)
	}
	if _, ok := ResolveUDPClientAddr(&net.UDPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 40001}, 443); ok {
		t.Fatal("别的流不该查到")
	}
	// 不是 UDP 地址、端口不对:不问宿主
	n := h.calls
	if _, ok := ResolveUDPClientAddr(&net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 40000}, 443); ok {
		t.Fatal("TCP 地址不该查到")
	}
	if _, ok := ResolveUDPClientAddr(prev, 0); ok {
		t.Fatal("没有本机端口不该查到")
	}
	if h.calls != n {
		t.Fatal("这两种情况不该调用宿主")
	}
}
