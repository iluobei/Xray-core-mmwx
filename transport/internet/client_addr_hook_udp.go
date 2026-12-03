package internet

import (
	"net"
	"sync/atomic"
)

// 宿主(mmw-agent)提供「UDP 流的真实客户端地址」的钩子 —— 转发链 UDP 透传(UOA):
// 入口在流的头几个包尾部追加标记(客户端地址 + 端口 + 链密钥),中间跳原样转发,出口 agent 的 tc eBPF
// 只认「链上的服务器 + 密钥」,把标记剥掉并按(上一跳地址, 上一跳端口, 本机端口)记下客户端地址。
// 监听哪些端口、信哪些来源、认哪些密钥都由宿主自己管(主控直接下发给 agent,不经 xray 配置),
// xray 这边只在一条 UDP 流 / 一条 QUIC 连接建立时查一次,查到就把入站来源换成真实客户端;
// 回包照旧发给上一跳,不受影响。

// UDPClientAddrHook 由宿主实现;没注册 = 不启用。
type UDPClientAddrHook interface {
	// ResolveUDP 按「上一跳地址:端口 + 本机监听端口」查这条流的真实客户端地址;查不到返回 false。
	ResolveUDP(remote *net.UDPAddr, localPort int) (*net.UDPAddr, bool)
}

var udpClientAddrHook atomic.Value // holds udpClientAddrHookBox

type udpClientAddrHookBox struct{ h UDPClientAddrHook }

// RegisterUDPClientAddrHook 宿主启动时调用一次;传 nil 取消。
func RegisterUDPClientAddrHook(h UDPClientAddrHook) {
	udpClientAddrHook.Store(udpClientAddrHookBox{h: h})
}

// ResolveUDPClientAddr 查一条 UDP 流的真实客户端地址;没有钩子、remote 不是 UDP 地址或查不到时返回 false。
func ResolveUDPClientAddr(remote net.Addr, localPort int) (*net.UDPAddr, bool) {
	b, _ := udpClientAddrHook.Load().(udpClientAddrHookBox)
	if b.h == nil || localPort <= 0 {
		return nil, false
	}
	ra, ok := remote.(*net.UDPAddr)
	if !ok || ra == nil {
		return nil, false
	}
	a, ok := b.h.ResolveUDP(ra, localPort)
	if !ok || a == nil {
		return nil, false
	}
	return a, true
}
