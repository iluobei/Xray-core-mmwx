// Package xwan 是 xwan 协议的传输层:一条 QUIC 连接上的 HTTP/3 认证、TCP 连接和 UDP 会话。协议本身在 engine/,
// 格式见 mmw-d1-v10/xwan/DESIGN.md;engine/ 是用那里的 copy.sh 复制过来的,不要直接改。
//
// 设置和 hysteria 相同(伪装站、UDP 空闲时间),类型直接用 hysteria.Config;限速、窗口、混淆和端口跳跃在 finalmask 里。
// quicParams 里的 congestion 只管客户端上传(brutalUp 和对端的 brutalDown 都写了用 Brutal,否则 BBR);下载的速率由
// 协议自己找,brutalUp(服务端)和 brutalDown(客户端)是上限,不写就不限。
package xwan

import (
	"context"
	"runtime"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/hysteria"
	engine "github.com/xtls/xray-core/transport/internet/xwan/engine"
)

const protocolName = "xwan"

type targetKey struct{}

// ContextWithTarget 告诉 Dial 要连哪个目标:TCP 目标得到 *engine.ClientConn,UDP 目标得到 *PacketConn。
func ContextWithTarget(ctx context.Context, target net.Destination) context.Context {
	return context.WithValue(ctx, targetKey{}, target)
}

func quicConfig(p *internet.QuicParams) *quic.Config {
	c := engine.QUICConfig()
	set := func(to *uint64, v uint64) {
		if v != 0 {
			*to = v
		}
	}
	set(&c.InitialStreamReceiveWindow, p.InitStreamReceiveWindow)
	set(&c.MaxStreamReceiveWindow, p.MaxStreamReceiveWindow)
	set(&c.InitialConnectionReceiveWindow, p.InitConnReceiveWindow)
	set(&c.MaxConnectionReceiveWindow, p.MaxConnReceiveWindow)
	if p.MaxIdleTimeout != 0 {
		c.MaxIdleTimeout = time.Duration(p.MaxIdleTimeout) * time.Second
	}
	if p.MaxIncomingStreams != 0 {
		c.MaxIncomingStreams = p.MaxIncomingStreams
	}
	c.KeepAlivePeriod = time.Duration(p.KeepAlivePeriod) * time.Second
	c.DisablePathMTUDiscovery = p.DisablePathMtuDiscovery || runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"
	c.MaxDatagramFrameSize = hysteria.MaxDatagramFrameSize
	return c
}

func init() {
	common.Must(internet.RegisterProtocolConfigCreator(protocolName, func() any {
		return &hysteria.Config{UdpIdleTimeout: 60}
	}))
}
