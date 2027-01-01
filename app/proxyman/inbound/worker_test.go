package inbound

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
)

func TestDirectTCPSocketExcludesRewrittenSources(t *testing.T) {
	gateway := net.TCPDestination(net.LocalHostIP, 63148)
	for _, tc := range []struct {
		name    string
		gateway net.Destination
		stream  *internet.MemoryStreamConfig
		want    bool
	}{
		{"default TCP", gateway, nil, true},
		{"Unix socket", net.Destination{}, nil, false},
		{"websocket", gateway, &internet.MemoryStreamConfig{ProtocolName: "websocket"}, false},
		{"transparent", gateway, &internet.MemoryStreamConfig{ProtocolName: "raw", SocketSettings: &internet.SocketConfig{ReceiveOriginalDestAddress: true}}, false},
		{"transport accepts PROXY headers", gateway, &internet.MemoryStreamConfig{
			ProtocolName: "raw", ProtocolSettings: &raw.Config{AcceptProxyProtocol: true},
		}, false},
		{"trusted relay", gateway, &internet.MemoryStreamConfig{
			ProtocolName: "raw", SocketSettings: &internet.SocketConfig{TrustedProxyProtocolSources: []string{"192.0.2.9"}},
		}, false},
		{"TLS over direct TCP", gateway, &internet.MemoryStreamConfig{ProtocolName: "raw", SecurityType: "tls"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := directTCPSocket(tc.gateway, tc.stream); got != tc.want {
				t.Fatalf("eligible = %t, want %t", got, tc.want)
			}
		})
	}
}
