package inbound

import (
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/tcp"
)

func TestDirectTCPSocketExcludesRewrittenSources(t *testing.T) {
	for _, tc := range []struct {
		name   string
		worker tcpWorker
		want   bool
	}{
		{"default TCP", tcpWorker{port: 63148}, true},
		{"Unix socket", tcpWorker{}, false},
		{"websocket", tcpWorker{port: 63148, stream: &internet.MemoryStreamConfig{ProtocolName: "websocket"}}, false},
		{"transparent", tcpWorker{port: 63148, recvOrigDest: true}, false},
		{"transport accepts PROXY headers", tcpWorker{port: 63148, stream: &internet.MemoryStreamConfig{
			ProtocolName: "tcp", ProtocolSettings: &tcp.Config{AcceptProxyProtocol: true},
		}}, false},
		{"trusted relay", tcpWorker{port: 63148, stream: &internet.MemoryStreamConfig{
			ProtocolName: "tcp", SocketSettings: &internet.SocketConfig{TrustedProxyProtocolSources: []string{"192.0.2.9"}},
		}}, false},
		{"TLS over direct TCP", tcpWorker{port: 63148, stream: &internet.MemoryStreamConfig{ProtocolName: "tcp", SecurityType: "tls"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.worker.directTCPSocket(); got != tc.want {
				t.Fatalf("eligible = %t, want %t", got, tc.want)
			}
		})
	}
}
