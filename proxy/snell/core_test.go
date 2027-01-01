package snell_test

import (
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/freedom"
	"github.com/xtls/xray-core/proxy/snell"
	"google.golang.org/protobuf/proto"
	"testing"
)

// freedomDispatcher 起一个只有「分发器 + freedom 出站」的实例,返回它的分发器。
func init() {
	snell.TestFreedomDispatcherFactory = func(t *testing.T) routing.Dispatcher {
		t.Helper()
		cfgBytes, err := proto.Marshal(&core.Config{
			App: []*serial.TypedMessage{
				serial.ToTypedMessage(&dispatcher.Config{}),
				serial.ToTypedMessage(&proxyman.InboundConfig{}),
				serial.ToTypedMessage(&proxyman.OutboundConfig{}),
			},
			Outbound: []*core.OutboundHandlerConfig{
				{ProxySettings: serial.ToTypedMessage(&freedom.Config{})},
			},
		})
		if err != nil {
			t.Fatalf("marshal config: %v", err)
		}
		instance, err := core.StartInstance("protobuf", cfgBytes)
		if err != nil {
			t.Fatalf("start instance: %v", err)
		}
		t.Cleanup(func() { _ = instance.Close() })
		return instance.Dispatcher
	}

}
