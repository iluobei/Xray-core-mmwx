package conf_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

func TestReplayedPrefixOnlyForManagedTCPMembers(t *testing.T) {
	for _, protocol := range []string{"vless", "trojan"} {
		for _, tc := range []struct {
			tag, addr, network  string
			marked, trust, want bool
		}{
			{"shared-" + protocol + "-test", "127.0.0.1", "tcp", true, true, true},
			{"site", "127.0.0.1", "tcp", true, true, false},
			{"shared-" + protocol + "-test", "0.0.0.0", "tcp", true, true, false},
			{"shared-" + protocol + "-test", "127.0.0.1", "tcp", false, true, false},
			{"shared-" + protocol + "-test", "127.0.0.1", "tcp", true, false, false},
			{"shared-" + protocol + "-test", "127.0.0.1", "ws", true, true, false},
		} {
			var c conf.InboundDetourConfig
			cfg := fmt.Sprintf(`{"tag":%q,"listen":%q,"port":55555,"protocol":%q,"mmwxFallbackTarget":%t,"settings":{"decryption":"none","fallbacks":[{"dest":1234}]},"streamSettings":{"network":%q,"security":"none","sockopt":{"trustLoopbackProxyProtocol":%t}}}`, tc.tag, tc.addr, protocol, tc.marked, tc.network, tc.trust)
			if err := json.Unmarshal([]byte(cfg), &c); err != nil {
				t.Fatal(err)
			}
			built, err := c.Build()
			if err != nil {
				t.Fatal(err)
			}
			v, err := built.ProxySettings.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			if v.(interface{ GetReplayedPrefix() bool }).GetReplayedPrefix() != tc.want {
				t.Fatalf("%s: %+v", protocol, tc)
			}
		}
	}
}
