package conf_test

import (
	"encoding/json"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/mieru"
	"testing"
)

func TestMieruOutbound(t *testing.T) {
	for _, test := range []struct{ raw, want string }{
		{`{"address":"example.test","port":443,"username":"user","password":"pass"}`, "tcp"},
		{`{"address":"example.test","port":443,"username":"user","password":"pass","transport":"UDP"}`, "udp"},
		{`{"address":"example.test","port":443,"username":"user","password":"pass","transport":"quic"}`, ""},
		{`{"address":"example.test","port":0,"username":"user","password":"pass"}`, ""},
		{`{"address":"example.test","port":443,"password":"pass"}`, ""},
	} {
		var cfg conf.MieruClientConfig
		if err := json.Unmarshal([]byte(test.raw), &cfg); err != nil {
			t.Fatal(err)
		}
		v, err := cfg.Build()
		if test.want == "" {
			if err == nil {
				t.Fatal("invalid settings accepted")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		out := v.(*mieru.ClientConfig)
		if out.Transport != test.want || out.Server.Port != 443 {
			t.Fatal("lost carrier or port")
		}
	}
}
