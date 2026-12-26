package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/xwan"
)

func TestXwanInbound(t *testing.T) {
	const (
		users  = `"clients":[{"auth":"p","email":"e@x","level":1}]`
		stream = `"streamSettings":{"network":"xwan","security":"tls"}`
	)
	build := func(protocol, settings, stream string) (any, error) {
		raw := `{"protocol":"` + protocol + `","port":443,"settings":{` + settings + `}`
		if stream != "" {
			raw += "," + stream
		}
		config := new(InboundDetourConfig)
		if err := json.Unmarshal([]byte(raw+"}"), config); err != nil {
			return nil, err
		}
		handler, err := config.Build()
		if err != nil {
			return nil, err
		}
		return handler.ProxySettings.GetInstance()
	}

	for _, s := range []string{
		stream,
		`"streamSettings":{"method":"xwan","security":"TLS","xwanSettings":{"masquerade":{"type":"404"}},"finalmask":{"udp":[{"type":"salamander","settings":{"password":"p"}}]}}`,
		`"streamSettings":{"network":"xwan","security":"tls","finalmask":{"udp":[{"type":"xwan","settings":{"mode":"quic","password":"p"}}]}}`,
	} {
		c, err := build("xwan", users, s)
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		if u := c.(*xwan.ServerConfig).Users; len(u) != 1 || u[0].Email != "e@x" || u[0].Level != 1 {
			t.Errorf("%s: %v", s, c)
		}
	}

	for _, c := range []struct{ protocol, settings, stream, want string }{
		{"xwan", users, ``, "streamSettings.network"},
		{"xwan", users, `"streamSettings":{"security":"tls"}`, "streamSettings.network"},
		{"xwan", users, `"streamSettings":{"network":"hysteria","security":"tls"}`, "streamSettings.network"},
		{"xwan", users, `"streamSettings":{"network":"xwan"}`, "TLS is required"},
		{"xwan", `"clients":[{"email":"e"}]`, stream, "auth is required"},
		{"xwan", users, `"streamSettings":{"network":"xwan","security":"tls","xwanSettings":{"udpIdleTimeout":1}}`, "UdpIdleTimeout"},
		{"xwan", users, `"streamSettings":{"network":"xwan","security":"tls","finalmask":{"udp":[{"type":"xwan","settings":{"mode":"what","password":"p"}}]}}`, "no such kind"},
		{"xwan", users, `"streamSettings":{"network":"xwan","security":"tls","finalmask":{"udp":[{"type":"xwan","settings":{"mode":"quic"}}]}}`, "needs a password"},
		{"trojan", `"clients":[{"password":"p"}]`, stream, "only be used by the xwan inbound"},
	} {
		if _, err := build(c.protocol, c.settings, c.stream); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s %s: 得到 %v,应提到 %q", c.protocol, c.settings, c.stream, err, c.want)
		}
	}
}
