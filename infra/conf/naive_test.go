package conf_test

import (
	"encoding/json"
	"strings"
	"testing"

	. "github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/naive"
)

func TestNaiveInbound(t *testing.T) {
	const (
		users = `"users":[{"username":"u","password":"p","email":"e@x","level":1}]`
		tls   = `"streamSettings":{"security":"tls"}`
	)
	build := func(settings, stream string) (*naive.ServerConfig, error) {
		raw := `{"protocol":"naive","port":443,"settings":{` + settings + `}`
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
		message, err := handler.ProxySettings.GetInstance()
		if err != nil {
			t.Fatal(err)
		}
		return message.(*naive.ServerConfig), nil
	}

	for _, stream := range []string{
		tls,
		`"streamSettings":{"security":"tls","network":"raw"}`,
		`"streamSettings":{"security":"TLS","network":"tcp","tlsSettings":{"alpn":["h2","http/1.1"]}}`,
		`"streamSettings":{"security":"tls","method":"raw","tlsSettings":{"alpn":["http/1.1"]}}`,
	} {
		c, err := build(users+`,"network":"tcp","fallback":{"url":"http://127.0.0.1:8080","rewriteHost":true}`, stream)
		if err != nil {
			t.Errorf("%s: %v", stream, err)
			continue
		}
		if len(c.Users) != 1 || c.Users[0].Email != "e@x" || c.Users[0].Level != 1 || c.Fallback.Url != "http://127.0.0.1:8080" || !c.Fallback.RewriteHost {
			t.Errorf("%s: %v", stream, c)
		}
	}

	for _, c := range []struct{ settings, stream, want string }{
		{users, ``, "TLS is required"},
		{users, `"streamSettings":{"network":"tcp"}`, "TLS is required"},
		{users, `"streamSettings":{"security":"reality","realitySettings":{"target":"example.com:443","serverNames":["example.com"],"privateKey":"MMX7m0Mj3faUstoEm5NBdegeXkHG6XB78xzBv2n3ZUA","shortIds":[""]}}`, "REALITY is not supported"},
		{users, `"streamSettings":{"security":"tls","network":"ws"}`, "streamSettings.network"},
		{users, `"streamSettings":{"security":"tls","network":"grpc"}`, "streamSettings.network"},
		{users, `"streamSettings":{"security":"tls","tlsSettings":{"alpn":["h3"]}}`, "alpn"},
		{users + `,"network":"tcp,udp"`, tls, "HTTP/3"},
		{users + `,"fallback":{"url":"127.0.0.1:8080"}`, tls, "fallback.url"},
		{`"users":[]`, tls, "at least one user"},
		{`"users":[{"username":"u","email":"e"}]`, tls, "username and password"},
		{`"users":[{"username":"a:b","password":"p"}]`, tls, "':'"},
	} {
		if _, err := build(c.settings, c.stream); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %s: 得到 %v,应提到 %q", c.settings, c.stream, err, c.want)
		}
	}
}
