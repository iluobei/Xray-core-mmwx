package conf

import (
	"net/url"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/naive"
	"google.golang.org/protobuf/proto"
)

type NaiveUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Level    byte   `json:"level"`
	Email    string `json:"email"`
}

// NaiveFallback 是伪装站,字段名与 hysteria 的 masquerade(proxy 类型)相同。
type NaiveFallback struct {
	Url         string `json:"url"`
	RewriteHost bool   `json:"rewriteHost"`
	XForwarded  bool   `json:"xForwarded"`
	Insecure    bool   `json:"insecure"`
}

type NaiveServerConfig struct {
	Users    []*NaiveUser   `json:"users"`
	Fallback *NaiveFallback `json:"fallback"`
	// Network 给以后的 HTTP/3 留位置,目前只能不写或写 "tcp"。
	Network *NetworkList `json:"network"`
}

func (c *NaiveServerConfig) Build() (proto.Message, error) {
	for _, network := range c.Network.Build() {
		if network != net.Network_TCP {
			return nil, errors.New(`NAIVE: only network "tcp" is supported, HTTP/3 (QUIC) is not implemented`)
		}
	}
	cfg := &naive.ServerConfig{Users: make([]*protocol.User, 0, len(c.Users))}
	for _, u := range c.Users {
		if u.Username == "" || u.Password == "" {
			return nil, errors.New("NAIVE: user username and password are required")
		}
		if strings.Contains(u.Username, ":") {
			// Basic 认证以第一个冒号分隔用户名和密码。
			return nil, errors.New("NAIVE: username must not contain ':' : ", u.Username)
		}
		cfg.Users = append(cfg.Users, &protocol.User{
			Level: uint32(u.Level),
			Email: u.Email,
			Account: serial.ToTypedMessage(&naive.Account{
				Username: u.Username,
				Password: u.Password,
			}),
		})
	}
	if len(cfg.Users) == 0 {
		return nil, errors.New("NAIVE: at least one user is required")
	}
	if f := c.Fallback; f != nil {
		u, err := url.Parse(f.Url)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, errors.New("NAIVE: fallback.url must be an http:// or https:// address: ", f.Url)
		}
		cfg.Fallback = &naive.Fallback{
			Url:         f.Url,
			RewriteHost: f.RewriteHost,
			XForwarded:  f.XForwarded,
			Insecure:    f.Insecure,
		}
	}
	return cfg, nil
}

// checkNaiveStream 要求 naive 入站跑在普通的 TLS over TCP 上。它自己就是 HTTPS 服务端:没有 TLS 凭据会明文
// 传输,REALITY 的客户端(官方 naive)不支持,ws / grpc / xhttp 之类再包一层也没有客户端认得。
func checkNaiveStream(s *StreamConfig) error {
	security := ""
	if s != nil {
		security = strings.ToLower(s.Security)
	}
	switch security {
	case "tls":
	case "reality":
		return errors.New(`NAIVE: REALITY is not supported, set streamSettings.security to "tls"`)
	default:
		return errors.New(`NAIVE: TLS is required, set streamSettings.security to "tls" with a certificate`)
	}
	if s.Network != nil {
		if network, err := s.Network.Build(); err != nil || network != "tcp" {
			return errors.New(`NAIVE: streamSettings.network must be "raw" (tcp), not `, string(*s.Network))
		}
	}
	if s.TLSSettings != nil && s.TLSSettings.ALPN != nil && len(*s.TLSSettings.ALPN) > 0 {
		for _, alpn := range *s.TLSSettings.ALPN {
			if alpn == "h2" || alpn == "http/1.1" {
				return nil
			}
		}
		return errors.New(`NAIVE: tlsSettings.alpn must include "h2" or "http/1.1"`)
	}
	return nil
}
