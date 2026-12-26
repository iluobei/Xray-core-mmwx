package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/xwan"
	"google.golang.org/protobuf/proto"
)

// XwanServerConfig 的用户和 hysteria 的一样:密码在 auth 里。
type XwanServerConfig struct {
	Users   []*HysteriaUserConfig `json:"users"`
	Clients []*HysteriaUserConfig `json:"clients"`
}

func (c *XwanServerConfig) Build() (proto.Message, error) {
	users := c.Users
	if c.Clients != nil {
		users = c.Clients
	}
	config := new(xwan.ServerConfig)
	for _, u := range users {
		if u.Auth == "" {
			return nil, errors.New("XWAN: user auth is required")
		}
		config.Users = append(config.Users, &protocol.User{
			Email:   u.Email,
			Level:   u.Level,
			Account: serial.ToTypedMessage(&account.Account{Auth: u.Auth}),
		})
	}
	return config, nil
}

type XwanClientConfig struct {
	Address *Address `json:"address"`
	Port    uint16   `json:"port"`
}

func (c *XwanClientConfig) Build() (proto.Message, error) {
	if c.Address == nil || c.Port == 0 {
		return nil, errors.New("XWAN: address and port are required")
	}
	return &xwan.ClientConfig{Server: &protocol.ServerEndpoint{Address: c.Address.Build(), Port: uint32(c.Port)}}, nil
}

// checkXwanStream 要求 xwan 用它自己的传输和 TLS:客户端靠 HTTP/3 认证,没有别的跑法。
func checkXwanStream(s *StreamConfig) error {
	if s == nil || s.Network == nil {
		return errors.New(`XWAN: set streamSettings.network to "xwan"`)
	}
	if network, err := s.Network.Build(); err != nil || network != "xwan" {
		return errors.New(`XWAN: streamSettings.network must be "xwan", not `, string(*s.Network))
	}
	if strings.ToLower(s.Security) != "tls" {
		return errors.New(`XWAN: TLS is required, set streamSettings.security to "tls"`)
	}
	return nil
}
