package conf

import (
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/proxy/mieru"
	"google.golang.org/protobuf/proto"
)

type MieruUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Level    byte   `json:"level"`
	Email    string `json:"email"`
}

type MieruServerConfig struct {
	Users     []*MieruUser `json:"users"`
	Transport string       `json:"transport"`
}

func (c *MieruServerConfig) Build() (proto.Message, error) {
	cfg := &mieru.ServerConfig{
		Users:     make([]*protocol.User, 0, len(c.Users)),
		Transport: c.Transport,
	}
	for _, u := range c.Users {
		if u.Username == "" || u.Password == "" {
			return nil, errors.New("MIERU: user username and password are required")
		}
		cfg.Users = append(cfg.Users, &protocol.User{
			Level: uint32(u.Level),
			Email: u.Email,
			Account: serial.ToTypedMessage(&mieru.Account{
				Username: u.Username,
				Password: u.Password,
			}),
		})
	}
	return cfg, nil
}

type MieruClientConfig struct {
	Address   *Address `json:"address"`
	Port      uint16   `json:"port"`
	Username  string   `json:"username"`
	Password  string   `json:"password"`
	Transport string   `json:"transport"`
	Level     uint32   `json:"level"`
	Email     string   `json:"email"`
}

func (c *MieruClientConfig) Build() (proto.Message, error) {
	if c.Address == nil || c.Port == 0 || c.Username == "" || c.Password == "" {
		return nil, errors.New("MIERU: address, port, username and password are required")
	}
	transport := strings.ToLower(strings.TrimSpace(c.Transport))
	if transport == "" {
		transport = "tcp"
	}
	if transport != "tcp" && transport != "udp" {
		return nil, errors.New("MIERU: transport must be tcp or udp")
	}
	return &mieru.ClientConfig{Transport: transport, Server: &protocol.ServerEndpoint{
		Address: c.Address.Build(), Port: uint32(c.Port),
		User: &protocol.User{Level: c.Level, Email: c.Email, Account: serial.ToTypedMessage(&mieru.Account{Username: c.Username, Password: c.Password})},
	}}, nil
}
