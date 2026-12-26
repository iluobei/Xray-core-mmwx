package xwan_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	gonet "net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/inbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/hysteria/account"
)

const testServer = `{
  "log": {"loglevel": "warning"},
  "stats": {},
  "policy": {"levels": {"0": {"statsUserUplink": true, "statsUserDownlink": true}}, "system": {"statsInboundUplink": true, "statsInboundDownlink": true}},
  "inbounds": [{
    "tag": "in", "listen": "127.0.0.1", "port": %d, "protocol": "xwan",
    "settings": {"clients": [{"auth": "secret", "email": "e@x"}]},
    "streamSettings": {"network": "xwan", "security": "tls", "tlsSettings": {"certificates": [%s]},
      "xwanSettings": {"udpIdleTimeout": 2, "masquerade": {"type": "string", "content": "site"}} %s}
  }],
  "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.1"]}]}}]
}`

const testClient = `{
  "log": {"loglevel": "warning"},
  "outbounds": [{
    "protocol": "xwan", "settings": {"address": "127.0.0.1", "port": %d},
    "streamSettings": {"network": "xwan", "security": "tls", "tlsSettings": {"serverName": "www.example.com", "pinnedPeerCertSha256": "%s"},
      "xwanSettings": {"auth": "%s"} %s}
  }]
}`

func startCore(t *testing.T, config string) *core.Instance {
	t.Helper()
	c, err := serial.LoadJSONConfig(strings.NewReader(config))
	if err != nil {
		t.Fatal(err)
	}
	v, err := core.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { v.Close() })
	return v
}

// startPair 起一个服务端和一个连它的客户端,extra 是两边 streamSettings 里另加的内容。
func startPair(t *testing.T, password, extra string) (server, client *core.Instance) {
	s, c := pairConfig(t, password, extra)
	return startCore(t, s), startCore(t, c)
}

func pairConfig(t *testing.T, password, extra string) (server, client string) {
	probe, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*gonet.UDPAddr).Port
	probe.Close()
	c, hash := cert.MustGenerate(nil, cert.CommonName("www.example.com"), cert.DNSNames("www.example.com"))
	certPEM, keyPEM := c.ToPEM()
	pair, _ := json.Marshal(map[string][]string{"certificate": strings.Split(string(certPEM), "\n"), "key": strings.Split(string(keyPEM), "\n")})
	return fmt.Sprintf(testServer, port, pair, extra), fmt.Sprintf(testClient, port, hex.EncodeToString(hash[:]), password, extra)
}

func echoTCP(t *testing.T) net.Destination {
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				io.Copy(c, c)
				c.Close()
			}()
		}
	}()
	return net.DestinationFromAddr(l.Addr())
}

func echoUDP(t *testing.T) gonet.Addr {
	c, err := gonet.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 65536)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			c.WriteTo(b[:n], from)
		}
	}()
	return c.LocalAddr()
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.NewChaCha8([32]byte{byte(n)}).Read(b)
	return b
}

func tryTCP(client *core.Instance, to net.Destination, size int) error {
	conn, err := core.Dial(context.Background(), client, to)
	if err != nil {
		return err
	}
	defer conn.Close()
	timer := time.AfterFunc(20*time.Second, func() { conn.Close() })
	defer timer.Stop()
	want := randomBytes(size)
	go conn.Write(want)
	got := make([]byte, size)
	if n, err := io.ReadFull(conn, got); err != nil {
		return fmt.Errorf("%d of %d bytes: %w", n, size, err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("wrong data")
	}
	return nil
}

func tryUDP(client *core.Instance, to gonet.Addr, sizes ...int) error {
	conn, err := core.DialUDP(context.Background(), client)
	if err != nil {
		return err
	}
	defer conn.Close()
	timer := time.AfterFunc(20*time.Second, func() { conn.Close() })
	defer timer.Stop()
	b := make([]byte, 65536)
	for _, size := range sizes {
		want := randomBytes(size)
		if _, err := conn.WriteTo(want, to); err != nil {
			return err
		}
		n, from, err := conn.ReadFrom(b)
		if err != nil {
			return fmt.Errorf("%d bytes: %w", size, err)
		}
		if !bytes.Equal(b[:n], want) || from.String() != to.String() {
			return fmt.Errorf("%d bytes from %v instead of %d", n, from, size)
		}
	}
	return nil
}

func counter(v *core.Instance, name string) int64 {
	c := v.GetFeature(stats.ManagerType()).(stats.Manager).GetCounter(name)
	if c == nil {
		return -1
	}
	return c.Value()
}

func TestXwan(t *testing.T) {
	for _, c := range []struct{ name, extra string }{
		{"plain", ""},
		{"rate", `, "finalmask": {"quicParams": {"brutalUp": "100 mbps", "brutalDown": "100 mbps"}}`},
		{"obfs", `, "finalmask": {"udp": [{"type": "salamander", "settings": {"password": "salt"}}]}`},
		{"quic", `, "finalmask": {"udp": [{"type": "xwan", "settings": {"mode": "quic", "password": "salt"}}]}`},
		{"stun", `, "finalmask": {"udp": [{"type": "xwan", "settings": {"mode": "stun", "password": "salt"}}]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			server, client := startPair(t, "secret", c.extra)
			const size = 3 << 20
			if err := tryTCP(client, echoTCP(t), size); err != nil {
				t.Fatal("TCP: ", err)
			}
			if err := tryUDP(client, echoUDP(t), 1, 1200, 1472, 8000); err != nil {
				t.Fatal("UDP: ", err)
			}
			const udp = 1 + 1200 + 1472 + 8000
			for _, name := range []string{"user>>>e@x>>>traffic>>>uplink", "user>>>e@x>>>traffic>>>downlink",
				"inbound>>>in>>>traffic>>>uplink", "inbound>>>in>>>traffic>>>downlink"} {
				if v := counter(server, name); v != size+udp {
					t.Errorf("%s: %d, want %d", name, v, size+udp)
				}
			}
		})
	}
}

// 服务端重启后,客户端发一个包就知道旧连接没了,不用等 30 秒超时。
func TestRestart(t *testing.T) {
	for name, extra := range map[string]string{
		"plain": "",
		"quic":  `, "finalmask": {"udp": [{"type": "xwan", "settings": {"mode": "quic", "password": "p"}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			serverConfig, clientConfig := pairConfig(t, "secret", extra)
			server, client, echo := startCore(t, serverConfig), startCore(t, clientConfig), echoTCP(t)
			if err := tryTCP(client, echo, 1000); err != nil {
				t.Fatal(err)
			}
			server.Close()
			startCore(t, serverConfig)
			begin := time.Now()
			for tryTCP(client, echo, 1000) != nil && time.Since(begin) < 5*time.Second {
			}
			if took := time.Since(begin); took > 5*time.Second {
				t.Errorf("took %v", took)
			}
		})
	}
}

func TestRefused(t *testing.T) {
	_, client := startPair(t, "secret", "")
	l, err := gonet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close() // nobody listens there now
	start := time.Now()
	if err := tryTCP(client, net.DestinationFromAddr(l.Addr()), 10); err == nil {
		t.Error("connected to a closed port")
	}
	if d := time.Since(start); d > 15*time.Second {
		t.Error("took ", d)
	}
	if err := tryTCP(client, echoTCP(t), 10); err != nil {
		t.Error("the next connection: ", err)
	}
}

func TestUsers(t *testing.T) {
	server, client := startPair(t, "other", "")
	to := echoTCP(t)
	if err := tryTCP(client, to, 10); err == nil {
		t.Fatal("a wrong password works")
	}
	handler, err := server.GetFeature(inbound.ManagerType()).(inbound.Manager).GetHandler(context.Background(), "in")
	if err != nil {
		t.Fatal(err)
	}
	users := handler.(proxy.GetInbound).GetInbound().(proxy.UserManager)
	other, err := (&account.Account{Auth: "other"}).AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	if err := users.AddUser(context.Background(), &protocol.MemoryUser{Email: "o@x", Account: other}); err != nil {
		t.Fatal(err)
	}
	if err := tryTCP(client, to, 10); err != nil {
		t.Fatal("after adding the user: ", err)
	}
}
