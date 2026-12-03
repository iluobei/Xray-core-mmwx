package anytls

import (
	"bytes"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

// 出站开 UDP 流时写的 UoT 请求:目标是 IP(v4 / v6)和域名都要能写出来、读回来还是原目标。
// 从前 IP 也塞进 Fqdn,序列化报 unsupported address,IP 目标的 UDP 一条都发不出去。
func TestUoTRequestDestinationIPAndDomain(t *testing.T) {
	for _, host := range []string{"203.0.113.9", "2001:db8::1", "example.com"} {
		var b bytes.Buffer
		dest := M.ParseSocksaddrHostPort(host, 443)
		if err := uot.WriteRequest(&b, uot.Request{Destination: dest}); err != nil {
			t.Fatalf("%s: 写 UoT 请求失败: %v", host, err)
		}
		req, err := uot.ReadRequest(&b)
		if err != nil {
			t.Fatalf("%s: 读回失败: %v", host, err)
		}
		if got := req.Destination.AddrString(); got != host || req.Destination.Port != 443 {
			t.Fatalf("%s: 读回的目标是 %s:%d", host, got, req.Destination.Port)
		}
	}
}
