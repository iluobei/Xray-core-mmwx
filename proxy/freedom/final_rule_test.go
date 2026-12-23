package freedom

import (
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// naive 入站的用户默认不能经 freedom 访问服务器本机和内网(名字要与 proxy/naive 的 protocolName 一致)。
func TestNaiveBlocksPrivateByDefault(t *testing.T) {
	rule := getDefaultFinalRule(&session.Inbound{Name: "naive"})
	if rule == nil || !rule.Apply(net.Network_TCP, net.LocalHostIP, 80) || !rule.Apply(net.Network_UDP, net.ParseAddress("10.0.0.1"), 53) {
		t.Fatal("私网目标没有被拦")
	}
	if rule.Apply(net.Network_TCP, net.ParseAddress("1.1.1.1"), 443) {
		t.Fatal("公网目标被拦了")
	}
}
