package conf

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/proxy/snell"
)

// 入站级字段跟着第一个带了的用户走,用户排在第几都一样。
func TestSnellInboundFieldsFollowAnyUser(t *testing.T) {
	for name, tc := range map[string]struct {
		in      string
		version uint32
		mode    string
		obfs    string
	}{
		"v6 的那条排在后面":   {`[{"psk":"b","email":"pkg"},{"psk":"a","email":"admin","version":6,"v6Mode":"unshaped"}]`, 6, "unshaped", ""},
		"v6 的那条排在前面":   {`[{"psk":"a","email":"admin","version":6,"v6Mode":"unshaped"},{"psk":"b","email":"pkg"}]`, 6, "unshaped", ""},
		"v5 + http 混淆": {`[{"psk":"b","email":"pkg"},{"psk":"a","email":"admin","version":5,"obfsMode":"http"}]`, 5, "", "http"},
		"都没带,保持默认":     {`[{"psk":"b","email":"pkg"}]`, 0, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			c := new(SnellServerConfig)
			if err := json.Unmarshal([]byte(`{"users":`+tc.in+`}`), c); err != nil {
				t.Fatal(err)
			}
			msg, err := c.Build()
			if err != nil {
				t.Fatal(err)
			}
			for _, u := range msg.(*snell.ServerConfig).Users {
				raw, err := u.Account.GetInstance()
				if err != nil {
					t.Fatal(err)
				}
				a := raw.(*snell.Account)
				if a.Version != tc.version || a.V6Mode != tc.mode || a.ObfsMode != tc.obfs {
					t.Fatalf("%s: version=%d mode=%q obfs=%q", u.Email, a.Version, a.V6Mode, a.ObfsMode)
				}
			}
		})
	}
}

// 已经带了版本的用户不被别人的覆盖。
func TestSnellInboundFieldsKeepExplicit(t *testing.T) {
	c := new(SnellServerConfig)
	_ = json.Unmarshal([]byte(`{"users":[{"psk":"a","version":5},{"psk":"b","version":6}]}`), c)
	c.fillInboundFields()
	if c.Users[0].Version != 5 || c.Users[1].Version != 6 {
		t.Fatalf("显式版本被改了: %d %d", c.Users[0].Version, c.Users[1].Version)
	}
}
