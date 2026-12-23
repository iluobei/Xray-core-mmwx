package naive

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy"
)

var _ proxy.UserManager = (*Server)(nil)

func TestUserTable(t *testing.T) {
	ctx := context.Background()
	s := newTestServer()
	for name, u := range map[string]*protocol.MemoryUser{
		"nil":                 nil,
		"没有 email":            testUser("bob", "pw", " "),
		"email 重复(不分大小写)":     testUser("bob", "pw", "ALICE@x"),
		"凭据重复":                testUser("alice", "secret", "bob@x"),
		"不是 AsAccount 建出来的帐号": {Email: "bob@x", Account: &MemoryAccount{Username: "bob", Password: "pw"}},
	} {
		if s.AddUser(ctx, u) == nil {
			t.Errorf("%s: 应当报错", name)
		}
	}
	if err := s.AddUser(ctx, testUser("bob", "pw", "bob@x")); err != nil {
		t.Fatal(err)
	}
	if s.GetUsersCount(ctx) != 2 || s.GetUser(ctx, "Bob@X") == nil || len(s.GetUsers(ctx)) != 2 {
		t.Fatal("加进去的用户查不到")
	}
	if err := s.RemoveUser(ctx, "nobody@x"); err != nil {
		t.Fatal("删不存在的用户应当幂等:", err)
	}
	if err := s.RemoveUser(ctx, "ALICE@X"); err != nil || s.GetUser(ctx, "alice@x") != nil {
		t.Fatal("没删掉:", err)
	}
	if s.RemoveUser(ctx, "bob@x") == nil || s.GetUsersCount(ctx) != 1 {
		t.Fatal("最后一个用户应当拒绝删除")
	}
	// 改密码 = 先删后加;两个帐号不等,dispatcher 据此断开旧凭据的连接。
	a, b := testUser("u", "p1", "u@x"), testUser("u", "p2", "u@x")
	if a.Account.Equals(b.Account) || !a.Account.Equals(testUser("u", "p1", "z@x").Account) {
		t.Fatal("Equals 不对")
	}
	if a.Account.Equals(nil) {
		t.Fatal("Equals(nil)")
	}
	// 用户名和密码的分界不能混:"a" + "b:c" 的凭据就是 "a:b:c",用户名含冒号的一概不收。
	if _, err := (&Account{Username: "a:b", Password: "c"}).AsAccount(); err == nil {
		t.Fatal("用户名含冒号应当报错")
	}
}

// TestUserLive:在同一条 HTTP/2 连接上热增删用户。
func TestUserLive(t *testing.T) {
	ctx := context.Background()
	d := &testDispatcher{serve: echo}
	s := start(t, newTestServer(), d)
	c := s.h2(t)
	bob := http.Header{"Proxy-Authorization": {basic("bob", "pw")}}

	alice, _ := c.mustConnect(t, "example.com:443", auth())
	roundTrip(t, alice, 1000)

	if _, resp, err := c.connect(ctx, "example.com:443", bob.Clone()); err != nil || resp.StatusCode != 404 {
		t.Fatal("加之前 bob 不该能用:", resp, err)
	}
	if err := s.AddUser(ctx, testUser("bob", "pw", "bob@x")); err != nil {
		t.Fatal(err)
	}
	st, _ := c.mustConnect(t, "example.com:443", bob.Clone())
	roundTrip(t, st, 1000)

	if err := s.RemoveUser(ctx, "alice@x"); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, alice, 1000) // 已有的流不受影响
	roundTrip(t, st, 1000)
	if _, resp, err := c.connect(ctx, "example.com:443", auth()); err != nil || resp.StatusCode != 404 {
		t.Fatal("删掉之后 alice 不该再能开新流:", resp, err)
	}
	if s.rawConnect(t, "http/1.1", basic("alice", "secret")) != 404 || s.rawConnect(t, "h2", basic("bob", "pw")) != 200 {
		t.Fatal("新连接没有按新用户表认证")
	}
	// 认证方案名不分大小写。
	if s.rawConnect(t, "h2", strings.Replace(basic("bob", "pw"), "Basic", "bAsIc", 1)) != 200 {
		t.Fatal("basic 应当不分大小写")
	}
}
