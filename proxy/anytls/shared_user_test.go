package anytls

import (
	"crypto/sha256"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

func TestSharedAnyTLSUserFollowsLiveMembership(t *testing.T) {
	s := &Server{users: make(map[[32]byte]*protocol.MemoryUser), usersByEmail: make(map[string]*protocol.MemoryUser)}
	const email = "example@test"
	add := func(password string) {
		t.Helper()
		if err := s.AddUser(t.Context(), &protocol.MemoryUser{Email: email, Account: &MemoryAccount{Password: password}}); err != nil {
			t.Fatal(err)
		}
	}
	first, second := sha256.Sum256([]byte("example")), sha256.Sum256([]byte("world"))
	if s.HasAnyTLSUser(first) {
		t.Fatal("unregistered member")
	}
	add("example")
	if !s.HasAnyTLSUser(first) {
		t.Fatal("added member not recognized")
	}
	add("world")
	if s.HasAnyTLSUser(first) || !s.HasAnyTLSUser(second) {
		t.Fatal("stale membership after update")
	}
	if err := s.RemoveUser(t.Context(), email); err != nil {
		t.Fatal(err)
	}
	if s.HasAnyTLSUser(second) {
		t.Fatal("removed member still recognized")
	}
}
