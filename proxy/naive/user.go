// user.go:naive 入站的 proxy.UserManager 实现,语义与 mieru / snell 一致:
// 增删用户只换用户表,不碰在用连接。
//
// 与 mieru 不同的一点:naive 每条 CONNECT 都单独带凭据,所以用户删掉之后,他已有的 HTTP/2 连接上
// 正在跑的流继续跑完,但再开的新流按新表认证、当场就进不来,不用等连接断开。
package naive

import (
	"context"
	"crypto/sha256"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
)

// userTable 是一份不再改动的用户表快照;增删用户时整份重建再替换,读侧不加锁。
type userTable struct {
	list    []*protocol.MemoryUser
	byCred  map[[sha256.Size]byte]*protocol.MemoryUser
	byEmail map[string]*protocol.MemoryUser // 键是小写 email
}

func newUserTable(users []*protocol.MemoryUser) *userTable {
	t := &userTable{
		list:    users,
		byCred:  make(map[[sha256.Size]byte]*protocol.MemoryUser, len(users)),
		byEmail: make(map[string]*protocol.MemoryUser, len(users)),
	}
	for _, u := range users {
		// 重复的凭据 / email 以先出现的为准(同 mieru 按顺序匹配),不让一条重复配置弄垮整个入站。
		digest := u.Account.(*MemoryAccount).digest
		if _, dup := t.byCred[digest]; !dup {
			t.byCred[digest] = u
		}
		email := strings.ToLower(u.Email)
		if _, dup := t.byEmail[email]; !dup {
			t.byEmail[email] = u
		}
	}
	return t
}

// AddUser implements proxy.UserManager.AddUser().
func (s *Server) AddUser(ctx context.Context, u *protocol.MemoryUser) error {
	if u == nil || u.Account == nil {
		return errors.New("naive: invalid user")
	}
	acc, ok := u.Account.(*MemoryAccount)
	if !ok {
		return errors.New("naive: invalid account type")
	}
	if acc.digest == ([sha256.Size]byte{}) {
		return errors.New("naive: account not built via AsAccount")
	}
	if strings.TrimSpace(u.Email) == "" {
		// 没有 email 的用户以后删不掉(RemoveUser 只按 email 定位),统计 / 限速 / 连接数也都靠它。
		return errors.New("naive: empty email")
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()
	old := s.users.Load()
	if old.byEmail[strings.ToLower(u.Email)] != nil {
		return errors.New("naive: user email already exists: ", u.Email)
	}
	if old.byCred[acc.digest] != nil {
		return errors.New("naive: credentials already used by another user: ", u.Email)
	}
	users := make([]*protocol.MemoryUser, 0, len(old.list)+1)
	users = append(users, old.list...)
	s.users.Store(newUserTable(append(users, u)))
	return nil
}

// RemoveUser implements proxy.UserManager.RemoveUser().
func (s *Server) RemoveUser(ctx context.Context, email string) error {
	if strings.TrimSpace(email) == "" {
		return errors.New("naive: empty email")
	}

	s.userMu.Lock()
	defer s.userMu.Unlock()
	old := s.users.Load()
	if old.byEmail[strings.ToLower(email)] == nil {
		return nil // 幂等
	}
	users := make([]*protocol.MemoryUser, 0, len(old.list))
	for _, u := range old.list {
		if !strings.EqualFold(u.Email, email) {
			users = append(users, u)
		}
	}
	if len(users) == 0 {
		// 同 mieru / snell:NewServer 不接受 0 用户,运行期也不删成空,让调用方按新配置整体替换。
		return errors.New("naive: refusing to remove the last user: ", email)
	}
	s.users.Store(newUserTable(users))
	return nil
}

// GetUser implements proxy.UserManager.GetUser().
func (s *Server) GetUser(ctx context.Context, email string) *protocol.MemoryUser {
	if email == "" {
		return nil
	}
	return s.users.Load().byEmail[strings.ToLower(email)]
}

// GetUsers implements proxy.UserManager.GetUsers().
func (s *Server) GetUsers(ctx context.Context) []*protocol.MemoryUser {
	return append([]*protocol.MemoryUser(nil), s.users.Load().list...)
}

// GetUsersCount implements proxy.UserManager.GetUsersCount().
func (s *Server) GetUsersCount(ctx context.Context) int64 {
	return int64(len(s.users.Load().list))
}
