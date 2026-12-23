package naive

import (
	"crypto/sha256"
	"strings"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"google.golang.org/protobuf/proto"
)

// MemoryAccount 是运行期的 naive 用户凭据。
type MemoryAccount struct {
	Username string
	Password string
	// digest 是「用户名:密码」的 SHA-256,认证时按它查表(见 Server.authenticate)。
	digest [sha256.Size]byte
}

func (a *Account) AsAccount() (protocol.Account, error) {
	if a.Username == "" || a.Password == "" {
		return nil, errors.New("naive: username and password are required")
	}
	if strings.Contains(a.Username, ":") {
		// Basic 认证以第一个冒号分隔用户名和密码。
		return nil, errors.New("naive: username must not contain ':' : ", a.Username)
	}
	return &MemoryAccount{
		Username: a.Username,
		Password: a.Password,
		digest:   credentialDigest(a.Username + ":" + a.Password),
	}, nil
}

func credentialDigest(credential string) [sha256.Size]byte {
	return sha256.Sum256([]byte(credential))
}

// Equals 比的是凭据本身:agent 的 dispatcher 靠它认出「同一个 email 但密码已经换过」的旧流。
func (m *MemoryAccount) Equals(another protocol.Account) bool {
	o, ok := another.(*MemoryAccount)
	return ok && m.digest == o.digest
}

func (m *MemoryAccount) ToProto() proto.Message {
	return &Account{Username: m.Username, Password: m.Password}
}
