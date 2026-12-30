package quic

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/internal/utils"
)

type gsoWrite struct {
	data string
	size uint16
	err  error
}

type gsoTestConn struct {
	rawConn
	t      *testing.T
	peer   *net.UDPAddr
	oob    []byte
	writes []gsoWrite
}

func (r *gsoTestConn) LocalAddr() net.Addr            { return &net.UDPAddr{} }
func (r *gsoTestConn) capabilities() connCapabilities { return connCapabilities{GSO: true, ECN: true} }

func (r *gsoTestConn) WritePacket(p []byte, peer net.Addr, oob []byte, size uint16, ecn protocol.ECN) (int, error) {
	r.t.Helper()
	if len(r.writes) == 0 {
		r.t.Fatalf("unexpected write %q, segment size %d", p, size)
	}
	w := r.writes[0]
	r.writes = r.writes[1:]
	if string(p) != w.data || w.size != size || ecn != protocol.ECT0 || peer != r.peer || !bytes.Equal(oob, r.oob) {
		r.t.Fatalf("write %q with size %d, ECN %v, peer %v and OOB %x, want %+v with original metadata", p, size, ecn, peer, oob, w)
	}
	if w.err != nil {
		return 0, &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendmsg", w.err)}
	}
	return len(p), nil
}

func TestGSOFallback(t *testing.T) {
	const batch = "aaabbbc"
	for _, tc := range []struct {
		name    string
		size    uint16
		writes  []gsoWrite
		wantErr error
		disable bool
	}{
		{"success", 3, []gsoWrite{{batch, 3, nil}}, nil, false},
		{"mtu-probe", 0, []gsoWrite{{batch, 0, syscall.EMSGSIZE}}, syscall.EMSGSIZE, false},
		{"ordinary-error", 0, []gsoWrite{{batch, 0, syscall.EIO}}, syscall.EIO, false},
		{"one-segment", 7, []gsoWrite{{batch, 7, syscall.EINVAL}}, syscall.EINVAL, false},
		{"larger-segment", 8, []gsoWrite{{batch, 8, syscall.EMSGSIZE}}, syscall.EMSGSIZE, false},
		{"hard-error", 3, []gsoWrite{{batch, 3, syscall.ENETUNREACH}}, syscall.ENETUNREACH, false},
		{"permission-retry", 3, []gsoWrite{{batch, 3, syscall.EPERM}, {batch, 3, nil}}, nil, false},
		{"io", 3, []gsoWrite{{batch, 3, syscall.EIO}, {"aaa", 0, nil}, {"bbb", 0, nil}, {"c", 0, nil}}, nil, true},
		{"invalid", 3, []gsoWrite{{batch, 3, syscall.EINVAL}, {"aaa", 0, nil}, {"bbb", 0, nil}, {"c", 0, nil}}, nil, true},
		{"batch-too-large", 3, []gsoWrite{{batch, 3, syscall.EMSGSIZE}, {"aaa", 0, nil}, {"bbb", 0, nil}, {"c", 0, nil}}, nil, true},
		{"short-tail-survives", 3, []gsoWrite{{batch, 3, syscall.EMSGSIZE}, {"aaa", 0, syscall.EMSGSIZE}, {"bbb", 0, syscall.EMSGSIZE}, {"c", 0, nil}}, syscall.EMSGSIZE, false},
		{"hard-error-after-size", 3, []gsoWrite{{batch, 3, syscall.EIO}, {"aaa", 0, syscall.EMSGSIZE}, {"bbb", 0, syscall.ENETUNREACH}}, syscall.ENETUNREACH, false},
		{"no-replay", 3, []gsoWrite{{batch, 3, syscall.EIO}, {"aaa", 0, nil}, {"bbb", 0, syscall.EPERM}}, syscall.EPERM, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := packetInfo{addr: netip.MustParseAddr("127.0.0.1"), ifIndex: 1}
			r := &gsoTestConn{t: t, peer: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4321}, oob: info.OOB(), writes: tc.writes}
			c := newSendConn(r, r.peer, info, utils.DefaultLogger)
			if err := c.Write([]byte(batch), tc.size, protocol.ECT0); !errors.Is(err, tc.wantErr) || len(r.writes) != 0 {
				t.Fatalf("write error %v, want %v, %d writes missing", err, tc.wantErr, len(r.writes))
			}
			if caps := c.capabilities(); caps.GSO == tc.disable || !caps.ECN {
				t.Fatalf("capabilities after write: %+v", caps)
			}
			if tc.disable {
				// Already queued before the first failure, this batch must also be sent in order.
				r.writes = []gsoWrite{{"ddd", 0, nil}, {"e", 0, nil}}
				if err := c.Write([]byte("ddde"), 3, protocol.ECT0); err != nil || len(r.writes) != 0 {
					t.Fatalf("queued batch: %v, %d writes missing", err, len(r.writes))
				}
			}
		})
	}
}
