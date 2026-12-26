package xwan

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
	"time"
)

var obfsKinds = []string{"aes", "quic", "stun", "dtls", "ascii"}

func newObfs(t *testing.T, conn net.PacketConn, kind, password string, client bool) *obfs {
	t.Helper()
	c, err := ObfsConn(conn, kind, password, client)
	if err != nil {
		t.Fatal(err)
	}
	return c.(*obfs)
}

// TestObfsPackets: what one end writes the other reads, it looks like what it is meant to be, and
// anything else is dropped.
func TestObfsPackets(t *testing.T) {
	for _, kind := range obfsKinds {
		one, two := newObfs(t, nil, kind, "p", true), newObfs(t, nil, kind, "p", false)
		for n := 1; n <= 1452; n += 13 {
			packet, buf := make([]byte, n), new([obfsBuffer]byte)
			randomBytes(packet)
			wire := bytes.Clone(one.seal(buf[:], packet, randomBytes))
			if extra := len(wire) - n - one.header - obfsExtra; extra < 0 || extra > obfsMaxPad+3 || n >= obfsPadBelow && extra > 3 {
				t.Fatalf("%s: %d bytes of padding on %d", kind, extra, n)
			}
			body := len(wire) - one.header
			switch b := wire; kind {
			case "quic":
				if b[0]&0xc0 != 0x40 || !bytes.Equal(b[1:9], one.connID[:]) {
					t.Fatalf("no short header: %x", b[:9])
				}
			case "stun":
				if int(be.Uint16(b[2:])) != body || body%4 != 0 || be.Uint32(b[4:]) != 0x2112a442 {
					t.Fatalf("no STUN: %x of %d", b[:20], len(b))
				}
			case "dtls":
				if b[0] != 0x17 || be.Uint16(b[1:]) != 0xfefd || int(be.Uint16(b[11:])) != body {
					t.Fatalf("no DTLS: %x of %d", b[:13], len(b))
				}
			case "ascii":
				for _, c := range b[:6] {
					if c < '!' || c > '~' {
						t.Fatalf("not printable: %x", b[:6])
					}
				}
			}
			for _, at := range []int{0, len(wire) / 2, len(wire) - 1} {
				bad := bytes.Clone(wire)
				bad[at] ^= 1
				if two.open(bad) != nil {
					t.Fatalf("%s: a changed byte %d went unnoticed", kind, at)
				}
			}
			if newObfs(t, nil, kind, "q", false).open(bytes.Clone(wire)) != nil || two.open(bytes.Clone(wire[:len(wire)/3])) != nil {
				t.Fatalf("%s: took a packet that is not its own", kind)
			}
			if got := two.open(wire); !bytes.Equal(got, packet) {
				t.Fatalf("%s: %d bytes came back as %d", kind, n, len(got))
			}
		}
	}
	for _, kind := range []string{"stun", "dtls"} {
		for range 100 {
			g := greeting(kind)
			if kind == "stun" && int(be.Uint16(g[2:])) != len(g)-20 || kind == "dtls" && int(be.Uint16(g[11:])) != len(g)-13 {
				t.Fatalf("%s: a greeting with a wrong length: %x", kind, g)
			}
		}
	}
	if _, err := ObfsConn(nil, "salamander", "p", true); err == nil {
		t.Error("took an unknown kind")
	}
	if _, err := ObfsConn(nil, "quic", "", true); err == nil {
		t.Error("took an empty password")
	}
}

// TestObfsTransfer: a whole session, and strangers who get no answer.
func TestObfsTransfer(t *testing.T) {
	for _, kind := range obfsKinds {
		t.Run(kind, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0.05, 40*time.Millisecond, 100e6,
					func(conn net.PacketConn, client bool) net.PacketConn { return newObfs(t, conn, kind, "p", client) })
				for _, b := range [][]byte{make([]byte, 1200), greeting("stun"), greeting("dtls"), {0xc0, 0, 0, 0, 1}} {
					l.server.in <- b
				}
				time.Sleep(time.Second)
				if n := l.server.sent(); n != 0 {
					t.Errorf("strangers got %d packets", n)
				}
				if err := fetch(l.dial(t, ClientConfig{}), 3<<20); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

func obfsVectors(t *testing.T) (out []vecObfs) {
	for _, kind := range obfsKinds {
		for _, n := range []int{1, 40, 1200} {
			o := newObfs(t, nil, kind, "密码 1", false)
			at := byte(n)
			random := func(b []byte) {
				for i := range b {
					at = at*37 + 11
					b[i] = at
				}
			}
			random(o.connID[:])
			o.sequence.Store(uint64(n) << 30)
			packet := make([]byte, n)
			random(packet)
			out = append(out, vecObfs{kind, "密码 1", hex.EncodeToString(packet),
				hex.EncodeToString(o.seal(new([obfsBuffer]byte)[:], packet, random))})
		}
	}
	return out
}
