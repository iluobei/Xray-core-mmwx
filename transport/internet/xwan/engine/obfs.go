package xwan

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
)

// The kinds of obfuscation, and how long a header each one puts before a packet.
var obfsHeaders = map[string]int{
	"aes":   0,  // nothing: all bytes look random
	"quic":  9,  // a QUIC packet of a connection that has long been open
	"stun":  20, // STUN, as in a call
	"dtls":  13, // DTLS 1.2 data, as in a call
	"ascii": 6,  // printable letters: firewalls that drop what looks random let that pass
}

const (
	obfsNonce = 8
	obfsExtra = obfsNonce + 2 + 16 // with the length and the tag

	// Shorter packets get up to obfsMaxPad bytes more, but not beyond obfsMost: their lengths
	// would tell what they are. Those with a symbol are all of one length, as in any download.
	obfsPadBelow = 1100
	obfsMaxPad   = 96
	obfsMost     = 1380

	obfsBuffer = 2048
)

var errObfsKind = errors.New("xwan: no such kind of obfuscation")

// obfs hides all packets of a socket. Unlike Salamander it knows its own: what others send gets
// no answer at all.
type obfs struct {
	net.PacketConn
	kind     string
	header   int
	aead     cipher.AEAD
	connID   [8]byte       // that of the QUIC packets
	sequence atomic.Uint64 // of the DTLS records
	buffers  sync.Pool

	mu    sync.Mutex
	known map[netip.AddrPort]bool // servers that have got a greeting; nil: this is the server
}

// ObfsConn obfuscates conn. kind is aes, quic, stun, dtls or ascii, and the same at both ends.
func ObfsConn(conn net.PacketConn, kind, password string, client bool) (net.PacketConn, error) {
	header, ok := obfsHeaders[kind]
	if !ok {
		return nil, errObfsKind
	}
	if password == "" {
		return nil, errors.New("xwan: obfuscation needs a password")
	}
	o := &obfs{PacketConn: conn, kind: kind, header: header, buffers: sync.Pool{New: func() any { return new([obfsBuffer]byte) }}}
	block, err := aes.NewCipher(obfsKey(password))
	if err != nil {
		return nil, err
	}
	if o.aead, err = cipher.NewGCM(block); err != nil {
		return nil, err
	}
	randomBytes(o.connID[:])
	o.sequence.Store(uint64(rand.Uint32()))
	if client && (kind == "stun" || kind == "dtls") {
		o.known = make(map[netip.AddrPort]bool)
	}
	return o, nil
}

// obfsKey is HKDF-SHA256 with salt "mmw-d1-obfs-v2" and info "aead".
func obfsKey(password string) []byte {
	mac := func(key, data string) []byte {
		h := hmac.New(sha256.New, []byte(key))
		h.Write([]byte(data))
		return h.Sum(nil)
	}
	return mac(string(mac("mmw-d1-obfs-v2", password)), "aead\x01")
}

func randomBytes(b []byte) {
	for len(b) > 0 {
		var r [8]byte
		be.PutUint64(r[:], rand.Uint64())
		b = b[copy(b, r[:]):]
	}
}

func obfsNonceOf(b []byte) []byte { return append([]byte("D1O2"), b...) }

// seal writes the obfuscated packet to b and returns it. random fills a slice.
func (o *obfs) seal(b, packet []byte, random func([]byte)) []byte {
	pad := 0
	if room := obfsMost - o.header - obfsExtra - len(packet); room > 0 && len(packet) < obfsPadBelow {
		var r [2]byte
		random(r[:])
		pad = int(be.Uint16(r[:])) % (min(obfsMaxPad, room) + 1)
	}
	body := obfsExtra + len(packet) + pad
	if o.kind == "stun" { // whose lengths are multiples of four
		pad += -body & 3
		body += -body & 3
	}
	b = b[:o.header+body]
	head, nonce, plain := b[:o.header], b[o.header:o.header+obfsNonce], b[o.header+obfsNonce:len(b)-16]
	switch random(head); o.kind {
	case "quic":
		head[0] = 0x40 | head[0]&0x3f
		copy(head[1:], o.connID[:])
	case "stun":
		copy(head, []byte{0, 1, byte(body >> 8), byte(body), 0x21, 0x12, 0xa4, 0x42})
	case "dtls":
		be.PutUint64(head[3:], 1<<48|o.sequence.Add(1)&(1<<48-1))
		copy(head, []byte{0x17, 0xfe, 0xfd})
		be.PutUint16(head[11:], uint16(body))
	case "ascii":
		for i, c := range head {
			head[i] = '!' + c%94
		}
	}
	random(nonce)
	be.PutUint16(plain, uint16(len(packet)))
	clear(plain[2+copy(plain[2:], packet):])
	o.aead.Seal(plain[:0], obfsNonceOf(nonce), plain, head)
	return b
}

// open returns the packet in b, nil if it is not one of ours.
func (o *obfs) open(b []byte) []byte {
	if len(b) <= o.header+obfsExtra {
		return nil
	}
	head, nonce, sealed := b[:o.header], b[o.header:o.header+obfsNonce], b[o.header+obfsNonce:]
	plain, err := o.aead.Open(sealed[:0], obfsNonceOf(nonce), sealed, head)
	if err != nil {
		return nil
	}
	n := int(be.Uint16(plain))
	if plain = plain[2:]; n > len(plain) {
		return nil
	}
	return plain[:n]
}

// greet sends a new server what a call begins with.
func (o *obfs) greet(addr net.Addr) {
	to, ok := addr.(*net.UDPAddr)
	if !ok {
		return
	}
	o.mu.Lock()
	known := o.known[to.AddrPort()]
	if !known {
		if len(o.known) >= 256 {
			clear(o.known)
		}
		o.known[to.AddrPort()] = true
	}
	o.mu.Unlock()
	if !known {
		for range 2 {
			o.PacketConn.WriteTo(greeting(o.kind), addr)
		}
	}
}

func greeting(kind string) []byte {
	if kind == "stun" { // a binding request with the name of the software
		n := 8 + 4*rand.IntN(8)
		b := make([]byte, 20+n)
		randomBytes(b)
		copy(b, []byte{0, 1, 0, byte(n), 0x21, 0x12, 0xa4, 0x42})
		copy(b[20:], []byte{0x80, 0x22, 0, byte(n - 4)})
		return b
	}
	n := 96 + rand.IntN(64) // a ClientHello
	b := make([]byte, 13+n)
	randomBytes(b[27:])
	copy(b, []byte{0x16, 0xfe, 0xfd})
	b[12] = byte(n)
	copy(b[13:], []byte{1, 0, 0, byte(n - 12), 0, 0, 0, 0, 0, 0, 0, byte(n - 12), 0xfe, 0xfd})
	return b
}

func (o *obfs) ReadFrom(p []byte) (int, net.Addr, error) {
	buf := o.buffers.Get().(*[obfsBuffer]byte)
	defer o.buffers.Put(buf)
	for {
		n, addr, err := o.PacketConn.ReadFrom(buf[:])
		if err != nil {
			return 0, addr, err
		}
		if packet := o.open(buf[:n]); packet != nil {
			return copy(p, packet), addr, nil
		}
	}
}

func (o *obfs) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) > obfsBuffer-obfsHeaders["stun"]-obfsExtra-obfsMaxPad {
		return 0, errTooLong
	}
	if o.known != nil {
		o.greet(addr)
	}
	buf := o.buffers.Get().(*[obfsBuffer]byte)
	defer o.buffers.Put(buf)
	if _, err := o.PacketConn.WriteTo(o.seal(buf[:], p, randomBytes), addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// SetReadBuffer and SetWriteBuffer let quic-go reach the socket.
func (o *obfs) SetReadBuffer(n int) error {
	if c, ok := o.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return c.SetReadBuffer(n)
	}
	return errors.ErrUnsupported
}

func (o *obfs) SetWriteBuffer(n int) error {
	if c, ok := o.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return c.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}
