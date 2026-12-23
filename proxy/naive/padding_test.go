package naive

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net/http"
	"testing"

	"github.com/xtls/xray-core/common/buf"
)

// paddedClient 是测试自己写的一份客户端填充编解码(不复用被测代码),按 README 的帧格式。
type paddedClient struct {
	r             io.Reader
	w             io.Writer
	read, written int
	left, pad     int
	sizes         []int // 收到的各帧填充长度
}

func (c *paddedClient) Write(p []byte) (int, error) {
	total := 0
	for c.written < 8 && len(p) > 0 {
		n := min(len(p), 1+rand.IntN(3000))
		pad := rand.IntN(256)
		frame := append([]byte{byte(n >> 8), byte(n), byte(pad)}, p[:n]...)
		if _, err := c.w.Write(append(frame, make([]byte, pad)...)); err != nil {
			return total, err
		}
		c.written++
		total += n
		p = p[n:]
	}
	if len(p) == 0 {
		return total, nil
	}
	n, err := c.w.Write(p)
	return total + n, err
}

func (c *paddedClient) Read(p []byte) (int, error) {
	for c.left == 0 && c.read < 8 {
		if _, err := io.CopyN(io.Discard, c.r, int64(c.pad)); err != nil {
			return 0, err
		}
		c.pad = 0
		var h [3]byte
		if _, err := io.ReadFull(c.r, h[:]); err != nil {
			return 0, err
		}
		c.left, c.pad = int(binary.BigEndian.Uint16(h[:])), int(h[2])
		c.sizes = append(c.sizes, c.pad)
		c.read++
	}
	if c.left == 0 {
		if c.pad > 0 {
			if _, err := io.CopyN(io.Discard, c.r, int64(c.pad)); err != nil {
				return 0, err
			}
			c.pad = 0
		}
		return c.r.Read(p)
	}
	n, err := c.r.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}

type chunkReader struct{ chunks [][]byte }

func (r *chunkReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.chunks) == 0 {
		return nil, io.EOF
	}
	mb := buf.MergeBytes(nil, r.chunks[0])
	r.chunks = r.chunks[1:]
	return mb, nil
}

// 帧在任意位置被切开都要解得对:逐字节切、随机切、空帧、零填充,第 8 帧后紧跟裸数据。
func TestPaddingReader(t *testing.T) {
	for round := range 200 {
		var wire, want []byte
		for i := range 8 {
			n := rand.IntN(400)
			if i%3 == 0 {
				n = 0
			}
			pad := rand.IntN(256)
			if i%4 == 1 {
				pad = 0
			}
			data := bytes.Repeat([]byte{byte('a' + i)}, n)
			wire = append(wire, byte(n>>8), byte(n), byte(pad))
			wire = append(append(wire, data...), bytes.Repeat([]byte{0xee}, pad)...)
			want = append(want, data...)
		}
		raw := []byte("\x00\x05\x00 raw tail that looks like a frame")
		wire, want = append(wire, raw...), append(want, raw...)

		var chunks [][]byte
		for len(wire) > 0 {
			n := 1
			if round > 0 {
				n = 1 + rand.IntN(min(len(wire), 1+round*10))
			}
			chunks = append(chunks, wire[:n])
			wire = wire[n:]
		}
		r := &paddingReader{Reader: &chunkReader{chunks}}
		var got []byte
		for {
			mb, err := r.ReadMultiBuffer()
			got = append(got, mb.String()...)
			buf.ReleaseMulti(mb)
			if err != nil {
				break
			}
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("round %d: 解出 %d 字节,应为 %d", round, len(got), len(want))
		}
	}
}

func TestPaddingWriter(t *testing.T) {
	var wire bytes.Buffer
	w := &paddingWriter{Writer: buf.NewWriter(&wire)}
	var want []byte
	for i := range 12 {
		data := bytes.Repeat([]byte{byte('a' + i)}, 1+i*20)
		if i == 2 {
			data = bytes.Repeat([]byte{'x'}, 150000) // 一帧放不下,要拆
		}
		want = append(want, data...)
		if err := w.WriteMultiBuffer(buf.MergeBytes(nil, data)); err != nil {
			t.Fatal(err)
		}
	}
	c := &paddedClient{r: &wire}
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("得到 %d 字节,应为 %d,err=%v", len(got), len(want), err)
	}
	if len(c.sizes) != 8 {
		t.Fatalf("填充了 %d 帧", len(c.sizes))
	}
}

func TestNegotiatePadding(t *testing.T) {
	for _, c := range []struct {
		padding, types string
		padded, ok     bool
		reply          string
	}{
		{"", "", false, true, ""},
		{"~~~", "", true, true, ""}, // 旧客户端:只回 padding
		{"~~~", "1, 0", true, true, "1"},
		{"~~~", "0,1", false, true, "0"},
		{"~~~", "7, 1", true, true, "1"},
		{"~~~", "7", false, false, ""},
	} {
		request, reply := http.Header{}, http.Header{}
		if c.padding != "" {
			request.Set("Padding", c.padding)
		}
		if c.types != "" {
			request.Set("Padding-Type-Request", c.types)
		}
		padded, ok := negotiatePadding(request, reply)
		if padded != c.padded || ok != c.ok || reply.Get("Padding-Type-Reply") != c.reply {
			t.Errorf("%+v: padded=%v ok=%v reply=%v", c, padded, ok, reply)
		}
		if n := len(reply.Get("Padding")); (c.padding != "" && ok) != (n >= 30 && n < 62) {
			t.Errorf("%+v: 响应 padding 头长度 %d", c, n)
		}
	}
}
