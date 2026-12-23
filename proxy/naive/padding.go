// padding.go:naive 的填充协议。
//
// 依据 klzgrad/naiveproxy README 的「Padding protocol」和它的 C++ 客户端
// (src/net/tools/naive,BSD-3-Clause):隧道建立后每个方向的前 8 次读写各包成一帧
//
//	[2 字节大端数据长度][1 字节填充长度][数据][填充长度个 0]
//
// 之后是裸数据。是否启用由请求 / 响应头协商,见 negotiatePadding。
package naive

import (
	"encoding/binary"
	"math/rand/v2"
	"net/http"
	"strings"

	"github.com/xtls/xray-core/common/buf"
)

const (
	firstPaddings      = 8
	maxPaddingSize     = 255
	paddingFrameHeader = 3
	// 一帧连头带填充不超过 64 KiB,与官方客户端、forwardproxy 相同。
	maxPaddedPayload = 64<<10 - paddingFrameHeader - maxPaddingSize

	headerPadding            = "Padding"
	headerPaddingTypeRequest = "Padding-Type-Request"
	headerPaddingTypeReply   = "Padding-Type-Reply"

	paddingTypeNone = "0"
	paddingTypeV1   = "1"
)

// negotiatePadding 按请求头决定这条隧道用不用填充,并把要回的协商头写进 reply:
//   - 有 padding-type-request(按客户端偏好排序,如 "1, 0"):取第一个认识的,在 padding-type-reply 里答复;
//     一个都不认识时 ok 为 false(官方服务端也拒绝这种请求)。
//   - 只有 padding(旧客户端):用第 1 种填充,答复里只带 padding。
//   - 都没有:普通 HTTPS 代理客户端,不填充,也不回任何 naive 特有的头。
func negotiatePadding(request, reply http.Header) (padded, ok bool) {
	types := request.Values(headerPaddingTypeRequest)
	hasPadding := request.Get(headerPadding) != ""
	if len(types) == 0 {
		if hasPadding {
			reply.Set(headerPadding, responsePadding())
		}
		return hasPadding, true
	}
	for t := range strings.SplitSeq(strings.Join(types, ","), ",") {
		t = strings.TrimSpace(t)
		if t != paddingTypeNone && t != paddingTypeV1 {
			continue
		}
		reply.Set(headerPadding, responsePadding())
		reply.Set(headerPaddingTypeReply, t)
		return t == paddingTypeV1, true
	}
	return false, false
}

// responsePadding 生成响应里的 padding 头,长度在 [30, 62) 内均匀分布。
// 前 16 个字符随机取自 HPACK 静态 Huffman 编码不划算的符号(压不短,也不会被对端当成重复值索引),
// 其余补 '~'。取法同 klzgrad/forwardproxy。
func responsePadding() string {
	const symbols = "!#$()+<>?@[]^`{}"
	b := make([]byte, 30+rand.IntN(32))
	bits := rand.Uint64()
	for i := range b {
		if i < 16 {
			b[i] = symbols[bits&15]
			bits >>= 4
		} else {
			b[i] = '~'
		}
	}
	return string(b)
}

// paddingReader 去掉前 8 帧的填充;解码在原缓冲里就地进行(写位置永远不会超过读位置)。
type paddingReader struct {
	buf.Reader
	frames  int // 已读完的帧数
	header  [paddingFrameHeader]byte
	headerN int
	payload int // 当前帧还没读到的数据
	padding int // 当前帧还没读到的填充
}

func (r *paddingReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for r.frames < firstPaddings {
		mb, err := r.Reader.ReadMultiBuffer()
		out := mb[:0]
		for _, b := range mb {
			n := 0
			if !b.IsEmpty() { // 出错时 buf.SingleReader 会给一个 nil 缓冲
				n = r.decode(b.Bytes())
			}
			if n == 0 {
				b.Release()
				continue
			}
			b.Resize(0, int32(n))
			out = append(out, b)
		}
		if len(out) > 0 || err != nil {
			return out, err
		}
	}
	return r.Reader.ReadMultiBuffer()
}

// decode 就地解码 p,返回留下的数据长度。帧可以在任意位置被切开。
func (r *paddingReader) decode(p []byte) int {
	written, read := 0, 0
	for read < len(p) {
		if r.frames >= firstPaddings {
			written += copy(p[written:], p[read:])
			break
		}
		if r.headerN < paddingFrameHeader {
			n := copy(r.header[r.headerN:], p[read:])
			r.headerN += n
			read += n
			if r.headerN < paddingFrameHeader {
				break
			}
			r.payload = int(binary.BigEndian.Uint16(r.header[:2]))
			r.padding = int(r.header[2])
		}
		n := min(r.payload, len(p)-read)
		copy(p[written:], p[read:read+n])
		written += n
		read += n
		r.payload -= n
		if r.payload == 0 {
			n = min(r.padding, len(p)-read)
			read += n
			r.padding -= n
			if r.padding == 0 {
				r.headerN = 0
				r.frames++
			}
		}
	}
	return written
}

// paddingWriter 给前 8 次写包上填充帧。
type paddingWriter struct {
	buf.Writer
	frames int
}

func (w *paddingWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for w.frames < firstPaddings && !mb.IsEmpty() {
		var payload buf.MultiBuffer
		mb, payload = buf.SplitSize(mb, maxPaddedPayload)
		w.frames++
		if err := w.Writer.WriteMultiBuffer(padFrame(payload, rand.IntN(maxPaddingSize+1))); err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
	}
	if mb.IsEmpty() {
		buf.ReleaseMulti(mb)
		return nil
	}
	return w.Writer.WriteMultiBuffer(mb)
}

func padFrame(payload buf.MultiBuffer, padding int) buf.MultiBuffer {
	header := buf.New()
	h := header.Extend(paddingFrameHeader)
	binary.BigEndian.PutUint16(h, uint16(payload.Len()))
	h[2] = byte(padding)
	frame := append(make(buf.MultiBuffer, 0, len(payload)+2), header)
	frame = append(frame, payload...)
	if padding > 0 {
		tail := buf.New()
		clear(tail.Extend(int32(padding)))
		frame = append(frame, tail)
	}
	return frame
}
