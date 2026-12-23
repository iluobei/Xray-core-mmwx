package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"io"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

func unhex(s string) []byte { return common.Must2(hex.DecodeString(s)) }

// udpEcho 把每个包原样发回,来源 = 当初的目标(同 freedom:域名目标的回包来源还是那个域名)。
func udpEcho(ctx context.Context, dest xnet.Destination, link *transport.Link) {
	for {
		mb, err := link.Reader.ReadMultiBuffer()
		if err != nil {
			return
		}
		for _, b := range mb {
			if b.UDP == nil {
				panic("上行包没带目标")
			}
		}
		if link.Writer.WriteMultiBuffer(mb) != nil {
			return
		}
	}
}

// TestUoT 用写死的字节,不经过 sing 的编码函数:逐包地址的 IPv4 类型字节是 0x00,而 v2 请求头里是 0x01,
// 两端都用错同一个序列化器的话互相编解码是测不出来的。
func TestUoT(t *testing.T) {
	const (
		v1 = "sp.udp-over-tcp.arpa:443"
		v2 = "sp.v2.udp-over-tcp.arpa:443"
	)
	big := bytes.Repeat([]byte{0xab}, 20000) // 比一个 8 KiB 缓冲大
	bigFrame := append([]byte{0x00, 8, 8, 8, 8, 0, 53}, binary.BigEndian.AppendUint16(nil, uint16(len(big)))...)
	bigFrame = append(bigFrame, big...)

	for _, c := range []struct {
		name, target string
		send, want   []byte
		dest         string
	}{
		{"v1 IPv4", v1, unhex("00080808080035" + "0003" + "616263"), unhex("00080808080035" + "0003" + "616263"), "udp:8.8.8.8:53"},
		{
			"v1 IPv6", v1,
			unhex("0120010db8000000000000000000000001" + "0035" + "0001" + "61"),
			unhex("0120010db8000000000000000000000001" + "0035" + "0001" + "61"), "udp:[2001:db8::1]:53",
		},
		{"v1 大包", v1, bigFrame, bigFrame, "udp:8.8.8.8:53"},
		// 空包会被 xray 的管道丢掉(所有协议都一样),但不能把后面的包带歪。
		{"v1 空包", v1, unhex("00080808080035" + "0000" + "00080808080035" + "0001" + "61"), unhex("00080808080035" + "0001" + "61"), "udp:8.8.8.8:53"},
		{
			// 域名目标(类型 0x02):回包来源换成解析后的 IP。
			"v1 域名", v1, append(append([]byte{0x02, 9}, "localhost"...), 0, 53, 0, 1, 'a'),
			unhex("007f000001" + "0035" + "0001" + "61"), "udp:localhost:53",
		},
		{
			// v2 请求头:不 connect,占位目标 0.0.0.0:0(类型 0x01);之后逐包地址(类型 0x00)。两个目标走同一条 link。
			"v2 逐包", v2, unhex("00" + "01000000000000" + "00080808080035" + "0001" + "61" + "00010101010050" + "0002" + "6263"),
			unhex("00080808080035" + "0001" + "61" + "00010101010050" + "0002" + "6263"), "udp:8.8.8.8:53",
		},
		{"v2 connect", v2, unhex("01" + "01080808080035" + "0002" + "6162" + "0001" + "63"), unhex("0002" + "6162" + "0001" + "63"), "udp:8.8.8.8:53"},
		{
			"v2 connect 域名", v2, append(append([]byte{0x01, 0x03, 9}, "localhost"...), 0, 53, 0, 1, 'a'),
			unhex("0001" + "61"), "udp:localhost:53",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, padded := range []bool{false, true} {
				d := &testDispatcher{serve: udpEcho}
				header := auth()
				if padded {
					header = auth("Padding", "~~~~")
				}
				st, _ := start(t, newTestServer(), d).h2(t).mustConnect(t, c.target, header)
				var rw io.ReadWriter = st
				if padded {
					rw = &paddedClient{r: st, w: st}
				}
				go func() {
					for _, b := range c.send { // 逐字节发,包头会被切得到处都是
						if len(c.send) > 1000 {
							rw.Write(c.send)
							return
						}
						rw.Write([]byte{b})
					}
				}()
				got := make([]byte, len(c.want))
				if _, err := io.ReadFull(rw, got); err != nil || !bytes.Equal(got, c.want) {
					t.Fatalf("padded=%v 得到 %x (%v)\n应为 %x", padded, got[:min(len(got), 100)], err, c.want[:min(len(c.want), 100)])
				}
				if len(d.dests) != 1 || d.dests[0].String() != c.dest {
					t.Fatalf("分发了 %v,应为一次 %s", d.dests, c.dest)
				}
				// 客户端关隧道,整条立刻结束。
				st.PipeWriter.Close()
				select {
				case <-d.contexts[0].Done():
				case <-time.After(5 * time.Second):
					t.Fatal("UoT 隧道没有结束")
				}
			}
		})
	}
}

func TestUoTUnresolvableSource(t *testing.T) {
	d := &testDispatcher{serve: func(ctx context.Context, dest xnet.Destination, link *transport.Link) {
		common.Must2(link.Reader.ReadMultiBuffer())
		bad, good := buf.New(), buf.New()
		badFrom, goodFrom := xnet.UDPDestination(xnet.DomainAddress("nope.invalid"), 1), xnet.UDPDestination(xnet.LocalHostIP, 2)
		bad.WriteString("bad")
		good.WriteString("ok")
		bad.UDP, good.UDP = &badFrom, &goodFrom
		link.Writer.WriteMultiBuffer(buf.MultiBuffer{bad, good})
		<-ctx.Done()
	}}
	st, _ := start(t, newTestServer(), d).h2(t).mustConnect(t, "sp.udp-over-tcp.arpa:0", auth())
	go st.Write(unhex("00080808080035" + "0001" + "61"))
	want := unhex("007f000001" + "0002" + "0002" + "6f6b")
	got := make([]byte, len(want))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("得到 %x (%v)", got, err)
	}
}
