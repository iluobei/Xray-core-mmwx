package anytls

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

// destRecordingDispatcher 记下 Dispatch 用的目标(路由按它走)。
type destRecordingDispatcher struct {
	link  *transport.Link
	dests chan net.Destination
}

func (destRecordingDispatcher) Type() interface{} { return nil }
func (destRecordingDispatcher) Start() error      { return nil }
func (destRecordingDispatcher) Close() error      { return nil }
func (d destRecordingDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	d.dests <- dest
	return d.link, nil
}
func (d destRecordingDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	return nil
}

// TestUDPPlaceholderRequestDestDispatchesFirstPacket:Surge 的 NAT 测试在 UoT 请求头里写 0.0.0.0:0,
// 真实目标逐包给。分派(= 路由)必须按第一个包的目标走,不能按 0.0.0.0:0 —— 否则命中默认
// geoip:private → block,整条会话被丢(#1677)。请求头是真实目标时行为不变。
func TestUDPPlaceholderRequestDestDispatchesFirstPacket(t *testing.T) {
	cases := []struct {
		reqDest      string
		wantDispatch string
	}{
		{"0.0.0.0:0", "1.1.1.1:5301"},
		{"[::]:0", "1.1.1.1:5301"},
		{"8.8.8.8:53", "8.8.8.8:53"},
	}
	for _, tc := range cases {
		t.Run(tc.reqDest, func(t *testing.T) {
			capCh := make(chan captured, 8)
			disp := destRecordingDispatcher{
				link:  &transport.Link{Reader: eofReader{}, Writer: &captureWriter{ch: capCh}},
				dests: make(chan net.Destination, 2),
			}
			s := &session{dispatcher: disp, streams: make(map[uint32]*stream)}
			st := &stream{sid: 1, udpPipe: true, up: newUplinkQueue()}
			s.streams[1] = st
			go s.handleUDPStream(context.Background(), st)

			w := queueWriter{st.up}
			if err := uot.WriteRequest(w, uot.Request{IsConnect: false, Destination: M.ParseSocksaddr(tc.reqDest)}); err != nil {
				t.Fatalf("write request: %v", err)
			}
			writePkt := func(dest, payload string) {
				if err := uot.AddrParser.WriteAddrPort(w, M.ParseSocksaddr(dest)); err != nil {
					t.Fatalf("write addr: %v", err)
				}
				var lb [2]byte
				binary.BigEndian.PutUint16(lb[:], uint16(len(payload)))
				w.Write(lb[:])
				w.Write([]byte(payload))
			}
			writePkt("1.1.1.1:5301", "hello-a")
			writePkt("9.9.9.9:5302", "hello-b")

			select {
			case d := <-disp.dests:
				if got := d.NetAddr(); got != tc.wantDispatch {
					t.Errorf("dispatch dest = %s, want %s", got, tc.wantDispatch)
				}
				if d.Network != net.Network_UDP {
					t.Errorf("dispatch network = %v, want UDP", d.Network)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timeout waiting for dispatch")
			}
			// 两个包都要按顺序送到,第一个(用来分派的那个)不能丢。
			want := []captured{{"1.1.1.1:5301", "hello-a"}, {"9.9.9.9:5302", "hello-b"}}
			for i, wc := range want {
				select {
				case c := <-capCh:
					if c != wc {
						t.Errorf("packet %d = %+v, want %+v", i, c, wc)
					}
				case <-time.After(2 * time.Second):
					t.Fatalf("timeout waiting packet %d", i)
				}
			}
			st.up.closeWrite()
		})
	}
}
