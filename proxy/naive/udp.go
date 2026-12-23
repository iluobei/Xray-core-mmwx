// udp.go:sing 的 UDP over TCP(UoT)。客户端对魔术域名发 CONNECT,之后在隧道里逐包收发 UDP。
//
// 整条隧道只 Dispatch 一次,所有包都写进同一条 link,每个包自带目标(buf.UDP)——freedom 用同一个
// UDP socket 发出去,所以是 full cone。做法与 proxy/anytls/udp.go 相同。
package naive

import (
	"context"
	"encoding/binary"

	"github.com/sagernet/sing/common/uot"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/singbridge"
	"github.com/xtls/xray-core/features/routing"
)

func serveUoT(ctx context.Context, cancel context.CancelFunc, timer *signal.ActivityTimer, dispatcher routing.Dispatcher, version int, up buf.Reader, down buf.Writer) error {
	r := &buf.BufferedReader{Reader: up}
	defer func() { buf.ReleaseMulti(r.Buffer) }()

	// v1 没有请求头,一律逐包带地址;v2 先发「是否 connect + 目标」。
	var connected bool
	var dest net.Destination
	if version == uot.Version {
		request, err := uot.ReadRequest(r)
		if err != nil {
			return errors.New("naive: read UoT request").Base(err)
		}
		connected = request.IsConnect
		dest = singbridge.ToDestination(request.Destination, net.Network_UDP)
		if dest.Address == nil {
			return errors.New("naive: invalid UoT destination")
		}
	}
	first, err := readUoTPacket(r, connected, dest)
	if err != nil {
		return errors.New("naive: read UoT packet").Base(err)
	}
	if !connected {
		// 请求头里的目标可能只是占位(0.0.0.0:0),路由按第一个包的真实目标走。
		dest = *first.UDP
	}

	link, err := dispatch(ctx, dispatcher, dest)
	if err != nil {
		first.Release()
		return err
	}
	stop := interruptOnDone(ctx, link)
	defer stop()

	downlink := make(chan struct{})
	go func() {
		defer close(downlink)
		defer cancel()
		copyUoTDownlink(timer, connected, dest, link.Reader, down)
	}()

	for packet := first; ; {
		timer.Update()
		if err = link.Writer.WriteMultiBuffer(buf.MultiBuffer{packet}); err != nil {
			break
		}
		if packet, err = readUoTPacket(r, connected, dest); err != nil {
			break
		}
	}
	// UDP 没有半关:上行一结束(客户端关了隧道)整条就结束。
	cancel()
	stop()
	<-downlink
	return err
}

// readUoTPacket 读一个上行包,返回的缓冲已设好目标。
// 逐包地址用 uot.AddrParser(IPv4 的类型字节是 0x00),不是请求头用的 M.SocksaddrSerializer(0x01)。
func readUoTPacket(r *buf.BufferedReader, connected bool, dest net.Destination) (*buf.Buffer, error) {
	if !connected {
		addr, err := uot.AddrParser.ReadAddrPort(r)
		if err != nil {
			return nil, err
		}
		if dest = singbridge.ToDestination(addr, net.Network_UDP); dest.Address == nil {
			return nil, errors.New("naive: invalid UoT packet address")
		}
	}
	var length uint16
	if err := binary.Read(r, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	b := buf.New()
	if int32(length) > b.Cap() {
		b.Release()
		b = buf.NewWithSize(int32(length))
	}
	if _, err := b.ReadFullFrom(r, int32(length)); err != nil {
		b.Release()
		return nil, err
	}
	b.UDP = &dest
	return b, nil
}

// copyUoTDownlink 把 link 里的 UDP 回包逐个封帧发给客户端。
func copyUoTDownlink(timer *signal.ActivityTimer, connected bool, dest net.Destination, from buf.Reader, down buf.Writer) {
	var sources udpSources
	for {
		mb, err := from.ReadMultiBuffer()
		if err != nil {
			return
		}
		timer.Update()
		for i, b := range mb {
			header := buf.New()
			if !connected {
				source := dest
				if b.UDP != nil {
					source = *b.UDP
				}
				source, ok := sources.resolve(source)
				if !ok || uot.AddrParser.WriteAddrPort(header, singbridge.ToSocksaddr(source)) != nil {
					header.Release() // 来源地址编不出来:只丢这一个包
					b.Release()
					continue
				}
			}
			binary.BigEndian.PutUint16(header.Extend(2), uint16(b.Len()))
			if down.WriteMultiBuffer(buf.MultiBuffer{header, b}) != nil {
				buf.ReleaseMulti(mb[i+1:])
				return
			}
		}
	}
}

// udpSources 把回包的域名来源换成 IP(同 anytls):freedom 会把回包来源还原成当初拨号用的域名,
// 而有的客户端按 IP 认来源。每个域名只解析一次,只在一条隧道的下行 goroutine 里用。
type udpSources map[string]net.Address // nil 值 = 解析失败

func (s *udpSources) resolve(source net.Destination) (net.Destination, bool) {
	if !source.Address.Family().IsDomain() {
		return source, true
	}
	domain := source.Address.Domain()
	ip, ok := (*s)[domain]
	if !ok {
		if addr, err := net.ResolveUDPAddr("udp", source.NetAddr()); err == nil {
			ip = net.IPAddress(addr.IP)
		}
		if *s == nil {
			*s = make(udpSources)
		}
		(*s)[domain] = ip
	}
	source.Address = ip
	return source, ip != nil
}
