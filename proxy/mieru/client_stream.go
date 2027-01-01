package mieru

import (
	"errors"
	"io"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/socks"
)

func clientRequest(target xnet.Destination) ([]byte, error) {
	if target.Network == xnet.Network_UDP {
		return []byte{socks5Version, socks5CmdUDPAssociate, 0, socks5ATYPIPv4, 0, 0, 0, 0, 0, 0}, nil
	}
	b, err := socks.EncodeUDPPacket(&protocol.RequestHeader{Address: target.Address, Port: target.Port}, nil)
	if err != nil {
		return nil, err
	}
	defer b.Release()
	request := append([]byte(nil), b.Bytes()...)
	request[0], request[1] = socks5Version, socks5CmdConnect
	return request, nil
}

type clientWriter struct {
	s      *clientSession
	target xnet.Destination
}

func (w *clientWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	limit := maxFragmentLen
	if w.s.arq != nil {
		limit = udpMaxPayload
	}
	for _, b := range mb {
		data := b.Bytes()
		if w.target.Network == xnet.Network_UDP {
			to := w.target
			if b.UDP != nil {
				to = *b.UDP
			}
			m, err := socks.EncodeUDPPacket(&protocol.RequestHeader{Address: to.Address, Port: to.Port}, data)
			if err != nil {
				return err
			}
			if m.IsEmpty() {
				m.Release()
				continue
			}
			data = encodeUDPFrame(m.Bytes())
			m.Release()
		}
		for len(data) > 0 {
			n := min(len(data), limit)
			if err := w.s.send(protoDataClientToServer, data[:n]); err != nil {
				return err
			}
			data = data[n:]
		}
	}
	return nil
}

type clientReader struct {
	s       *clientSession
	udp     bool
	pending []byte
}

func (r *clientReader) next() ([]byte, error) {
	seg, err := r.s.receive()
	if err != nil {
		return nil, err
	}
	switch seg.protocolType {
	case protoDataServerToClient:
		return seg.payload, nil
	case protoCloseSessionRequest, protoCloseSessionResponse:
		return nil, io.EOF
	default:
		return nil, errors.New("mieru: unexpected response segment")
	}
}

// A SOCKS response may span segments or be coalesced with application bytes.
func (r *clientReader) handshake() error {
	seg, err := r.s.receive()
	if err != nil {
		return err
	}
	if seg.protocolType != protoOpenSessionResponse || seg.statusCode != 0 {
		return errors.New("mieru: session rejected")
	}
	r.pending = seg.payload
	for {
		_, rep, n, err := parseSocks5Request(r.pending)
		if err == nil {
			if rep != 0 {
				return errors.New("mieru: target rejected")
			}
			r.pending = r.pending[n:]
			return nil
		}
		if !errors.Is(err, errSocks5Incomplete) {
			return err
		}
		data, err := r.next()
		if err != nil {
			if err == io.EOF {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		r.pending = append(r.pending, data...)
	}
}

func (r *clientReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	for {
		if len(r.pending) > 0 {
			if !r.udp {
				mb := bytesToMultiBuffer(r.pending)
				r.pending = nil
				return mb, nil
			}
			frames, rest, err := splitUDPFrames(r.pending)
			if err != nil {
				return nil, err
			}
			var result buf.MultiBuffer
			for _, frame := range frames {
				b := buf.New()
				if _, err := b.Write(frame); err != nil {
					b.Release()
					continue
				}
				req, err := socks.DecodeUDPPacket(b)
				if err != nil || b.IsEmpty() {
					b.Release()
					continue
				}
				src := req.Destination()
				b.UDP = &src
				result = append(result, b)
			}
			r.pending = rest
			if len(result) > 0 {
				return result, nil
			}
		}
		data, err := r.next()
		if err != nil {
			return nil, err
		}
		r.pending = append(r.pending, data...)
	}
}
