package mieru

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/socks"
)

func TestClientRequests(t *testing.T) {
	for _, d := range []xnet.Destination{
		xnet.TCPDestination(xnet.DomainAddress("example.test"), 443),
		xnet.TCPDestination(xnet.ParseAddress("::1"), 8888),
		xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), 53),
	} {
		header, err := clientRequest(d)
		if err != nil {
			t.Fatal(err)
		}
		got, cmd, n, err := parseSocks5Request(header)
		if err != nil || n != len(header) {
			t.Fatalf("request %d: %v", n, err)
		}
		if d.Network == xnet.Network_UDP {
			if cmd != socks5CmdUDPAssociate || got.Port != 0 {
				t.Fatal("expected UDP association")
			}
		} else if cmd != socks5CmdConnect || got.String() != d.String() {
			t.Fatalf("got %v", got)
		}
	}
}

func TestClientSplitResponse(t *testing.T) {
	for _, udp := range []bool{false, true} {
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		left.SetDeadline(time.Now().Add(3 * time.Second))
		acc, _ := (&Account{Username: "unit", Password: "test-only"}).AsAccount()
		s, err := newClientSession(left, acc.(*MemoryAccount), false)
		if err != nil {
			t.Fatal(err)
		}
		want := []byte("keep every application byte")
		data := want
		if udp {
			packet, err := socks.EncodeUDPPacket(&protocol.RequestHeader{Address: xnet.ParseAddress("127.0.0.1"), Port: 53}, data)
			if err != nil {
				t.Fatal(err)
			}
			data = encodeUDPFrame(packet.Bytes())
			packet.Release()
		}
		done := make(chan error, 1)
		go func() {
			defer right.Close()
			w := newSegmentWriter(right, s.tx.aead, randomBytes(nonceLen))
			if err := w.write(sessionMeta{protocolType: protoOpenSessionResponse, sessionID: s.id, payloadLen: 2}.encode(), socks5SuccessReplyIPv4[:2]); err != nil {
				done <- err
				return
			}
			for i, p := range [][]byte{append(bytes.Clone(socks5SuccessReplyIPv4[2:]), data[:2]...), data[2:]} {
				if err := w.write(dataMeta{protocolType: protoDataServerToClient, seq: uint32(i + 1), sessionID: s.id, payloadLen: uint16(len(p))}.encode(), p); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		r := clientReader{s: s, udp: udp}
		if err := r.handshake(); err != nil {
			t.Fatal(err)
		}
		var got []byte
		for len(got) < len(want) {
			mb, err := r.ReadMultiBuffer()
			if err != nil {
				t.Fatal(err)
			}
			if udp && (len(mb) != 1 || mb[0].UDP == nil || mb[0].UDP.Port != 53) {
				t.Fatal("lost UDP framing or source")
			}
			for _, b := range mb {
				got = append(got, b.Bytes()...)
			}
			buf.ReleaseMulti(mb)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatal("payload changed")
		}
		if _, err := r.ReadMultiBuffer(); err != io.EOF {
			t.Fatalf("end: %v", err)
		}
	}
}
