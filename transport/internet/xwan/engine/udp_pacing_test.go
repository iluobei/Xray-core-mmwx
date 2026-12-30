package xwan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"testing"
	"time"
)

func TestDatagramOnlyDownload(t *testing.T) {
	testDatagramPacing(t, 0, 0)
}

func TestDatagramExplicitRates(t *testing.T) {
	t.Run("server", func(t *testing.T) { testDatagramPacing(t, 10_000_000, 0) })
	t.Run("client", func(t *testing.T) { testDatagramPacing(t, 0, 10_000_000) })
}

func testDatagramPacing(t *testing.T, server, client int64) {
	bubble(t, func(t *testing.T) {
		incoming := make(chan *PacketConn, 1)
		stats := new(Stats)
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t), Stats: stats, Rate: server,
			HandleUDP: func(p *PacketConn, _ any) { incoming <- p },
		}, 0, time.Millisecond, 1_000_000_000)
		c := l.dial(t, ClientConfig{Rate: client})
		u, err := c.ListenPacket()
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		target := Addr("127.0.0.1:18477")
		if _, err := u.WriteTo([]byte{1}, target); err != nil {
			t.Fatal(err)
		}
		peer := <-incoming
		defer peer.Close()
		var buf [1025]byte
		if n, _, err := peer.ReadFrom(buf[:]); err != nil || n != 1 {
			t.Fatal("initial datagram", err)
		}
		data := noise(64*1024, 123)
		u.SetReadDeadline(time.Now().Add(time.Second))
		// Same shape as the field case: wait for each group of eight datagrams.
		// The lab uses virtual time, a 1 ms RTT and no loss.
		start := time.Now()
		groups := make([]time.Duration, 0, 8)
		for i := 0; i < 64; i += 8 {
			from := time.Now()
			for j := i; j < i+8; j++ {
				b := data[j*1024 : (j+1)*1024]
				if n, err := peer.WriteTo(b, target); err != nil || n != len(b) {
					t.Fatal("send", err)
				}
			}
			for j := i; j < i+8; j++ {
				n, addr, err := u.ReadFrom(buf[:])
				if err != nil || addr.String() != target.String() || !bytes.Equal(buf[:n], data[j*1024:(j+1)*1024]) {
					t.Fatalf("datagram %d: %v", j, err)
				}
			}
			groups = append(groups, time.Since(from))
		}
		elapsed := time.Since(start)
		t.Logf("UDP 64 KiB verified, stream symbols %d, elapsed %s, groups %v", stats.Packets.Load(), elapsed, groups)
		if server > 0 || client > 0 {
			// An explicit rate must not be bypassed by the automatic UDP path.
			if elapsed < 40*time.Millisecond {
				t.Error("ignored explicit rate")
			}
			return
		}
		// Stuck at the uninitialized stream pacing rate this takes >50 ms.
		if stats.Packets.Load() != 0 || elapsed >= 25*time.Millisecond {
			t.Error("UDP constrained by inactive stream controller")
		}

		// Starting a stream on the same connection must still engage its own
		// sender, without charging the previous datagrams to that first stream.
		first := time.Now()
		s, err := c.Dial(context.Background(), "file:32768")
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetReadDeadline(first.Add(time.Second))
		b, err := io.ReadAll(s)
		if err != nil || !bytes.Equal(b, noise(32768, 32768)) || stats.Packets.Load() == 0 {
			t.Fatal("failed stream handover", err)
		}
		t.Logf("next TCP 32 KiB verified, stream packets %d, elapsed %s", stats.Packets.Load(), time.Since(first))
		if time.Since(first) >= 45*time.Millisecond {
			t.Error("old UDP debt charged to first stream")
		}
	})
}

// Keep the echo synchronous. Backpressure on WriteTo can stall subsequent
// reads until the queues on both sides are full.
func TestDatagramLossyEcho(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t), HandleUDP: func(p *PacketConn, _ any) {
			defer p.Close()
			var b [160]byte
			for {
				n, a, err := p.ReadFrom(b[:])
				if err != nil {
					return
				}
				if _, err = p.WriteTo(b[:n], a); err != nil {
					return
				}
			}
		}}, 0, 150*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		u, err := c.ListenPacket()
		if err != nil {
			t.Fatal(err)
		}
		defer u.Close()
		l.client.setLoss(0.03)
		const packets = 2000
		const step = 2 * time.Millisecond
		start := time.Now()
		end := make(chan error, 1)
		go func() {
			var b [160]byte
			for i := range packets {
				time.Sleep(time.Until(start.Add(step * time.Duration(i))))
				be.PutUint32(b[:], uint32(i))
				if _, err := u.WriteTo(b[:], Addr("127.0.0.1:8000")); err != nil {
					end <- err
					return
				}
			}
			end <- nil
		}()
		u.SetReadDeadline(start.Add(packets*step + time.Second))
		var b [160]byte
		onTime, total := 0, 0
		for {
			n, _, err := u.ReadFrom(b[:])
			if err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal(err)
				}
				break
			}
			if n != len(b) || be.Uint32(b[:]) >= packets {
				t.Fatal("bad echo")
			}
			total++
			if time.Since(start)-time.Duration(be.Uint32(b[:]))*step < 300*time.Millisecond {
				onTime++
			}
		}
		if err := <-end; err != nil {
			t.Fatal(err)
		}
		t.Logf("received %d/%d, within two RTTs %d", total, packets, onTime)
		if onTime < packets*85/100 {
			t.Error("datagram sender fell behind")
		}
	})
}
