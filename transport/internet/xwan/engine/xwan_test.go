package xwan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func noise(n int, seed int64) []byte {
	b := make([]byte, n)
	mrand.New(mrand.NewSource(seed)).Read(b)
	return b
}

// origin serves the addresses the tests use: "echo", "refuse", "reset" after 100 kB, "file:<size>".
func origin(t *testing.T) func(*ServerConn, any) {
	return func(c *ServerConn, user any) {
		if user != "someone" {
			t.Errorf("user %v", user)
		}
		var size int
		switch {
		case c.Addr == "refuse":
			c.Answer(errors.New("no such place"))
		case c.Addr == "echo":
			c.Answer(nil)
			io.Copy(c, c)
			c.Close()
		case c.Addr == "reset":
			c.Answer(nil)
			c.Write(noise(100_000, 1))
			c.Reset()
		case c.Addr == "silent":
			c.Answer(nil)
		default:
			fmt.Sscanf(c.Addr, "file:%d", &size)
			c.Answer(nil)
			c.Write(noise(size, int64(size)))
			c.Close()
		}
	}
}

func fetch(c *Client, size int) error {
	s, err := c.Dial(context.Background(), fmt.Sprintf("file:%d", size))
	if err != nil {
		return err
	}
	defer s.Close()
	b, err := io.ReadAll(s)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, noise(size, int64(size))) {
		return fmt.Errorf("%d bytes differ from the %d sent", len(b), size)
	}
	return nil
}

func TestManyConnections(t *testing.T) {
	for _, loss := range []float64{0, 0.2, 0.4} {
		t.Run(fmt.Sprint(loss), func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, loss, 80*time.Millisecond, 100e6)
				c := l.dial(t, ClientConfig{})
				var wg sync.WaitGroup
				for i := range 40 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						time.Sleep(time.Duration(i) * 30 * time.Millisecond)
						if i%4 == 0 { // both ways at once, with the end of one before the other's
							s, err := c.Dial(context.Background(), "echo")
							if err != nil {
								t.Error(err)
								return
							}
							data := noise(i*7000+1, int64(i))
							go func() {
								s.Write(data)
								s.CloseWrite()
							}()
							back, err := io.ReadAll(s)
							if err != nil || !bytes.Equal(back, data) {
								t.Errorf("echo %d: %d of %d bytes, %v", i, len(back), len(data), err)
							}
							s.Close()
							return
						}
						if err := fetch(c, i*i*600); err != nil {
							t.Errorf("fetch %d: %v", i, err)
						}
					}()
				}
				wg.Wait()
				time.Sleep(3 * time.Second)
				c.box.mu.Lock()
				defer c.box.mu.Unlock()
				if len(c.box.streams) != 0 || c.box.came != c.box.read {
					t.Errorf("%d streams left, %d bytes came, %d read", len(c.box.streams), c.box.came, c.box.read)
				}
			})
		})
	}
}

// A lost request must not cost a timeout of QUIC.
func TestRequestsGetThrough(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0.3, 200*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		late := 0
		for i := range 100 {
			begin := time.Now()
			s, err := c.Dial(context.Background(), "echo")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Answer(); err != nil {
				t.Fatal(err)
			}
			if time.Since(begin) > 300*time.Millisecond {
				late++
			}
			data := noise(3000, int64(i))
			s.Write(data)
			s.CloseWrite()
			if back, err := io.ReadAll(s); err != nil || !bytes.Equal(back, data) {
				t.Fatalf("%d of %d bytes, %v", len(back), len(data), err)
			}
			s.Close()
		}
		if t.Logf("%d of 100 answers were late", late); late > 5 {
			t.Error("too many")
		}
	})
}

func TestFailuresReachTheClient(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0.1, 50*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		s, err := c.Dial(context.Background(), "refuse")
		if err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if err := s.Answer(); err == nil || !strings.Contains(err.Error(), "no such place") {
				t.Errorf("refused: %v", err)
			}
		}
		if _, err := s.Read(make([]byte, 1)); err == nil || err == io.EOF {
			t.Errorf("read after a refusal: %v", err)
		}
		s.Close()
		if s, err = c.Dial(context.Background(), "reset"); err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, s); err == nil {
			t.Errorf("a reset looks like the end after %d bytes", n)
		}
		if s, err = c.Dial(context.Background(), "silent"); err != nil {
			t.Fatal(err)
		}
		s.SetReadDeadline(time.Now().Add(time.Second))
		if err := s.Answer(); err != nil {
			t.Error(err)
		}
		var timeout net.Error
		if _, err := s.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Errorf("deadline: %v", err)
		}
		s.SetReadDeadline(time.Time{})
		time.AfterFunc(time.Second, func() { c.Close() })
		if _, err := s.Read(make([]byte, 1)); err == nil || err == io.EOF {
			t.Errorf("read after the connection's end: %v", err)
		}
		if _, err := c.Dial(context.Background(), "echo"); err == nil {
			t.Error("dial after the connection's end")
		}
	})
}

// A client that has seen enough closes; the server's writes then fail instead of hanging.
func TestClosingStopsTheServer(t *testing.T) {
	bubble(t, func(t *testing.T) {
		wrote := make(chan error, 1)
		l := serve(t, &Server{Authenticate: right, HandleTCP: func(c *ServerConn, _ any) {
			c.Answer(nil)
			if c.Addr != "endless" {
				origin(t)(c, "someone")
				return
			}
			for buf := make([]byte, 1<<20); ; {
				if _, err := c.Write(buf); err != nil {
					wrote <- err
					return
				}
			}
		}}, 0.1, 50*time.Millisecond, 50e6)
		c := l.dial(t, ClientConfig{Window: 1 << 20, StreamWindow: 512 << 10})
		for range 5 {
			s, err := c.Dial(context.Background(), "endless")
			if err != nil {
				t.Fatal(err)
			}
			io.CopyN(io.Discard, s, 3<<20)
			s.Close()
			select {
			case <-wrote:
			case <-time.After(5 * time.Second):
				t.Fatal("the server still writes")
			}
		}
		time.Sleep(time.Second)
		c.box.mu.Lock()
		came, read := c.box.came, c.box.read
		c.box.mu.Unlock()
		if came != read {
			t.Errorf("%d bytes came, %d read", came, read)
		}
	})
}

// An application that does not read stops its own stream only.
func TestSlowReader(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0.05, 50*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{Window: 4 << 20, StreamWindow: 1 << 20})
		s, err := c.Dial(context.Background(), "file:8000000")
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Second)
		c.box.mu.Lock()
		came := c.box.came
		c.box.mu.Unlock()
		if came > 1<<20+1 {
			t.Errorf("%d bytes came for a stream that may hold 1 MiB", came)
		}
		begin := time.Now()
		if err := fetch(c, 10_000_000); err != nil {
			t.Error(err)
		}
		if took := time.Since(begin); took > 3*time.Second {
			t.Errorf("the other stream took %v", took)
		}
		b, err := io.ReadAll(s)
		if err != nil || !bytes.Equal(b, noise(8_000_000, 8_000_000)) {
			t.Errorf("%d bytes, %v", len(b), err)
		}
	})
}

func TestUDP(t *testing.T) {
	bubble(t, func(t *testing.T) {
		ended := make(chan struct{}, 8)
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t), UDPIdle: 20 * time.Second, HandleUDP: func(c *PacketConn, user any) {
			b := make([]byte, 65536)
			for {
				n, addr, err := c.ReadFrom(b)
				if err != nil {
					ended <- struct{}{}
					return
				}
				c.WriteTo(b[:n], Addr("from."+addr.String()))
			}
		}}, 0, 50*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		var wg sync.WaitGroup
		for i := range 3 {
			u, err := c.ListenPacket()
			if err != nil {
				t.Fatal(err)
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				b := make([]byte, 65536)
				for k, size := range []int{0, 1, 1100, 1252, 1400, 9000, 65507} {
					to, data := fmt.Sprintf("host%d.example:%d", k, 53+i), noise(size, int64(size+i))
					if _, err := u.WriteTo(data, Addr(to)); err != nil {
						t.Errorf("%d bytes: %v", size, err)
						continue
					}
					u.SetReadDeadline(time.Now().Add(2 * time.Second))
					n, from, err := u.ReadFrom(b)
					if err != nil || from.String() != "from."+to || !bytes.Equal(b[:n], data) {
						t.Errorf("%d bytes: got %d from %v, %v", size, n, from, err)
					}
				}
				u.Close()
				if _, _, err := u.ReadFrom(b); err == nil {
					t.Error("read after close")
				}
			}()
		}
		wg.Wait()
		for range 3 {
			select {
			case <-ended:
			case <-time.After(25 * time.Second):
				t.Fatal("an idle session goes on")
			}
		}
	})
}

func TestOthersSeeAWebsite(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t), Masquerade: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx")
			w.WriteHeader(http.StatusTeapot)
		})}, 0, 50*time.Millisecond, 100e6)
		if code, head := l.get(t, "https://lab/"); code != http.StatusTeapot || head.Get("Server") != "nginx" {
			t.Errorf("a browser gets %d %v", code, head)
		}
		if _, err := NewClient(context.Background(), ClientConfig{Password: "wrong", Congestion: upload}, l.tls(), QUICConfig(), l.dialQUIC); err == nil || !strings.Contains(err.Error(), "418") {
			t.Errorf("a wrong password: %v", err)
		}
	})
}

// With nothing to send there is silence but for QUIC's keep-alive, and what comes after it
// is as fast as ever.
func TestIdle(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0.1, 100*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		var took []time.Duration
		for range 3 {
			begin := time.Now()
			if err := fetch(c, 5_000_000); err != nil {
				t.Fatal(err)
			}
			took = append(took, time.Since(begin))
			time.Sleep(10 * time.Second)
			before := l.server.sent() + l.client.sent()
			time.Sleep(time.Minute)
			if n := l.server.sent() + l.client.sent() - before; n > 40 {
				t.Errorf("%d packets in a minute of silence", n)
			}
		}
		if took[2] > took[0]*3/2 {
			t.Errorf("times %v", took)
		}
	})
}

// Phones get small messages all day: each must not cost many packets, and neither must a client
// that has gone without a word.
func TestSmallMessages(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 160*time.Millisecond, 100e6)
		c := l.dial(t, ClientConfig{})
		s, err := c.Dial(context.Background(), "echo")
		if err != nil {
			t.Fatal(err)
		}
		say := func() {
			s.Write([]byte("hello"))
			if _, err := io.ReadFull(s, make([]byte, 5)); err != nil {
				t.Fatal(err)
			}
		}
		say()
		time.Sleep(10 * time.Second)
		before := l.server.sent() + l.client.sent()
		for range 20 {
			say()
			time.Sleep(3 * time.Second)
		}
		if n := (l.server.sent() + l.client.sent() - before) / 20; n > 22 {
			t.Errorf("%d packets for a small message and its answer", n)
		}
		s.Write([]byte("hello"))
		time.Sleep(100 * time.Millisecond)
		l.server.setLoss(1)
		before = l.server.sent()
		time.Sleep(time.Minute)
		if n := l.server.sent() - before; n > 150 {
			t.Errorf("%d packets to a client that is gone", n)
		}
	})
}

// The path is gone for four seconds in the middle of a transfer.
func TestOutage(t *testing.T) {
	bubble(t, func(t *testing.T) {
		l := serve(t, &Server{Authenticate: right, HandleTCP: origin(t)}, 0, 100*time.Millisecond, 50e6)
		c := l.dial(t, ClientConfig{})
		time.AfterFunc(700*time.Millisecond, func() { l.server.setLoss(1) })
		time.AfterFunc(4700*time.Millisecond, func() { l.server.setLoss(0) })
		begin := time.Now()
		if err := fetch(c, 10_000_000); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(begin); took > 8*time.Second {
			t.Errorf("took %v", took)
		}
	})
}
