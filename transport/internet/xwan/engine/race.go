package xwan

import (
	"context"
	"errors"
	"time"
)

// Before it knows the path QUIC waits long for a packet that got lost, and each time twice as
// long. With much loss a new attempt is often through sooner.
const (
	raceMost  = 4
	raceAfter = 500 * time.Millisecond
)

// errRefused is the server's own answer: asking again would not change it.
var errRefused = errors.New("xwan: refused")

// race returns the first client that try comes up with. It calls try again while it waits.
func race(ctx context.Context, try func(context.Context) (*Client, error)) (*Client, error) {
	type result struct {
		c   *Client
		err error
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan result, raceMost)
	running := 0
	defer func() {
		go func() {
			for ; running > 0; running-- {
				if late := <-results; late.c != nil {
					late.c.Close()
				}
			}
		}()
	}()
	again := time.NewTicker(raceAfter)
	defer again.Stop()
	for tries := 0; ; {
		if tries < raceMost {
			tries++
			running++
			go func() {
				c, err := try(ctx)
				results <- result{c, err}
			}()
		}
		select {
		case <-again.C:
		case r := <-results:
			running--
			if r.err == nil || running == 0 || errors.Is(r.err, errRefused) {
				return r.c, r.err
			}
			tries = raceMost
		}
	}
}
