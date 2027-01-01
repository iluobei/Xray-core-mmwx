package xdrive

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"
)

// The Rust local peer bounds outstanding segments. It cannot publish segment
// N+window until the reader has removed N, even for server-to-client traffic.
func TestLocalDownlinkAdvancesPeerWindow(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	st, err := newLocalStorage(t.TempDir())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	prefix := downlinkPrefix("peer")
	r := newWALReader(ctx, st, prefix, paramsFromConfig(&Config{PollIntervalMs: 1, Concurrency: 2}), false)
	defer func() { cancel(); r.wait() }()
	for seq := int64(0); seq < 12; seq++ {
		name := objectName(prefix, seq, segSuffix)
		data := []byte{byte(seq)}
		if err := st.Put(ctx, name, data); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-r.chunks():
			if !bytes.Equal(got, data) {
				t.Fatalf("unexpected segment %d", seq)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		file, err := st.resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := os.Stat(file); os.IsNotExist(err) {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("segment %d never acknowledged", seq)
			case <-time.After(time.Millisecond):
			}
		}
	}
}
