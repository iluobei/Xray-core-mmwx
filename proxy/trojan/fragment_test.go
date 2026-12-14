package trojan

import (
	"bytes"
	"io"
	"testing"
	"testing/iotest"

	"github.com/xtls/xray-core/common/buf"
)

func TestFragmentedAuthPrefix(t *testing.T) {
	head := append(hexSha224("fragment-test"), '\r', '\n')
	stream := append(append([]byte{}, head...), []byte("body")...)
	for _, split := range []int{1, 17, 34, 55, 56, 57, 58} {
		first := buf.New()
		r := io.MultiReader(bytes.NewReader(stream[:split]), iotest.OneByteReader(bytes.NewReader(stream[split:])))
		n, err := (&Server{replayedPrefix: true}).readFirstRequest(r, first)
		if err != nil || n != 58 || !bytes.Equal(first.Bytes(), head) {
			t.Fatalf("split %d: n=%d err=%v", split, n, err)
		}
		first.Release()
	}
}

func TestNonTrojanShortRequestDoesNotWait(t *testing.T) {
	for _, v := range []string{"GET / HTTP/1.1\r\n", "abc/", "\x00\x10", "ABC"} {
		first := buf.New()
		n, err := (&Server{replayedPrefix: true}).readFirstRequest(bytes.NewBufferString(v), first)
		if err != nil || n != int64(len(v)) || string(first.Bytes()) != v {
			t.Fatalf("unexpected read %d: %v", n, err)
		}
		first.Release()
	}
}

func TestOrdinaryTrojanPreservesFirstRead(t *testing.T) {
	first := buf.New()
	defer first.Release()
	r := io.MultiReader(bytes.NewBufferString("abc"), bytes.NewBufferString("123"))
	n, err := new(Server).readFirstRequest(r, first)
	if err != nil || n != 3 || string(first.Bytes()) != "abc" {
		t.Fatalf("got %d, %v", n, err)
	}
}
