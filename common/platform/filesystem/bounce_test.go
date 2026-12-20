package filesystem_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	. "github.com/xtls/xray-core/common/platform/filesystem"
)

type recordingReader struct {
	io.ReadCloser
	bufs map[*byte]bool
	max  int
}

func (r *recordingReader) Read(p []byte) (int, error) {
	if len(p) > 0 {
		r.bufs[unsafe.SliceData(p)] = true
		r.max = max(r.max, len(p))
	}
	return r.ReadCloser.Read(p)
}

// 文件只能读进同一块小缓冲区,不能直接读进调用方刚分配的大块内存(openzfs/zfs#15918)。
func TestOpenAssetNeverReadsIntoCallerMemory(t *testing.T) {
	want := make([]byte, 3<<20+123)
	rand.Read(want)
	dir := t.TempDir()
	t.Setenv("xray.location.asset", dir)
	if err := os.WriteFile(filepath.Join(dir, "big.dat"), want, 0o600); err != nil {
		t.Fatal(err)
	}

	rec := &recordingReader{bufs: map[*byte]bool{}}
	old := NewFileReader
	defer func() { NewFileReader = old }()
	NewFileReader = func(path string) (io.ReadCloser, error) {
		f, err := old(path)
		rec.ReadCloser = f
		return rec, err
	}

	r, size, err := OpenAsset("big.dat")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := make([]byte, size)
	if _, err := io.ReadFull(r, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("content mismatch")
	}
	if n, err := r.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("want EOF, got %d, %v", n, err)
	}
	if len(rec.bufs) != 1 || rec.bufs[unsafe.SliceData(got)] || rec.max > 64*1024 {
		t.Fatalf("read into %d buffers, largest read %d", len(rec.bufs), rec.max)
	}
}
