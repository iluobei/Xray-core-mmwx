package filesystem

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/platform"
)

type FileReaderFunc func(path string) (io.ReadCloser, error)

var NewFileReader FileReaderFunc = func(path string) (io.ReadCloser, error) {
	return os.Open(path)
}

func ReadFile(path string) ([]byte, error) {
	reader, err := NewFileReader(path)
	if err != nil {
		return nil, err
	}
	defer reader.Close()

	return buf.ReadAllToBytes(reader)
}

func ReadAsset(file string) ([]byte, error) {
	path, _, err := getAssetFileLocation(file)
	if err != nil {
		return nil, err
	}
	return ReadFile(path)
}

func OpenAsset(file string) (io.ReadCloser, int64, error) {
	path, info, err := getAssetFileLocation(file)
	if err != nil {
		return nil, 0, err
	}
	r, err := NewFileReader(path)
	if err != nil {
		return nil, 0, err
	}
	return newBounceReader(r), info.Size(), nil
}

// bounceReader 每次都先读进同一块已经写过的小缓冲区,再拷给调用方。
//
// 直接 read 进刚分配的大块内存时,内核要在拷贝途中补页;容器内存到上限、进程在这时被 OOM 杀掉,
// 拷贝就只完成一半。没打补丁的 ZFS(2.3.7 / 2.4.2 以前,含 Ubuntu 24.04 的 2.2.2)会因此触发
// kernel BUG at mm/usercopy.c(openzfs/zfs#15918),容器杀不掉,只能重启宿主机。
// 缓冲区的页都在,内核拷贝不会缺页;调用方的内存改在用户态补页,那时被杀不影响内核。
type bounceReader struct {
	io.ReadCloser
	buf []byte
}

func newBounceReader(r io.ReadCloser) *bounceReader {
	b := make([]byte, 64*1024)
	for i := 0; i < len(b); i += 4096 { // make 出来的页可能还没真正分配,逐页写一次
		b[i] = 1
	}
	return &bounceReader{ReadCloser: r, buf: b}
}

func (b *bounceReader) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(b.buf[:min(len(p), len(b.buf))])
	copy(p, b.buf[:n])
	return n, err
}

func StatAsset(file string) (os.FileInfo, error) {
	_, info, err := getAssetFileLocation(file)
	return info, err
}

func ResolveAsset(file string) (string, error) {
	path, _, err := getAssetFileLocation(file)
	return path, err
}

func getAssetFileLocation(file string) (string, os.FileInfo, error) {
	if !filepath.IsLocal(file) || file == "." {
		return "", nil, errors.New("asset path must stay in asset directory")
	}
	local, err := filepath.Localize(file)
	if err != nil {
		return "", nil, err
	}
	path := platform.GetAssetLocation(local)
	info, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, errors.New("asset is not a regular file")
	}
	return path, info, nil
}

func ReadCert(file string) ([]byte, error) {
	if filepath.IsAbs(file) {
		return ReadFile(file)
	}
	return ReadFile(platform.GetCertLocation(file))
}

func CopyFile(dst string, src string) error {
	bytes, err := ReadFile(src)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.Write(bytes)
	return err
}
