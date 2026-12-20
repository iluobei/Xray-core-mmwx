package anytls

import (
	"io"

	"github.com/xtls/xray-core/common/buf"
)

func readMultiBufferExact(br *buf.BufferedReader, length int) (buf.MultiBuffer, error) {
	var mb buf.MultiBuffer
	remaining := length

	for remaining > 0 {
		b := buf.New()

		size := buf.Size
		if remaining < size {
			size = remaining
		}

		p := b.Extend(int32(size))

		if _, err := io.ReadFull(br, p); err != nil {
			b.Release()
			buf.ReleaseMulti(mb)
			return nil, err
		}

		mb = append(mb, b)
		remaining -= size
	}

	return mb, nil
}

func discardBytes(br *buf.BufferedReader, length int) error {
	remaining := length
	b := buf.New()
	defer b.Release()
	for remaining > 0 {
		size := buf.Size
		if remaining < size {
			size = remaining
		}
		b.Clear()
		p := b.Extend(int32(size))
		if _, err := io.ReadFull(br, p); err != nil {
			b.Release()
			return err
		}
		remaining -= size
	}
	return nil
}

func readText(br *buf.BufferedReader, length int) (string, error) {
	if length <= 0 {
		return "", nil
	}
	// 帧长是 16 位,文本帧体可以超过单个池缓冲(buf.Size),按实际长度分配
	body := make([]byte, length)
	if _, err := io.ReadFull(br, body); err != nil {
		return "", err
	}
	return string(body), nil
}
