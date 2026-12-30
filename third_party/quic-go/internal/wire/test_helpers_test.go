package wire

import (
	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/quicvarint"
)

func encodeVarInt(i uint64) []byte { return quicvarint.Append(nil, i) }

func parseDatagramFrame(b []byte, typ FrameType, _ protocol.Version) (*DatagramFrame, int, error) {
	return readDatagramFrame(new(DatagramFrame), b, typ)
}
