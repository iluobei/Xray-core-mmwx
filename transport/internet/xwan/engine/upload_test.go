package xwan

import (
	quic "github.com/apernet/quic-go"
	cc "github.com/apernet/quic-go/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

func upload(*quic.Conn, int64) cc.CongestionControlEx {
	return bbr.NewBbrSender(bbr.DefaultClock{}, 1200, bbr.ProfileStandard)
}
