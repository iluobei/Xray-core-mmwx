package xwan

import (
	"time"

	cc "github.com/apernet/quic-go/congestion"
	"github.com/apernet/quic-go/monotime"
)

// reportRate is what the reports need at most. They tell the sender of the download how to go
// on, so no congestion control for uploads may hold them up.
const reportRate = 600_000

// uplink is the congestion control of a client: that for uploads, which it overrules while the
// connection sends less than reportRate.
type uplink struct {
	cc.CongestionControlEx
	rtt   cc.RTTStatsProvider
	next  monotime.Time
	acked time.Time
}

func (u *uplink) SetRTTStatsProvider(p cc.RTTStatsProvider) {
	u.rtt = p
	u.CongestionControlEx.SetRTTStatsProvider(p)
}

func (u *uplink) TimeUntilSend(inFlight cc.ByteCount) monotime.Time {
	return min(u.next, u.CongestionControlEx.TimeUntilSend(inFlight))
}

func (u *uplink) HasPacingBudget(now monotime.Time) bool {
	return now >= u.next || u.CongestionControlEx.HasPacingBudget(now)
}

func (u *uplink) OnPacketSent(at monotime.Time, inFlight cc.ByteCount, number cc.PacketNumber, n cc.ByteCount, eliciting bool) {
	if eliciting {
		u.next = max(at.Add(-paceCatchUp), u.next).Add(time.Duration(int64(n+28) * 8e9 / reportRate))
	}
	u.CongestionControlEx.OnPacketSent(at, inFlight, number, n, eliciting)
}

func (u *uplink) CanSend(inFlight cc.ByteCount) bool {
	room := cc.ByteCount(reportRate * int64(2*u.rtt.SmoothedRTT()+100*time.Millisecond) / 8e9)
	return inFlight < room || u.CongestionControlEx.CanSend(inFlight) || monotime.Now() >= u.next && unheard(u.acked, u.rtt)
}

func (u *uplink) OnCongestionEventEx(inFlight cc.ByteCount, at monotime.Time, acked []cc.AckedPacketInfo, lost []cc.LostPacketInfo) {
	if len(acked) > 0 {
		u.acked = time.Now()
	}
	u.CongestionControlEx.OnCongestionEventEx(inFlight, at, acked, lost)
}
