package mieru

import (
	"testing"
	"testing/synctest"
	"time"
)

// Reproduce an entire retry batch acknowledged before the sender checks
// whether its timer should go idle. The following byte must not need any
// additional ACK or timer to be sent.
func TestARQFullRepairAckUnblocksNextWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestARQ(t)
		defer a.close()
		us := &udpServerSession{id: a.id, arq: a}
		const n = arqTickRetx
		writes := 0
		a.writePkt = func([]byte) error {
			writes++
			if writes == 2*n {
				a.applyAck(n, arqWindow, true)
			}
			return nil
		}
		// The peer advertises available receive space, as the packet client does.
		a.applyAck(0, arqWindow, true)
		a.applyAck(0, arqWindow-1, true)
		for i := 0; i < n; i++ {
			if err := us.sendData([]byte{byte(i)}); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(arqInitRTO + 3*arqTick)
		synctest.Wait()
		a.sndMu.Lock()
		ack, out, paused := a.sndUnack, len(a.unacked), a.repairBacklog
		a.sndMu.Unlock()
		t.Logf("retries=%d cumulative_ack=%d outstanding=%d repair_wait=%t", a.nTimeout.Load(), ack, out, paused)
		if writes != 2*n || a.nTimeout.Load() != n || ack != n || out != 0 {
			t.Fatal("did not complete the full repair round")
		}
		done := make(chan error, 1)
		go func() { done <- us.sendData([]byte("K")) }()
		synctest.Wait()
		select {
		case err := <-done:
			if err != nil || writes != 2*n+1 {
				t.Fatalf("tail write: %v, sends=%d", err, writes)
			}
		default:
			t.Fatal("tail write blocked after the final cumulative ACK")
		}
	})
}

// The last ACK can empty the window while the retransmit timer is asleep.
// The timer must release sndMu so the next client segment can be delivered.
func TestARQFinalAckDuringRetransmitTick(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a := newTestARQ(t)
		defer a.close()
		us := &udpServerSession{id: a.id, arq: a}
		a.applyAck(0, 4096, true)
		a.applyAck(0, 4095, true)
		if err := us.sendData([]byte("body")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait() // timer armed, one segment outstanding
		a.applyAck(1, 4096, true)
		t.Log("final ACK received before the retransmit tick")
		time.Sleep(2 * arqTick)
		f := dataSeg(0, "F")
		f.unackSeq, f.window = 1, 4096
		a.onSegment(f)
		if got := drain(t, a, 1); got != "F" {
			t.Fatalf("delivered %q, want F", got)
		}
		if err := us.sendData([]byte("K")); err != nil {
			t.Fatal(err)
		}
		a.sndMu.Lock()
		defer a.sndMu.Unlock()
		if len(a.unacked) != 1 || a.unacked[1] == nil || a.nTimeout.Load() != 0 {
			t.Fatal("expected only the new response, with no retransmits")
		}
	})
}

func TestARQExtraHolesWindowBounds(t *testing.T) {
	const maxSeq = ^uint32(0)
	now := time.Now()
	for _, tc := range []struct {
		name        string
		first, next uint32
		want        int
	}{
		{"empty", 7, 7, 0},
		{"single", maxSeq, 0, 0},
		{"wrapped", maxSeq - 1, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &arqSession{
				sndUnack: tc.first, sndNext: tc.next, peerShrinks: true,
				lastAckAt: now, srtt: time.Millisecond, unacked: make(map[uint32]*unackedSeg),
			}
			for seq := tc.first; seq != tc.next; seq++ {
				a.unacked[seq] = &unackedSeg{lastSent: now.Add(-time.Second)}
			}
			if got := a.extraHoles(); got != tc.want {
				t.Fatalf("extra holes = %d, want %d", got, tc.want)
			}
		})
	}
}
