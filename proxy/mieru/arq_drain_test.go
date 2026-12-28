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
