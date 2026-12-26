package xwan

import "time"

// arrivalTracker measures true loss, burst length, and packet reordering without
// mistaking normal WAN packet reordering for loss.
type arrivalTracker struct {
	start, last     time.Time
	latest          uint32
	retire          uint32 // all serials <= retire have been retired into stats
	stamp, arrived  uint32
	seen            [8]uint64 // 512-bit sliding bitmap indexed by serial & 511
	seenReorder     int       // decayed peak observed reorder distance
	curRun, maxRun  int
	winPkts, winMis int
	winRuns         int
	loss, run       int // smoothed per-mille loss (-1 until initial sample), decayed burst run
	cleanWindows    int // consecutive zero-loss windows before fully returning to 0
	everLost        bool
}

func newArrivalTracker(now time.Time) arrivalTracker {
	return arrivalTracker{start: now, loss: -1}
}

func (a *arrivalTracker) setSeen(seq uint32)   { a.seen[(seq>>6)&7] |= 1 << (seq & 63) }
func (a *arrivalTracker) clearSeen(seq uint32) { a.seen[(seq>>6)&7] &^= 1 << (seq & 63) }
func (a *arrivalTracker) isSeen(seq uint32) bool {
	return a.seen[(seq>>6)&7]&(1<<(seq&63)) != 0
}

func (a *arrivalTracker) reorderLag() uint32 {
	if a.seenReorder == 0 {
		return 16
	}
	lag := a.seenReorder*2 + 12
	if lag < 16 {
		lag = 16
	}
	if lag > 96 {
		lag = 96
	}
	return uint32(lag)
}

func (a *arrivalTracker) take(id uint32, wirePayload int, now time.Time) {
	if id == 0 {
		return
	}
	gapSilence := !a.last.IsZero() && now.Sub(a.last) >= 350*time.Millisecond
	a.last = now
	a.stamp = uint32(now.Sub(a.start).Microseconds())
	a.arrived += uint32(wirePayload + 52) // approximate QUIC + UDP + IPv4 framing

	if a.latest == 0 {
		a.latest = id
		a.retire = id
		a.setSeen(id)
		return
	}

	if id <= a.latest {
		// Reordered / late packet! Record true reorder depth and mark seen if not yet retired.
		dist := int(a.latest - id)
		if dist > 0 && dist <= 255 {
			if dist > a.seenReorder {
				a.seenReorder = dist
			}
			if id > a.retire {
				a.setSeen(id)
			}
		}
		return
	}

	// Outage / massive jump protection: do not treat a blackout as steady random loss.
	jump := id - a.latest
	if gapSilence || jump > 200 {
		for s := a.retire + 1; s <= a.latest; s++ {
			a.clearSeen(s)
		}
		a.latest = id
		a.retire = id
		a.curRun = 0
		a.setSeen(id)
		return
	}

	// Clear bitmap slots for newly opened sequence numbers (a.latest+1 .. id-1) before setting id.
	for s := a.latest + 1; s < id; s++ {
		a.clearSeen(s)
	}
	a.setSeen(id)
	a.latest = id

	// Retire packets that have fallen behind the reorder lag window.
	lag := a.reorderLag()
	if a.latest > lag {
		target := a.latest - lag
		if target > a.retire {
			a.retireUntil(target)
		}
	}
}

func (a *arrivalTracker) retireUntil(target uint32) {
	for s := a.retire + 1; s <= target; s++ {
		a.winPkts++
		if a.isSeen(s) {
			if a.curRun > 0 {
				a.winRuns++
				if a.curRun > a.maxRun {
					a.maxRun = a.curRun
				}
				a.curRun = 0
			}
			a.clearSeen(s)
		} else {
			a.winMis++
			a.curRun++
		}
	}
	a.retire = target

	// Fast convergence on startup when loss IS observed (32 retired packets),
	// but wait for 192 clean packets before declaring 0% loss so bursty satellite
	// links (e.g. 10% burst-6 or 20% burst-12) never falsely drop FEC on startup.
	if a.loss < 0 {
		if a.winMis > 0 {
			if a.winPkts < 32 {
				return
			}
		} else if a.winPkts < 192 {
			return
		}
	} else if a.winPkts < 128 {
		return
	}
	if a.curRun > a.maxRun {
		a.maxRun = a.curRun
	}
	runs := a.winRuns
	if a.curRun > 0 {
		runs++
	}
	// Ignore an isolated huge hole (>64) inside window as an outage artifact.
	if a.maxRun <= 64 {
		frac := 1000 * a.winMis / a.winPkts
		// Scale-invariant burst index: for ANY i.i.d. random loss rate p,
		// E[meanRun] * (1 - p) == 1.0 identically, whereas burst-B Markov loss yields B.
		// Require >= 2.2x i.i.d. mean run to classify as correlated burst loss so 20%-50%
		// i.i.d. random loss never triggers unnecessary deep interleaving!
		effRun := 0
		if a.winMis > 0 {
			effRun = 1
			if runs > 0 && a.winMis*max(200, 1000-frac) >= runs*2200 {
				effRun = a.maxRun
			}
		}
		if frac > 0 {
			a.everLost = true
			a.cleanWindows = 0
		} else {
			a.cleanWindows++
		}
		if a.loss < 0 {
			a.loss = frac
			a.run = effRun
		} else if frac == 0 && a.everLost && a.cleanWindows < 4 {
			if a.cleanWindows == 1 {
				// On burst-6 / burst-12 channels, 7-10% of 128-packet windows are
				// naturally clean between bursts: hold gently on a single clean window.
				a.loss = max(1, (3*a.loss)/4)
				if a.run > 1 {
					a.run = max(a.run-1, a.run*3/4)
				}
			} else if a.loss >= 50 {
				// Two consecutive clean windows (256 packets, P < 0.9% on burst-6/12):
				// transient congestion spike has genuinely cleared -> decay fast!
				a.loss = a.loss / 3
				a.run = a.run / 2
			} else {
				// On a 1%-2% lossy link, clean windows are common -> hold light floor.
				a.loss = max(1, (2*a.loss)/3)
				a.run = max(1, a.run*3/4)
			}
		} else {
			a.loss = (2*a.loss + frac) / 3
			if frac == 0 && a.cleanWindows >= 4 {
				a.loss = 0
				a.run = 0
				a.everLost = false
			} else {
				a.run = max(a.run*3/4, effRun)
			}
		}
		if a.seenReorder > 0 {
			// Gently decay reorder estimate over time.
			a.seenReorder = a.seenReorder * 7 / 8
		}
	}
	a.winPkts, a.winMis, a.winRuns, a.maxRun = 0, 0, 0, 0
}
