package main

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// A cap on open connections (docs/read-gate.md, "Connection cap"). Each one
// costs the host about 0.4 MB across Caddy, read-gate and strfry whatever it
// reads, so the relay's memory needs a limit on their number.
//
// Who is in a tier shows only after the websocket is open, so once outsiders
// have filled their share, a new connection is let in on probation: it has
// probationTime to AUTH as a tiered key, and gets no reads until then.
//
// A busy relay turns away many more connections than its tiers open (one saw
// 50 to 138 new ones a second, and about 56 tiered ones open at most), so
// probation takes at most half the reserve, and an address has to wait between
// tries. One where a tiered key has AUTHed is spared both.

const (
	// probationTime is how long a connection on probation has to AUTH.
	probationTime = 10 * time.Second
	// probationCooldown is how long an address that left probation without a
	// tiered key gets a 503 while the relay is full, so that the reserved
	// slots don't go to clients that keep coming back.
	probationCooldown = 10 * time.Minute
	// knownFor is how long an address is known after a tiered key AUTHed
	// there.
	knownFor = 7 * 24 * time.Hour
	// retryAfter is what a 503 asks for. A slot may come free any time.
	retryAfter = time.Minute

	fullAuth       = "auth-required: this relay is full; there is only room for its web of trust, so AUTH or try again later"
	fullRestricted = "restricted: this relay is full; there is only room for its web of trust, try again later"
	fullClose      = "relay full, try again later"
)

// slotState is what a connection counts as.
type slotState int

const (
	slotOutsider  slotState = iota // no tier (not AUTHed, or a stranger)
	slotProbation                  // the same, let in while outsiders are at their limit
	slotTiered                     // AUTHed as a key in a tier
	slotStates
)

// slots counts connections against ConnectionsConfig.
type slots struct {
	mu       sync.Mutex
	max      int // everyone
	outsider int // max less the reserve
	newcomer int // on probation, from addresses not known
	open     [slotStates]int
	// cooldown: when each address may be on probation again.
	cooldown map[string]time.Time
	// known: until when each address counts as a tiered key's.
	known map[string]time.Time

	refused   map[string]int64 // by reason: full, probation-full, cooldown
	probation map[string]int64 // by outcome: tiered, expired, left
	logged    time.Time        // the last "full" line
}

func newSlots(c *ConnectionsConfig) *slots {
	return &slots{max: c.Max, outsider: c.Max - c.Reserve, newcomer: (c.Reserve + 1) / 2,
		cooldown: map[string]time.Time{}, known: map[string]time.Time{},
		refused: map[string]int64{}, probation: map[string]int64{}}
}

func (s *slots) total() int { return s.open[slotOutsider] + s.open[slotProbation] + s.open[slotTiered] }

// admit takes a slot for a new connection from the address key ("" has no
// cooldown and is never known: Tor clients share one address). ok false: there is none for it.
func (s *slots) admit(key string, now time.Time) (st slotState, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	reason := ""
	switch {
	case s.total() >= s.max:
		reason = "full"
	case s.open[slotOutsider] < s.outsider:
		s.open[slotOutsider]++
		return slotOutsider, true
	case now.Before(s.known[key]):
	case now.Before(s.cooldown[key]):
		reason = "cooldown"
	case s.open[slotProbation] >= s.newcomer:
		reason = "probation-full"
	}
	if now.Sub(s.logged) >= time.Minute {
		s.logged = now
		slog.Warn("connections full", "max", s.max, "outsiders", s.open[slotOutsider], "tiered", s.open[slotTiered], "probation", s.open[slotProbation])
	}
	if reason != "" {
		s.refused[reason]++
		return 0, false
	}
	s.open[slotProbation]++
	return slotProbation, true
}

// authed moves a connection to what its AUTH makes it, and returns that. A
// stranger's AUTH doesn't end probation.
func (s *slots) authed(key string, st slotState, tiered bool, now time.Time) slotState {
	to := slotOutsider
	switch {
	case tiered:
		to = slotTiered
	case st == slotProbation:
		return st
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st == slotProbation {
		s.probation["tiered"]++
	}
	if tiered && key != "" {
		s.known[key] = now.Add(knownFor)
	}
	s.open[st]--
	s.open[to]++
	return to
}

// release gives a closed connection's slot back. expired: probation ran out
// (otherwise the client left).
func (s *slots) release(key string, st slotState, expired bool, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open[st]--
	if st != slotProbation {
		return
	}
	if expired {
		s.probation["expired"]++
	} else {
		s.probation["left"]++
	}
	if key != "" {
		s.cooldown[key] = now.Add(probationCooldown)
	}
}

// sweep forgets addresses whose time is over.
func (s *slots) sweep(every time.Duration, now func() time.Time) {
	for range time.Tick(every) {
		s.mu.Lock()
		t := now()
		for _, m := range []map[string]time.Time{s.cooldown, s.known} {
			for k, until := range m {
				if !t.Before(until) {
					delete(m, k)
				}
			}
		}
		s.mu.Unlock()
	}
}

// refuseFull answers a websocket handshake there is no slot for.
func refuseFull(w http.ResponseWriter) {
	w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter/time.Second)))
	http.Error(w, fullClose, http.StatusServiceUnavailable)
}

// probationLoop closes the connection if probation runs out. It returns early
// when the connection ends or gets a tier.
func (c *conn) probationLoop(ctx context.Context) {
	t := time.NewTimer(c.g.probationTime)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}
	c.mu.Lock()
	expired := c.slot == slotProbation
	c.expired = expired
	c.mu.Unlock()
	if expired {
		c.client.Close(websocket.StatusTryAgainLater, fullClose)
	}
}

// probationGate refuses a read from a connection on probation; true when it
// answered the client itself.
func (c *conn) probationGate(ctx context.Context, verb, sub string) bool {
	c.mu.Lock()
	on, pubkey := c.slot == slotProbation, c.pubkey
	c.mu.Unlock()
	if !on {
		return false
	}
	reason := fullAuth
	if pubkey != "" {
		reason = fullRestricted
	}
	c.closed(ctx, verb, sub, reason+c.g.cfg.LookupHint())
	return true
}
