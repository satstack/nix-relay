package main

import "context"

// What read-gate remembers about a connection's subscriptions is bounded
// here, since strfry's own limits don't do it: it answers a REQ it refuses
// with a NOTICE and keeps the connection, and it goes on answering clients
// that never CLOSE. Without this, one client could make read-gate remember
// any number of ids, each as long as a message (and compressed to almost
// nothing on the wire).

const (
	// maxSubID is strfry's limit (MAX_SUBID_SIZE) and NIP-01's.
	maxSubID = 64
	// maxSubs is how many subscriptions of a connection are remembered, at
	// up to ~1 KB each. That is well over strfry's relay.maxSubsPerConnection
	// (200, or 20 in nixpkgs), since REQs it refused stay here until the
	// client CLOSEs them.
	maxSubs = 512

	tooManySubs = "rate-limited: too many subscriptions waiting for an answer"
	badSubID    = "ERROR: bad req: subscription ids are 1 to 64 bytes"
)

// badSub refuses a subscription id strfry would refuse too. It is answered
// here, not passed on: strfry might count the bytes of odd Unicode otherwise,
// and then take a REQ nobody here looked at. The id isn't repeated.
func (c *conn) badSub(sub string) bool {
	if len(sub) > 0 && len(sub) <= maxSubID {
		return false
	}
	c.g.metrics.subRefused("id")
	c.send(mustJSON([]any{"NOTICE", badSubID}))
	return true
}

// track remembers sub as its REQ goes on to strfry; false when it answered
// the client itself, because maxSubs are waiting for strfry. One that has
// been answered makes room: all that is lost with it is accounting (live
// bytes in the metrics, shedding, the CLOSED when credit runs out) and
// metered kinds stripped from it, which a payment then won't bring back.
// Metered kinds are still withheld.
func (c *conn) track(ctx context.Context, sub string) bool {
	c.mu.Lock()
	if _, known := c.subs[sub]; !known && len(c.subs) >= maxSubs {
		for old, answered := range c.subs {
			// One in watch has yet to be decided at its EOSE.
			if _, waiting := c.watch[old]; answered && !waiting {
				c.forget(old)
				break
			}
		}
	}
	ok := len(c.subs) < maxSubs
	if ok {
		c.subs[sub] = false
	}
	c.mu.Unlock()
	if !ok {
		c.g.metrics.subRefused("many")
		c.closed(ctx, "CLOSED", sub, tooManySubs)
	}
	return ok
}

// forget drops all that is remembered of sub; c.mu must be held.
func (c *conn) forget(sub string) {
	delete(c.subs, sub)
	delete(c.watch, sub)
	delete(c.ended, sub)
	delete(c.live, sub)
	c.unmeter(sub)
	delete(c.caughtUp, sub)
	c.setPeek()
}

// settle notes strfry's EOSE or CLOSED for sub, unless the client has
// CLOSEd it meanwhile; c.mu must be held.
func (c *conn) settle(sub string, eose bool) {
	if _, open := c.subs[sub]; !open {
		return
	}
	c.subs[sub] = true
	if !eose {
		return
	}
	if ms, ok := c.metered[sub]; ok {
		ms.eose = true
		c.metered[sub] = ms
	}
	if !c.ended[sub] && c.g.cfg.Shed != nil {
		c.caughtUp[sub] = true
	}
}
