package main

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"

	"github.com/coder/websocket"
)

// A REQ that names metered kinds beside others goes to strfry without them
// when the connection can't have them, so strfry doesn't send events only to
// have them withheld: in a burst that was nearly all it sent, and its one
// websocket thread was too busy to accept connections.
//
// Once the connection has a tier or credit, strfry gets the REQ as the client
// wrote it, but for a limit of 0: live events from there on, nothing stored
// again. strfry keeps the old subscription until the new one is in place, so
// no event is missed.
//
// A filter without kinds can't be narrowed like this. Its metered events are
// withheld one by one (meterEvent), as are those of a subscription whose
// credit ran out.

// maxHeld is how many bytes of REQs a connection may have waiting to be
// restored. Past it a REQ goes to strfry as it is.
const maxHeld = 64 << 10

// stripMetered makes two REQs of one: narrow asks for no metered kind by
// name, full is the original with nothing stored. ok is false when there is
// nothing to strip, or a filter strfry would refuse, which is left to it.
func stripMetered(sub string, filters []json.RawMessage, kinds map[int]bool) (narrow, full []byte, ok bool) {
	n, f := []any{"REQ", sub}, []any{"REQ", sub}
	stripped := false
	for _, raw := range filters {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) != nil || m == nil {
			return nil, nil, false
		}
		if ks, has := m["kinds"]; has {
			var all []json.RawMessage
			if json.Unmarshal(ks, &all) != nil {
				return nil, nil, false
			}
			rest := slices.DeleteFunc(slices.Clone(all), func(k json.RawMessage) bool {
				i, err := strconv.Atoi(string(k))
				return err == nil && kinds[i]
			})
			if len(rest) < len(all) {
				stripped = true
			}
			// With no kinds left the filter goes: it can match nothing.
			if len(rest) > 0 || len(all) == 0 {
				m["kinds"] = compactJSON(rest)
				n = append(n, json.RawMessage(compactJSON(m)))
			}
			m["kinds"] = ks
		} else {
			n = append(n, raw)
		}
		m["limit"] = json.RawMessage("0")
		f = append(f, json.RawMessage(compactJSON(m)))
	}
	if !stripped || len(n) == 2 {
		return nil, nil, false
	}
	return compactJSON(n), compactJSON(f), true
}

// compactJSON is mustJSON without escaping <, > and &, which would make a
// REQ longer than the client's, maybe too long for strfry.
func compactJSON(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// unmeter forgets what is known of sub as a metered subscription; c.mu must
// be held.
func (c *conn) unmeter(sub string) {
	c.held -= len(c.metered[sub].full)
	delete(c.metered, sub)
}

// free reports whether the connection gets metered kinds; c.mu must be held.
func (c *conn) free() bool { return c.tiered || c.left() > 0 }

// restore has strfry send sub's metered kinds from now on, if they were
// stripped and the connection may have them. Not before EOSE: the new REQ
// would cut the stored events short, so upstreamLoop calls again then.
// c.upMu must be held, so that the client's own REQ or CLOSE for sub can't
// come in between.
func (c *conn) restore(ctx context.Context, sub string) {
	c.mu.Lock()
	ms := c.metered[sub]
	full := ms.full
	ok := full != nil && ms.eose && c.free()
	if ok {
		c.held -= len(full)
		ms.full, ms.restoring = nil, true
		c.metered[sub] = ms
	}
	c.mu.Unlock()
	if !ok {
		return
	}
	c.g.metrics.meterRestored(*c.class.Load())
	c.up.Write(ctx, websocket.MessageText, full)
}

// restoreAll restores what it can after an AUTH or a payment; c.upMu must be
// held.
func (c *conn) restoreAll(ctx context.Context) {
	c.mu.Lock()
	var subs []string
	for sub, ms := range c.metered {
		if ms.full != nil {
			subs = append(subs, sub)
		}
	}
	c.mu.Unlock()
	for _, sub := range subs {
		c.restore(ctx, sub)
	}
}

// restored reports whether an EOSE for sub answers restore's REQ. The client
// has had its own already. c.mu must be held.
func (c *conn) restored(sub string) bool {
	ms := c.metered[sub]
	if !ms.restoring {
		return false
	}
	ms.restoring = false
	c.metered[sub] = ms
	return true
}
