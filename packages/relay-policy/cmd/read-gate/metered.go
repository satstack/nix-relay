package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/coder/websocket"
)

// Metered kinds are delivered only to keys in a tier and to connections with
// prepaid credit (pay.go, docs/ecash.md). A REQ for nothing else is refused
// before strfry sees it. One that could match other kinds too goes through
// without the metered kinds it names (strip.go), and any metered event it
// still gets is withheld.
//
// A connection is told how to pay once. After that a refusal is a bare
// CLOSED, and a withheld event is silent: most clients can't pay, and
// repeating it to their users only drives them away.
//
// Every EVENT from strfry has its kind read (frameKind, a byte scan, not a
// decode), whatever its subscription asked for, so what is charged doesn't
// depend on read-gate and strfry reading a filter alike.

// meteredBare is every refusal but a connection's first.
const meteredBare = "blocked: metered kind"

// meterMatch is what a REQ's filters have to do with the metered kinds.
type meterMatch struct {
	any   bool  // one of them could match a metered kind
	only  bool  // and none could match any other
	named []int // the metered kinds they name, in order
	strip bool  // meterGate: the connection can't have them
}

// kind is the metered kind asked for, for metrics.
func (m meterMatch) kind() string {
	if len(m.named) == 1 {
		return strconv.Itoa(m.named[0])
	}
	return "several"
}

// matchMetered reads filters as strfry does: one with an empty ids, authors,
// kinds or tag list matches nothing (see scope), one without kinds any kind.
func matchMetered(filters []json.RawMessage, kinds map[int]bool) meterMatch {
	var r meterMatch
	other := false
	for _, f := range filters {
		var m map[string]json.RawMessage
		if json.Unmarshal(f, &m) != nil {
			other = true // strfry will refuse it
			continue
		}
		never := false
		for k, v := range m {
			tag := len(k) == 2 && k[0] == '#'
			if (k == "ids" || k == "authors" || k == "kinds" || tag) && isEmptyArray(v) {
				never = true
				break
			}
		}
		if never {
			continue
		}
		raw, has := m["kinds"]
		if !has {
			r.any, other = true, true
			continue
		}
		var ks []json.Number
		if json.Unmarshal(raw, &ks) != nil {
			other = true
			continue
		}
		for _, k := range ks {
			n, err := strconv.Atoi(k.String())
			if err != nil || !kinds[n] {
				other = true
				continue
			}
			r.any = true
			if !slices.Contains(r.named, n) {
				r.named = append(r.named, n)
			}
		}
	}
	slices.Sort(r.named)
	r.only = r.any && !other
	return r
}

var kindKey = []byte(`"kind"`)

// frameKind reads the kind of the event in a relay frame,
// ["EVENT","sub",{...}]. The first `"kind"` followed by a colon is the
// event's kind key: inside a JSON string a quote is escaped, so the
// sequence can't occur there, and an event has no nested objects.
func frameKind(data []byte) (int, bool) {
	rest := data
	for {
		i := bytes.Index(rest, kindKey)
		if i < 0 {
			return 0, false
		}
		rest = rest[i+len(kindKey):]
		j := 0
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\n' || rest[j] == '\r') {
			j++
		}
		if j >= len(rest) || rest[j] != ':' {
			continue
		}
		j++
		for j < len(rest) && (rest[j] == ' ' || rest[j] == '\t' || rest[j] == '\n' || rest[j] == '\r') {
			j++
		}
		n, k := 0, j
		for k < len(rest) && rest[k] >= '0' && rest[k] <= '9' && k-j < 10 {
			n = n*10 + int(rest[k]-'0')
			k++
		}
		if k == j {
			return 0, false
		}
		return n, true
	}
}

// meteredSub is an open subscription that could get metered kinds.
type meteredSub struct {
	meterMatch
	eose bool // past EOSE: what it gets now is live, not stored
	// full: the REQ to restore the kinds stripped from it, nil for none;
	// restoring: it was sent, and strfry has yet to answer it.
	full      []byte
	restoring bool
}

// meterGate refuses a REQ for nothing but metered kinds from a connection
// that has neither a tier nor credit; true when it answered the client itself.
func (c *conn) meterGate(ctx context.Context, sub string, filters []json.RawMessage) (m meterMatch, refused bool) {
	cfg := c.g.cfg.Metered
	if cfg == nil {
		return m, false
	}
	m = matchMetered(filters, c.g.meterKinds)
	c.mu.Lock()
	free := c.free()
	c.mu.Unlock()
	if !m.any || free {
		return m, false
	}
	if m.only {
		c.g.metrics.meterRefused(*c.class.Load(), m.kind(), "req")
	}
	switch {
	case cfg.DryRun:
	case m.only:
		c.closed(ctx, "CLOSED", sub, c.meteredReason())
		return m, true
	case len(m.named) > 0:
		m.strip = true
		c.meteredNotice()
	}
	return m, false
}

// meter notes a subscription that could get metered kinds, as its REQ goes
// on to strfry; true when it sent strfry a REQ without them itself.
func (c *conn) meter(ctx context.Context, sub string, m meterMatch, filters []json.RawMessage) bool {
	if !m.any {
		return false
	}
	var narrow, full []byte
	ok := false
	if m.strip {
		narrow, full, ok = stripMetered(sub, filters, c.g.meterKinds)
	}
	c.mu.Lock()
	ok = ok && c.held+len(full) <= maxHeld
	ms := meteredSub{meterMatch: m}
	if ok {
		ms.full = full
		c.held += len(full)
	}
	c.metered[sub] = ms
	c.mu.Unlock()
	if ok {
		c.g.metrics.meterStripped(*c.class.Load())
		c.up.Write(ctx, websocket.MessageText, narrow) // if it fails, upstreamLoop ends too
	}
	return ok
}

// tell reports whether the connection is yet to be told how to pay, and
// takes it as told.
func (c *conn) tell() bool {
	c.mu.Lock()
	first := !c.told
	c.told = true
	c.mu.Unlock()
	if first {
		c.g.metrics.meterTold()
	}
	return first
}

// meteredReason is what a refused subscription is CLOSED with.
func (c *conn) meteredReason() string {
	if c.tell() {
		return "blocked: " + c.g.cfg.Metered.terms()
	}
	return meteredBare
}

// meteredNotice tells a client whose subscription goes on without the
// metered kinds it named.
func (c *conn) meteredNotice() {
	if c.tell() {
		c.send(mustJSON([]any{"NOTICE", c.g.cfg.Metered.terms()}))
	}
}

// terms are the terms in a line, as "kinds 1 and 2 are metered here, 1 sat
// per 64 MiB: https://...".
func (m *MeteredConfig) terms() string {
	names := make([]string, len(m.Kinds))
	for i, k := range m.Kinds {
		names[i] = strconv.Itoa(k)
	}
	what := "kind " + names[0] + " is"
	if last := len(names) - 1; last > 0 {
		what = "kinds " + strings.Join(names[:last], ", ") + " and " + names[last] + " are"
	}
	s := fmt.Sprintf("%s metered here, 1 sat per %s", what, byteSize(m.BytesPerSat))
	if m.InfoURL != "" {
		s += ": " + m.InfoURL
	}
	return s
}

// byteSize writes n in the largest binary unit that divides it.
func byteSize(n int64) string {
	for _, u := range []struct {
		size int64
		name string
	}{{1 << 30, "GiB"}, {1 << 20, "MiB"}, {1 << 10, "KiB"}} {
		if n >= u.size && n%u.size == 0 {
			return fmt.Sprintf("%d %s", n/u.size, u.name)
		}
	}
	return fmt.Sprintf("%d bytes", n)
}

// meterEvent decides one event of a metered kind, n bytes as a frame: whether
// to deliver it, and the credit it draws on, if any. When it isn't delivered
// and sub could get nothing else, sub is ended here.
func (c *conn) meterEvent(ctx context.Context, sub string, kind, n int) (deliver bool, cr *credit) {
	class, k := *c.class.Load(), strconv.Itoa(kind)
	dry := c.g.cfg.Metered.DryRun
	c.mu.Lock()
	m, open := c.metered[sub]
	tiered := c.tiered
	if !tiered {
		cr = c.hold(n)
	}
	end := !tiered && cr == nil && !dry && open && m.only
	if end {
		delete(c.watch, sub)
		delete(c.live, sub)
		c.unmeter(sub)
		delete(c.caughtUp, sub)
		c.ended[sub], c.subs[sub] = true, true
		c.setPeek()
	}
	c.mu.Unlock()
	phase := "stored"
	if m.eose {
		phase = "live"
	}
	switch {
	case tiered:
		c.g.metrics.meterBytes(class, k, phase, "exempt", n)
		return true, nil
	case cr != nil:
		c.g.metrics.meterBytes(class, k, phase, "paid", n)
		return true, cr
	}
	c.g.metrics.meterBytes(class, k, phase, "withheld", n)
	switch {
	case dry:
		return true, nil
	case end:
		c.g.metrics.meterRefused(class, m.kind(), "stream")
		c.up.Write(ctx, websocket.MessageText, mustJSON([]any{"CLOSE", sub}))
		c.closed(ctx, "CLOSED", sub, c.meteredReason())
	case len(m.named) > 0:
		c.meteredNotice()
	}
	return false, nil
}
