package main

import (
	"math"
	"sort"
	"strings"

	"nix-relay/relay-policy/snapshot"
)

// NIP-56 report types. Anything else a client writes is kept as written.
var typeWeight = map[string]float64{
	"illegal": 3, "malware": 2, "impersonation": 1.5,
	"spam": 1, "nudity": 1, "other": 1, "": 1,
	"profanity": 0.5,
}

// A reporter's weight is their place in the web of trust: the snapshot's hop
// (status leaked counts as outside).
func hopWeight(hop int, status string) float64 {
	if status == "leaked" {
		return 0.1
	}
	switch hop {
	case 0:
		return 8
	case 1:
		return 4
	case 2:
		if status == "active" {
			return 2
		}
		return 1
	case 3:
		return 0.5
	}
	return 0.1
}

// Mark is one report about one target.
type Mark struct {
	Report   string // the 1984's id
	Reporter string
	Type     string
	Reason   string // the report's content, the reporter's own words
	At       int64
	Event    string // the reported event, "" for a report on a key alone
}

// Target is everything reported about one key (or one event whose author
// isn't known, or one blob).
type Target struct {
	Key       string // pubkey, "e:<id>" or "x:<hash>"
	Pubkey    string
	Marks     []Mark
	Reporters map[string]string // reporter -> their most severe type
	Types     map[string]int    // type -> distinct reporters
	Events    map[string]bool   // reported event ids
	WoT       float64           // sum of the distinct reporters' hop weights
	Score     float64
	Hop       int // -1 outside the snapshot
	Status    string
	Followers int
	// Held: per relay of ours, events by this key it returned (reported
	// ones or recent ones); HeldIDs: reported events found there.
	Held    map[string]int
	HeldIDs map[string]bool
	Label   string
}

type Reporter struct {
	Pubkey  string
	Reports int
	Targets map[string]bool
	Hop     int
	Status  string
	Types   map[string]int
	Clients map[string]int
	WoTHits int // reports against hop 0-2 keys
}

type Collection struct {
	rows      map[string]*snapshot.Row
	reports   map[string]bool
	Targets   map[string]*Target
	Reporters map[string]*Reporter
	First     int64
	Last      int64
	NReports  int
	ByType    map[string]int

	events   map[string]*Event   // context: reported events by id
	profiles map[string]*Event   // newest kind 0 by pubkey
	notes    map[string][]*Event // kind 1 by author, newest first after Analyze
	heldIDs  map[string]map[string]bool
	heldBy   map[string]map[string]int // relay -> author -> events

	HeldNames []string
	Labels    Labels
	Ranked    []*Target
}

func NewCollection(snapPath string) (*Collection, error) {
	c := &Collection{
		rows: map[string]*snapshot.Row{}, reports: map[string]bool{},
		Targets: map[string]*Target{}, Reporters: map[string]*Reporter{}, ByType: map[string]int{},
		events: map[string]*Event{}, profiles: map[string]*Event{}, notes: map[string][]*Event{},
		heldIDs: map[string]map[string]bool{}, heldBy: map[string]map[string]int{},
	}
	if snapPath != "" {
		s, err := snapshot.ParseFile(snapPath, "followers")
		if err != nil {
			return nil, err
		}
		for i := range s.Rows {
			r := &s.Rows[i]
			c.rows[r.Pubkey.String()] = r
		}
	}
	return c, nil
}

func (c *Collection) hop(pk string) (int, string, int) {
	if r := c.rows[pk]; r != nil {
		return r.Hop, r.Status, r.Followers
	}
	return -1, "", 0
}

func tagType(t []string) string {
	if len(t) >= 3 {
		return strings.ToLower(strings.TrimSpace(t[2]))
	}
	return ""
}

// AddReport reads one kind 1984 (NIP-56): `p` names the reported key, `e`
// a reported event (with the author's `p`), `x` a blob; the type is the
// third element of the e/x tag, else of the p tag, else a NIP-32 `l` label.
func (c *Collection) AddReport(e *Event) {
	if e.Kind != 1984 || c.reports[e.ID] {
		return
	}
	c.reports[e.ID] = true
	var ps, es, xs []string
	typ := ""
	for _, t := range e.Tags {
		if len(t) < 2 {
			continue
		}
		v := strings.ToLower(t[1])
		switch t[0] {
		case "p":
			if validHex(v) {
				ps = append(ps, v)
				if typ == "" {
					typ = tagType(t)
				}
			}
		case "e":
			if validHex(v) {
				es = append(es, v)
				if tt := tagType(t); tt != "" {
					typ = tt
				}
			}
		case "x":
			xs = append(xs, v)
			if tt := tagType(t); tt != "" {
				typ = tt
			}
		}
	}
	if typ == "" {
		for _, t := range e.Tags {
			if len(t) >= 2 && t[0] == "l" {
				typ = strings.ToLower(t[1])
				break
			}
		}
	}
	if typ == "-" {
		typ = ""
	}
	c.NReports++
	c.ByType[typ]++
	if c.First == 0 || e.CreatedAt < c.First {
		c.First = e.CreatedAt
	}
	if e.CreatedAt > c.Last {
		c.Last = e.CreatedAt
	}
	r := c.Reporters[e.Pubkey]
	if r == nil {
		hop, status, _ := c.hop(e.Pubkey)
		r = &Reporter{Pubkey: e.Pubkey, Targets: map[string]bool{}, Hop: hop, Status: status,
			Types: map[string]int{}, Clients: map[string]int{}}
		c.Reporters[e.Pubkey] = r
	}
	r.Reports++
	r.Types[typ]++
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == "client" {
			r.Clients[t[1]]++
		}
	}
	reason := strings.TrimSpace(e.Content)
	mark := func(key, pk, ev string) {
		if pk == e.Pubkey {
			return // a report on oneself
		}
		t := c.Targets[key]
		if t == nil {
			t = &Target{Key: key, Pubkey: pk, Reporters: map[string]string{}, Types: map[string]int{},
				Events: map[string]bool{}, Hop: -1, Held: map[string]int{}, HeldIDs: map[string]bool{}}
			c.Targets[key] = t
		}
		t.Marks = append(t.Marks, Mark{Report: e.ID, Reporter: e.Pubkey, Type: typ, Reason: reason, At: e.CreatedAt, Event: ev})
		if ev != "" {
			t.Events[ev] = true
		}
		if old, ok := t.Reporters[e.Pubkey]; !ok || typeWeight[typ] > typeWeight[old] {
			t.Reporters[e.Pubkey] = typ
		}
		r.Targets[key] = true
	}
	switch {
	case len(es) > 0:
		// An event report names its author in a p tag; with several of
		// each, the authors aren't paired with the events, so the event's
		// own author is filled in from context later.
		pk := ""
		if len(ps) == 1 {
			pk = ps[0]
		}
		for _, id := range es {
			if pk != "" {
				mark(pk, pk, id)
			} else {
				mark("e:"+id, "", id)
			}
		}
	case len(ps) > 0:
		for _, pk := range ps {
			mark(pk, pk, "")
		}
	case len(xs) > 0:
		for _, x := range xs {
			mark("x:"+x, "", "")
		}
	}
}

// AddContext keeps what the review shows: reported events, profiles, notes.
func (c *Collection) AddContext(e *Event) {
	switch e.Kind {
	case 0:
		if p := c.profiles[e.Pubkey]; p == nil || e.CreatedAt > p.CreatedAt {
			c.profiles[e.Pubkey] = e
		}
	case 1984:
		return
	}
	if _, ok := c.events[e.ID]; !ok {
		c.events[e.ID] = e
		if e.Kind == 1 {
			c.notes[e.Pubkey] = append(c.notes[e.Pubkey], e)
		}
	}
}

// AddHeld records an event one of our relays returned.
func (c *Collection) AddHeld(relay string, e *Event) {
	if c.heldIDs[relay] == nil {
		c.heldIDs[relay] = map[string]bool{}
		c.heldBy[relay] = map[string]int{}
	}
	if c.heldIDs[relay][e.ID] {
		return
	}
	c.heldIDs[relay][e.ID] = true
	if e.Kind != 1984 {
		c.heldBy[relay][e.Pubkey]++
	}
	c.AddContext(e)
}

// Need lists the reported events and keys to fetch.
func (c *Collection) Need() (ids, authors []string) {
	is, as := map[string]bool{}, map[string]bool{}
	for _, t := range c.Targets {
		for id := range t.Events {
			is[id] = true
		}
		if t.Pubkey != "" {
			as[t.Pubkey] = true
		}
	}
	return sortedKeys(is), sortedKeys(as)
}

// Analyze resolves event-only targets to their authors, marks what our relays
// hold, and scores: the distinct reporters' WoT weights, scaled by the most
// severe type each gave (log-damped, so ten outside bots don't outrank one
// member), doubled when one of our relays holds the reported content.
func (c *Collection) Analyze() {
	for key, t := range c.Targets {
		if t.Pubkey != "" || !strings.HasPrefix(key, "e:") {
			continue
		}
		ev := c.events[strings.TrimPrefix(key, "e:")]
		if ev == nil {
			continue
		}
		delete(c.Targets, key)
		into := c.Targets[ev.Pubkey]
		if into == nil {
			t.Key, t.Pubkey = ev.Pubkey, ev.Pubkey
			c.Targets[ev.Pubkey] = t
			continue
		}
		into.Marks = append(into.Marks, t.Marks...)
		for id := range t.Events {
			into.Events[id] = true
		}
		for r, typ := range t.Reporters {
			if old, ok := into.Reporters[r]; !ok || typeWeight[typ] > typeWeight[old] {
				into.Reporters[r] = typ
			}
		}
	}
	for _, ns := range c.notes {
		sort.Slice(ns, func(i, j int) bool { return ns[i].CreatedAt > ns[j].CreatedAt })
	}
	for _, t := range c.Targets {
		if t.Pubkey != "" {
			t.Hop, t.Status, t.Followers = c.hop(t.Pubkey)
		}
		for r, typ := range t.Reporters {
			t.Types[typ]++
			hop, status, _ := c.hop(r)
			w := hopWeight(hop, status)
			t.WoT += w
			tw, ok := typeWeight[typ]
			if !ok {
				tw = 1
			}
			t.Score += w * tw
		}
		t.Score = math.Log2(1+t.Score) * 10
		for _, relay := range c.HeldNames {
			n := c.heldBy[relay][t.Pubkey]
			for id := range t.Events {
				if c.heldIDs[relay][id] {
					t.HeldIDs[id] = true
				}
			}
			if n > 0 {
				t.Held[relay] = n
			}
		}
		if len(t.Held) > 0 {
			t.Score *= 2
		}
		if t.Pubkey != "" && 0 <= t.Hop && t.Hop <= 2 {
			for r := range t.Reporters {
				c.Reporters[r].WoTHits++
			}
		}
		if c.Labels != nil {
			for id := range t.Events {
				if l := c.Labels[id]; l != "" {
					t.Label = l
				}
			}
			if t.Label == "" {
				t.Label = c.Labels[t.Pubkey]
			}
		}
	}
	c.Ranked = c.Ranked[:0]
	for _, t := range c.Targets {
		c.Ranked = append(c.Ranked, t)
	}
	sort.Slice(c.Ranked, func(i, j int) bool {
		a, b := c.Ranked[i], c.Ranked[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if len(a.Reporters) != len(b.Reporters) {
			return len(a.Reporters) > len(b.Reporters)
		}
		return a.Key < b.Key
	})
}

// InWoT says whether a target is one of our own (hop 0-2), whose reports are
// disputes to read, not candidates for removal.
func (t *Target) InWoT() bool { return t.Pubkey != "" && t.Hop >= 0 && t.Hop <= 2 }
