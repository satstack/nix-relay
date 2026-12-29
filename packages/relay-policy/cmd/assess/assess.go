package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"

	"nix-relay/relay-policy/payload"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// Config is the part of a strfry-policy profile assess reads: who is in
// which tier, and which tiers strangers may address (inbox).
type Config struct {
	tiers.Config
	SnapshotFile string `json:"snapshotFile"`
}

type tierInbox struct {
	Inbox bool `json:"inbox"`
}

type Options struct {
	MinTextLen     int     // shorter normalized texts are never linked by text ("gm")
	MinSimilarity  float64 // shingle Jaccard to link two texts
	CampaignKeys   int     // distinct authors that make a cluster a campaign
	RepeatEvents   int     // one author's addressed events in one cluster ...
	RepeatTargets  int     // ... to this many distinct targets: a repeat bot
	FanoutTargets  int     // one author addressing this many distinct people in the sample, whatever the text
	CommonHosts    map[string]bool
	MaxPostings    int
	SnapshotHopMin int // snapshot rows from this hop on count as a "followed" signal for strangers
}

func defaultOptions() Options {
	return Options{
		MinTextLen: 20, MinSimilarity: 0.6, CampaignKeys: 3, RepeatEvents: 5, RepeatTargets: 3, FanoutTargets: 8,
		MaxPostings: 200, SnapshotHopMin: 3,
		CommonHosts: setOf(
			// Media and link hosts many unrelated people use; never a campaign link on their own.
			"nostr.build", "image.nostr.build", "i.nostr.build", "video.nostr.build", "m.primal.net",
			"blossom.primal.net", "primal.net", "njump.me", "youtube.com", "youtu.be", "m.youtube.com",
			"x.com", "twitter.com", "github.com", "i.imgur.com", "imgur.com", "void.cat", "nostrcheck.me",
			"cdn.satellite.earth", "blossom.band", "files.sovbit.host", "image.nostr.build",
		),
	}
}

func setOf(s ...string) map[string]bool {
	m := map[string]bool{}
	for _, v := range s {
		m[v] = true
	}
	return m
}

// Signals are what's known about an author from outside the sample's
// content: the "is this a real user" evidence.
type Signals struct {
	Profile   bool // kind 0
	RelayList bool // kind 10002
	Zapped    bool // sent a zap (kind 9735 names them as sender)
	Followed  bool // in the snapshot beyond the tiers (hop 3: followed by hop 2)
	Followers int  // snapshot followers, when Followed
}

// Real is a wider form of the links rule's test (docs/write-policy.md, "Links
// from strangers"): it counts being followed too.
func (s *Signals) Real() bool { return s != nil && (s.RelayList || s.Zapped || s.Followed) }

// Item is one event from outside the web of trust.
type Item struct {
	Ev      *Event
	Group   string
	Class   string   // "stranger", "denied", "leaked"
	Targets []string // inbox keys it names
	Norm    string
	Hosts   []string
	Cluster int // index of the cluster, -1 for none
	// Proposed label from clustering alone (never from signals, so that
	// rules built on signals can be scored against the labels fairly).
	Proposed, ProposedNote string
}

type Cluster struct {
	ID        int
	Items     []*Item
	Authors   map[string]int // pubkey -> events
	Addressed int
	Targets   map[string]bool
	Hosts     map[string]int
	Campaign  bool
	Why       string
}

type Totals struct {
	Events, Bytes             int
	First, Last               int64
	WoTEvents, OutsideEvents  int
	OutsideBytes              int
	ByGroup                   map[string]*Count // addressed outside events by group
	ByTarget                  map[string]*TargetCount
	UnaddressedOutsideTextual int
}

type Count struct{ Events, Bytes int }

type TargetCount struct {
	Events  int
	Authors map[string]bool
	Spam    int // proposed or labelled spam
}

type Assessor struct {
	opts     Options
	tab      *tiers.Table
	inbox    []bool
	rows     map[string]*snapshot.Row
	wotHosts map[string]bool
	sig      map[string]*Signals

	Items     []*Item // outside WoT, textual (addressed or not)
	Addressed []*Item // outside WoT, addressed, any group
	Clusters  []*Cluster
	Totals    Totals
	// Payloads are events carrying a script URI (payload.InEvent), from
	// any author: compromised keys in the web of trust post them too.
	Payloads []Payload
}

type Payload struct {
	Ev    *Event
	Class string // tier name, or stranger / denied / leaked
}

func loadConfig(path, snapshotOverride string) (*tiers.Table, []bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, err
	}
	if err := cfg.Config.Validate(); err != nil {
		return nil, nil, err
	}
	in, err := tiers.DecodeLimits[tierInbox](data)
	if err != nil {
		return nil, nil, err
	}
	inbox := make([]bool, len(in))
	any := false
	for i, t := range in {
		inbox[i] = t.Inbox
		any = any || t.Inbox
	}
	if !any { // a profile without inbox tiers: every tier is ours to protect
		for i := range inbox {
			inbox[i] = true
		}
	}
	path = cfg.SnapshotFile
	if snapshotOverride != "" {
		path = snapshotOverride
	}
	var snap *snapshot.Snapshot
	if path != "" {
		if snap, err = snapshot.ParseFile(path, append(cfg.Needs(), "followers")...); err != nil {
			return nil, nil, err
		}
	}
	return tiers.NewTable(&cfg.Config, snap), inbox, nil
}

func NewAssessor(tab *tiers.Table, inbox []bool, opts Options) *Assessor {
	a := &Assessor{
		opts: opts, tab: tab, inbox: inbox,
		rows: map[string]*snapshot.Row{}, wotHosts: map[string]bool{}, sig: map[string]*Signals{},
	}
	a.Totals.ByGroup = map[string]*Count{}
	a.Totals.ByTarget = map[string]*TargetCount{}
	if s := tab.Snapshot(); s != nil {
		for i := range s.Rows {
			r := &s.Rows[i]
			a.rows[r.Pubkey.String()] = r
		}
	}
	return a
}

func (a *Assessor) signals(pk string) *Signals {
	s := a.sig[pk]
	if s == nil {
		s = &Signals{}
		if r := a.rows[pk]; r != nil && r.Hop >= a.opts.SnapshotHopMin && r.Status != "leaked" {
			s.Followed, s.Followers = true, r.Followers
		}
		a.sig[pk] = s
	}
	return s
}

// Learn records author signals from any event (sample or context).
func (a *Assessor) Learn(e *Event) {
	switch e.Kind {
	case 0:
		a.signals(e.Pubkey).Profile = true
	case 10002:
		a.signals(e.Pubkey).RelayList = true
	case 9735:
		if z := zapSender(e); validPubkey(z) {
			a.signals(z).Zapped = true
		}
	}
}

func (a *Assessor) tierOf(hexpk string) (int, tiers.Reason) {
	pk, err := snapshot.ParsePubkey(strings.ToLower(hexpk))
	if err != nil {
		return -1, tiers.NotFound
	}
	return a.tab.Lookup(pk)
}

// targets lists the inbox keys an event names, as strfry-policy's
// requireAddressed reads them: p tags, the pubkey in a tags, the author hint
// of e tags.
func (a *Assessor) targets(e *Event) []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range e.Tags {
		if len(t) < 2 {
			continue
		}
		var target string
		switch t[0] {
		case "p":
			target = t[1]
		case "a":
			if _, rest, ok := strings.Cut(t[1], ":"); ok {
				target, _, _ = strings.Cut(rest, ":")
			}
		case "e":
			if len(t) >= 5 {
				target = t[4]
			}
		}
		target = strings.ToLower(target)
		if target == "" || seen[target] || target == e.Pubkey {
			continue
		}
		if ti, _ := a.tierOf(target); ti >= 0 && a.inbox[ti] {
			seen[target] = true
			out = append(out, target)
		}
	}
	return out
}

// Add takes one sample event.
func (a *Assessor) Add(e *Event) {
	a.Learn(e)
	t := &a.Totals
	t.Events++
	t.Bytes += e.size
	if t.First == 0 || e.CreatedAt < t.First {
		t.First = e.CreatedAt
	}
	if e.CreatedAt > t.Last {
		t.Last = e.CreatedAt
	}
	g := group(e)
	ti, why := a.tierOf(e.Pubkey)
	if payload.InEvent(e.Content, e.Tags) {
		class := "stranger"
		switch {
		case ti >= 0:
			class = a.tab.Name(ti)
		case why == tiers.Denied:
			class = "denied"
		case why == tiers.Leaked:
			class = "leaked"
		}
		a.Payloads = append(a.Payloads, Payload{Ev: e, Class: class})
	}
	if ti >= 0 {
		t.WoTEvents++
		if textual(g) {
			for _, h := range hosts(e.Content) {
				a.wotHosts[h] = true
			}
		}
		return
	}
	t.OutsideEvents++
	t.OutsideBytes += e.size
	class := "stranger"
	switch why {
	case tiers.Denied:
		class = "denied"
	case tiers.Leaked:
		class = "leaked"
	}
	it := &Item{Ev: e, Group: g, Class: class, Targets: a.targets(e), Cluster: -1}
	if textual(g) {
		it.Norm = normalize(e.Content)
		it.Hosts = hosts(e.Content)
		a.Items = append(a.Items, it)
		if len(it.Targets) == 0 {
			t.UnaddressedOutsideTextual++
		}
	}
	if len(it.Targets) == 0 {
		return
	}
	a.Addressed = append(a.Addressed, it)
	gk := g
	if g == "other" {
		gk = "kind " + itoa(e.Kind)
	}
	c := t.ByGroup[gk]
	if c == nil {
		c = &Count{}
		t.ByGroup[gk] = c
	}
	c.Events++
	c.Bytes += e.size
	if textual(g) {
		for _, tg := range it.Targets {
			tc := t.ByTarget[tg]
			if tc == nil {
				tc = &TargetCount{Authors: map[string]bool{}}
				t.ByTarget[tg] = tc
			}
			tc.Events++
			tc.Authors[e.Pubkey] = true
		}
	}
}

// campaignHosts are link hosts that tie events together: used by at least
// CampaignKeys distinct outside authors, by no web-of-trust author in the
// sample, and not a common media host.
func (a *Assessor) campaignHosts() map[string]bool {
	authors := map[string]map[string]bool{}
	for _, it := range a.Items {
		for _, h := range it.Hosts {
			if authors[h] == nil {
				authors[h] = map[string]bool{}
			}
			authors[h][it.Ev.Pubkey] = true
		}
	}
	out := map[string]bool{}
	for h, ks := range authors {
		if len(ks) >= a.opts.CampaignKeys && !a.wotHosts[h] && !a.opts.CommonHosts[h] {
			out[h] = true
		}
	}
	return out
}

// Analyze clusters the outside textual events and proposes labels.
func (a *Assessor) Analyze() {
	n := len(a.Items)
	u := newUnionFind(n)
	sh := make([]map[string]bool, n)
	for i, it := range a.Items {
		if len([]rune(it.Norm)) >= a.opts.MinTextLen {
			sh[i] = shingles(it.Norm)
		}
	}
	linkSimilar(u, sh, a.opts.MinSimilarity, a.opts.MaxPostings)
	// Links: a campaign host joins everyone who posts it; any other
	// uncommon host joins one author's posts of it (a bot varying its text
	// around the same link).
	ch := a.campaignHosts()
	first := map[string]int{}
	for i, it := range a.Items {
		for _, h := range it.Hosts {
			key := h
			if !ch[h] {
				if a.wotHosts[h] || a.opts.CommonHosts[h] {
					continue
				}
				key = it.Ev.Pubkey + " " + h
			}
			if j, ok := first[key]; ok {
				u.union(i, j)
			} else {
				first[key] = i
			}
		}
	}

	byRoot := map[int]*Cluster{}
	for i, it := range a.Items {
		r := u.find(i)
		c := byRoot[r]
		if c == nil {
			c = &Cluster{Authors: map[string]int{}, Targets: map[string]bool{}, Hosts: map[string]int{}}
			byRoot[r] = c
		}
		c.Items = append(c.Items, it)
		c.Authors[it.Ev.Pubkey]++
		if len(it.Targets) > 0 {
			c.Addressed++
		}
		for _, tg := range it.Targets {
			c.Targets[tg] = true
		}
		for _, h := range it.Hosts {
			c.Hosts[h]++
		}
	}
	for _, c := range byRoot {
		if len(c.Items) < 2 {
			continue
		}
		a.Clusters = append(a.Clusters, c)
	}
	sort.Slice(a.Clusters, func(i, j int) bool {
		ci, cj := a.Clusters[i], a.Clusters[j]
		if ci.Addressed != cj.Addressed {
			return ci.Addressed > cj.Addressed
		}
		if len(ci.Authors) != len(cj.Authors) {
			return len(ci.Authors) > len(cj.Authors)
		}
		return ci.Items[0].Ev.ID < cj.Items[0].Ev.ID
	})
	for id, c := range a.Clusters {
		c.ID = id + 1
		for _, it := range c.Items {
			it.Cluster = c.ID
		}
		a.propose(c)
	}
	a.proposeFanout()
}

// proposeFanout: one outside key replying to many different people in the
// sample, each reply worded differently (engagement bots, "gm" bots), which
// neither text nor link clustering catches.
func (a *Assessor) proposeFanout() {
	targets := map[string]map[string]bool{}
	for _, it := range a.Addressed {
		if !textual(it.Group) {
			continue
		}
		if targets[it.Ev.Pubkey] == nil {
			targets[it.Ev.Pubkey] = map[string]bool{}
		}
		for _, tg := range it.Targets {
			targets[it.Ev.Pubkey][tg] = true
		}
	}
	for _, it := range a.Addressed {
		n := len(targets[it.Ev.Pubkey])
		if textual(it.Group) && it.Proposed == "" && n >= a.opts.FanoutTargets {
			it.Proposed, it.ProposedNote = "spam", "proposed: fan-out, one key replying to "+itoa(n)+" people"
		}
	}
}

func (a *Assessor) propose(c *Cluster) {
	if len(c.Authors) >= a.opts.CampaignKeys {
		c.Campaign = true
		c.Why = "campaign"
		for _, it := range c.Items {
			if len(it.Targets) > 0 {
				it.Proposed, it.ProposedNote = "spam", "proposed: cluster "+itoa(c.ID)+", "+itoa(len(c.Authors))+" keys"+hostNote(c)
			}
		}
		return
	}
	// A repeat bot: one key sending near-identical replies to many people.
	type agg struct {
		n       int
		targets map[string]bool
	}
	per := map[string]*agg{}
	for _, it := range c.Items {
		if len(it.Targets) == 0 {
			continue
		}
		g := per[it.Ev.Pubkey]
		if g == nil {
			g = &agg{targets: map[string]bool{}}
			per[it.Ev.Pubkey] = g
		}
		g.n++
		for _, tg := range it.Targets {
			g.targets[tg] = true
		}
	}
	for pk, g := range per {
		if g.n >= a.opts.RepeatEvents && len(g.targets) >= a.opts.RepeatTargets {
			c.Why = "repeat"
			for _, it := range c.Items {
				if it.Ev.Pubkey == pk && len(it.Targets) > 0 {
					it.Proposed = "spam"
					it.ProposedNote = "proposed: cluster " + itoa(c.ID) + ", one key, " + itoa(g.n) + " replies to " + itoa(len(g.targets)) + " people"
				}
			}
		}
	}
}

func hostNote(c *Cluster) string {
	best, n := "", 0
	for h, k := range c.Hosts {
		if k > n || (k == n && h < best) {
			best, n = h, k
		}
	}
	if best == "" {
		return ""
	}
	return ", link " + best
}

// Authors are the outside authors of addressed textual events: the keys
// whose signals are worth fetching.
func (a *Assessor) Authors() []string {
	seen := map[string]bool{}
	var out []string
	for _, it := range a.Addressed {
		if textual(it.Group) && !seen[it.Ev.Pubkey] {
			seen[it.Ev.Pubkey] = true
			out = append(out, it.Ev.Pubkey)
		}
	}
	sort.Strings(out)
	return out
}
