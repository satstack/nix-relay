package main

// /wot: is a key in the web of trust, why, and what this relay's policies
// give it (docs/relay-web.md, "Web of trust"). Membership comes from relay-policy's own tiers
// package, with the configs the policies run on, so the page can't disagree
// with them; the limits come from the /policies view, and for Blossom from
// WoTBlossom, since /policies is only about the relay.
//
// Nothing here knows today's tier names, and only the wording knows what a
// hop means: both will change.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// WoTConfig is who the policies put in which tier. Unlike /policies, it has
// the allow and deny lists: a lookup answers for one key, and no page returns
// the lists.
//
// Each module has its own tiers and lists, and a key can be in a tier of one
// and a stranger to another, so each is evaluated by itself. They share the
// snapshot. Read, Retention and Blossom are nil for a module that is off, or
// that reads another snapshot: the page then leaves that part out.
type WoTConfig struct {
	SnapshotFile string        `json:"snapshotFile"`
	Write        *tiers.Config `json:"write"`
	Read         *tiers.Config `json:"read"`
	Retention    *tiers.Config `json:"retention"`
	Blossom      *WoTBlossom   `json:"blossom"`
	// Cadence is how often the snapshot is rebuilt, in words that follow
	// "rebuilt": "about once a quarter".
	Cadence string `json:"cadence"`
}

// WoTBlossom is the Blossom server beside the relay: blossom-gate's tiers and
// what each may upload.
type WoTBlossom struct {
	tiers.Config
	URL string `json:"url"`
	// Limits are the tiers', in their order.
	Limits []BlossomLimits `json:"limits"`
}

// BlossomLimits are blossom-gate's fields of one tier, as far as the page
// shows them.
type BlossomLimits struct {
	Name    string       `json:"name"`
	Quota   *tiers.Bytes `json:"quota"`   // nil: unlimited
	MaxSize tiers.Bytes  `json:"maxSize"` // of one blob
	Types   []string     `json:"types"`   // MIME patterns: "image/*", "*"
}

// wotPoll is how often the snapshot file is checked for changes.
const wotPoll = 30 * time.Second

func (c *WoTConfig) normalize(p *PoliciesConfig) error {
	if c.SnapshotFile == "" {
		return fmt.Errorf("wot.snapshotFile: required")
	}
	if c.Write == nil {
		return fmt.Errorf("wot.write: required")
	}
	if c.Cadence == "" {
		c.Cadence = "from time to time"
	}
	// The limits are looked up by a tier's place in the list, so /policies
	// must describe the same tiers in the same order.
	var write, read, retention []string
	if p != nil && p.Write != nil {
		for _, t := range p.Write.Tiers {
			write = append(write, t.Name)
		}
	}
	if p != nil && p.Read != nil {
		for _, t := range p.Read.Tiers {
			read = append(read, t.Name)
		}
	}
	if p != nil && p.Retention != nil {
		for _, t := range p.Retention.Tiers {
			retention = append(retention, t.Name)
		}
	}
	var blossom *tiers.Config
	blossomTiers := []string{} // not nil: Blossom always needs its limits
	if b := c.Blossom; b != nil {
		blossom = &b.Config
		if !safeURL(b.URL, "https", "http") {
			return fmt.Errorf("wot.blossom.url: want an http(s) URL, got %q", b.URL)
		}
		for _, l := range b.Limits {
			if l.MaxSize <= 0 || len(l.Types) == 0 {
				return fmt.Errorf("wot.blossom: tier %q needs maxSize and types", l.Name)
			}
			blossomTiers = append(blossomTiers, l.Name)
		}
	}
	for _, m := range []struct {
		name      string
		cfg       *tiers.Config
		described []string
	}{{"write", c.Write, write}, {"read", c.Read, read}, {"retention", c.Retention, retention}, {"blossom", blossom, blossomTiers}} {
		if m.cfg == nil {
			continue
		}
		if err := m.cfg.Validate(); err != nil {
			return fmt.Errorf("wot.%s: %w", m.name, err)
		}
		var names []string
		for _, t := range m.cfg.Tiers {
			names = append(names, t.Name)
		}
		if m.described != nil && !slices.Equal(names, m.described) {
			return fmt.Errorf("wot.%s: tiers %v, but their limits are for %v", m.name, names, m.described)
		}
	}
	return nil
}

// wotSource keeps the tier tables current with the snapshot file.
type wotSource struct {
	cfg   *WoTConfig
	store *tiers.Store // the write policy's; reads the file for all of them
	cur   atomic.Pointer[wotTables]
}

type wotTables struct {
	write                    *tiers.Table
	read, retention, blossom *tiers.Table // nil without a config
	index                    *snapshot.Index
	stats                    *WoTStats // nil before the first snapshot
}

func newWoTSource(cfg *WoTConfig) *wotSource {
	s := &wotSource{cfg: cfg, store: tiers.NewStore(cfg.Write, cfg.SnapshotFile)}
	s.build()
	return s
}

// Run loads the snapshot, then again whenever the file changes.
func (s *wotSource) Run(ctx context.Context) {
	s.reload()
	go func() {
		for {
			sleep(ctx, wotPoll)
			if ctx.Err() != nil {
				return
			}
			s.reload()
		}
	}()
}

func (s *wotSource) reload() {
	if !s.store.Reload() {
		return
	}
	s.build()
	// Parsing leaves a few times the snapshot's size in garbage. Give it back
	// now: it happens once a quarter, and strfry needs the page cache.
	debug.FreeOSMemory()
}

func (s *wotSource) build() {
	t := &wotTables{write: s.store.Table()}
	snap := t.write.Snapshot()
	table := func(cfg *tiers.Config) *tiers.Table {
		if cfg == nil {
			return nil
		}
		if snap != nil {
			for _, c := range cfg.Needs() {
				if !snap.Has(c) {
					// That module refuses this snapshot, so what it does with
					// a key can't be told from here.
					slog.Warn("/wot: a module needs a column the snapshot lacks; leaving it out", "column", c)
					return nil
				}
			}
		}
		return tiers.NewTable(cfg, snap)
	}
	t.read, t.retention = table(s.cfg.Read), table(s.cfg.Retention)
	if s.cfg.Blossom != nil {
		t.blossom = table(&s.cfg.Blossom.Config)
	}
	if snap != nil {
		t.index = snap.Index()
		t.stats = wotStats(s.cfg.Write, t.write, t.index)
	}
	s.cur.Store(t)
}

// WoTView is the page.
type WoTView struct {
	Query    string // shown in the form again
	Error    string // why Query isn't a key
	Key      *WoTKey
	Stats    *WoTStats
	Cadence  string
	Policies bool // link to /policies
}

// WoTStats counts the keys that are in, per tier and per distance.
type WoTStats struct {
	Generated time.Time
	Total     string
	Tiers     []WoTCount
	Hops      []WoTCount
}

type WoTCount struct {
	Name, Who, Keys string
}

// WoTKey is the answer for one key.
type WoTKey struct {
	Pubkey string
	// State picks the mark beside the title: "in", "out", "refused" or "unknown".
	State string
	Title string
	Why   string
	// Tier is the write policy's tier, "" without one.
	Tier string
	// Refused keys get no list of limits.
	Refused bool

	Write   *WriteClass
	Read    *ReadClass
	Kept    []KeptLine
	Blossom *BlossomView
	Trials  WoTTrials
}

// BlossomView is what a key may upload to the Blossom server.
type BlossomView struct {
	URL string
	// Not says why the key can't upload; the rest is then empty.
	Not                   string
	Quota, MaxSize, Types string
}

// WoTTrials marks the parts whose module is under a dry run.
type WoTTrials struct {
	Write, Firehose, Bulk, Kept bool
}

// KeptLine is how long retention keeps some kinds of a key's events.
type KeptLine struct {
	Kinds string // "User Metadata (0), Follows (3)", or everything (else)
	Text  string
}

// parseLookup reads what a visitor typed. problem is for them, "" if it's a
// key, and never repeats the input: that may be a private key.
func parseLookup(s string) (pk snapshot.Pubkey, problem string) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "nostr:")
	if strings.HasPrefix(s, "nsec1") || strings.HasPrefix(s, "ncryptsec1") {
		return pk, "That's a private key. Don't paste it into any website: whoever has it can post as you. " +
			"A lookup needs the public key, which starts with npub1."
	}
	hex, err := pubkeyHex(s)
	if err == nil {
		pk, err = snapshot.ParsePubkey(hex)
	}
	if err != nil {
		return pk, "That isn't a public key. Paste an npub (npub1…) or its 64 hex characters."
	}
	return pk, ""
}

func (s *Server) handleWoT(w http.ResponseWriter, r *http.Request) {
	t := s.wot.cur.Load()
	v := &WoTView{Stats: t.stats, Cadence: s.cfg.WoT.Cadence, Policies: s.policies != nil}
	status := http.StatusOK
	if q := r.URL.Query().Get("key"); strings.TrimSpace(q) != "" {
		// An answer is about a person: keep it out of search engines.
		w.Header().Set("X-Robots-Tag", "noindex")
		if pk, problem := parseLookup(q); problem != "" {
			status, v.Error = http.StatusBadRequest, problem
		} else {
			v.Query, v.Key = npub(pk.String()), s.wotKey(t, pk)
		}
	}
	s.render(w, r, status, "wot", "Web of trust", v)
}

func (s *Server) wotKey(t *wotTables, pk snapshot.Pubkey) *WoTKey {
	k := &WoTKey{Pubkey: pk.String()}
	tier, why := t.write.Lookup(pk)
	k.Tier = t.write.Name(tier)
	var row *snapshot.Row
	if t.index != nil {
		row = t.index.Find(pk)
	}

	pol := s.cfg.Policies
	if pol != nil && pol.Write != nil {
		k.Trials.Write = pol.Write.DryRun
	}
	switch {
	case tier < 0 && why == tiers.Denied:
		k.State, k.Title, k.Refused = "refused", "Refused", true
		k.Why = "The operator has blocked this key."
	case tier < 0 && why == tiers.Leaked:
		k.State, k.Title, k.Refused = "refused", "Refused: this key has leaked", true
		k.Why = "Its private key (nsec) has been published, so anyone can post as it. If it's yours, stop using it and move to a new key."
	case tier < 0 && why == tiers.NoSnapshot:
		k.State, k.Title = "unknown", "Can't tell yet"
		k.Why = "This relay hasn't loaded its web of trust yet. Until it does, this key gets the limits for strangers."
	case tier < 0 && row == nil:
		k.State, k.Title = "out", "Not in the web of trust"
		k.Why = "When the web of trust was last built, nobody in it followed this key."
	default:
		k.State, k.Title = "in", "In the web of trust"
		k.Why = s.wotWhy(t.write, pk, row)
	}
	if k.Refused {
		return k
	}

	if t.blossom != nil {
		k.Blossom = blossomView(s.cfg.WoT.Blossom, t.blossom, pk)
	}
	if s.policies == nil {
		return k
	}
	// The class views list the tiers in order, then strangers (and, for
	// reads, anonymous connections).
	if v := s.policies.Write; v != nil {
		i := tier
		if i < 0 {
			i = len(v.Classes) - 1
		}
		k.Write = &v.Classes[i]
	}
	if v := s.policies.Read; v != nil && t.read != nil {
		i, _ := t.read.Lookup(pk)
		if i < 0 {
			i = len(v.Classes) - 2
		}
		k.Read = &v.Classes[i]
		k.Trials.Firehose = v.DryRun
		k.Trials.Bulk = pol.Read.Bulk != nil && pol.Read.Bulk.DryRun
	}
	if pol.Retention != nil && t.retention != nil {
		k.Kept = keptLines(pol.Retention, retentionOwner(t.retention, pk, row))
		k.Trials.Kept = pol.Retention.DryRun
	}
	return k
}

// blossomView is blossom-gate's answer for a key, short of what depends on the
// moment: how much of the quota is used, and how full the disk is.
func blossomView(c *WoTBlossom, t *tiers.Table, pk snapshot.Pubkey) *BlossomView {
	v := &BlossomView{URL: c.URL}
	i, why := t.Lookup(pk)
	if i < 0 {
		v.Not = "This key can't upload. Downloads are open to anyone."
		if why == tiers.NoSnapshot {
			v.Not = "This key can't upload until the web of trust has loaded."
		}
		return v
	}
	l := c.Limits[i]
	v.Quota, v.MaxSize, v.Types = "No limit", l.MaxSize.String(), typesNamed(l.Types)
	if l.Quota != nil {
		v.Quota = l.Quota.String()
		if *l.Quota < l.MaxSize {
			v.MaxSize = v.Quota
		}
	}
	return v
}

// typesNamed: ["image/*", "video/*", "text/plain"] -> "Images, video, text/plain".
func typesNamed(types []string) string {
	var out []string
	for _, t := range types {
		switch t {
		case "*", "*/*":
			return "Any"
		case "image/*":
			t = "images"
		case "video/*", "audio/*", "text/*":
			t = strings.TrimSuffix(t, "/*")
		}
		out = append(out, t)
	}
	return upperFirst(strings.Join(out, ", "))
}

// wotWhy says what puts a key in: its place in the follow graph, or the
// operator's word. row is nil for a key only the allow list knows.
func (s *Server) wotWhy(t *tiers.Table, pk snapshot.Pubkey, row *snapshot.Row) string {
	hex := pk.String()
	switch snap := t.Snapshot(); {
	case row != nil && row.Hop == 0 && hex == snap.Root:
		return "This is the operator's key: the web of trust starts from the people it follows."
	case row != nil && row.Hop == 0, t.Allowed(pk) && slices.Contains(s.src.AdminKeys(), hex):
		return "This is one of the operator's own keys."
	case t.Allowed(pk):
		return "The operator trusts this key."
	case row.Hop == 1:
		return "The operator follows this key."
	case row.Hop == 2:
		return followedBy(row.Hop1Followers, "the operator follows")
	default:
		return followedBy(row.Followers, "in the web of trust")
	}
}

// followedBy: "12 people in the web of trust follow this key." A count of 0
// is one the snapshot doesn't have.
func followedBy(n int, who string) string {
	switch n {
	case 0:
		return "People " + who + " follow this key."
	case 1:
		return "One person " + who + " follows this key."
	}
	return groupDigits(n) + " people " + who + " follow this key."
}

// retentionOwner is retention's owner class for the key's events (Owners in
// relay-policy's cmd/retention/classify.go).
func retentionOwner(t *tiers.Table, pk snapshot.Pubkey, row *snapshot.Row) string {
	i, why := t.Lookup(pk)
	switch {
	case i >= 0:
		return t.Name(i)
	case why == tiers.NotFound && row != nil:
		return "untiered"
	}
	return "stranger"
}

// keptLines are the retention classes that take this owner's events, in
// order: the first match wins, so nothing comes after one for every kind.
func keptLines(r *RetentionConf, owner string) []KeptLine {
	var out []KeptLine
	for _, c := range r.Classes {
		if len(c.Who) > 0 && !slices.Contains(c.Who, owner) {
			continue
		}
		l := KeptLine{Text: keptText(c.Floor, c.Cap, r.Budget > 0)}
		if c.Rule == "nip69" {
			l.Text = "By the order's status and expiry"
		} else if c.Rule != "" {
			l.Text = "By rule " + c.Rule
		}
		if len(c.Kinds) > 0 && !c.Kinds.all() {
			l.Kinds = kindsNamed(c.Kinds)
			out = append(out, l)
			continue
		}
		l.Kinds = "Everything else"
		if len(out) == 0 {
			l.Kinds = "Everything"
		}
		return append(out, l)
	}
	return out
}

// kindsNamed: "User Metadata (0), Follows (3), kinds 5000–5999".
func kindsNamed(k pKinds) string {
	var parts []string
	for _, r := range k {
		if r[0] != r[1] {
			parts = append(parts, "kinds "+rangeLabel(r))
		} else if name, ok := kindNames[r[0]]; ok {
			parts = append(parts, fmt.Sprintf("%s (%d)", name, r[0]))
		} else {
			parts = append(parts, fmt.Sprintf("kind %d", r[0]))
		}
	}
	return upperFirst(strings.Join(parts, ", "))
}

// keptText words a class's floor and cap. Without a cap, only a size budget
// ends an event's stay, and never before the floor.
func keptText(floor, cap string, budget bool) string {
	capped := cap != "" && cap != "forever"
	switch {
	case capped && floor != "":
		return "At least " + fmtAge(floor) + ", at most " + fmtAge(cap)
	case capped:
		return "At most " + fmtAge(cap)
	case floor == "forever" || !budget:
		return "Forever"
	case floor != "":
		return "At least " + fmtAge(floor) + ", longer while there's room"
	}
	return "While there's room"
}

// wotStats counts who is in. A key on the allow list counts in the tier it
// gives; blocked and leaked keys count nowhere.
func wotStats(cfg *tiers.Config, t *tiers.Table, index *snapshot.Index) *WoTStats {
	snap := t.Snapshot()
	perTier := make([]int, len(cfg.Tiers)+1) // the last: in, without a tier
	hops := map[int]int{}
	total := 0
	for _, r := range snap.Rows {
		i, why := t.Lookup(r.Pubkey)
		if i < 0 && why != tiers.NotFound {
			continue
		}
		if i < 0 {
			i = len(cfg.Tiers)
		}
		perTier[i]++
		hops[r.Hop]++
		total++
	}
	listed := 0 // on the allow list only
	for hex := range cfg.Allow {
		pk, _ := snapshot.ParsePubkey(hex)
		if i, _ := t.Lookup(pk); i >= 0 && index.Find(pk) == nil {
			perTier[i]++
			listed++
			total++
		}
	}

	s := &WoTStats{Generated: snap.Generated, Total: groupDigits(total)}
	for i, tr := range cfg.Tiers {
		var m *tierMatch
		if tr.Match != nil {
			m = &tierMatch{Hop: tr.Match.Hop, Status: tr.Match.Status, TopByPPR: tr.Match.TopByPPR}
		}
		s.Tiers = append(s.Tiers, WoTCount{Name: tr.Name, Who: matchWho(m), Keys: groupDigits(perTier[i])})
	}
	if n := perTier[len(cfg.Tiers)]; n > 0 {
		s.Tiers = append(s.Tiers, WoTCount{Name: "No tier", Who: "In the web of trust, with the limits for strangers", Keys: groupDigits(n)})
	}
	for _, h := range slices.Sorted(maps.Keys(hops)) {
		s.Hops = append(s.Hops, WoTCount{Name: hopName(h), Keys: groupDigits(hops[h])})
	}
	if listed > 0 {
		s.Hops = append(s.Hops, WoTCount{Name: "Trusted by the operator, outside the follow graph", Keys: groupDigits(listed)})
	}
	return s
}

func hopName(h int) string {
	switch {
	case h < 0:
		return "Listed, without a path from the operator"
	case h == 0:
		return "The operator's own keys"
	case h == 1:
		return "Followed by the operator"
	case h == 2:
		return "Followed by someone the operator follows"
	}
	return fmt.Sprintf("%d follows away from the operator", h)
}

// groupDigits: 132647 -> "132,647".
func groupDigits(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
