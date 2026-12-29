// Package tiers maps pubkeys to tiers: a static deny list, a static allow list
// and an ordered tier table evaluated against a web-of-trust snapshot. The
// table is configuration (rendered from Nix as JSON); see docs/wot.md.
//
// A tier here is only membership: a name and a match. Each service (blossom-gate,
// strfry-policy) reads its own limits from the same "tiers" array with
// DecodeLimits, so the JSON keeps one object per tier and the services
// agree on who is in which tier.
package tiers

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"nix-relay/relay-policy/snapshot"
)

// Match selects snapshot rows. Unset fields match anything, except that a row
// whose status this package doesn't know matches only a tier that names it: a
// new status is no reason to trust a key. A tier without a match gets members
// only through the allow list. Leaked keys never match.
type Match struct {
	Hop    *int    `json:"hop,omitempty"`
	Status *string `json:"status,omitempty"`
	// TopByPPR takes only the best N rows by ppr among those that match hop
	// and status and were not claimed by an earlier tier.
	TopByPPR *int `json:"topByPpr,omitempty"`
}

type Tier struct {
	Name  string `json:"name"`
	Match *Match `json:"match"`
}

// DecodeLimits reads a service's per-tier fields from the config's "tiers"
// array, in tier order (the same order as Config.Tiers and Lookup's index).
// Fields other services use are ignored.
func DecodeLimits[L any](data []byte) ([]L, error) {
	var v struct {
		Tiers []L `json:"tiers"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return v.Tiers, nil
}

type Config struct {
	Tiers []Tier            `json:"tiers"`
	Allow map[string]string `json:"allow"` // hex pubkey -> tier name
	Deny  []string          `json:"deny"`
	// LookupURL is where anyone can look a key up in these tiers (relay-web's
	// /wot), named in refusals that depend on whose key it is; "" = nowhere.
	LookupURL string `json:"lookupUrl,omitempty"`
}

// LookupHint is the end of such a refusal. The URL comes last, with nothing
// after it, so that clients link it whole.
func (c *Config) LookupHint() string {
	if c.LookupURL == "" {
		return ""
	}
	return "; look up your key at " + c.LookupURL
}

// Bytes is a byte count, given in JSON as a number or a string such as
// "5G", "100MB" or "1.5 GB". Units are decimal (k = 1000).
type Bytes int64

func (b *Bytes) UnmarshalJSON(data []byte) error {
	var n int64
	if err := json.Unmarshal(data, &n); err == nil {
		*b = Bytes(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("size: want a number or a string like \"5G\"")
	}
	v, err := ParseBytes(s)
	if err != nil {
		return err
	}
	*b = v
	return nil
}

func ParseBytes(s string) (Bytes, error) {
	t := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	t = strings.TrimSuffix(t, "B")
	mult := 1.0
	for _, u := range []struct {
		suffix string
		mult   float64
	}{{"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}} {
		if strings.HasSuffix(t, u.suffix) {
			t, mult = strings.TrimSuffix(t, u.suffix), u.mult
			break
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 {
		return 0, fmt.Errorf("size %q: want a number with an optional unit K, M, G or T", s)
	}
	return Bytes(f * mult), nil
}

// String formats for humans: "100 MB", "4.2 GB".
func (b Bytes) String() string {
	f := float64(b)
	for _, u := range []string{"B", "kB", "MB", "GB", "TB"} {
		if f < 1000 || u == "TB" {
			if u == "B" || f >= 100 || f == float64(int64(f)) {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return ""
}

// Needs lists the snapshot columns the matches read, besides the ones every
// snapshot has (snapshot.Parse's need).
func (c *Config) Needs() []string {
	for _, t := range c.Tiers {
		if t.Match != nil && t.Match.TopByPPR != nil {
			return []string{"ppr"}
		}
	}
	return nil
}

func (c *Config) Validate() error {
	if len(c.Tiers) == 0 {
		return fmt.Errorf("no tiers")
	}
	if len(c.Tiers) > 127 {
		return fmt.Errorf("too many tiers")
	}
	names := map[string]bool{}
	for i, t := range c.Tiers {
		if t.Name == "" {
			return fmt.Errorf("tier %d: no name", i)
		}
		if names[t.Name] {
			return fmt.Errorf("tier %q: duplicate name", t.Name)
		}
		names[t.Name] = true
		if m := t.Match; m != nil && m.TopByPPR != nil && *m.TopByPPR < 0 {
			return fmt.Errorf("tier %q: topByPpr < 0", t.Name)
		}
	}
	for pk, name := range c.Allow {
		if _, err := snapshot.ParsePubkey(pk); err != nil {
			return fmt.Errorf("allow: %w", err)
		}
		if !names[name] {
			return fmt.Errorf("allow %s: no tier %q", pk, name)
		}
	}
	for _, pk := range c.Deny {
		if _, err := snapshot.ParsePubkey(pk); err != nil {
			return fmt.Errorf("deny: %w", err)
		}
	}
	if c.LookupURL != "" {
		// Spaces and control characters would break the messages and the
		// X-Reason header it ends up in.
		u, err := url.Parse(c.LookupURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || strings.ContainsAny(c.LookupURL, " \t\r\n") {
			return fmt.Errorf("lookupUrl: want an http(s) URL, got %q", c.LookupURL)
		}
	}
	return nil
}

// Reason a pubkey has no tier.
type Reason int

const (
	NotFound   Reason = iota // not in the snapshot or matched by no tier
	Denied                   // static deny list
	Leaked                   // snapshot status leaked
	NoSnapshot               // no snapshot loaded and not on the allow list
)

func (r Reason) String() string {
	return [...]string{"pubkey not in this server's web of trust", "pubkey is denied", "pubkey's key was leaked", "web of trust not loaded yet"}[r]
}

// Table is the tier assignment for one snapshot.
type Table struct {
	cfg    *Config
	allow  map[snapshot.Pubkey]int
	deny   map[snapshot.Pubkey]bool
	tier   map[snapshot.Pubkey]int8
	leaked map[snapshot.Pubkey]bool
	snap   *snapshot.Snapshot // nil when no snapshot is loaded
	Counts []int              // members per tier from the snapshot
	// Unknown counts, by status, the rows left without a tier because no
	// tier names their status and this package doesn't know it.
	Unknown map[string]int
}

// NewTable evaluates the config against a snapshot (nil: allow list only).
func NewTable(cfg *Config, snap *snapshot.Snapshot) *Table {
	t := &Table{
		cfg:    cfg,
		allow:  map[snapshot.Pubkey]int{},
		deny:   map[snapshot.Pubkey]bool{},
		tier:   map[snapshot.Pubkey]int8{},
		leaked: map[snapshot.Pubkey]bool{},
		snap:   snap,
		Counts: make([]int, len(cfg.Tiers)),

		Unknown: map[string]int{},
	}
	idx := map[string]int{}
	for i, tr := range cfg.Tiers {
		idx[tr.Name] = i
	}
	for hexpk, name := range cfg.Allow {
		pk, _ := snapshot.ParsePubkey(hexpk)
		t.allow[pk] = idx[name]
	}
	for _, hexpk := range cfg.Deny {
		pk, _ := snapshot.ParsePubkey(hexpk)
		t.deny[pk] = true
	}
	if snap == nil {
		return t
	}
	// Best ppr first, file order breaking ties, so topByPpr doesn't depend
	// on how the producer sorted the file.
	rows := slices.Clone(snap.Rows)
	slices.SortStableFunc(rows, func(a, b snapshot.Row) int { return cmp.Compare(b.PPR, a.PPR) })
	taken := make([]int, len(cfg.Tiers))
	for _, r := range rows {
		if r.Status == snapshot.Leaked {
			t.leaked[r.Pubkey] = true
			delete(t.tier, r.Pubkey)
			continue
		}
		if t.leaked[r.Pubkey] {
			continue
		}
		if _, dup := t.tier[r.Pubkey]; dup {
			continue
		}
		// Keys the static lists decide don't take a topByPpr slot.
		if _, ok := t.allow[r.Pubkey]; ok || t.deny[r.Pubkey] {
			continue
		}
		known, matched := snapshot.KnownStatus(r.Status), false
		for i, tr := range cfg.Tiers {
			m := tr.Match
			if m == nil ||
				(m.Hop != nil && *m.Hop != r.Hop) ||
				(m.Status == nil && !known) ||
				(m.Status != nil && *m.Status != r.Status) ||
				(m.TopByPPR != nil && taken[i] >= *m.TopByPPR) {
				continue
			}
			taken[i]++
			t.tier[r.Pubkey] = int8(i)
			matched = true
			break
		}
		if !known && !matched {
			t.Unknown[r.Status]++
		}
	}
	copy(t.Counts, taken)
	return t
}

// Lookup returns the index of the pubkey's tier in Config.Tiers, or -1 and
// the reason it has none. Order: deny list, leaked in the snapshot, allow
// list, snapshot tiers.
func (t *Table) Lookup(pk snapshot.Pubkey) (int, Reason) {
	if t.deny[pk] {
		return -1, Denied
	}
	if t.leaked[pk] {
		return -1, Leaked
	}
	if i, ok := t.allow[pk]; ok {
		return i, 0
	}
	if t.snap == nil {
		return -1, NoSnapshot
	}
	if i, ok := t.tier[pk]; ok {
		return int(i), 0
	}
	return -1, NotFound
}

// Allowed reports whether the pubkey is on the static allow list, which
// decides its tier unless it is denied or leaked.
func (t *Table) Allowed(pk snapshot.Pubkey) bool {
	_, ok := t.allow[pk]
	return ok
}

// Name of tier i, "" for -1.
func (t *Table) Name(i int) string {
	if i < 0 {
		return ""
	}
	return t.cfg.Tiers[i].Name
}

func (t *Table) Snapshot() *snapshot.Snapshot { return t.snap }
