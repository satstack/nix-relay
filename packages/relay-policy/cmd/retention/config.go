package main

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"time"

	"nix-relay/relay-policy/tiers"
)

// Config is retention's JSON config (rendered from Nix). Tier membership
// (tiers[].name/match, allow, deny, snapshotFile) is the write policy's, so
// both agree on who is a member; fields the write policy keeps on each tier
// are ignored here.
type Config struct {
	tiers.Config
	SnapshotFile string `json:"snapshotFile"` // "" = allow list only

	// Strfry is the command that runs strfry, with its config flag:
	// ["/nix/store/.../strfry", "--config=/etc/strfry.conf"].
	Strfry []string `json:"strfry"`
	// DBFile is strfry's data.mdb, read for its size only (the measured ratio
	// in the report and metrics). "" = not reported.
	DBFile string `json:"dbFile"`

	// Budget is the target size of data.mdb; 0 = none (caps and rules only).
	Budget tiers.Bytes `json:"budget"`
	// Ratio is data.mdb bytes per byte of event JSON, measured right after a
	// compact (2.6 on one relay, 3.5 on another). The ratio measured from the live
	// file grows with LMDB's free pages until the next compact, and deleting
	// makes it grow faster, so the budget never uses it.
	Ratio float64 `json:"ratio"`

	// Classes are tried in order; an event belongs to the first that matches.
	// The last must match everything.
	Classes []Class `json:"classes"`

	DryRun      bool   `json:"dryRun"`
	MetricsFile string `json:"metricsFile"`
	// BatchSize is how many events one `strfry delete` removes. strfry
	// deletes them in one write transaction, which holds up the relay's
	// writes for its duration.
	BatchSize  int            `json:"batchSize"`
	BatchPause tiers.Duration `json:"batchPause"`

	// Compact: after a pass, ask for a compact when data.mdb has grown well
	// past its live data (compact.go).
	Compact Compaction `json:"compact"`
}

// Owner classes besides the tier names.
const (
	OwnerUntiered = "untiered" // in the snapshot, in no tier (hop 3 with nix-relay's tiers)
	OwnerStranger = "stranger" // not in the snapshot, or leaked
)

// Class is a retention rule for the events of some owners and kinds.
type Class struct {
	Name string `json:"name"`
	// Who: owner classes (tier names, "untiered", "stranger"); empty = all.
	Who []string `json:"who"`
	// Kinds; empty = all.
	Kinds tiers.Kinds `json:"kinds"`
	// Floor: kept at least this long whatever the budget. "" = none.
	Floor Age `json:"floor"`
	// Cap: never kept longer. "" = forever.
	Cap Age `json:"cap"`
	// Priority: lower gives up space first.
	Priority int `json:"priority"`
	// Rule replaces floor, cap and budget with a per-event rule: "nip69"
	// (P2P orders, by status and expiry, ported from lib/nip69-order.ts).
	Rule string `json:"rule"`

	who map[string]bool
}

// Age is a duration like tiers.Duration, or "forever". The zero value is
// unset: a floor of 0, a cap of forever.
type Age struct {
	set bool
	d   time.Duration // math.MaxInt64 = forever
}

const forever = time.Duration(math.MaxInt64)

func (a *Age) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("age: want a string like \"30d\" or \"forever\"")
	}
	switch s {
	case "":
		*a = Age{}
		return nil
	case "forever":
		*a = Age{set: true, d: forever}
		return nil
	}
	d, err := tiers.ParseDuration(s)
	if err != nil {
		return err
	}
	if d <= 0 {
		return fmt.Errorf("age %q: must be > 0", s)
	}
	*a = Age{set: true, d: d}
	return nil
}

func (a Age) floor() time.Duration {
	if !a.set {
		return 0
	}
	return a.d
}

func (a Age) cap() time.Duration {
	if !a.set {
		return forever
	}
	return a.d
}

func (c *Class) matches(owner string, kind int) bool {
	return (len(c.who) == 0 || c.who[owner]) && (c.Kinds.Empty() || c.Kinds.Has(kind))
}

func (c *Config) Validate() error {
	if err := c.Config.Validate(); err != nil {
		return err
	}
	if len(c.Strfry) == 0 {
		return fmt.Errorf("strfry: needs the strfry command")
	}
	if c.Budget < 0 || c.Ratio < 0 {
		return fmt.Errorf("negative budget or ratio")
	}
	if c.Budget > 0 && c.Ratio == 0 {
		return fmt.Errorf("budget needs ratio (data.mdb bytes per JSON byte)")
	}
	if c.BatchSize == 0 {
		c.BatchSize = 1000
	}
	if c.BatchSize < 1 || c.BatchPause < 0 {
		return fmt.Errorf("batchSize must be >= 1, batchPause >= 0")
	}
	if cp := &c.Compact; cp.Enable {
		if cp.MinBloat == 0 {
			cp.MinBloat = 1.5
		}
		if cp.MinBloat < 1 || cp.MinReclaim < 0 || cp.MinInterval < 0 {
			return fmt.Errorf("compact: minBloat must be >= 1, minReclaim and minInterval >= 0")
		}
		if cp.RequestFile == "" || c.DBFile == "" {
			return fmt.Errorf("compact: needs requestFile and dbFile")
		}
		if c.Ratio == 0 {
			return fmt.Errorf("compact: needs ratio (data.mdb bytes per JSON byte) until a compact has measured it")
		}
	}
	if len(c.Classes) == 0 || len(c.Classes) > 250 {
		return fmt.Errorf("want 1 to 250 classes")
	}
	owners := map[string]bool{OwnerUntiered: true, OwnerStranger: true}
	for _, t := range c.Tiers {
		owners[t.Name] = true
	}
	names := map[string]bool{"deny": true, "ephemeral": true}
	for i := range c.Classes {
		cl := &c.Classes[i]
		if cl.Name == "" || names[cl.Name] {
			return fmt.Errorf("class %d: missing, reserved or duplicate name %q", i, cl.Name)
		}
		names[cl.Name] = true
		cl.who = map[string]bool{}
		for _, w := range cl.Who {
			if !owners[w] {
				return fmt.Errorf("class %q: who %q is no tier, %q or %q", cl.Name, w, OwnerUntiered, OwnerStranger)
			}
			cl.who[w] = true
		}
		switch cl.Rule {
		case "":
			if cl.Floor.floor() > cl.Cap.cap() {
				return fmt.Errorf("class %q: floor is longer than cap", cl.Name)
			}
		case "nip69":
			if cl.Floor.set || cl.Cap.set {
				return fmt.Errorf("class %q: a rule class takes no floor or cap", cl.Name)
			}
		default:
			return fmt.Errorf("class %q: unknown rule %q", cl.Name, cl.Rule)
		}
	}
	if last := c.Classes[len(c.Classes)-1]; len(last.Who) != 0 || !last.Kinds.Empty() || last.Rule != "" {
		return fmt.Errorf("the last class (%q) must match every event: no who, kinds or rule", last.Name)
	}
	return nil
}

// steps are the ages a cutoff moves through, besides the classes' own
// floors and caps.
var defaultSteps = []time.Duration{1, 3, 7, 14, 30, 90, 365}

// boundaries returns the sorted ages that bound the histogram's bins: the
// default steps plus every finite floor and cap.
func (c *Config) boundaries() []time.Duration {
	var b []time.Duration
	for _, d := range defaultSteps {
		b = append(b, d*24*time.Hour)
	}
	for _, cl := range c.Classes {
		for _, a := range []Age{cl.Floor, cl.Cap} {
			if a.set && a.d != forever {
				b = append(b, a.d)
			}
		}
	}
	slices.Sort(b)
	return slices.Compact(b)
}
