package tiers

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/snapshot"
)

func pk(n int) string { return fmt.Sprintf("%064x", n) }

func mustPK(t *testing.T, n int) snapshot.Pubkey {
	p, err := snapshot.ParsePubkey(pk(n))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// The defaults from docs/blossom.md, with topByPpr 2.
const cfgJSON = `{
  "tiers": [
    {"name": "tier0", "match": {"hop": 0}, "quota": null, "types": ["*"], "maxDiskUsedPercent": 100},
    {"name": "hop1", "match": {"hop": 1}, "quota": "5G", "types": ["*"], "maxDiskUsedPercent": 95},
    {"name": "hop2-top", "match": {"hop": 2, "status": "active", "topByPpr": 2}, "quota": "1G", "types": ["image/*", "video/*", "audio/*"], "maxDiskUsedPercent": 85},
    {"name": "hop2", "match": {"hop": 2, "status": "active"}, "quota": "100M", "types": ["image/*", "video/*", "audio/*"], "maxDiskUsedPercent": 70},
    {"name": "hop2-inactive", "match": {"hop": 2, "status": "inactive"}, "quota": 10000000, "types": ["image/*"], "maxDiskUsedPercent": 70},
    {"name": "friends", "match": null, "quota": "1G", "types": ["*"], "maxDiskUsedPercent": 95}
  ],
  "allow": {"` + "0000000000000000000000000000000000000000000000000000000000000063" + `": "friends"},
  "deny": ["` + "0000000000000000000000000000000000000000000000000000000000000062" + `"]
}`

// pubkey n: hop, status, ppr. File order is deliberately not ppr order.
var rows = []struct {
	n      int
	hop    int
	status string
	ppr    float64
}{
	{1, 0, "active", 0.5},
	{2, 1, "active", 0.1},
	{10, 2, "active", 0.001},
	{11, 2, "active", 0.003},
	{12, 2, "active", 0.002},
	{13, 2, "active", 0.0005},
	{20, 2, "inactive", 0.0001},
	{30, 3, "inactive", 0.00001},
	{40, 2, "leaked", 0.01},
	{41, 1, "leaked", 0.01},
	{98, 1, "active", 0.01}, // also denied
	{99, 3, "inactive", 0},  // also allowed
}

func writeSnapshot(t *testing.T, path string) {
	var b strings.Builder
	b.WriteString(snapshot.Magic + "\n# root " + pk(1) + "\n# generated 2026-12-14T00:00:00Z\n")
	b.WriteString("pubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n")
	for _, r := range rows {
		fmt.Fprintf(&b, "%s\t%d\t%s\t1\t1\t%g\t0\n", pk(r.n), r.hop, r.status, r.ppr)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func loadConfig(t *testing.T) *Config {
	var cfg Config
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return &cfg
}

func TestAssignment(t *testing.T) {
	cfg := loadConfig(t)
	path := filepath.Join(t.TempDir(), "wot.tsv")
	writeSnapshot(t, path)
	s := NewStore(cfg, path)

	// Before the first load only the allow list works.
	if i, why := s.Table().Lookup(mustPK(t, 2)); i != -1 || why != NoSnapshot {
		t.Errorf("before load: %v %v", i, why)
	}
	if i, _ := s.Table().Lookup(mustPK(t, 99)); s.Table().Name(i) != "friends" {
		t.Errorf("allow before load: %v", i)
	}
	if !s.Reload() {
		t.Fatal("no load")
	}

	want := map[int]string{
		1: "tier0", 2: "hop1",
		11: "hop2-top", 12: "hop2-top", // the best two hop 2 by ppr
		10: "hop2", 13: "hop2",
		20: "hop2-inactive",
		99: "friends",
	}
	none := map[int]Reason{30: NotFound, 40: Leaked, 41: Leaked, 98: Denied, 1234: NotFound}
	tab := s.Table()
	for n, name := range want {
		if i, why := tab.Lookup(mustPK(t, n)); tab.Name(i) != name {
			t.Errorf("pubkey %d: got %q (%v), want %s", n, tab.Name(i), why, name)
		}
	}
	for n, reason := range none {
		if i, why := tab.Lookup(mustPK(t, n)); i != -1 || why != reason {
			t.Errorf("pubkey %d: got %v %v, want %v", n, i, why, reason)
		}
	}
	if got := fmt.Sprint(tab.Counts); got != "[1 1 2 2 1 0]" {
		t.Errorf("counts %s", got)
	}

	// A broken file keeps the last good table; a good one replaces it.
	os.WriteFile(path, []byte(snapshot.Magic+"\nnot a header\n"), 0o644)
	future := time.Now().Add(time.Minute)
	os.Chtimes(path, future, future)
	if s.Reload() || s.Table() != tab || s.LoadErrors.Load() != 1 {
		t.Error("bad snapshot replaced the good one")
	}
	os.Remove(path)
	if s.Reload() || s.Table() != tab {
		t.Error("missing snapshot replaced the good one")
	}
	writeSnapshot(t, path)
	if !s.Reload() || s.Table() == tab {
		t.Error("good snapshot not loaded")
	}
}

// A status this package doesn't know gets a key no tier, whatever its hop,
// unless a tier names the status. Leaked stays refused even then.
func TestUnknownStatus(t *testing.T) {
	snap, err := snapshot.Parse(strings.NewReader(snapshot.Magic + "\npubkey\thop\tstatus\treason\n" +
		pk(1) + "\t0\tactive\t\n" +
		pk(2) + "\t1\tregistered\tpaid\n" +
		pk(3) + "\t1\tmuted\t\n" +
		pk(4) + "\t1\tleaked\t\n" +
		pk(5) + "\t1\tmuted\t\n"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(`{
		"tiers": [
			{"name": "members", "match": {"hop": 0}},
			{"name": "hop1", "match": {"hop": 1}},
			{"name": "anyone", "match": {}},
			{"name": "registered", "match": {"status": "registered"}},
			{"name": "leaked", "match": {"status": "leaked"}}
		],
		"allow": {"`+pk(5)+`": "hop1"}
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	tab := NewTable(&cfg, snap)
	for n, want := range map[int]string{1: "members", 2: "registered", 3: "", 4: "", 5: "hop1"} {
		if i, why := tab.Lookup(mustPK(t, n)); tab.Name(i) != want {
			t.Errorf("pubkey %d: %q (%v), want %q", n, tab.Name(i), why, want)
		}
	}
	if _, why := tab.Lookup(mustPK(t, 3)); why != NotFound {
		t.Errorf("muted: %v", why)
	}
	if _, why := tab.Lookup(mustPK(t, 4)); why != Leaked {
		t.Errorf("leaked: %v", why)
	}
	if got := fmt.Sprint(tab.Unknown); got != "map[muted:1]" {
		t.Errorf("unknown %s", got)
	}
	if !tab.Allowed(mustPK(t, 5)) || tab.Allowed(mustPK(t, 2)) {
		t.Error("Allowed")
	}
}

// topByPpr needs the ppr column: without it the store keeps what it has.
func TestNeeds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wot.tsv")
	os.WriteFile(path, []byte(snapshot.Magic+"\nhop\tstatus\tpubkey\n1\tactive\t"+pk(2)+"\n"), 0o644)
	if s := NewStore(loadConfig(t), path); s.Reload() || s.LoadErrors.Load() != 1 {
		t.Error("loaded a snapshot without ppr for a tier that ranks by it")
	}
	hop := 1
	s := NewStore(&Config{Tiers: []Tier{{Name: "hop1", Match: &Match{Hop: &hop}}}}, path)
	if !s.Reload() {
		t.Fatal("not loaded")
	}
	if i, _ := s.Table().Lookup(mustPK(t, 2)); i != 0 {
		t.Errorf("tier %d", i)
	}
}

func TestDecodeLimits(t *testing.T) {
	type limits struct {
		Quota *Bytes `json:"quota"`
	}
	l, err := DecodeLimits[limits]([]byte(cfgJSON))
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 6 || l[0].Quota != nil || *l[1].Quota != 5e9 || *l[4].Quota != 1e7 {
		t.Errorf("limits %+v", l)
	}
}

func TestBytes(t *testing.T) {
	for s, want := range map[string]Bytes{"5G": 5e9, "100MB": 1e8, "1.5 GB": 1.5e9, "10m": 1e7, "123": 123, "2T": 2e12} {
		if got, err := ParseBytes(s); err != nil || got != want {
			t.Errorf("%q: %v %v", s, got, err)
		}
	}
	if _, err := ParseBytes("5Q"); err == nil {
		t.Error("5Q parsed")
	}
	for b, want := range map[Bytes]string{1e8: "100 MB", 5e9: "5 GB", 87_300_000: "87.3 MB", 999: "999 B", 1500: "1.5 kB"} {
		if b.String() != want {
			t.Errorf("%d: %q, want %q", b, b.String(), want)
		}
	}
}

func TestValidate(t *testing.T) {
	for _, bad := range []string{
		`{"tiers": []}`,
		`{"tiers": [{"name": ""}]}`,
		`{"tiers": [{"name": "a"}, {"name": "a"}]}`,
		`{"tiers": [{"name": "a", "match": {"topByPpr": -1}}]}`,
		`{"tiers": [{"name": "a"}], "allow": {"` + pk(1) + `": "b"}}`,
		`{"tiers": [{"name": "a"}], "deny": ["xyz"]}`,
		`{"tiers": [{"name": "a"}], "lookupUrl": "relay.example/wot"}`,
		`{"tiers": [{"name": "a"}], "lookupUrl": "javascript:alert(1)"}`,
		`{"tiers": [{"name": "a"}], "lookupUrl": "https://relay.example/wot\r\nX-Evil: 1"}`,
	} {
		var cfg Config
		if json.Unmarshal([]byte(bad), &cfg) == nil && cfg.Validate() == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestLookupHint(t *testing.T) {
	c := Config{Tiers: []Tier{{Name: "a"}}}
	if h := c.LookupHint(); h != "" {
		t.Errorf("without a URL: %q", h)
	}
	c.LookupURL = "https://relay.example/wot"
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
	if h := c.LookupHint(); h != "; look up your key at https://relay.example/wot" {
		t.Error(h)
	}
}
