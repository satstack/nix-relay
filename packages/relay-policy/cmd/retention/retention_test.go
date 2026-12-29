package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

func pk(n int) string { return fmt.Sprintf("%064x", n) }

var testNow = time.Unix(1_800_000_000, 0)

const day = int64(24 * 3600)

// Keys: 1 hop 0, 2 hop 1, 3 hop 2 active, 4 hop 2 inactive, 5 hop 3,
// 6 leaked, 7 denied, 8 allow-listed member, 9 nobody.
func testConfig(classes string) string {
	return `{
  "tiers": [
    {"name": "members", "match": {"hop": 0}},
    {"name": "members-hop1", "match": {"hop": 1}},
    {"name": "trusted", "match": {"hop": 2, "status": "active"}},
    {"name": "known", "match": {"hop": 2, "status": "inactive"}}
  ],
  "allow": {"` + pk(8) + `": "members"},
  "deny": ["` + pk(7) + `"],
  "strfry": ["strfry"],
  ` + classes + `
}`
}

func load(t *testing.T, cfgJSON string) (*Config, *Owners) {
	t.Helper()
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString(snapshot.Magic + "\npubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n")
	for i, r := range []string{"0\tactive", "1\tactive", "2\tactive", "2\tinactive", "3\tinactive", "2\tleaked"} {
		fmt.Fprintf(&b, "%s\t%s\t1\t1\t0.1\t0\n", pk(i+1), r)
	}
	snap := filepath.Join(dir, "wot.tsv")
	os.WriteFile(snap, []byte(b.String()), 0o644)
	cfgJSON = strings.Replace(cfgJSON, `"strfry"`, `"snapshotFile": "`+snap+`", "strfry"`, 1)
	path := filepath.Join(dir, "c.json")
	os.WriteFile(path, []byte(cfgJSON), 0o644)
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	store := tiers.NewStore(&cfg.Config, cfg.SnapshotFile)
	store.Reload()
	return cfg, NewOwners(&cfg.Config, store.Table())
}

var nextID int

func ev(kind, author int, age int64, tags ...[]string) *Event {
	nextID++
	return &Event{ID: pk(1000 + nextID), Pubkey: pk(author), Kind: kind, CreatedAt: testNow.Unix() - age, Tags: tags}
}

func TestOwner(t *testing.T) {
	cfg, o := load(t, testConfig(`"classes": [{"name": "all"}]`))
	_ = cfg
	cases := []struct {
		name string
		e    *Event
		want string
		deny bool
	}{
		{"member note", ev(1, 1, 0), "members", false},
		{"allow-listed", ev(1, 8, 0), "members", false},
		{"hop 1", ev(1, 2, 0), "members-hop1", false},
		{"trusted", ev(1, 3, 0), "trusted", false},
		{"known", ev(1, 4, 0), "known", false},
		{"hop 3", ev(1, 5, 0), OwnerUntiered, false},
		{"leaked", ev(1, 6, 0), OwnerStranger, false},
		{"nobody", ev(1, 9, 0), OwnerStranger, false},
		{"denied", ev(1, 7, 0), OwnerStranger, true},
		// Wraps belong to their best recipient, whoever signed them.
		{"wrap to member", ev(1059, 9, 0, []string{"p", pk(2)}), "members-hop1", false},
		{"wrap to stranger", ev(1059, 1, 0, []string{"p", pk(9)}), OwnerStranger, false},
		{"wrap signed by a denied key", ev(1059, 7, 0, []string{"p", pk(3)}), "trusted", false},
		// Zap receipts: the zapped (p) or the sender (P), not the service.
		{"zap to trusted", ev(9735, 1, 0, []string{"p", pk(3)}, []string{"P", pk(9)}), "trusted", false},
		{"zap from known", ev(9735, 1, 0, []string{"p", pk(9)}, []string{"P", pk(4)}), "known", false},
		{"zap between strangers", ev(9735, 1, 0, []string{"p", pk(9)}), OwnerStranger, false},
		// A NIP-04 DM: author or recipient.
		{"dm from stranger to member", ev(4, 9, 0, []string{"p", pk(1)}), "members", false},
		{"dm from denied", ev(4, 7, 0, []string{"p", pk(1)}), OwnerStranger, true},
		// p tags don't make a note anyone else's.
		{"note mentioning a member", ev(1, 9, 0, []string{"p", pk(1)}), OwnerStranger, false},
	}
	for _, c := range cases {
		r, d := o.Owner(c.e)
		if got := o.names[r]; got != c.want || d != c.deny {
			t.Errorf("%s: got %s denied=%v, want %s denied=%v", c.name, got, d, c.want, c.deny)
		}
	}
}

func TestValidate(t *testing.T) {
	bad := map[string]string{
		"no catch-all":     `"classes": [{"name": "m", "who": ["members"]}]`,
		"unknown who":      `"classes": [{"name": "x", "who": ["nobody"]}, {"name": "all"}]`,
		"reserved name":    `"classes": [{"name": "deny"}]`,
		"floor over cap":   `"classes": [{"name": "all", "floor": "30d", "cap": "7d"}]`,
		"rule with cap":    `"classes": [{"name": "o", "kinds": [38383], "rule": "nip69", "cap": "7d"}, {"name": "all"}]`,
		"budget, no ratio": `"budget": "1G", "classes": [{"name": "all"}]`,
	}
	for name, classes := range bad {
		path := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(path, []byte(testConfig(classes)), 0o644)
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// add puts n events of size bytes into the plan.
func add(p *Plan, e *Event, size int) { p.Add(e, size) }

func deleted(p *Plan) map[string]string {
	out := map[string]string{}
	p.Deletions(func(id [32]byte, class int) {
		out[fmt.Sprintf("%x", id)] = p.ClassName(class)
	})
	return out
}

func TestCapsWithoutBudget(t *testing.T) {
	cfg, o := load(t, testConfig(`"classes": [
		{"name": "members", "who": ["members", "members-hop1"], "floor": "365d"},
		{"name": "strangers", "cap": "7d"}]`))
	p := NewPlan(cfg, o, testNow)
	keep := []*Event{ev(1, 1, 400*day), ev(1, 9, 6*day), ev(20001, 9, 0)}
	drop := []*Event{ev(1, 9, 8*day), ev(1, 7, 0)}
	for _, e := range append(keep, drop...) {
		add(p, e, 100)
	}
	p.Decide()
	got := deleted(p)
	for _, e := range keep {
		if _, ok := got[e.ID]; ok {
			t.Errorf("deleted %d from %s, age %dd", e.Kind, e.Pubkey[60:], (testNow.Unix()-e.CreatedAt)/day)
		}
	}
	for _, e := range drop {
		if _, ok := got[e.ID]; !ok {
			t.Errorf("kept %d from %s", e.Kind, e.Pubkey[60:])
		}
	}
	if got[drop[1].ID] != "deny" {
		t.Errorf("denied author's event in class %q", got[drop[1].ID])
	}
}

func TestBudgetLowestPriorityFirst(t *testing.T) {
	// Budget 1000 bytes of data.mdb at ratio 1 = 1000 bytes of JSON.
	cfg, o := load(t, testConfig(`"budget": 1000, "ratio": 1, "classes": [
		{"name": "members", "who": ["members"], "floor": "30d", "priority": 90},
		{"name": "wraps", "who": ["stranger"], "kinds": [1059], "cap": "14d", "priority": 0},
		{"name": "strangers", "cap": "30d", "priority": 20}]`))
	p := NewPlan(cfg, o, testNow)
	// members: 400 bytes at 20 d and 400 at 60 d (above the floor).
	add(p, ev(1, 1, 20*day), 400)
	old := ev(1, 1, 60*day)
	add(p, old, 400)
	// wraps to strangers: 100 at 0.5 d, 100 at 5 d, 100 at 10 d.
	w1, w5, w10 := ev(1059, 9, day/2, []string{"p", pk(9)}), ev(1059, 9, 5*day, []string{"p", pk(9)}), ev(1059, 9, 10*day, []string{"p", pk(9)})
	add(p, w1, 100)
	add(p, w5, 100)
	add(p, w10, 100)
	// strangers: 100 at 2 d.
	s2 := ev(1, 9, 2*day)
	add(p, s2, 100)
	p.Decide()
	// At caps: 800 + 300 + 100 = 1200. Wraps go to their 1 d minimum
	// (-200 = 1000), and that fits, so nothing else moves.
	got := deleted(p)
	if _, ok := got[w5.ID]; !ok {
		t.Error("kept the 5 d wrap")
	}
	if _, ok := got[w10.ID]; !ok {
		t.Error("kept the 10 d wrap")
	}
	if _, ok := got[w1.ID]; ok {
		t.Error("deleted the youngest wrap")
	}
	if _, ok := got[s2.ID]; ok || len(got) != 2 {
		t.Errorf("deleted more than the wraps: %v", got)
	}
	if p.Projected != 1000 || p.FloorsOver {
		t.Errorf("projected %d floorsOver %v", p.Projected, p.FloorsOver)
	}

	// 400: wraps at their minimum, strangers at theirs (1 d), members at
	// their 30 d floor: 500, still over.
	cfg.Budget = 400
	p2 := NewPlan(cfg, o, testNow)
	for _, r := range []struct {
		e *Event
		n int
	}{{ev(1, 1, 20*day), 400}, {old, 400}, {w1, 100}, {w5, 100}, {w10, 100}, {s2, 100}} {
		add(p2, r.e, r.n)
	}
	p2.Decide()
	got = deleted(p2)
	if _, ok := got[old.ID]; !ok {
		t.Error("kept the member's 60 d event")
	}
	if _, ok := got[s2.ID]; !ok {
		t.Error("kept the stranger's 2 d event")
	}
	if !p2.FloorsOver || p2.Projected != 500 {
		t.Errorf("projected %d floorsOver %v, want 500 and true", p2.Projected, p2.FloorsOver)
	}
	if a := p2.CutAge(0); a != 30*24*time.Hour {
		t.Errorf("members keep %v, want their 30 d floor", a)
	}
}

func TestNIP69(t *testing.T) {
	cfg, o := load(t, testConfig(`"classes": [
		{"name": "orders", "kinds": [38383], "rule": "nip69"},
		{"name": "all", "cap": "7d"}]`))
	p := NewPlan(cfg, o, testNow)
	order := func(age int64, tags ...[]string) *Event {
		return ev(38383, 9, age, append([][]string{{"z", "order"}}, tags...)...)
	}
	keep := []*Event{
		order(30*day, []string{"s", "pending"}, []string{"expires_at", fmt.Sprint(testNow.Unix() + day)}),
		order(day, []string{"s", "canceled"}),
		order(20*day, []string{"s", "success"}),
	}
	drop := []*Event{
		order(3*day, []string{"s", "canceled"}),
		order(40*day, []string{"s", "success"}),
		order(100*day, []string{"s", "pending"}),
		order(8*day, []string{"s", "pending"}, []string{"expiration", fmt.Sprint(testNow.Unix() - day)}),
	}
	for _, e := range append(keep, drop...) {
		add(p, e, 100)
	}
	p.Decide()
	got := deleted(p)
	for i, e := range keep {
		if _, ok := got[e.ID]; ok {
			t.Errorf("keep %d deleted", i)
		}
	}
	for i, e := range drop {
		if got[e.ID] != "orders" {
			t.Errorf("drop %d: %q", i, got[e.ID])
		}
	}
}

func TestExampleProfile(t *testing.T) {
	data, err := os.ReadFile("examples/public.json")
	if err != nil {
		t.Fatal(err)
	}
	body := strings.TrimSpace(string(data))
	body = strings.TrimSuffix(strings.TrimPrefix(body, "{"), "}")
	cfg, _ := load(t, testConfig(body))
	if cfg.Budget != 3e9 || len(cfg.Classes) < 5 {
		t.Errorf("example profile: budget %v, %d classes", cfg.Budget, len(cfg.Classes))
	}
}

// A number in a tag is counted and classified with the
// value empty; JSON that doesn't parse still stops the run.
func TestScanMalformed(t *testing.T) {
	cfg, o := load(t, testConfig(`"classes": [{"name": "everyone"}]`))
	good := fmt.Sprintf(`{"id":"%s","pubkey":"%s","created_at":%d,"kind":1,"tags":[["t","x"]],"content":"","sig":""}`, pk(2001), pk(9), testNow.Unix())
	bad := fmt.Sprintf(`{"id":"%s","pubkey":"%s","created_at":%d,"kind":1,"tags":[["t",5],["p","%s"]],"content":"","sig":""}`, pk(2002), pk(9), testNow.Unix(), pk(1))
	path := filepath.Join(t.TempDir(), "scan.jsonl")
	os.WriteFile(path, []byte(good+"\n"+bad+"\n"), 0o644)
	p := NewPlan(cfg, o, testNow)
	if err := scan(cfg, path, p); err != nil {
		t.Fatal(err)
	}
	if p.ScannedEvents != 2 || p.Malformed != 1 {
		t.Errorf("scanned %d, malformed %d; want 2, 1", p.ScannedEvents, p.Malformed)
	}
	os.WriteFile(path, []byte(good+"\n{\"id\":\n"), 0o644)
	if err := scan(cfg, path, NewPlan(cfg, o, testNow)); err == nil {
		t.Error("broken JSON accepted")
	}
}
