package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/snapshot"
)

func wotKeyHex(n int) string { return fmt.Sprintf("%064x", n) }

// The snapshot of the lookup tests: key number, hop, status, followers,
// hop1_followers.
var wotRows = []struct {
	n, hop          int
	status          string
	followers, hop1 int
}{
	{1, 0, "active", 9, 0},
	{2, 0, "active", 0, 0}, // pinned
	{10, 1, "active", 5, 2},
	{20, 2, "active", 1234, 12},
	{21, 2, "inactive", 1, 1},
	{30, 3, "inactive", 1, 0},
	{31, 3, "inactive", 4, 0}, // allowed
	{40, 2, "leaked", 3, 1},
	{50, 2, "active", 3, 3},   // denied
	{60, 1, "novel", 3, 3},    // a status nobody knows yet
	{70, 3, "inactive", 0, 0}, // no count
}

func writeWoT(t *testing.T, path string) {
	t.Helper()
	var b strings.Builder
	b.WriteString(snapshot.Magic + "\n# root " + wotKeyHex(1) + "\n# generated 2026-12-18T19:25:14Z\n")
	b.WriteString("pubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n")
	for _, r := range wotRows {
		fmt.Fprintf(&b, "%s\t%d\t%s\t%d\t%d\t0.12345\t0.6789\n", wotKeyHex(r.n), r.hop, r.status, r.followers, r.hop1)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// wotConfig has the tiers of policiesJSON. The write policy allows key 31 and
// two keys the snapshot lacks; read-gate allows nobody.
func wotConfig(t *testing.T, path string) *WoTConfig {
	t.Helper()
	var c WoTConfig
	if err := json.Unmarshal([]byte(`{
		"cadence": "about once a quarter",
		"write": {
			"tiers": [
				{"name": "members", "match": {"hop": 0}},
				{"name": "members-hop1", "match": {"hop": 1}},
				{"name": "trusted", "match": {"hop": 2, "status": "active"}},
				{"name": "known", "match": {"hop": 2, "status": "inactive"}}
			],
			"allow": {"`+wotKeyHex(31)+`": "trusted", "`+wotKeyHex(80)+`": "trusted", "`+adminHex+`": "members"},
			"deny": ["`+wotKeyHex(50)+`", "`+wotKeyHex(51)+`"]
		},
		"read": {"tiers": [{"name": "members", "match": {"hop": 0}}, {"name": "trusted", "match": {"hop": 2, "status": "active"}}]},
		"retention": {
			"tiers": [{"name": "members", "match": {"hop": 0}}, {"name": "trusted", "match": {"hop": 2, "status": "active"}}],
			"allow": {"`+wotKeyHex(31)+`": "trusted"}
		},
		"blossom": {
			"url": "https://blossom.example",
			"tiers": [
				{"name": "tier0", "match": {"hop": 0}},
				{"name": "hop1", "match": {"hop": 1}},
				{"name": "hop2", "match": {"hop": 2, "status": "active"}},
				{"name": "hop2-inactive", "match": {"hop": 2, "status": "inactive"}}
			],
			"limits": [
				{"name": "tier0", "quota": null, "maxSize": 210000000, "types": ["*"]},
				{"name": "hop1", "quota": "5G", "maxSize": 210000000, "types": ["*"]},
				{"name": "hop2", "quota": "100M", "maxSize": 21000000, "types": ["image/*", "video/*", "audio/*"]},
				{"name": "hop2-inactive", "quota": "10M", "maxSize": 21000000, "types": ["image/*"]}
			],
			"allow": {"`+wotKeyHex(31)+`": "hop2"}
		}
	}`), &c); err != nil {
		t.Fatal(err)
	}
	c.SnapshotFile = path
	return &c
}

func wotServer(t *testing.T, mutate func(*Config)) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wot.tsv")
	writeWoT(t, path)
	srv, _ := testServer(t, func(c *Config) {
		c.Admin.Admins = []string{adminHex}
		c.Policies = policiesConfig(t)
		c.WoT = wotConfig(t, path)
		if mutate != nil {
			mutate(c)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv.wot.Run(ctx)
	return srv
}

func TestWoTLookup(t *testing.T) {
	srv := wotServer(t, nil)
	tables := srv.wot.cur.Load()
	for _, c := range []struct {
		n                 int
		state, tier       string
		why, write, reads string // class names
		kept              string
	}{
		{1, "in", "members", "This is the operator's key", "members", "members", "Forever|At least 365 days, longer while there's room"},
		{2, "in", "members", "one of the operator's own keys", "members", "members", "Forever|At least 365 days, longer while there's room"},
		{10, "in", "members-hop1", "The operator follows this key.", "members-hop1", "Strangers", "Forever|At most 90 days"},
		{20, "in", "trusted", "12 people the operator follows follow this key.", "trusted", "trusted", "Forever|At most 90 days"},
		{21, "in", "known", "One person the operator follows follows this key.", "known", "Strangers", "Forever|At most 90 days"},
		{30, "in", "", "One person in the web of trust follows this key.", "Strangers", "Strangers", "Forever|At most 90 days"},
		// The write policy's allow list isn't read-gate's.
		{31, "in", "trusted", "The operator trusts this key.", "trusted", "Strangers", "Forever|At most 90 days"},
		{80, "in", "trusted", "The operator trusts this key.", "trusted", "Strangers", "At most 14 days|At most 7 days"},
		{40, "refused", "", "private key (nsec) has been published", "", "", ""},
		{50, "refused", "", "The operator has blocked this key.", "", "", ""},
		{51, "refused", "", "The operator has blocked this key.", "", "", ""},
		{60, "in", "", "The operator follows this key.", "Strangers", "Strangers", "Forever|At most 90 days"},
		{70, "in", "", "People in the web of trust follow this key.", "Strangers", "Strangers", "Forever|At most 90 days"},
		{99, "out", "", "nobody in it followed this key", "Strangers", "Strangers", "At most 14 days|At most 7 days"},
	} {
		pk, _ := snapshot.ParsePubkey(wotKeyHex(c.n))
		k := srv.wotKey(tables, pk)
		if k.State != c.state || k.Tier != c.tier || !strings.Contains(k.Why, c.why) {
			t.Errorf("key %d: %s, tier %q, %q", c.n, k.State, k.Tier, k.Why)
		}
		write, reads := "", ""
		if k.Write != nil {
			write = k.Write.Name
		}
		if k.Read != nil {
			reads = k.Read.Name
		}
		if write != c.write || reads != c.reads {
			t.Errorf("key %d: limits of %q and %q, want %q and %q", c.n, write, reads, c.write, c.reads)
		}
		var kept []string
		for i, l := range k.Kept {
			// The nip69 class comes first for everyone.
			if i == 0 && l.Text == "By the order's status and expiry" {
				continue
			}
			kept = append(kept, l.Text)
		}
		if got := strings.Join(kept, "|"); got != c.kept {
			t.Errorf("key %d: kept %q, want %q", c.n, got, c.kept)
		}
	}
	admin, _ := snapshot.ParsePubkey(adminHex)
	if k := srv.wotKey(tables, admin); k.Tier != "members" || !strings.Contains(k.Why, "one of the operator's own keys") {
		t.Errorf("admin on the allow list: %+v", k)
	}
}

func TestWoTBlossom(t *testing.T) {
	srv := wotServer(t, nil)
	h := srv.Handler()
	for _, c := range []struct {
		n                      int
		not, quota, max, types string
	}{
		{1, "", "No limit", "210 MB", "Any"},
		{10, "", "5 GB", "210 MB", "Any"},
		{20, "", "100 MB", "21 MB", "Images, video, audio"},
		// The quota is below the size limit.
		{21, "", "10 MB", "10 MB", "Images"},
		// Hop 3, but on the gate's allow list.
		{31, "", "100 MB", "21 MB", "Images, video, audio"},
		// Trusted by the write policy, a stranger to the gate.
		{80, "can't upload.", "", "", ""},
		{30, "can't upload.", "", "", ""},
		{99, "can't upload.", "", "", ""},
	} {
		pk, _ := snapshot.ParsePubkey(wotKeyHex(c.n))
		b := srv.wotKey(srv.wot.cur.Load(), pk).Blossom
		if b == nil || !strings.Contains(b.Not, c.not) || (c.not == "") != (b.Not == "") || b.Quota != c.quota || b.MaxSize != c.max || b.Types != c.types {
			t.Errorf("key %d: %+v", c.n, b)
		}
	}
	body := get(t, h, "/wot?key="+wotKeyHex(20)).Body.String()
	for _, want := range []string{`href="https://blossom.example"`, "100 MB", "21 MB", "Images, video, audio"} {
		if !strings.Contains(body, want) {
			t.Errorf("answer lacks %q", want)
		}
	}
	// A refused key gets no limits, Blossom's included.
	if body := get(t, h, "/wot?key="+wotKeyHex(40)).Body.String(); strings.Contains(body, "blossom.example") {
		t.Error("a leaked key gets Blossom's limits")
	}
	// A host without Blossom.
	h = wotServer(t, func(c *Config) { c.WoT.Blossom = nil }).Handler()
	if body := get(t, h, "/wot?key="+wotKeyHex(20)).Body.String(); strings.Contains(body, "Uploading to") {
		t.Error("a Blossom section without Blossom")
	}
	// Before the snapshot, only the allow list can upload.
	srv = wotServer(t, func(c *Config) { c.WoT.SnapshotFile = filepath.Join(t.TempDir(), "later.tsv") })
	for n, want := range map[int]string{20: "until the web of trust has loaded", 31: "100 MB"} {
		if body := get(t, srv.Handler(), "/wot?key="+wotKeyHex(n)).Body.String(); !strings.Contains(body, want) {
			t.Errorf("key %d before the snapshot lacks %q", n, want)
		}
	}
}

func TestWoTPage(t *testing.T) {
	srv := wotServer(t, nil)
	h := srv.Handler()
	page := func(key string) (int, string) {
		rec := get(t, h, "/wot?key="+url.QueryEscape(key))
		return rec.Code, rec.Body.String()
	}

	rec := get(t, h, "/wot")
	body := rec.Body.String()
	for _, want := range []string{
		`href="/wot"`, `name="key"`, "data-nip07 hidden",
		"Dec 18, 2026", "rebuilt about once a quarter",
		// In: 11 rows less the leaked and the denied, and two on the allow
		// list only.
		"11 keys", "members-hop1", "Follows of the operator&#39;s follows, followed widely enough to be crawled",
		"No tier", "Followed by the operator", "3 follows away from the operator", "outside the follow graph",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/wot lacks %q", want)
		}
	}
	if rec.Code != 200 || strings.Contains(body, `id="answer-h"`) || rec.Header().Get("X-Robots-Tag") != "" {
		t.Errorf("/wot without a key: %d", rec.Code)
	}

	// Every way to write a key.
	n := npub(wotKeyHex(20))
	for _, key := range []string{n, "  " + n + "\n", "nostr:" + n, strings.ToUpper(n), wotKeyHex(20), strings.ToUpper(wotKeyHex(20))} {
		code, body := page(key)
		if code != 200 || !strings.Contains(body, "In the web of trust") || !strings.Contains(body, "12 people the operator follows follow this key.") {
			t.Errorf("%q: %d", key, code)
		}
		if !strings.Contains(body, `value="`+n+`"`) {
			t.Errorf("%q: the form lacks the npub", key)
		}
	}
	if get(t, h, "/wot?key="+n).Header().Get("X-Robots-Tag") != "noindex" {
		t.Error("an answer may be indexed")
	}

	// The limits are /policies' own words.
	_, body = page(n)
	for _, want := range []string{"trusted</strong>", "30 a minute, bursts of 120", "256 kB", "30 days", "Ended at EOSE", "Own budget", `href="/policies"`} {
		if !strings.Contains(body, want) {
			t.Errorf("trusted answer lacks %q", want)
		}
	}
	_, body = page(wotKeyHex(30))
	for _, want := range []string{"In the web of trust", "It has no tier, so the limits for strangers apply.", "10 a minute, bursts of 30", "a few more rules"} {
		if !strings.Contains(body, want) {
			t.Errorf("hop 3 answer lacks %q", want)
		}
	}
	_, body = page(wotKeyHex(99))
	for _, want := range []string{"Not in the web of trust", "Dec 18, 2026", "a follow since then doesn't count yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("answer for a key that's out lacks %q", want)
		}
	}
	_, body = page(wotKeyHex(40))
	if !strings.Contains(body, "move to a new key") || !strings.Contains(body, "accepts no events from it") || strings.Contains(body, "Publishing</h3>") {
		t.Error("leaked answer")
	}

	// No scores, and nobody else's key: not the lists, not the snapshot.
	for _, key := range []string{"", wotKeyHex(20), wotKeyHex(50), wotKeyHex(31)} {
		_, body := page(key)
		for _, bad := range []string{"0.12345", "0.6789", wotKeyHex(51), npub(wotKeyHex(51)), wotKeyHex(80), npub(wotKeyHex(80))} {
			if strings.Contains(body, bad) {
				t.Errorf("page for %q has %q", key, bad)
			}
		}
	}
}

// A pasted private key is refused with a warning, and never sent back.
func TestWoTBadKeys(t *testing.T) {
	h := wotServer(t, nil).Handler()
	nsec := bech32Encode("nsec", make([]byte, 32))
	for key, want := range map[string]string{
		nsec:                     "a private key",
		"nostr:" + nsec:          "a private key",
		strings.ToUpper(nsec):    "a private key",
		nsec[:30]:                "a private key",
		"ncryptsec1qqqq":         "a private key",
		"bob":                    "isn&#39;t a public key",
		wotKeyHex(1)[:63]:        "isn&#39;t a public key",
		npub(wotKeyHex(1)) + "q": "isn&#39;t a public key",
		"<script>alert(1)":       "isn&#39;t a public key",
	} {
		rec := get(t, h, "/wot?key="+url.QueryEscape(key))
		body := rec.Body.String()
		if rec.Code != http.StatusBadRequest || !strings.Contains(body, want) {
			t.Errorf("%q: %d, lacks %q", key, rec.Code, want)
		}
		if key != "bob" && strings.Contains(strings.ToLower(body), strings.ToLower(key)) {
			t.Errorf("%q is repeated on the page", key)
		}
	}
}

// Before the first snapshot only the allow list is known; afterwards a
// changed file is picked up, and a broken one is not.
func TestWoTReload(t *testing.T) {
	srv := wotServer(t, func(c *Config) { c.WoT.SnapshotFile = filepath.Join(t.TempDir(), "later.tsv") })
	h := srv.Handler()
	path := srv.cfg.WoT.SnapshotFile
	ask := func(n int) string { return get(t, h, "/wot?key="+wotKeyHex(n)).Body.String() }

	if b := ask(20); !strings.Contains(b, "Can&#39;t tell yet") || !strings.Contains(b, "hasn't loaded yet") {
		t.Error("answered without a snapshot")
	}
	if b := ask(31); !strings.Contains(b, "The operator trusts this key.") {
		t.Error("allow list unknown without a snapshot")
	}
	writeWoT(t, path)
	srv.wot.reload()
	if b := ask(20); !strings.Contains(b, "12 people") {
		t.Error("snapshot not picked up")
	}
	os.WriteFile(path, []byte(snapshot.Magic+"\nhalf a file"), 0o644)
	os.Chtimes(path, time.Now().Add(time.Hour), time.Now().Add(time.Hour))
	srv.wot.reload()
	if b := ask(20); !strings.Contains(b, "12 people") {
		t.Error("a broken snapshot replaced a good one")
	}
}

// The format can change under the page: without the counts it still answers,
// and a module that needs a column the file lacks is left out.
func TestWoTOtherColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wot.tsv")
	os.WriteFile(path, []byte(snapshot.Magic+"\nstatus\tzaps\thop\tpubkey\nactive\t3\t2\t"+wotKeyHex(20)+"\n"), 0o644)
	srv := wotServer(t, func(c *Config) {
		c.WoT.SnapshotFile = path
		top := 5
		c.WoT.Read.Tiers[1].Match.TopByPPR = &top
	})
	pk, _ := snapshot.ParsePubkey(wotKeyHex(20))
	k := srv.wotKey(srv.wot.cur.Load(), pk)
	if k.Tier != "trusted" || k.Why != "People the operator follows follow this key." || k.Read != nil || k.Write == nil {
		t.Errorf("%+v", k)
	}
}

func TestWoTOff(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) { c.Policies = policiesConfig(t) })
	h := srv.Handler()
	if get(t, h, "/wot").Code != 404 {
		t.Error("/wot without a config")
	}
	if strings.Contains(get(t, h, "/policies").Body.String(), `href="/wot"`) {
		t.Error("link to /wot without a config")
	}
	// Without /policies the lookup still says in or out, and links nowhere.
	srv = wotServer(t, func(c *Config) { c.Policies = nil })
	body := get(t, srv.Handler(), "/wot?key="+wotKeyHex(20)).Body.String()
	if !strings.Contains(body, "trusted</strong>") || strings.Contains(body, "/policies") || !strings.Contains(body, "100 MB") {
		t.Error("lookup without policies")
	}
}

func TestWoTConfigChecks(t *testing.T) {
	for name, mutate := range map[string]func(*WoTConfig){
		"no snapshot":            func(c *WoTConfig) { c.SnapshotFile = "" },
		"no write":               func(c *WoTConfig) { c.Write = nil },
		"tier names":             func(c *WoTConfig) { c.Write.Tiers[2].Name = "trustee" },
		"tier order":             func(c *WoTConfig) { c.Read.Tiers[0], c.Read.Tiers[1] = c.Read.Tiers[1], c.Read.Tiers[0] },
		"allow":                  func(c *WoTConfig) { c.Retention.Allow = map[string]string{wotKeyHex(1): "nobody"} },
		"deny":                   func(c *WoTConfig) { c.Write.Deny = []string{"npub1"} },
		"blossom url":            func(c *WoTConfig) { c.Blossom.URL = "javascript:alert(1)" },
		"blossom limits":         func(c *WoTConfig) { c.Blossom.Limits = c.Blossom.Limits[:2] },
		"blossom without limits": func(c *WoTConfig) { c.Blossom.Limits = nil },
		"blossom types":          func(c *WoTConfig) { c.Blossom.Limits[0].Types = nil },
	} {
		c := wotConfig(t, "/wot.tsv")
		mutate(c)
		if err := c.normalize(policiesConfig(t)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := wotConfig(t, "/wot.tsv").normalize(policiesConfig(t)); err != nil {
		t.Error(err)
	}
}

func TestKeptText(t *testing.T) {
	for _, c := range []struct {
		floor, cap string
		budget     bool
		want       string
	}{
		{"", "7d", true, "At most 7 days"},
		{"30d", "90d", true, "At least 30 days, at most 90 days"},
		{"forever", "", true, "Forever"},
		{"90d", "", true, "At least 90 days, longer while there's room"},
		{"90d", "", false, "Forever"},
		{"", "forever", true, "While there's room"},
	} {
		if got := keptText(c.floor, c.cap, c.budget); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestGroupDigits(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 132647: "132,647", 1234567: "1,234,567"} {
		if got := groupDigits(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
}

func TestKindsNamed(t *testing.T) {
	var k pKinds
	if err := json.Unmarshal([]byte(`[0, 59999, "5000-5999"]`), &k); err != nil {
		t.Fatal(err)
	}
	if got := kindsNamed(k); got != "User Metadata (0), kind 59999, kinds 5000–5999" {
		t.Error(got)
	}
}
