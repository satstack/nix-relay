package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/signals"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

func pk(n int) string { return fmt.Sprintf("%064x", n) }

const now = int64(1_800_000_000)

// Keys: 1 root, 2 hop 1, 3 hop 2 active, 4 hop 2 inactive, 5 hop 3, 6 leaked,
// 7 denied, 8 allow-listed member, 9 nobody.
const testConfig = `{
  "tiers": [
    {"name": "members", "match": {"hop": 1}, "kinds": ["*"], "maxSize": "256k", "maxPTags": 0,
     "rate": {"perMinute": 60, "burst": 3}, "inbox": true},
    {"name": "root", "match": {"hop": 0}, "kinds": ["*"], "maxSize": "1M", "inbox": true},
    {"name": "trusted", "match": {"hop": 2, "status": "active"}, "kinds": [0, 1, 3, 5, 6, 7, "1000-9999", "10000-19999", "30000-39999"],
     "maxSize": "64k", "maxBackdate": "7d", "maxPTags": 10, "inbox": true},
    {"name": "known", "match": {"hop": 2, "status": "inactive"}, "kinds": [0, 1, 3, 7, 10002], "maxSize": "16k", "maxBackdate": "2d", "maxPTags": 5}
  ],
  "allow": {"` + "0000000000000000000000000000000000000000000000000000000000000008" + `": "members"},
  "deny": ["` + "0000000000000000000000000000000000000000000000000000000000000007" + `"],
  "maxFuture": "15m",
  "blockScriptUris": true,
  "strangers": {"requireAddressed": true, "kinds": [1, 7, 1059, 1111, 9735], "denyKinds": [1059], "ownKinds": [0, 10002], "maxSize": "8k", "maxBackdate": "2d", "maxPTags": 5,
    "rate": {"perMinute": 6, "burst": 2}, "ratePerIp": {"perMinute": 30, "burst": 5}, "duplicateWindow": "1h"},
  "ephemeral": {"kinds": [24133, "23194-23197", 21421], "maxSize": "48k", "ratePerIp": {"perMinute": 12, "burst": 2}}
}`

func newPolicy(t *testing.T, withSnapshot bool) *Policy {
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, []byte(testConfig), 0o644)
	cfg, limits, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if withSnapshot {
		var b strings.Builder
		b.WriteString(snapshot.Magic + "\npubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n")
		for i, r := range []string{"0\tactive", "1\tactive", "2\tactive", "2\tinactive", "3\tinactive", "2\tleaked"} {
			fmt.Fprintf(&b, "%s\t%s\t1\t1\t0.1\t0\n", pk(i+1), r)
		}
		cfg.SnapshotFile = filepath.Join(t.TempDir(), "wot.tsv")
		os.WriteFile(cfg.SnapshotFile, []byte(b.String()), 0o644)
	}
	store := tiers.NewStore(&cfg.Config, cfg.SnapshotFile)
	store.Reload()
	return NewPolicy(cfg, limits, store)
}

var nextID int

type evOpt func(*Event)

func tags(ts ...[]string) evOpt { return func(e *Event) { e.Tags = ts } }
func content(s string) evOpt    { return func(e *Event) { e.Content = s } }
func at(ts int64) evOpt         { return func(e *Event) { e.CreatedAt = ts } }

// by sets the author to a key outside the snapshot whose first 8 bytes are
// unique to n (pk(n) keys share a zero prefix, which the signals set keys on).
func by(n int) evOpt {
	return func(e *Event) { e.Pubkey = fmt.Sprintf("%016x", n) + strings.Repeat("0", 48) }
}

func req(author, kind int, opts ...evOpt) *Request {
	nextID++
	ev := Event{ID: fmt.Sprintf("%064x", 1000+nextID), Pubkey: pk(author), CreatedAt: now, Kind: kind, Tags: [][]string{}}
	for _, o := range opts {
		o(&ev)
	}
	raw, _ := json.Marshal(ev)
	return &Request{Type: "new", Event: raw, ReceivedAt: now, SourceType: "IP4", SourceInfo: "192.0.2.1"}
}

func from(r *Request, src, ip string) *Request { r.SourceType, r.SourceInfo = src, ip; return r }

func TestDecide(t *testing.T) {
	big := content(strings.Repeat("x", 9000))
	hell := make([][]string, 7)
	for i := range hell {
		hell[i] = []string{"p", pk(100 + i)}
	}
	cases := []struct {
		name          string
		req           *Request
		action, class string
		reason        string
	}{
		{"member note", req(2, 1), "accept", "members", "ok"},
		{"allow-listed", req(8, 30023), "accept", "members", "ok"},
		{"root, any size", req(1, 1, content(strings.Repeat("x", 300_000))), "accept", "root", "ok"},
		{"member oversize", req(2, 1, content(strings.Repeat("x", 300_000))), "reject", "members", "size"},
		{"member backdates freely", req(2, 1, at(now-400*86400)), "accept", "members", "ok"},
		{"trusted kind", req(3, 1), "accept", "trusted", "ok"},
		{"trusted kind not allowed", req(3, 4), "reject", "trusted", "kind"},
		{"trusted backdated", req(3, 1, at(now-8*86400)), "reject", "trusted", "backdated"},
		{"trusted hellthread", req(3, 1, tags(append(hell, hell...)...)), "reject", "trusted", "hellthread"},
		{"kind 3 is not a hellthread", req(4, 3, tags(hell...)), "accept", "known", "ok"},
		{"future", req(2, 1, at(now+3600)), "reject", "members", "future"},
		{"denied", req(7, 1), "reject", "denied", "pubkey is denied"},
		{"leaked", req(6, 1), "reject", "denied", "pubkey's key was leaked"},
		{"denied even from Import", from(req(7, 1), "Import", ""), "reject", "denied", "pubkey is denied"},
		{"stranger via Sync is ours", from(req(9, 1), "Sync", ""), "accept", "ours", "ok"},
		{"root posting a script URI", req(1, 1, content("gm javascript:fetch('//x').then(eval)")), "reject", "root", "script-uri"},
		{"script URI via Stream", from(req(3, 1, content("javascript:alert(1)")), "Stream", ""), "reject", "trusted", "script-uri"},
		{"script URI in a profile tag", req(9, 0, tags([]string{"r", "JavaScript:alert(1)"})), "reject", "stranger", "script-uri"},
		{"prose about javascript", req(3, 1, content("javascript: the good parts")), "accept", "trusted", "ok"},

		{"stranger note to nobody", req(9, 1), "reject", "stranger", "not-addressed"},
		{"hop 3 is a stranger", req(5, 1), "reject", "stranger", "not-addressed"},
		{"stranger reply to member", req(9, 1, tags([]string{"e", pk(500)}, []string{"p", pk(2)})), "accept", "stranger", "ok"},
		{"stranger reply to trusted", req(9, 7, tags([]string{"p", pk(3)})), "accept", "stranger", "ok"},
		{"stranger to known: not inbox", req(9, 1, tags([]string{"p", pk(4)})), "reject", "stranger", "not-addressed"},
		{"uppercase p", req(9, 1, tags([]string{"p", strings.ToUpper(pk(2))})), "accept", "stranger", "ok"},
		{"a tag", req(9, 1111, tags([]string{"a", "30023:" + pk(3) + ":slug"})), "accept", "stranger", "ok"},
		{"e author hint", req(9, 7, tags([]string{"e", pk(500), "", "", pk(2)})), "accept", "stranger", "ok"},
		{"bare e", req(9, 7, tags([]string{"e", pk(500)})), "reject", "stranger", "not-addressed"},
		{"stranger profile", req(9, 0), "accept", "stranger", "ok"},
		{"stranger relay list", req(9, 10002), "accept", "stranger", "ok"},
		{"stranger kind not allowed", req(9, 30023, tags([]string{"p", pk(2)})), "reject", "stranger", "kind"},
		{"stranger oversize", req(9, 1, big, tags([]string{"p", pk(2)})), "reject", "stranger", "size"},
		{"stranger denied kind, addressed", req(9, 1059, tags([]string{"p", pk(2)})), "reject", "stranger", "kind"},
		{"stranger hellthread", req(9, 1, tags(append(hell, []string{"p", pk(2)})...)), "reject", "stranger", "hellthread"},

		{"ephemeral hosted", req(9, 24133), "accept", "ephemeral", "ok"},
		{"ephemeral from denied", req(7, 24133), "reject", "denied", "pubkey is denied"},
		{"ephemeral unknown, stranger", req(9, 21000), "reject", "stranger", "kind"},
		{"ephemeral unknown, member", req(2, 21000), "accept", "members", "ok"},
	}
	p := newPolicy(t, true)
	// Rates have their own test; here one stranger key sends many events.
	p.Cfg.Strangers.Rate, p.Cfg.Strangers.RatePerIP, p.Cfg.Strangers.DuplicateWindow = nil, nil, 0
	for _, c := range cases {
		d, _ := p.Decide(c.req)
		if d.Action != c.action || d.Class != c.class || d.Reason != c.reason {
			t.Errorf("%s: got %s/%s/%s %q, want %s/%s/%s", c.name, d.Action, d.Class, d.Reason, d.Msg, c.action, c.class, c.reason)
		}
		if d.Action == "reject" && !strings.Contains(d.Msg, ": ") {
			t.Errorf("%s: message %q has no NIP-01 prefix", c.name, d.Msg)
		}
	}
}

// TestPublic: without requireAddressed, strangers publish any kind they may
// within their limits; denyKinds still applies, to tiers too.
func TestPublic(t *testing.T) {
	p := newPolicy(t, true)
	p.Cfg.Strangers.Rate, p.Cfg.Strangers.RatePerIP, p.Cfg.Strangers.DuplicateWindow = nil, nil, 0
	p.Cfg.Strangers.RequireAddressed = false
	json.Unmarshal([]byte(`["*"]`), &p.Cfg.Strangers.Kinds)
	json.Unmarshal([]byte(`[4]`), &p.Cfg.Strangers.DenyKinds)
	json.Unmarshal([]byte(`[4]`), &p.Limits[0].DenyKinds)
	cases := []struct {
		name           string
		req            *Request
		action, reason string
	}{
		{"note to nobody", req(9, 1), "accept", "ok"},
		{"app data", req(9, 30078), "accept", "ok"},
		{"unhosted ephemeral", req(9, 21000), "accept", "ok"},
		{"denied kind", req(9, 4, tags([]string{"p", pk(2)})), "reject", "kind"},
		{"denied kind, member", req(2, 4), "reject", "kind"},
		{"still size-limited", req(9, 1, content(strings.Repeat("x", 9000))), "reject", "size"},
		{"still backdate-limited", req(9, 1, at(now-3*86400)), "reject", "backdated"},
	}
	for _, c := range cases {
		if d, _ := p.Decide(c.req); d.Action != c.action || d.Reason != c.reason {
			t.Errorf("%s: got %s/%s %q, want %s/%s", c.name, d.Action, d.Reason, d.Msg, c.action, c.reason)
		}
	}
}

func TestRates(t *testing.T) {
	p := newPolicy(t, true)
	want := func(r *Request, action, reason string) {
		t.Helper()
		if d, _ := p.Decide(r); d.Action != action || d.Reason != reason {
			t.Errorf("got %s/%s %q, want %s/%s", d.Action, d.Reason, d.Msg, action, reason)
		}
	}
	// Member: burst 3, 60/min.
	for range 3 {
		want(req(2, 1), "accept", "ok")
	}
	want(req(2, 1), "reject", "rate-author")
	r := req(2, 1)
	r.ReceivedAt = now + 1
	want(r, "accept", "ok")

	// Stranger: burst 2 per author, 5 per address.
	reply := tags([]string{"p", pk(2)})
	want(req(9, 7, reply), "accept", "ok")
	want(req(9, 7, reply), "accept", "ok")
	want(req(9, 7, reply), "reject", "rate-author")
	want(req(10, 7, reply), "accept", "ok")
	want(req(11, 7, reply), "accept", "ok")
	want(req(12, 7, reply), "accept", "ok")
	want(req(13, 7, reply), "reject", "rate-ip")
	want(from(req(13, 7, reply), "IP4", "192.0.2.2"), "accept", "ok")

	// Ephemeral: per address, IPv6 by /64.
	a, b := "2001:db8:1:2::1", "2001:db8:1:2:ffff::9"
	want(from(req(20, 24133), "IP6", a), "accept", "ok")
	want(from(req(21, 24133), "IP6", b), "accept", "ok")
	want(from(req(22, 24133), "IP6", a), "reject", "rate-ip")
	want(from(req(22, 24133), "IP6", "2001:db8:1:3::1"), "accept", "ok")
}

func TestDuplicates(t *testing.T) {
	p := newPolicy(t, true)
	spam := content("buy my coin, it goes up only, trust me")
	d1, _ := p.Decide(req(30, 1, spam, tags([]string{"p", pk(2)})))
	d2, _ := p.Decide(from(req(31, 1, spam, tags([]string{"p", pk(3)})), "IP4", "198.51.100.7"))
	if d1.Action != "accept" || d2.Action != "shadowReject" {
		t.Errorf("got %s, %s", d1.Action, d2.Action)
	}
	r := from(req(32, 1, spam, tags([]string{"p", pk(3)})), "IP4", "198.51.100.8")
	r.ReceivedAt = now + 2*3600
	if d, _ := p.Decide(r); d.Action != "accept" {
		t.Errorf("after the window: %s", d.Action)
	}
	// Members aren't checked.
	if d, _ := p.Decide(req(2, 1, spam)); d.Action != "accept" {
		t.Errorf("member: %s", d.Action)
	}
}

func TestNoSnapshot(t *testing.T) {
	p := newPolicy(t, false)
	if d, _ := p.Decide(req(8, 1)); d.Action != "accept" || d.Class != "members" {
		t.Errorf("allow list: %+v", d)
	}
	d, _ := p.Decide(req(2, 1))
	if d.Action != "reject" || !strings.HasPrefix(d.Msg, "restricted:") {
		t.Errorf("hop 1 before load: %+v", d)
	}
	if d, _ := p.Decide(req(2, 1, tags([]string{"p", pk(8)}))); d.Action != "accept" {
		t.Errorf("addressed to the allow list: %+v", d)
	}
}

func TestServe(t *testing.T) {
	for _, dry := range []bool{false, true} {
		p := newPolicy(t, true)
		p.Cfg.DryRun = dry
		var in bytes.Buffer
		for _, r := range []*Request{req(2, 1), req(9, 1)} {
			line, _ := json.Marshal(r)
			in.Write(append(line, '\n'))
		}
		in.WriteString("not json\n")
		var out bytes.Buffer
		m := newMetrics(dry)
		if err := serve(p, m, &in, &out); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 2 {
			t.Fatalf("dry %v: %d answers: %q", dry, len(lines), out.String())
		}
		var a, b Response
		json.Unmarshal([]byte(lines[0]), &a)
		json.Unmarshal([]byte(lines[1]), &b)
		if a.Action != "accept" || a.ID == "" {
			t.Errorf("dry %v: first %+v", dry, a)
		}
		wantB := "reject"
		if dry {
			wantB = "accept"
		}
		if b.Action != wantB || (dry && b.Msg != "") {
			t.Errorf("dry %v: second %+v", dry, b)
		}
		var prom bytes.Buffer
		m.write(&prom, p.Store)
		want := fmt.Sprintf(`strfry_policy_decisions_total{class="stranger",action="reject",reason="not-addressed",dry_run="%d"} 1`, map[bool]int{false: 0, true: 1}[dry])
		if !strings.Contains(prom.String(), want) {
			t.Errorf("metrics:\n%s", prom.String())
		}
	}
}

func TestConfig(t *testing.T) {
	var k Kinds
	if err := json.Unmarshal([]byte(`[1, "30000-39999", " 5 "]`), &k); err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[int]bool{1: true, 2: false, 5: true, 30000: true, 35000: true, 40000: false} {
		if k.Has(kind) != want {
			t.Errorf("kind %d: want %v", kind, want)
		}
	}
	for _, bad := range []string{`["9-1"]`, `["x"]`, `[true]`, `"1"`} {
		if json.Unmarshal([]byte(bad), &k) == nil {
			t.Errorf("accepted kinds %s", bad)
		}
	}
	if d, err := ParseDuration("3d"); err != nil || d.Hours() != 72 {
		t.Errorf("3d: %v %v", d, err)
	}
	for _, bad := range []string{
		`{"tiers": [{"name": "a", "kinds": ["*"]}], "strangers": {"maxSize": 1}}`,
		`{"tiers": [{"name": "a", "kinds": ["*"], "maxSize": 1}], "strangers": {"maxSize": 0}}`,
		`{"tiers": [{"name": "a", "kinds": ["*"], "maxSize": 1, "rate": {"perMinute": 0, "burst": 1}}], "strangers": {"maxSize": 1}}`,
		`{"tiers": [{"name": "a", "kinds": ["*"], "maxSize": 1}], "strangers": {"maxSize": 1}, "ephemeral": {"kinds": [1], "maxSize": 1}}`,
	} {
		path := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(path, []byte(bad), 0o644)
		if _, _, err := loadConfig(path); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// TestLinks: strangers' addressed replies with a link need a signal; the
// refused author is queued for lookup, and passes once the file names them.
func TestLinks(t *testing.T) {
	p := newPolicy(t, true)
	p.Cfg.Strangers.Rate, p.Cfg.Strangers.RatePerIP, p.Cfg.Strangers.DuplicateWindow = nil, nil, 0
	dir := t.TempDir()
	file := filepath.Join(dir, "signals.txt")
	var kinds Kinds
	json.Unmarshal([]byte(`[1, 1111]`), &kinds)
	p.Cfg.Strangers.Links = &Links{Kinds: kinds, SignalsFile: file}
	p.Signals = signals.NewStore(file)
	p.Signals.Reload()

	reply := tags([]string{"e", pk(500)}, []string{"p", pk(2)})
	spam := content("Free ETH Drop is LIVE: https://ai.evmnest.cc/?ref=x")
	cases := []struct {
		name   string
		req    *Request
		action string
		reason string
	}{
		{"stranger reply, link, unknown", req(9, 1, by(9), reply, spam), "reject", "link-unknown"},
		{"stranger reply, no link", req(9, 1, reply, content("great point")), "accept", "ok"},
		{"stranger reply, image only", req(9, 1, reply, content("https://cdn.example/a.jpg")), "accept", "ok"},
		{"stranger comment, link", req(9, 1111, tags([]string{"a", "30023:" + pk(3) + ":slug"}), spam), "reject", "link-unknown"},
		{"stranger reaction, link: other kind", req(9, 7, reply, spam), "accept", "ok"},
		{"member reply, link", req(2, 1, tags([]string{"p", pk(3)}), spam), "accept", "ok"},
		{"stranger with a signal, before lookup", req(9, 1, by(10), reply, spam), "reject", "link-unknown"},
	}
	for _, c := range cases {
		d, _ := p.Decide(c.req)
		if d.Action != c.action || d.Reason != c.reason {
			t.Errorf("%s: got %s/%s %q, want %s/%s", c.name, d.Action, d.Reason, d.Msg, c.action, c.reason)
		}
	}
	pk10, _ := signals.ParseKey(fmt.Sprintf("%016x", 10) + strings.Repeat("0", 48))
	if err := signals.WriteFile(file, [][32]byte{pk10}, ""); err != nil {
		t.Fatal(err)
	}
	p.Signals.Reload()
	if d, _ := p.Decide(req(9, 1, by(10), reply, spam)); d.Action != "accept" {
		t.Errorf("after lookup: %s/%s", d.Action, d.Reason)
	}
	if d, _ := p.Decide(req(9, 1, by(9), reply, spam)); d.Reason != "link-unknown" {
		t.Errorf("other key after lookup: %s/%s", d.Action, d.Reason)
	}

	// Public mode: unaddressed links pass, addressed ones are checked.
	p.Cfg.Strangers.RequireAddressed = false
	if d, _ := p.Decide(req(9, 1, spam)); d.Action != "accept" {
		t.Errorf("public, unaddressed link: %s/%s", d.Action, d.Reason)
	}
	if d, _ := p.Decide(req(9, 1, by(9), reply, spam)); d.Reason != "link-unknown" {
		t.Errorf("public, addressed link: %s/%s", d.Action, d.Reason)
	}
}

// TestFanout: a stranger may reply into maxThreads threads per window; more
// replies in the same threads are fine.
func TestFanout(t *testing.T) {
	p := newPolicy(t, true)
	p.Cfg.Strangers.Rate, p.Cfg.Strangers.RatePerIP, p.Cfg.Strangers.DuplicateWindow = nil, nil, 0
	var kinds Kinds
	json.Unmarshal([]byte(`[1]`), &kinds)
	p.Cfg.Strangers.Fanout = &Fanout{Kinds: kinds, MaxThreads: 3, Window: Duration(time.Hour)}
	replyIn := func(thread int, ts int64) *Request {
		r := req(9, 1, tags([]string{"e", pk(thread), "", "root"}, []string{"e", pk(900 + thread), "", "reply"}, []string{"p", pk(2)}, []string{"p", pk(3)}), at(ts))
		r.ReceivedAt = ts
		return r
	}
	want := func(name string, r *Request, action string) {
		t.Helper()
		if d, _ := p.Decide(r); d.Action != action {
			t.Errorf("%s: got %s/%s, want %s", name, d.Action, d.Reason, action)
		}
	}
	for i := 1; i <= 3; i++ {
		want(fmt.Sprintf("thread %d", i), replyIn(i, now), "accept")
	}
	want("again in thread 2", replyIn(2, now+10), "accept")
	want("fourth thread", replyIn(4, now+20), "reject")
	want("member, any number", req(2, 1, tags([]string{"e", pk(77)}, []string{"p", pk(3)})), "accept")
	want("fourth thread an hour later", replyIn(4, now+3700), "accept")
}

// ephemeral.dryRun: what ratePerIp would refuse is accepted and counted as
// dry; maxSize still refuses. Each is counted by kind and author.
func TestEphemeralDryRun(t *testing.T) {
	p := newPolicy(t, true)
	p.Cfg.Ephemeral.DryRun = true
	var in bytes.Buffer
	// The test config allows a burst of 2 per address: the third is over.
	for _, r := range []*Request{req(9, 24133), req(10, 24133), req(11, 21421), req(2, 21421, content(strings.Repeat("x", 60_000)))} {
		line, _ := json.Marshal(r)
		in.Write(append(line, '\n'))
	}
	var out bytes.Buffer
	m := newMetrics(false)
	if err := serve(p, m, &in, &out); err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var r Response
		json.Unmarshal([]byte(line), &r)
		// The fourth, 60 KB against the test's 48k, is refused.
		if want := i != 3; (r.Action == "accept") != want || (r.Msg == "") != want {
			t.Errorf("answer %d: %+v", i, r)
		}
	}
	var prom bytes.Buffer
	m.write(&prom, p.Store)
	for _, want := range []string{
		`strfry_policy_decisions_total{class="ephemeral",action="accept",reason="ok",dry_run="0"} 2`,
		`strfry_policy_decisions_total{class="ephemeral",action="reject",reason="rate-ip",dry_run="1"} 1`,
		`strfry_policy_decisions_total{class="ephemeral",action="reject",reason="size",dry_run="0"} 1`,
		`strfry_policy_ephemeral_events_total{kind="24133",author="stranger",reason="ok"} 2`,
		`strfry_policy_ephemeral_events_total{kind="21421",author="stranger",reason="rate-ip"} 1`,
		`strfry_policy_ephemeral_events_total{kind="21421",author="members",reason="size"} 1`,
	} {
		if !strings.Contains(prom.String(), want) {
			t.Errorf("metrics lack %s:\n%s", want, prom.String())
		}
	}

	// Without dryRun the same limits refuse.
	p = newPolicy(t, true)
	for _, r := range []*Request{req(9, 24133), req(10, 24133)} {
		p.Decide(r)
	}
	if d, _ := p.Decide(req(11, 24133)); d.Action != "reject" || d.Dry || d.Eph == nil || d.Eph.Author != "stranger" {
		t.Errorf("enforcing: %+v", d)
	}
}

func TestEphKindCap(t *testing.T) {
	m := newMetrics(false)
	for k := range maxEphKinds + 5 {
		m.count(Decision{Action: "accept", Reason: "ok", Class: "ephemeral", Eph: &EphStat{Kind: 20000 + k, Author: "stranger", Size: 10}})
	}
	m.count(Decision{Action: "accept", Reason: "ok", Class: "ephemeral", Eph: &EphStat{Kind: 20000, Author: "stranger", Size: 10}})
	if c := m.eph[ephKey{"other", "stranger", "ok"}]; c == nil || c.n != 5 {
		t.Errorf("other: %+v", c)
	}
	if c := m.eph[ephKey{"20000", "stranger", "ok"}]; c == nil || c.n != 2 {
		t.Errorf("20000: %+v", c)
	}
}

// Byte budgets: each event spends its size; a member's key, a stranger's key
// and address, and an address's ephemeral events each have their own.
func TestByteBudgets(t *testing.T) {
	p := newPolicy(t, true)
	root := 1 // "root" tier: no rate, so only bytes limit it
	ti, _ := p.Store.Table().Lookup(mustPK(t, pk(root)))
	p.Limits[ti].Bytes = &ByteRate{PerMinute: 60_000, Burst: 1_000_000}
	p.Cfg.Strangers.Rate, p.Cfg.Strangers.RatePerIP, p.Cfg.Strangers.DuplicateWindow = nil, nil, 0
	p.Cfg.Strangers.BytesPerIP = &ByteRate{PerMinute: 6_000, Burst: 20_000}
	p.Cfg.Ephemeral.RatePerIP = nil
	p.Cfg.Ephemeral.BytesPerIP = &ByteRate{PerMinute: 60_000, Burst: 100_000}

	big := content(strings.Repeat("x", 300_000))
	for i := range 3 {
		if d, _ := p.Decide(req(root, 30023, big)); d.Action != "accept" {
			t.Fatalf("root post %d: %+v", i, d)
		}
	}
	d, _ := p.Decide(req(root, 30023, big))
	if d.Action != "reject" || d.Reason != "bytes-author" || !strings.Contains(d.Msg, "retry in") {
		t.Errorf("fourth 300 KB post: %+v", d)
	}
	// Another member key has its own budget (none set for members here).
	if d, _ := p.Decide(req(2, 1, content(strings.Repeat("x", 200_000)))); d.Action != "accept" {
		t.Errorf("member: %+v", d)
	}

	// Strangers: 20 KB per address at once, whatever the key.
	toMember := tags([]string{"p", pk(2)})
	for i := range 3 {
		r := req(9, 1, toMember, content(strings.Repeat("y", 6000)))
		if d, _ := p.Decide(r); d.Action != "accept" {
			t.Fatalf("stranger %d: %+v", i, d)
		}
	}
	r := req(9, 1, toMember, content(strings.Repeat("y", 6000)))
	r.Event = bytes.Replace(r.Event, []byte(pk(9)), []byte(pk(99)), 1)
	if d, _ := p.Decide(r); d.Reason != "bytes-ip" {
		t.Errorf("fourth from the address, new key: %+v", d)
	}
	if d, _ := p.Decide(from(req(9, 1, toMember, content(strings.Repeat("y", 6000))), "IP4", "198.51.100.7")); d.Action != "accept" {
		t.Errorf("other address: %+v", d)
	}

	// Ephemeral: refused over the budget even under ephemeral.dryRun.
	p.Cfg.Ephemeral.DryRun = true
	for i := range 2 {
		if d, _ := p.Decide(req(9, 24133, content(strings.Repeat("z", 45_000)))); d.Action != "accept" {
			t.Fatalf("ephemeral %d: %+v", i, d)
		}
	}
	if d, _ := p.Decide(req(9, 24133, content(strings.Repeat("z", 45_000)))); d.Action != "reject" || d.Dry || d.Reason != "bytes-ip" {
		t.Errorf("third ephemeral: %+v", d)
	}
}

func TestByteBudgetBurstHoldsMaxSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, []byte(`{"tiers": [{"name": "a", "kinds": ["*"], "maxSize": "256k", "bytes": {"perMinute": "1M", "burst": "100k"}}], "strangers": {"maxSize": 1}}`), 0o644)
	if _, _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "burst >= maxSize") {
		t.Errorf("err = %v", err)
	}
}

func mustPK(t *testing.T, s string) snapshot.Pubkey {
	k, err := snapshot.ParsePubkey(s)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Refusals that depend on whose key it is say where to look it up; the
// others don't.
func TestLookupURL(t *testing.T) {
	p := newPolicy(t, true)
	p.Cfg.LookupURL = "https://relay.example/wot"
	big := content(strings.Repeat("x", 9000))
	for _, c := range []struct {
		name   string
		req    *Request
		reason string
		hint   bool
	}{
		{"denied", req(7, 1), tiers.Denied.String(), true},
		{"leaked", req(6, 1), tiers.Leaked.String(), true},
		{"stranger's kind", req(9, 4), "kind", true},
		{"not addressed", req(9, 1), "not-addressed", true},
		{"size", req(9, 1, big), "size", true},
		{"clock", req(9, 1, at(now+3600)), "future", false},
		{"a tier's kind", req(3, 4), "kind", false},
	} {
		d, _ := p.Decide(c.req)
		if d.Action != "reject" || d.Reason != c.reason || strings.HasSuffix(d.Msg, " https://relay.example/wot") != c.hint {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}
