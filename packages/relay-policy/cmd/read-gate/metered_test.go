package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"nix-relay/relay-policy/cashu"
	"nix-relay/relay-policy/cashu/cashutest"
	"nix-relay/relay-policy/tiers"
)

func TestFrameKind(t *testing.T) {
	for _, c := range []struct {
		frame string
		kind  int
		ok    bool
	}{
		{`["EVENT","s",{"id":"x","kind":25050,"tags":[]}]`, 25050, true},
		{`["EVENT","s",{"kind" : 1}]`, 1, true},
		// A quoted "kind": inside content or a tag is escaped, so it isn't
		// taken for the key.
		{`["EVENT","s",{"content":"{\"kind\":5}","tags":[["kind","7"]],"kind":21421}]`, 21421, true},
		{`["EVENT","s",{"content":"no kind"}]`, 0, false},
		{`["EVENT","s",{"kind":"x"}]`, 0, false},
	} {
		k, ok := frameKind([]byte(c.frame))
		if k != c.kind || ok != c.ok {
			t.Errorf("frameKind(%s) = %d %v, want %d %v", c.frame, k, ok, c.kind, c.ok)
		}
	}
}

func TestMatchMetered(t *testing.T) {
	kinds := map[int]bool{25050: true, 21421: true}
	for _, c := range []struct {
		filters   string
		any, only bool
		named     []int
	}{
		{`[{"kinds":[25050],"#p":["ab"]}]`, true, true, []int{25050}},
		{`[{"kinds":[25050]},{"kinds":[21421,25050]}]`, true, true, []int{21421, 25050}},
		{`[{"kinds":[1,25050]}]`, true, false, []int{25050}},
		{`[{"kinds":[25050]},{"kinds":[1]}]`, true, false, []int{25050}},
		{`[{"kinds":[1]}]`, false, false, nil},
		{`[{"kinds":[1]},{"#t":["room"]}]`, true, false, nil}, // no kinds: any kind
		{`[{"kinds":[25050]},{"ids":["ab"]}]`, true, false, []int{25050}},
		// A filter that matches nothing changes nothing.
		{`[{"kinds":[25050],"authors":[]}]`, false, false, nil},
		{`[{"kinds":[25050]},{"kinds":[1],"#p":[]}]`, true, true, []int{25050}},
		{`[{"kinds":[]}]`, false, false, nil},
		{`[]`, false, false, nil},
		// What strfry refuses is left to it.
		{`[{"kinds":[25050]},{"kinds":["x"]}]`, true, false, []int{25050}},
		{`[{"kinds":[25050]},7]`, true, false, []int{25050}},
	} {
		var f []json.RawMessage
		json.Unmarshal([]byte(c.filters), &f)
		m := matchMetered(f, kinds)
		if m.any != c.any || m.only != c.only || !slices.Equal(m.named, c.named) {
			t.Errorf("matchMetered(%s) = %+v, want any %v only %v named %v", c.filters, m, c.any, c.only, c.named)
		}
	}
}

func TestTerms(t *testing.T) {
	for want, m := range map[string]*MeteredConfig{
		"kind 1 is metered here, 1 sat per 64 MiB":                     {Kinds: []int{1}, BytesPerSat: 64 << 20},
		"kinds 1 and 2 are metered here, 1 sat per 1 GiB: https://r/m": {Kinds: []int{1, 2}, BytesPerSat: 1 << 30, InfoURL: "https://r/m"},
		"kinds 1, 2 and 3 are metered here, 1 sat per 1500 bytes: x":   {Kinds: []int{1, 2, 3}, BytesPerSat: 1500, InfoURL: "x"},
	} {
		if got := m.terms(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

const (
	testTerms = "kinds 25050 and 21421 are metered here, 1 sat per %s: https://relay.example/metering"
	aliceIP   = "192.0.2.1"
	bobIP     = "192.0.2.2"
)

// frameSize is what a stored or live test event of kind 25050 costs on a
// subscription.
func frameSize(sub, content string) int {
	return len(mustJSON([]any{"EVENT", sub, fakeEvent(content, 25050)}))
}

func startMeteredGate(t *testing.T, metered *MeteredConfig) (*httptest.Server, chan string, *Gate) {
	t.Helper()
	got := make(chan string, 10)
	up := fakeStrfryIP(t, got, aliceIP, bobIP)
	t.Cleanup(up.Close)
	metered.Kinds = []int{25050, 21421}
	metered.InfoURL = "https://relay.example/metering"
	cfg := &Config{
		Config:       tiers.Config{Tiers: []tiers.Tier{{Name: "members"}}, Allow: map[string]string{pubkeyOf(memberKey): "members"}},
		Upstream:     "ws" + strings.TrimPrefix(up.URL, "http"),
		Hosts:        []string{"relay.example"},
		RealIPHeader: "x-real-ip",
		SliceTags:    defaultSliceTags,
		Metered:      metered,
	}
	store := tiers.NewStore(&cfg.Config, "")
	store.Reload()
	g := NewGate(cfg, []Limits{{Name: "members", Firehose: true, Bulk: true}}, store)
	if err := g.startLedger(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv, got, g
}

// One message about paying per connection, whatever it asks for.
func TestMeteredQuiet(t *testing.T) {
	srv, _, g := startMeteredGate(t, &MeteredConfig{BytesPerSat: 64 << 20, Mint: "http://mint.invalid", StateDir: t.TempDir()})
	terms := fmt.Sprintf(testTerms, "64 MiB")
	only := map[string]any{"kinds": []int{25050}, "#p": []string{"ab"}}
	mixed := map[string]any{"kinds": []int{1, 25050}, "#p": []string{"ab"}}
	anyKind := map[string]any{"#k": []string{"25050"}, "#p": []string{"ab"}}

	// Refused: told once, then bare, and strfry never answers.
	cl := dial(t, srv)
	cl.write([]any{"REQ", "a", only})
	want(t, "first", cl.read(), "CLOSED", "a", "blocked: "+terms)
	for _, sub := range []string{"a", "b"} {
		cl.write([]any{"REQ", sub, only})
		want(t, "again", cl.read(), "CLOSED", sub, meteredBare)
	}
	cl.write([]any{"REQ", "m", mixed})
	// Without the metered kind, the fake strfry's events have none.
	want(t, "mixed, told", cl.read(), "EVENT", "m", "stored")
	want(t, "mixed, told: eose", cl.read(), "EOSE", "m")
	want(t, "mixed, told: live", cl.read(), "EVENT", "m", "live")

	// Mixed first: a NOTICE, and the subscription goes on without them.
	cl = dial(t, srv)
	cl.write([]any{"REQ", "m", mixed})
	want(t, "mixed", cl.read(), "NOTICE", terms)
	want(t, "mixed stored", cl.read(), "EVENT", "m", "stored")
	want(t, "mixed eose", cl.read(), "EOSE", "m")
	want(t, "mixed live", cl.read(), "EVENT", "m", "live")
	cl.write([]any{"REQ", "a", only})
	want(t, "only after mixed", cl.read(), "CLOSED", "a", meteredBare)

	// Never asked for them by name: nothing is said.
	cl = dial(t, srv)
	cl.write([]any{"REQ", "many", anyKind})
	want(t, "no kinds", cl.read(), "EOSE", "many")
	want(t, "no kinds live", cl.read(), "timeout")
	cl.write([]any{"REQ", "k1", map[string]any{"kinds": []int{1}, "#p": []string{"ab"}}})
	want(t, "kind 1", cl.read(), "EVENT", "k1", "stored")

	// Writes are free.
	cl = dial(t, srv)
	cl.write([]any{"EVENT", fakeEvent("x", 25050)})
	want(t, "write", cl.read(), "OK", "id", "true", "ip "+aliceIP)

	// A stranger's AUTH changes nothing; a member's does.
	cl.write([]any{"AUTH", cl.authEvent(strangerKey, cl.challenge)})
	cl.read()
	cl.write([]any{"REQ", "s", only})
	want(t, "stranger", cl.read(), "CLOSED", "s", "blocked: "+terms)
	cl.write([]any{"AUTH", cl.authEvent(memberKey, cl.challenge)})
	cl.read()
	cl.write([]any{"REQ", "s", only})
	want(t, "member", cl.read(), "EVENT", "s", "stored")
	want(t, "member eose", cl.read(), "EOSE", "s")
	want(t, "member live", cl.read(), "EVENT", "s", "live")
	cl.write([]any{"PAY", "cashuB"})
	if m := cl.read(); m[0] != "PAY-ERROR" || !strings.Contains(m[1], codeNotNeeded) {
		t.Errorf("a member's PAY: %q", m)
	}

	waitMetrics(t, g,
		`read_gate_metered_dry_run 0`,
		`read_gate_metered_bytes_per_sat 67108864`,
		`read_gate_metered_refused_total{class="anonymous",kind="25050",at="req"} 4`,
		`read_gate_metered_refused_total{class="stranger",kind="25050",at="req"} 1`,
		`read_gate_metered_told_total 3`,
		`read_gate_metered_stripped_total{class="anonymous"} 2`,
		`read_gate_metered_events_total{class="anonymous",kind="25050",phase="stored",outcome="withheld"} 10`,
		`read_gate_metered_events_total{class="members",kind="25050",phase="live",outcome="exempt"} 1`,
	)
}

func payOK(allotment, left int) []string {
	return []string{"PAY-OK", fmt.Sprintf(`{"allotment":%d,"left":%d}`, allotment, left)}
}

func payError(t *testing.T, step string, got []string, code string) {
	t.Helper()
	if len(got) != 2 || got[0] != "PAY-ERROR" || !strings.Contains(got[1], `"code":"`+code+`"`) {
		t.Errorf("%s: got %q, want PAY-ERROR %s", step, got, code)
	}
}

func TestPay(t *testing.T) {
	mint, dir := cashutest.New(t), t.TempDir()
	stored, live := frameSize("many1", "stored"), frameSize("many1", "live")
	allot := 25 * stored
	cfg := func() *MeteredConfig {
		return &MeteredConfig{BytesPerSat: int64(allot), Mint: mint.URL, StateDir: dir}
	}
	srv, got, g := startMeteredGate(t, cfg())
	many1 := []any{"REQ", "many1", map[string]any{"kinds": []int{25050}, "#p": []string{"ab"}}}
	readMany := func(who string, cl *client) {
		t.Helper()
		for i := range 10 {
			want(t, who+" stored "+strconv.Itoa(i), cl.read(), "EVENT", "many1", "stored")
		}
		want(t, who+" eose", cl.read(), "EOSE", "many1")
	}

	cl := dial(t, srv)
	terms := func(left int) string {
		return fmt.Sprintf(`{"kinds":[25050,21421],"left":%d,"metric":"bytes","price_per_step":["cashu","1","sat",%q],"step_size":%d}`, left, mint.URL, allot)
	}
	cl.write([]any{"PAY"})
	want(t, "terms", cl.read(), "PAY-TERMS", terms(0))
	token := mint.Token(t, 1)
	// Paying and asking can go out together.
	cl.write([]any{"PAY", token})
	cl.write(many1)
	want(t, "paid", cl.read(), payOK(allot, allot)...)
	readMany("alice", cl)
	want(t, "alice live", cl.read(), "EVENT", "many1", "live")
	left := allot - 10*stored - live
	cl.write([]any{"PAY"})
	want(t, "terms after", cl.read(), "PAY-TERMS", terms(left))

	// The same token on another connection, from another address, while the
	// first is still open: one balance.
	bob := dialIP(t, srv, bobIP)
	bob.write([]any{"PAY", token})
	want(t, "resumed", bob.read(), payOK(allot, left)...)
	bob.write(many1)
	readMany("bob", bob)
	want(t, "bob live", bob.read(), "EVENT", "many1", "live")
	left -= 10*stored + live

	// It outlives a restart.
	if err := g.ledger.close(); err != nil {
		t.Fatal(err)
	}
	srv, got, g = startMeteredGate(t, cfg())
	cl = dial(t, srv)
	cl.write([]any{"PAY", token})
	want(t, "after a restart", cl.read(), payOK(allot, left)...)

	// It runs out while streaming: the event that does it still comes, then
	// the subscription is closed on both sides.
	cl.write(many1)
	n := 0
	m := cl.read()
	for ; m[0] == "EVENT"; m = cl.read() {
		n++
	}
	if w := (left + stored - 1) / stored; n != w {
		t.Errorf("%d events for the last %d bytes, want %d", n, left, w)
	}
	want(t, "ran out", m, "CLOSED", "many1", "blocked: "+fmt.Sprintf(testTerms, byteSize(int64(allot))))
	if g := <-got; g != "CLOSE many1" {
		t.Errorf("upstream got %q", g)
	}
	want(t, "nothing after", cl.read(), "timeout")
	cl.write(many1)
	want(t, "used up", cl.read(), "CLOSED", "many1", meteredBare)
	cl.write([]any{"PAY"})
	want(t, "terms at the end", cl.read(), "PAY-TERMS", terms(0))
	// The same answer whether or not the ledger still knows the token.
	cl.write([]any{"PAY", token})
	payError(t, "used up", cl.read(), cashu.CodeSpent)
	g.ledger.save()
	cl.write([]any{"PAY", token})
	payError(t, "used up and forgotten", cl.read(), cashu.CodeSpent)

	// Two tokens on one connection are drawn on in turn. The first is just
	// enough for four events.
	a, b := mint.Token(t, 1), mint.Token(t, 2, 1)
	cl.write([]any{"PAY", a})
	want(t, "a", cl.read(), payOK(allot, allot)...)
	cl.write([]any{"PAY", b})
	want(t, "b", cl.read(), payOK(3*allot, 3*allot)...)
	cl.write([]any{"PAY", a}) // twice is the same
	want(t, "a again", cl.read(), payOK(allot, allot)...)
	cl.write(many1)
	readMany("two tokens", cl)
	cl.read()
	cl.write([]any{"PAY", b})
	want(t, "b untouched", cl.read(), payOK(3*allot, 3*allot)...)

	waitMetrics(t, g,
		`read_gate_metered_payments_total{result="ok"} 2`,
		`read_gate_metered_payments_total{result="resumed"} 3`,
		`read_gate_metered_sats_total 4`,
		`read_gate_metered_credits 2`,
		`read_gate_metered_credit_bytes `+strconv.Itoa(4*allot-10*stored-live),
		`read_gate_metered_refused_total{class="anonymous",kind="25050",at="stream"} 1`,
	)

	// The money: a token a line, which the mint takes.
	path := filepath.Join(dir, "tokens.txt")
	data, _ := os.ReadFile(path)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("tokens.txt: %v, %v", fi, err)
	}
	var sum uint64
	for line := range strings.Lines(string(data)) {
		tok, err := cashu.Decode(line)
		if err != nil {
			t.Fatal(err)
		}
		ours, err := cashu.NewMint(mint.URL).Receive(context.Background(), tok)
		if err != nil {
			t.Fatal(err)
		}
		sum += ours.Amount()
	}
	if sum != 5 {
		t.Errorf("tokens.txt is worth %d sat, want 5", sum)
	}
}

func TestPayFails(t *testing.T) {
	mint, other := cashutest.New(t), cashutest.New(t)
	srv, _, g := startMeteredGate(t, &MeteredConfig{BytesPerSat: 1000, Mint: mint.URL, StateDir: t.TempDir()})
	start := time.Now()
	g.now = func() time.Time { return start } // so that the limit doesn't recover
	cl := dial(t, srv)
	paid := mint.Token(t, 1)
	cl.write([]any{"PAY", paid})
	want(t, "paid", cl.read(), payOK(1000, 1000)...)

	spent := mint.Token(t, 1)
	tok, _ := cashu.Decode(spent)
	cashu.NewMint(mint.URL).Receive(context.Background(), tok)
	lost := mint.Token(t, 4)
	for _, c := range []struct {
		step  string
		token any
		code  string
	}{
		{"spent elsewhere", spent, cashu.CodeSpent},
		{"another mint's", other.Token(t, 1), cashu.CodeWrongMint},
		{"not a token", "hello", cashu.CodeInvalid},
		{"not a string", 7, cashu.CodeInvalid},
	} {
		cl.write([]any{"PAY", c.token})
		payError(t, c.step, cl.read(), c.code)
	}
	if other.Swaps != 0 {
		t.Error("another mint was asked")
	}
	// The mint takes it, but its answer is lost.
	mint.Set(func(m *cashutest.Mint) { m.Drop = 1 })
	cl.write([]any{"PAY", lost})
	payError(t, "lost answer", cl.read(), cashu.CodeUnknown)

	// Five failures: this address waits, though what it paid still works,
	// and other addresses aren't held up.
	fresh := mint.Token(t, 1)
	cl.write([]any{"PAY", fresh})
	payError(t, "limited", cl.read(), cashu.CodeRateLimited)
	if mint.Spent(t, fresh) {
		t.Error("a token was spent while limited")
	}
	cl.write([]any{"PAY", paid})
	want(t, "paid before", cl.read(), payOK(1000, 1000)...)
	bob := dialIP(t, srv, bobIP)
	bob.write([]any{"PAY", lost})
	want(t, "lost answer, sent again", bob.read(), payOK(4000, 4000)...)
	waitMetrics(t, g, `read_gate_metered_payments_total{result="payment-outcome-unknown"} 1`, `read_gate_metered_sats_total 5`)
}

// The same token sent on two connections at once is one payment.
func TestPayTwiceAtOnce(t *testing.T) {
	mint := cashutest.New(t)
	srv, _, _ := startMeteredGate(t, &MeteredConfig{BytesPerSat: 1000, Mint: mint.URL, StateDir: t.TempDir()})
	token := mint.Token(t, 1)
	var cls []*client
	for range 5 {
		cls = append(cls, dial(t, srv))
	}
	for _, cl := range cls {
		cl.write([]any{"PAY", token})
	}
	for _, cl := range cls {
		want(t, "paid", cl.read(), payOK(1000, 1000)...)
	}
	if mint.Swaps != 1 {
		t.Errorf("%d swaps", mint.Swaps)
	}
}

// Frames a dropped connection never got aren't charged.
func TestUndeliveredIsNotCharged(t *testing.T) {
	cr := &credit{dirty: new(atomic.Bool)}
	cr.left.Store(100)
	c := &conn{credits: []*credit{cr}}
	o := newOutbox(1000)
	for range 3 {
		o.put(frame{data: make([]byte, 30), credit: c.hold(30)})
	}
	if c.left() != 10 {
		t.Fatalf("%d left while three are queued, want 10", c.left())
	}
	f, _ := o.take()
	f.credit.settle(len(f.data), true)
	o.stop()
	if cr.left.Load() != 70 || c.left() != 70 {
		t.Errorf("left %d, available %d; want 70", cr.left.Load(), c.left())
	}
	// The last event may be larger than what is left.
	if c.hold(1000) != cr || c.hold(1) != nil || c.left() != 0 {
		t.Error("the event that uses up a credit wasn't let through whole, once")
	}
}

func TestLedgerFiles(t *testing.T) {
	now := func() time.Time { return time.Unix(1000, 0) }
	dir := t.TempDir()
	cfg := &MeteredConfig{Mint: "http://mint.invalid", StateDir: dir, BytesPerSat: 1}
	path := filepath.Join(dir, "credits.json")
	os.WriteFile(path, []byte("{broken"), 0o600)
	l, err := openLedger(cfg, now, nil)
	if err != nil || len(l.credits) != 0 {
		t.Fatalf("broken credits.json: %v", err)
	}
	if b, _ := os.ReadFile(path + ".bad"); string(b) != "{broken" {
		t.Errorf("broken file not kept: %q", b)
	}
	// Used up credits aren't kept.
	for key, left := range map[string]int64{"a": 5, "b": -3} {
		l.credits[key] = &credit{key: key, bought: 10, sats: 10, dirty: &l.dirty}
		l.credits[key].left.Store(left)
	}
	// A token that can't be written waits.
	os.Mkdir(filepath.Join(dir, "tokens.txt"), 0o700)
	l.unsaved = []string{"cashuBx"}
	l.save()
	if len(l.unsaved) != 1 {
		t.Error("the token was forgotten")
	}
	os.Remove(filepath.Join(dir, "tokens.txt"))
	if l.save(); len(l.unsaved) != 0 {
		t.Error("the token wasn't written later")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "tokens.txt")); string(b) != "cashuBx\n" {
		t.Errorf("tokens.txt: %q", b)
	}
	l, err = openLedger(cfg, now, nil)
	if err != nil || len(l.credits) != 1 || l.credits["a"].left.Load() != 5 || l.credits["a"].bought != 10 {
		t.Errorf("reopened: %v %v", l.credits, err)
	}
	cfg.StateDir = filepath.Join(dir, "missing")
	if _, err := openLedger(cfg, now, nil); err == nil {
		t.Error("a missing folder should fail at start")
	}
}

func TestMeteredDryRun(t *testing.T) {
	stored, live := frameSize("many1", "stored"), frameSize("many1", "live")
	srv, _, g := startMeteredGate(t, &MeteredConfig{BytesPerSat: 1, Mint: "http://mint.invalid", DryRun: true})
	cl := dial(t, srv)
	cl.write([]any{"REQ", "many1", map[string]any{"kinds": []int{25050}, "#p": []string{"ab"}}})
	for i := range 10 {
		want(t, "stored "+strconv.Itoa(i), cl.read(), "EVENT", "many1", "stored")
	}
	want(t, "eose", cl.read(), "EOSE", "many1")
	want(t, "live", cl.read(), "EVENT", "many1", "live")
	cl.write([]any{"PAY", "cashuB"})
	payError(t, "pay", cl.read(), codeNotNeeded)
	waitMetrics(t, g,
		`read_gate_metered_dry_run 1`,
		`read_gate_metered_bytes_total{class="anonymous",kind="25050",phase="stored",outcome="withheld"} `+strconv.Itoa(10*stored),
		`read_gate_metered_bytes_total{class="anonymous",kind="25050",phase="live",outcome="withheld"} `+strconv.Itoa(live),
		`read_gate_metered_refused_total{class="anonymous",kind="25050",at="req"} 1`,
		`read_gate_metered_told_total 0`,
	)
}

// Without metered kinds, PAY is strfry's to answer.
func TestPayWithoutMetering(t *testing.T) {
	srv, _ := startGate(t, false)
	cl := dial(t, srv)
	cl.write([]any{"PAY", "x"})
	want(t, "pay", cl.read(), "timeout")
}

func TestMeteredConfig(t *testing.T) {
	base := `{"listen":":1","upstream":"ws://x","hosts":["relay.example"],"tiers":[{"name":"members"}],`
	for m, wantErr := range map[string]string{
		`{"kinds":[25050],"bytesPerSat":1,"mint":"https://m","stateDir":"/x"}`:          "",
		`{"kinds":[25050],"bytesPerSat":1,"mint":"https://m","dryRun":true}`:            "",
		`{"kinds":[25050],"bytesPerSat":1,"mint":"https://m"}`:                          "stateDir",
		`{"kinds":[],"bytesPerSat":1,"mint":"https://m","stateDir":"/x"}`:               "kinds",
		`{"kinds":[25050],"bytesPerSat":0,"mint":"https://m","stateDir":"/x"}`:          "bytesPerSat",
		`{"kinds":[25050],"bytesPerSat":8589934592,"mint":"https://m","stateDir":"/x"}`: "bytesPerSat",
		`{"kinds":[25050],"bytesPerSat":1,"mint":"mint.example","stateDir":"/x"}`:       "mint",
	} {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(base+`"metered":`+m+`}`), 0o600)
		_, _, err := loadConfig(p)
		switch {
		case wantErr == "" && err != nil:
			t.Errorf("%s: %v", m, err)
		case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
			t.Errorf("%s: err %v, want %q", m, err, wantErr)
		}
	}
}
