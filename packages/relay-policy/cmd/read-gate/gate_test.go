package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/nostrauth"
	"nix-relay/relay-policy/tiers"
)

var (
	memberKey   = bytes.Repeat([]byte{7}, 32)
	strangerKey = bytes.Repeat([]byte{9}, 32)
)

// fakeStrfry answers every REQ with a stored event (ten for a sub id
// starting "many") and EOSE, then a live event 100 ms later, and reports the
// CLOSE and AUTH frames it receives. A sub id starting "mute" gets no answer,
// one starting "shut" a CLOSED, and one starting "slow" its EOSE 150 ms after
// the stored event. A first filter with a limit of 0 gets nothing stored.
func fakeStrfry(t *testing.T, got chan<- string) *httptest.Server {
	return fakeStrfryIP(t, got, "192.0.2.1")
}

// fakeStrfryIP is fakeStrfry expecting one of ips in the real IP header.
func fakeStrfryIP(t *testing.T, got chan<- string, ips ...string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(ips, r.Header.Get("x-real-ip")) {
			t.Errorf("upstream real IP header = %q", r.Header.Get("x-real-ip"))
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx := r.Context()
		for {
			_, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var msg []json.RawMessage
			json.Unmarshal(data, &msg)
			var verb, sub string
			json.Unmarshal(msg[0], &verb)
			json.Unmarshal(msg[1], &sub)
			switch verb {
			case "REQ":
				if strings.HasPrefix(sub, "mute") {
					continue
				}
				if strings.HasPrefix(sub, "shut") {
					c.Write(ctx, websocket.MessageText, mustJSON([]any{"CLOSED", sub, "auth-required: kind"}))
					continue
				}
				n := 1
				if strings.HasPrefix(sub, "many") {
					n = 10
				}
				if limitZero(msg[2:]) {
					n = 0
				}
				kind := ephemeralKind(msg[2:])
				for range n {
					c.Write(ctx, websocket.MessageText, mustJSON([]any{"EVENT", sub, fakeEvent("stored", kind)}))
				}
				if n > 0 && strings.HasPrefix(sub, "slow") {
					time.Sleep(150 * time.Millisecond)
				}
				c.Write(ctx, websocket.MessageText, mustJSON([]any{"EOSE", sub}))
				go func() {
					time.Sleep(100 * time.Millisecond)
					c.Write(ctx, websocket.MessageText, mustJSON([]any{"EVENT", sub, fakeEvent("live", kind)}))
				}()
			case "EVENT":
				// The address strfry would see, for the Tor write tests.
				c.Write(ctx, websocket.MessageText, mustJSON([]any{"OK", "id", true, "ip " + r.Header.Get("x-real-ip")}))
			case "CLOSE", "AUTH", "NEG-OPEN":
				got <- verb + " " + sub
			}
		}
	}))
}

func limitZero(filters []json.RawMessage) bool {
	var f struct {
		Limit *int `json:"limit"`
	}
	return len(filters) > 0 && json.Unmarshal(filters[0], &f) == nil && f.Limit != nil && *f.Limit == 0
}

// ephemeralKind is the first kind of 20000 or more that a REQ's first
// filter names, in kinds or #k, which fakeStrfry gives its events; 0 for none
// (its events then have no kind, as the older tests expect).
func ephemeralKind(filters []json.RawMessage) int {
	if len(filters) == 0 {
		return 0
	}
	var f struct {
		Kinds []int    `json:"kinds"`
		K     []string `json:"#k"`
	}
	json.Unmarshal(filters[0], &f)
	for _, k := range f.K {
		n, _ := strconv.Atoi(k)
		f.Kinds = append(f.Kinds, n)
	}
	for _, k := range f.Kinds {
		if k >= 20000 {
			return k
		}
	}
	return 0
}

func fakeEvent(content string, kind int) map[string]any {
	ev := map[string]any{"content": content}
	if kind > 0 {
		ev["kind"] = kind
	}
	return ev
}

func pubkeyOf(secret []byte) string {
	ev := &nostrauth.Event{CreatedAt: "1", Tags: [][]string{}}
	nostrauth.Sign(ev, secret)
	return ev.Pubkey
}

func startGate(t *testing.T, dry bool) (*httptest.Server, chan string) {
	srv, got, _ := startGateG(t, dry, nil)
	return srv, got
}

func startGateG(t *testing.T, dry bool, bulk *BulkConfig) (*httptest.Server, chan string, *Gate) {
	got := make(chan string, 10)
	up := fakeStrfry(t, got)
	t.Cleanup(up.Close)
	cfg := &Config{
		Config:       tiers.Config{Tiers: []tiers.Tier{{Name: "members"}}, Allow: map[string]string{pubkeyOf(memberKey): "members"}},
		Upstream:     "ws" + strings.TrimPrefix(up.URL, "http"),
		Hosts:        []string{"relay.example"},
		RealIPHeader: "x-real-ip",
		SliceTags:    defaultSliceTags,
		DryRun:       dry,
		Bulk:         bulk,
	}
	store := tiers.NewStore(&cfg.Config, "")
	store.Reload()
	g := NewGate(cfg, []Limits{{Name: "members", Firehose: true, Bulk: true}}, store)
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv, got, g
}

type client struct {
	t         *testing.T
	c         *websocket.Conn
	challenge string
	last      []any
	frames    chan []byte
}

func dial(t *testing.T, srv *httptest.Server) *client { return dialIP(t, srv, "192.0.2.1") }

// dialIP connects with ip in the real IP header, as Caddy would send it.
func dialIP(t *testing.T, srv *httptest.Server, ip string) *client {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{HTTPHeader: http.Header{"X-Real-Ip": {ip}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	cl := &client{t: t, c: c, frames: make(chan []byte, 16)}
	go func() {
		for {
			_, data, err := c.Read(context.Background())
			if err != nil {
				close(cl.frames)
				return
			}
			cl.frames <- data
		}
	}()
	if m := cl.read(); m[0] != "AUTH" {
		t.Fatalf("first frame %v, want an AUTH challenge", m)
	}
	cl.challenge = cl.last[1].(string)
	return cl
}

func (cl *client) write(v any) {
	if err := cl.c.Write(context.Background(), websocket.MessageText, mustJSON(v)); err != nil {
		cl.t.Fatal(err)
	}
}

// read returns the next frame as [verb, sub-or-arg, content-if-event], or
// ["timeout"] after 300 ms. An object that isn't an event is JSON.
func (cl *client) read() []string {
	var data []byte
	select {
	case data = <-cl.frames:
	case <-time.After(300 * time.Millisecond):
		return []string{"timeout"}
	}
	cl.last = nil
	json.Unmarshal(data, &cl.last)
	out := []string{}
	for _, v := range cl.last {
		switch v := v.(type) {
		case string:
			out = append(out, v)
		case bool:
			out = append(out, strconv.FormatBool(v))
		case map[string]any:
			if s, ok := v["content"].(string); ok {
				out = append(out, s)
			} else {
				out = append(out, string(mustJSON(v)))
			}
		}
	}
	return out
}

func (cl *client) authEvent(secret []byte, challenge string) *nostrauth.Event {
	return cl.authEventFor(secret, challenge, "wss://relay.example/")
}

func (cl *client) authEventFor(secret []byte, challenge, relay string) *nostrauth.Event {
	ev := &nostrauth.Event{Kind: nostrauth.KindAuth, CreatedAt: json.Number(strconv.FormatInt(time.Now().Unix(), 10)),
		Tags: [][]string{{"relay", relay}, {"challenge", challenge}}}
	if err := nostrauth.Sign(ev, secret); err != nil {
		cl.t.Fatal(err)
	}
	return ev
}

func want(t *testing.T, step string, got []string, w ...string) {
	t.Helper()
	if strings.Join(got, "|") != strings.Join(w, "|") {
		t.Errorf("%s: got %q, want %q", step, got, w)
	}
}

func TestFirehose(t *testing.T) {
	srv, got := startGate(t, false)
	cl := dial(t, srv)

	// Anonymous firehose on every kind: stored events, EOSE, then CLOSED,
	// and strfry gets CLOSE.
	cl.write([]any{"REQ", "f", map[string]any{"limit": 10}})
	want(t, "stored", cl.read(), "EVENT", "f", "stored")
	want(t, "eose", cl.read(), "EOSE", "f")
	if m := cl.read(); len(m) < 3 || m[0] != "CLOSED" || !strings.HasPrefix(m[2], "auth-required:") {
		t.Errorf("want CLOSED auth-required, got %q", m)
	}
	want(t, "no live event", cl.read(), "timeout")
	if g := <-got; g != "CLOSE f" {
		t.Errorf("upstream got %q, want CLOSE f", g)
	}

	// Scoped subscriptions stay live, uppercase tags included; a filter
	// with an empty list matches nothing in strfry, so it can't make a
	// firehose.
	for _, f := range []map[string]any{{"authors": []string{"ab"}}, {"#E": []string{"ab"}}, {"ids": []string{}, "since": 1}} {
		cl.write([]any{"REQ", "s", f})
		want(t, "scoped stored", cl.read(), "EVENT", "s", "stored")
		want(t, "scoped eose", cl.read(), "EOSE", "s")
		want(t, "scoped live", cl.read(), "EVENT", "s", "live")
	}
	cl.write([]any{"REQ", "e", map[string]any{"authors": []string{}}, map[string]any{"#p": []string{"ab"}}, map[string]any{}})
	cl.read()
	cl.read()
	if m := cl.read(); m[0] != "CLOSED" {
		t.Errorf("one unscoped filter: want CLOSED, got %q", m)
	}
	<-got

	// A kind-filtered firehose is kept (and counted); so is a REQ that
	// mixes one with a scoped filter, and one on a category tag.
	cl.write([]any{"REQ", "k", map[string]any{"kinds": []int{1}}, map[string]any{"authors": []string{"ab"}}})
	want(t, "kinds stored", cl.read(), "EVENT", "k", "stored")
	want(t, "kinds eose", cl.read(), "EOSE", "k")
	want(t, "kinds live", cl.read(), "EVENT", "k", "live")
	cl.write([]any{"REQ", "kk", map[string]any{"#K": []string{"30023"}}})
	want(t, "slice stored", cl.read(), "EVENT", "kk", "stored")
	want(t, "slice eose", cl.read(), "EOSE", "kk")
	want(t, "slice live", cl.read(), "EVENT", "kk", "live")

	// A filter whose until is past is history paging, not a firehose.
	past := time.Now().Add(-time.Hour).Unix()
	cl.write([]any{"REQ", "h", map[string]any{"until": past, "limit": 5000}})
	want(t, "historic stored", cl.read(), "EVENT", "h", "stored")
	want(t, "historic eose", cl.read(), "EOSE", "h")
	want(t, "historic not closed", cl.read(), "EVENT", "h", "live")
	future := time.Now().Add(time.Hour).Unix()
	cl.write([]any{"REQ", "u", map[string]any{"until": future}})
	cl.read()
	cl.read()
	if m := cl.read(); m[0] != "CLOSED" {
		t.Errorf("until in the future: want CLOSED, got %q", m)
	}
	<-got

	// A stranger's AUTH is accepted but buys no firehose; a bad one is refused.
	cl.write([]any{"AUTH", cl.authEvent(strangerKey, cl.challenge)})
	want(t, "stranger auth", cl.read()[2:3], "true")
	bad := cl.authEvent(memberKey, "wrong")
	bad.Tags[1][1] = cl.challenge // challenge edited after signing
	cl.write([]any{"AUTH", bad})
	if m := cl.read(); m[0] != "OK" || m[2] != "false" {
		t.Errorf("forged auth: got %q", m)
	}

	cl.write([]any{"REQ", "x", map[string]any{}})
	cl.read()
	cl.read()
	if m := cl.read(); len(m) < 3 || !strings.HasPrefix(m[2], "restricted:") {
		t.Errorf("stranger firehose: want CLOSED restricted, got %q", m)
	}
	<-got

	// A member keeps the firehose.
	cl.write([]any{"AUTH", cl.authEvent(memberKey, cl.challenge)})
	want(t, "member auth", cl.read()[2:3], "true")
	cl.write([]any{"REQ", "m", map[string]any{}})
	cl.read()
	want(t, "member eose", cl.read(), "EOSE", "m")
	want(t, "member live", cl.read(), "EVENT", "m", "live")

	// AUTH for someone else's challenge (strfry's) goes on to strfry.
	cl.write([]any{"AUTH", cl.authEvent(memberKey, "strfrys")})
	if g := <-got; !strings.HasPrefix(g, "AUTH ") {
		t.Errorf("upstream got %q, want the AUTH", g)
	}
}

func TestDryRun(t *testing.T) {
	srv, _, g := startGateG(t, true, nil)
	cl := dial(t, srv)
	cl.write([]any{"REQ", "f", map[string]any{}})
	cl.read()
	want(t, "eose", cl.read(), "EOSE", "f")
	want(t, "live", cl.read(), "EVENT", "f", "live")

	// Only the live event counts toward what ending the firehose would save.
	live := len(mustJSON([]any{"EVENT", "f", map[string]any{"content": "live"}}))
	rec := httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	line := `read_gate_firehose_bytes_total{class="anonymous",scope="all",outcome="ended"} ` + strconv.Itoa(live)
	if !strings.Contains(rec.Body.String(), line) {
		t.Errorf("metrics lack %q:\n%s", line, rec.Body.String())
	}
}

func TestScope(t *testing.T) {
	g := NewGate(&Config{SliceTags: defaultSliceTags}, nil, nil)
	past := time.Now().Add(-time.Hour).Unix()
	for _, c := range []struct {
		filters string
		want    string
	}{
		{`[]`, scopeAll},
		{`[{}]`, scopeAll},
		{`[{"limit":0}]`, scopeAll},
		{`[{"since":1}]`, scopeAll},
		{`[{"authors":["ab"]}]`, scopeScoped},
		{`[{"#e":["ab"]},{"#E":["ab"]}]`, scopeScoped},
		{`[{"#q":["ab"]}]`, scopeScoped},
		{`[{"#A":["30617:ab:x"]}]`, scopeScoped},
		{`[{"ids":[]}]`, scopeScoped},
		{`[{"ids":[],"since":1}]`, scopeScoped},
		{`[{"kinds":[41],"#e":[]},{"ids":[]}]`, scopeScoped},
		{`[{"kinds":[]}]`, scopeScoped},
		{`[{"kinds":[1]}]`, scopeKinds},
		{`[{"#k":["1"]}]`, scopeKinds},
		{`[{"#m":["image/png"]},{"authors":["ab"]}]`, scopeKinds},
		{`[{"kinds":[1],"#t":["nostr"]}]`, scopeScoped},
		{`[{"#emoji":["x"]}]`, scopeAll}, // strfry refuses multi-letter tags
		{`[{"until":` + strconv.FormatInt(past, 10) + `,"limit":500}]`, scopeHistoric},
		{`[{"until":` + strconv.FormatInt(past, 10) + `},{"kinds":[1]}]`, scopeKinds},
		{`[{"until":` + strconv.FormatInt(past, 10) + `},{}]`, scopeAll},
	} {
		var f []json.RawMessage
		if err := json.Unmarshal([]byte(c.filters), &f); err != nil {
			t.Fatal(err)
		}
		if got := g.scope(f); got != c.want {
			t.Errorf("scope(%s) = %s, want %s", c.filters, got, c.want)
		}
	}
}

func TestBulk(t *testing.T) {
	ev := len(mustJSON([]any{"EVENT", "many1", map[string]any{"content": "stored"}}))
	// Room for four stored events; refill too slow to matter here.
	srv, got, g := startGateG(t, false, &BulkConfig{BurstBytes: int64(4*ev + 1), PerMinuteBytes: 60})
	cl := dial(t, srv)
	past := time.Now().Add(-time.Hour).Unix()

	// A crawler pages: the budget ends the subscription mid-stream, with
	// CLOSED instead of the fifth event, and strfry gets CLOSE. Without
	// AUTH, the reason is auth-required, so a member's client AUTHs.
	cl.write([]any{"REQ", "many1", map[string]any{"until": past, "limit": 500}})
	for i := range 4 {
		want(t, "within budget "+strconv.Itoa(i), cl.read(), "EVENT", "many1", "stored")
	}
	if m := cl.read(); len(m) < 3 || m[0] != "CLOSED" || !strings.HasPrefix(m[2], "auth-required: bulk reads") {
		t.Errorf("over budget: want CLOSED auth-required, got %q", m)
	}
	if g := <-got; g != "CLOSE many1" {
		t.Errorf("upstream got %q, want CLOSE many1", g)
	}
	want(t, "rest dropped", cl.read(), "timeout")

	// The next unscoped REQ is refused outright, even from a stranger
	// (whose key is free) on another connection from the same address.
	cl2 := dial(t, srv)
	cl2.write([]any{"AUTH", cl2.authEvent(strangerKey, cl2.challenge)})
	cl2.read()
	cl2.write([]any{"REQ", "k", map[string]any{"kinds": []int{1}}})
	if m := cl2.read(); len(m) < 3 || m[0] != "CLOSED" || !strings.HasPrefix(m[2], "rate-limited: bulk reads") || !strings.Contains(m[2], "retry in") {
		t.Errorf("exhausted: want CLOSED rate-limited with a retry time, got %q", m)
	}

	// Scoped reads don't draw on it.
	cl2.write([]any{"REQ", "many2", map[string]any{"authors": []string{"ab"}}})
	for range 10 {
		want(t, "scoped", cl2.read(), "EVENT", "many2", "stored")
	}
	want(t, "scoped eose", cl2.read(), "EOSE", "many2")

	// A member of a tier with bulk = true is exempt.
	cl.write([]any{"AUTH", cl.authEvent(memberKey, cl.challenge)})
	cl.read()
	cl.write([]any{"REQ", "many3", map[string]any{"until": past}})
	for range 10 {
		want(t, "member", cl.read(), "EVENT", "many3", "stored")
	}
	want(t, "member eose", cl.read(), "EOSE", "many3")

	rec := httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	for _, line := range []string{
		`read_gate_bulk_refused_total{class="anonymous",scope="historic",at="stream"} 1`,
		`read_gate_bulk_refused_total{class="stranger",scope="kinds",at="req"} 1`,
		`read_gate_bulk_bytes_total{class="anonymous",scope="historic"} ` + strconv.Itoa(5*ev),
		`read_gate_bulk_buckets 1`,
		`read_gate_bulk_exhausted 1`,
	} {
		if !strings.Contains(rec.Body.String(), line) {
			t.Errorf("metrics lack %q:\n%s", line, rec.Body.String())
		}
	}
}

func TestBulkDryRun(t *testing.T) {
	ev := len(mustJSON([]any{"EVENT", "many1", map[string]any{"content": "stored"}}))
	srv, _, g := startGateG(t, false, &BulkConfig{BurstBytes: int64(2 * ev), PerMinuteBytes: 60, DryRun: true})
	cl := dial(t, srv)
	cl.write([]any{"REQ", "many1", map[string]any{"kinds": []int{1}}})
	for range 10 {
		want(t, "dry run passes", cl.read(), "EVENT", "many1", "stored")
	}
	want(t, "eose", cl.read(), "EOSE", "many1")
	cl.write([]any{"REQ", "x", map[string]any{"kinds": []int{1}}})
	want(t, "dry run admits", cl.read(), "EVENT", "x", "stored")

	rec := httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	for _, line := range []string{
		`read_gate_bulk_refused_total{class="anonymous",scope="kinds",at="stream"} 1`,
		`read_gate_bulk_refused_total{class="anonymous",scope="kinds",at="req"} 1`,
		`read_gate_bulk_dry_run 1`,
	} {
		if !strings.Contains(rec.Body.String(), line) {
			t.Errorf("metrics lack %q:\n%s", line, rec.Body.String())
		}
	}
}

func TestAnonymousAll(t *testing.T) {
	srv, _, g := startGateG(t, false, &BulkConfig{BurstBytes: 1 << 20, PerMinuteBytes: 60, RefuseAnonymousAll: true})
	cl := dial(t, srv)

	// Every kind, anonymous: CLOSED auth-required at once, pointing at
	// negentropy, whether live or polling with since. strfry never sees it.
	for i, f := range []any{map[string]any{}, map[string]any{"since": time.Now().Unix()}, map[string]any{"limit": 500}} {
		sub := "all" + strconv.Itoa(i)
		cl.write([]any{"REQ", sub, f})
		if m := cl.read(); len(m) < 3 || m[0] != "CLOSED" || m[1] != sub || m[2] != anonAllAuth {
			t.Errorf("%v: want CLOSED %s, got %q", f, anonAllAuth, m)
		}
	}
	cl.write([]any{"REQ", "none"})
	if m := cl.read(); len(m) < 3 || m[0] != "CLOSED" || m[2] != anonAllAuth {
		t.Errorf("REQ without filters: want CLOSED, got %q", m)
	}

	// Kind-filtered and paging reads are left to the budget.
	cl.write([]any{"REQ", "k", map[string]any{"kinds": []int{3}}})
	want(t, "kinds", cl.read(), "EVENT", "k", "stored")

	// An AUTHed stranger is metered, not refused.
	cl2 := dial(t, srv)
	cl2.write([]any{"AUTH", cl2.authEvent(strangerKey, cl2.challenge)})
	cl2.read()
	cl2.write([]any{"REQ", "s", map[string]any{}})
	want(t, "stranger", cl2.read(), "EVENT", "s", "stored")

	rec := httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	if l := `read_gate_anonymous_all_refused_total 4`; !strings.Contains(rec.Body.String(), l) {
		t.Errorf("metrics lack %q:\n%s", l, rec.Body.String())
	}

	// Dry run: counted, passed through.
	srv, _, g = startGateG(t, false, &BulkConfig{BurstBytes: 1 << 20, PerMinuteBytes: 60, RefuseAnonymousAll: true, DryRun: true})
	cl = dial(t, srv)
	cl.write([]any{"REQ", "a", map[string]any{}})
	want(t, "dry run", cl.read(), "EVENT", "a", "stored")
	rec = httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	if l := `read_gate_anonymous_all_refused_total 1`; !strings.Contains(rec.Body.String(), l) {
		t.Errorf("dry run metrics lack %q:\n%s", l, rec.Body.String())
	}
}

func TestBucketEpisode(t *testing.T) {
	b := newBuckets("bulk", 400, 60)
	t0 := time.Unix(1000, 0)
	if cut, first, _, _ := b.take("k", 400, t0); !cut || !first {
		t.Fatalf("take all: cut %v first %v", cut, first)
	}
	for range 3 {
		if ok, retry := b.admit("k", t0.Add(time.Second)); ok || retry <= 0 {
			t.Fatalf("exhausted: ok %v retry %v", ok, retry)
		}
	}
	if n, ex := b.stats(t0.Add(time.Second)); n != 1 || ex != 1 {
		t.Errorf("stats: %d buckets, %d exhausted", n, ex)
	}
	if bk := b.m["k"]; bk.refused != 3 || !bk.since.Equal(t0) {
		t.Errorf("episode: refused %d since %v", bk.refused, bk.since)
	}
	// A quarter of the burst (100 bytes) at 1 byte/s: open again after 100 s.
	if ok, _ := b.admit("k", t0.Add(101*time.Second)); !ok {
		t.Fatal("not resumed after refill")
	}
	if bk := b.m["k"]; bk.refused != 0 {
		t.Errorf("refused not reset on resume: %d", bk.refused)
	}
}

func TestIPKey(t *testing.T) {
	for in, w := range map[string]string{
		"192.0.2.1":              "192.0.2.1",
		"::ffff:192.0.2.1":       "192.0.2.1",
		"2001:db8:1:2:3:4:5:6":   "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::abc": "2001:db8:1:2::/64",
	} {
		if got := ipKey(in); got != w {
			t.Errorf("ipKey(%s) = %s, want %s", in, got, w)
		}
	}
}

// A configured snapshot that isn't there yet doesn't stop the gate: AUTHed
// keys are strangers until it appears, then get their tiers without a restart.
func TestSnapshotArrivesLate(t *testing.T) {
	up := fakeStrfry(t, make(chan string, 10))
	t.Cleanup(up.Close)
	path := filepath.Join(t.TempDir(), "wot.tsv")
	hop0 := 0
	cfg := &Config{
		Config:       tiers.Config{Tiers: []tiers.Tier{{Name: "members", Match: &tiers.Match{Hop: &hop0}}}},
		Upstream:     "ws" + strings.TrimPrefix(up.URL, "http"),
		Hosts:        []string{"relay.example"},
		RealIPHeader: "x-real-ip",
		SliceTags:    defaultSliceTags,
		SnapshotFile: path,
	}
	store := tiers.NewStore(&cfg.Config, path)
	store.Reload()
	g := NewGate(cfg, []Limits{{Name: "members", Firehose: true, Bulk: true}}, store)
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)

	metrics := func() string {
		rec := httptest.NewRecorder()
		g.metrics.serve(rec, nil)
		return rec.Body.String()
	}
	authAs := func() {
		cl := dial(t, srv)
		cl.write([]any{"AUTH", cl.authEvent(strangerKey, cl.challenge)})
		if r := cl.read(); len(r) < 3 || r[0] != "OK" || r[2] != "true" {
			t.Fatalf("auth: %v", r)
		}
	}

	authAs()
	m := metrics()
	for _, l := range []string{"read_gate_snapshot_loaded 0", `read_gate_connections{class="stranger"} 1`} {
		if !strings.Contains(m, l) {
			t.Errorf("before the snapshot, metrics lack %q:\n%s", l, m)
		}
	}
	if strings.Contains(m, "read_gate_snapshot_age_seconds") {
		t.Errorf("age without a snapshot:\n%s", m)
	}

	snap := "# frenometer wot v1\n# root x\n# generated 2026-12-14T00:11:22Z\npubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n" +
		pubkeyOf(strangerKey) + "\t0\tactive\t0\t0\t1\t1\n"
	if err := os.WriteFile(path, []byte(snap), 0o644); err != nil {
		t.Fatal(err)
	}
	if !store.Reload() {
		t.Fatal("snapshot did not load")
	}
	authAs()
	m = metrics()
	for _, l := range []string{"read_gate_snapshot_loaded 1", `read_gate_tier_members{tier="members"} 1`, `read_gate_connections{class="members"} 1`, "read_gate_snapshot_entries 1"} {
		if !strings.Contains(m, l) {
			t.Errorf("after the snapshot, metrics lack %q:\n%s", l, m)
		}
	}
}

// Without a snapshot file there are no snapshot metrics to alert on.
func TestNoSnapshotMetricsWithoutFile(t *testing.T) {
	_, _, g := startGateG(t, true, nil)
	rec := httptest.NewRecorder()
	g.metrics.serve(rec, nil)
	if strings.Contains(rec.Body.String(), "read_gate_snapshot") {
		t.Errorf("snapshot metrics without a snapshot file:\n%s", rec.Body.String())
	}
}

// startTorGate runs a gate with a Tor listener and returns both listeners.
// Tor clients connect with a forged real IP header (forgedIP), which strfry
// must not get: it sees none from the Tor listener.
func startTorGate(t *testing.T, tor *TorConfig) (main, onion *httptest.Server, got chan string, g *Gate) {
	got = make(chan string, 10)
	up := fakeStrfryIP(t, got, "", "192.0.2.1", torAddr(pubkeyOf(strangerKey)), torAddr(pubkeyOf(memberKey)))
	t.Cleanup(up.Close)
	cfg := &Config{
		Config:       tiers.Config{Tiers: []tiers.Tier{{Name: "members"}}, Allow: map[string]string{pubkeyOf(memberKey): "members"}},
		Upstream:     "ws" + strings.TrimPrefix(up.URL, "http"),
		Hosts:        []string{"relay.example"},
		RealIPHeader: "x-real-ip",
		SliceTags:    defaultSliceTags,
		Tor:          tor,
	}
	store := tiers.NewStore(&cfg.Config, "")
	store.Reload()
	g = NewGate(cfg, []Limits{{Name: "members", Firehose: true, Bulk: true}}, store)
	main = httptest.NewServer(g)
	t.Cleanup(main.Close)
	onion = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.serve(w, r, true) }))
	t.Cleanup(onion.Close)
	return main, onion, got, g
}

// waitMetrics polls the metrics until they contain every line, as
// connection-close counters land after the client has gone.
func waitMetrics(t *testing.T, g *Gate, lines ...string) {
	t.Helper()
	var body string
	for range 50 {
		rec := httptest.NewRecorder()
		g.metrics.serve(rec, nil)
		body = rec.Body.String()
		ok := true
		for _, l := range lines {
			ok = ok && strings.Contains(body, l)
		}
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Errorf("metrics lack %q:\n%s", lines, body)
}

const forgedIP = "192.0.2.66"

func TestTor(t *testing.T) {
	const onionTag = "ws://abcdef.onion"
	scoped := map[string]any{"authors": []string{"ab"}}
	main, onion, got, g := startTorGate(t, &TorConfig{Hosts: []string{"abcdef.onion"}})

	// Before AUTH, every read is refused, scoped ones and negentropy too,
	// and strfry sees none of them.
	cl := dialIP(t, onion, forgedIP)
	cl.write([]any{"REQ", "s", scoped})
	want(t, "anonymous req", cl.read(), "CLOSED", "s", torAuth)
	cl.write([]any{"NEG-OPEN", "n", map[string]any{}, "6100"})
	want(t, "anonymous negentropy", cl.read(), "NEG-ERR", "n", torAuth)

	// Any valid AUTH will do, with the onion in the relay tag.
	cl.write([]any{"AUTH", cl.authEventFor(strangerKey, cl.challenge, onionTag)})
	want(t, "stranger auth", cl.read()[2:3], "true")
	cl.write([]any{"REQ", "s", scoped})
	want(t, "authed stored", cl.read(), "EVENT", "s", "stored")
	cl.write([]any{"NEG-OPEN", "n", map[string]any{}, "6100"})
	if g := <-got; g != "NEG-OPEN n" {
		t.Errorf("upstream got %q, want NEG-OPEN n", g)
	}
	cl.c.Close(websocket.StatusNormalClosure, "")

	// One that AUTHs first, one that never reads.
	cl = dialIP(t, onion, forgedIP)
	cl.write([]any{"AUTH", cl.authEventFor(strangerKey, cl.challenge, onionTag)})
	cl.read()
	cl.write([]any{"REQ", "s", scoped})
	cl.read()
	cl.c.Close(websocket.StatusNormalClosure, "")
	dialIP(t, onion, forgedIP).c.Close(websocket.StatusNormalClosure, "")

	// The onion is no host of the main listener.
	cm := dial(t, main)
	cm.write([]any{"AUTH", cm.authEventFor(strangerKey, cm.challenge, onionTag)})
	want(t, "onion on main", cm.read()[2:3], "false")

	waitMetrics(t, g,
		`read_gate_tor_sessions_total{auth="later"} 1`,
		`read_gate_tor_sessions_total{auth="first"} 1`,
		`read_gate_tor_sessions_total{auth="idle"} 1`,
		`read_gate_tor_refused_total{class="anonymous",scope="negentropy"} 1`,
		`read_gate_tor_refused_total{class="anonymous",scope="scoped"} 1`,
		`read_gate_tor_auth_total{result="ok"} 2`,
		`read_gate_auth_required_connections_total{listener="tor",answered="yes"} 1`,
		`read_gate_tor_dry_run 0`,
	)

	// requireTier: a stranger's AUTH isn't enough, a member's is.
	_, onion, _, _ = startTorGate(t, &TorConfig{Hosts: []string{"abcdef.onion"}, RequireTier: true})
	cl = dialIP(t, onion, forgedIP)
	cl.write([]any{"REQ", "s", scoped})
	want(t, "tier: anonymous", cl.read(), "CLOSED", "s", torAuthTier)
	cl.write([]any{"AUTH", cl.authEventFor(strangerKey, cl.challenge, onionTag)})
	cl.read()
	cl.write([]any{"REQ", "s", scoped})
	want(t, "tier: stranger", cl.read(), "CLOSED", "s", torRestricted)
	cl.write([]any{"AUTH", cl.authEventFor(memberKey, cl.challenge, onionTag)})
	cl.read()
	cl.write([]any{"REQ", "s", scoped})
	want(t, "tier: member", cl.read(), "EVENT", "s", "stored")

	// Dry run: counted, passed through.
	_, onion, _, g = startTorGate(t, &TorConfig{Hosts: []string{"abcdef.onion"}, DryRun: true})
	cl = dialIP(t, onion, forgedIP)
	cl.write([]any{"REQ", "s", scoped})
	want(t, "dry run", cl.read(), "EVENT", "s", "stored")
	cl.c.Close(websocket.StatusNormalClosure, "")
	waitMetrics(t, g,
		`read_gate_tor_sessions_total{auth="never"} 1`,
		`read_gate_tor_refused_total{class="anonymous",scope="scoped"} 1`,
		`read_gate_tor_dry_run 1`,
	)
}

// An AUTHed Tor client's EVENTs reach strfry from its key's own address in
// 240.0.0.0/4; anonymous ones, and the main listener's, as before.
func TestTorWrites(t *testing.T) {
	const onionTag = "ws://abcdef.onion"
	main, onion, _, _ := startTorGate(t, &TorConfig{Hosts: []string{"abcdef.onion"}})
	ev := map[string]any{"id": "x", "kind": 1}

	cl := dialIP(t, onion, forgedIP)
	cl.write([]any{"EVENT", ev})
	want(t, "anonymous", cl.read()[3:], "ip ")
	cl.write([]any{"AUTH", cl.authEventFor(strangerKey, cl.challenge, onionTag)})
	cl.read()
	stranger := torAddr(pubkeyOf(strangerKey))
	if !strings.HasPrefix(stranger, "24") && !strings.HasPrefix(stranger, "25") {
		t.Errorf("torAddr = %s, want 240.0.0.0/4", stranger)
	}
	cl.write([]any{"EVENT", ev})
	want(t, "stranger", cl.read()[3:], "ip "+stranger)
	cl.write([]any{"EVENT", ev})
	want(t, "stranger again", cl.read()[3:], "ip "+stranger)
	cl.write([]any{"AUTH", cl.authEventFor(memberKey, cl.challenge, onionTag)})
	cl.read()
	cl.write([]any{"EVENT", ev})
	want(t, "member", cl.read()[3:], "ip "+torAddr(pubkeyOf(memberKey)))

	cm := dial(t, main)
	cm.write([]any{"AUTH", cm.authEvent(strangerKey, cm.challenge)})
	cm.read()
	cm.write([]any{"EVENT", ev})
	want(t, "main listener", cm.read()[3:], "ip 192.0.2.1")
}

// Refusals that name the web of trust say where to look a key up.
func TestLookupURL(t *testing.T) {
	srv, got, g := startGateG(t, false, nil)
	g.cfg.LookupURL = "https://relay.example/wot"
	hint := "; look up your key at https://relay.example/wot"
	cl := dial(t, srv)
	for _, want := range []string{firehoseAuth, firehoseRestricted} {
		cl.write([]any{"REQ", "a", map[string]any{}})
		cl.read()
		cl.read()
		if m := cl.read(); len(m) < 3 || m[0] != "CLOSED" || m[2] != want+hint {
			t.Errorf("firehose: got %q, want %q", m, want+hint)
		}
		<-got
		cl.write([]any{"AUTH", cl.authEvent(strangerKey, cl.challenge)})
		cl.read()
	}

	_, onion, _, g := startTorGate(t, &TorConfig{Hosts: []string{"abcdef.onion"}})
	g.cfg.LookupURL = "https://relay.example/wot"
	cl = dialIP(t, onion, forgedIP)
	cl.write([]any{"REQ", "s", map[string]any{"kinds": []int{1}}})
	// Any AUTH will do here, so whose key it is doesn't matter.
	if m := cl.read(); len(m) < 3 || m[2] != torAuth {
		t.Errorf("tor: %q", m)
	}
}
