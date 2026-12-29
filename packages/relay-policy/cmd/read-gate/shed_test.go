package main

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/tiers"
)

func TestOutbox(t *testing.T) {
	f := func(s string, eph bool) frame { return frame{data: []byte(s), eph: eph} }
	o := newOutbox(10)
	o.put(f("aaaa", false))
	o.put(f("bbbbbbbb", true)) // over the limit: one frame may be
	if o.ephemeral() != 8 {
		t.Fatalf("ephemeral %d, want 8", o.ephemeral())
	}
	put := make(chan bool, 1)
	go func() { put <- o.put(f("cc", false)) }()
	select {
	case <-put:
		t.Fatal("put didn't wait for room")
	case <-time.After(50 * time.Millisecond):
	}
	if g, ok := o.take(); !ok || string(g.data) != "aaaa" {
		t.Fatalf("first frame %q %v", g.data, ok)
	}
	if !<-put {
		t.Fatal("put failed once there was room")
	}
	// Finished: what is queued still goes out, in order, then no more.
	o.finish()
	if o.put(f("d", false)) {
		t.Error("put after finish")
	}
	for _, w := range []string{"bbbbbbbb", "cc"} {
		if g, ok := o.take(); !ok || string(g.data) != w {
			t.Errorf("got %q %v, want %q", g.data, ok, w)
		}
	}
	if _, ok := o.take(); ok || o.bytes != 0 || o.eph != 0 {
		t.Errorf("after the last frame: ok %v bytes %d eph %d", ok, o.bytes, o.eph)
	}

	// Stopping frees a waiting producer and a waiting consumer.
	o = newOutbox(1)
	o.put(f("a", false))
	go func() { put <- o.put(f("b", false)) }()
	time.Sleep(20 * time.Millisecond)
	o.stop()
	if <-put {
		t.Error("put succeeded on a stopped outbox")
	}
	if _, ok := o.take(); ok {
		t.Error("take succeeded on a stopped outbox")
	}
}

func TestEventSub(t *testing.T) {
	for in, want := range map[string]string{
		`["EVENT","s",{"kind":1}]`:    "s",
		`["EVENT","",{"kind":1}]`:     "",
		`["EVENT","a\"b",{"kind":1}]`: "-", // left to the decoder
		`["EVENT", "s",{"kind":1}]`:   "-",
		`["EVENT",{"kind":1}]`:        "-",
		`["EVENT","unterminated`:      "-",
		`["EOSE","s"]`:                "-",
	} {
		got, ok := eventSub([]byte(in))
		if !ok {
			got = "-"
		}
		if got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{`["EVENT","s",{}]`, `["EVENT", "s",{}]`} {
		if v, s := head([]byte(in)); v != "EVENT" || s != "s" {
			t.Errorf("head(%s) = %q %q", in, v, s)
		}
	}
	if v, s := head([]byte(`["EVENT","a\"b",{}]`)); v != "EVENT" || s != `a"b` {
		t.Errorf("escaped id: %q %q", v, s)
	}
}

// flood is a strfry that answers a REQ with stored events, EOSE, then n live
// ones of 1 KB as fast as they are taken, and an event of kind 1 at the end.
// sent is closed when all of it has been taken.
func flood(t *testing.T, stored, n, kind int, sent chan<- struct{}) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		ctx := r.Context()
		if _, _, err := c.Read(ctx); err != nil { // the REQ
			return
		}
		go func() { // pongs, and the CLOSE
			for {
				if _, _, err := c.Read(ctx); err != nil {
					return
				}
			}
		}()
		pad := strings.Repeat("x", 1000)
		ev := func(content string, kind int) {
			c.Write(ctx, websocket.MessageText, mustJSON([]any{"EVENT", "s", map[string]any{"content": content, "pad": pad, "kind": kind}}))
		}
		for range stored {
			ev("stored", kind)
		}
		c.Write(ctx, websocket.MessageText, mustJSON([]any{"EOSE", "s"}))
		for range n {
			ev("live", kind)
		}
		ev("last", 1)
		if ctx.Err() == nil {
			close(sent)
		}
		<-ctx.Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// startFlood connects a client that reads nothing until told to.
func startFlood(t *testing.T, stored, n, kind int, shed *ShedConfig) (*websocket.Conn, *Gate, chan struct{}) {
	sent := make(chan struct{})
	up := flood(t, stored, n, kind, sent)
	cfg := &Config{
		Config:    tiers.Config{Tiers: []tiers.Tier{{Name: "members"}}},
		Upstream:  "ws" + strings.TrimPrefix(up.URL, "http"),
		Hosts:     []string{"relay.example"},
		SliceTags: defaultSliceTags,
		Metered:   &MeteredConfig{Kinds: []int{25050}, BytesPerSat: 1, DryRun: true},
		Shed:      shed,
	}
	store := tiers.NewStore(&cfg.Config, "")
	store.Reload()
	g := NewGate(cfg, []Limits{{Name: "members"}}, store)
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	c.SetReadLimit(1 << 20)
	req := mustJSON([]any{"REQ", "s", map[string]any{"kinds": []int{kind}, "#t": []string{"room"}}})
	if err := c.Write(context.Background(), websocket.MessageText, req); err != nil {
		t.Fatal(err)
	}
	return c, g, sent
}

// drain reads until the last event, counting what came by content.
func drain(t *testing.T, c *websocket.Conn) map[string]int {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got := map[string]int{}
	for got["last"] == 0 {
		_, data, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("after %v: %v", got, err)
		}
		for _, k := range []string{"stored", "live", "last"} {
			if bytes.Contains(data, []byte(`"content":"`+k+`"`)) {
				got[k]++
			}
		}
		if bytes.HasPrefix(data, []byte(`["EOSE"`)) {
			got["eose"]++
			if got["live"] > 0 {
				t.Error("live event before EOSE")
			}
		}
	}
	return got
}

// More than the kernel's socket buffers and the outbox hold together.
const floodN = 30000

func TestShedStalledClient(t *testing.T) {
	c, g, sent := startFlood(t, 300, floodN, 25050, &ShedConfig{QueueBytes: 32 << 10})
	// strfry gets rid of everything though the client reads nothing.
	select {
	case <-sent:
	case <-time.After(20 * time.Second):
		t.Fatal("strfry is stuck behind a client that doesn't read")
	}
	got := drain(t, c)
	if got["stored"] != 300 || got["eose"] != 1 || got["last"] != 1 {
		t.Errorf("stored events, EOSE or kind 1 were lost: %v", got)
	}
	if got["live"] == 0 || got["live"] >= floodN {
		t.Errorf("live events: %d of %d", got["live"], floodN)
	}
	// Shed and sent add up, and only what was sent is metered.
	waitMetrics(t, g,
		`read_gate_shed_queue_bytes 32768`,
		`read_gate_shed_events_total{class="anonymous",kind="25050"} `+strconv.Itoa(floodN-got["live"]),
		`read_gate_metered_events_total{class="anonymous",kind="25050",phase="live",outcome="withheld"} `+strconv.Itoa(got["live"]),
	)
}

// Without shedding, or for kinds that aren't ephemeral, nothing is dropped
// and strfry waits for the client, as before the outbox.
func TestNoShedWaits(t *testing.T) {
	for name, tc := range map[string]struct {
		kind int
		shed *ShedConfig
	}{
		"off":           {25050, nil},
		"not ephemeral": {1111, &ShedConfig{QueueBytes: 32 << 10}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, _, sent := startFlood(t, 1, floodN, tc.kind, tc.shed)
			select {
			case <-sent:
				t.Error("strfry got rid of everything: the flood is too small to test this")
			case <-time.After(time.Second):
			}
			if got := drain(t, c); got["live"] != floodN {
				t.Errorf("live events: %d of %d", got["live"], floodN)
			}
		})
	}
}

// What strfry sent before it closed still reaches the client.
func TestFlushOnUpstreamClose(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		for i := range 50 {
			c.Write(r.Context(), websocket.MessageText, mustJSON([]any{"NOTICE", strconv.Itoa(i)}))
		}
		c.Close(websocket.StatusNormalClosure, "")
	}))
	t.Cleanup(up.Close)
	cfg := &Config{Config: tiers.Config{Tiers: []tiers.Tier{{Name: "members"}}}, Upstream: "ws" + strings.TrimPrefix(up.URL, "http"), Hosts: []string{"relay.example"}}
	store := tiers.NewStore(&cfg.Config, "")
	store.Reload()
	srv := httptest.NewServer(NewGate(cfg, []Limits{{Name: "members"}}, store))
	t.Cleanup(srv.Close)
	cl := dial(t, srv)
	for i := range 50 {
		want(t, "notice", cl.read(), "NOTICE", strconv.Itoa(i))
	}
}

func TestShedConfig(t *testing.T) {
	base := `{"listen":":1","upstream":"ws://x","hosts":["relay.example"],"tiers":[{"name":"members"}],"shed":`
	for s, ok := range map[string]bool{`null`: true, `{"queueBytes":65536}`: true, `{"queueBytes":0}`: false, `{"queueBytes":1000000000}`: false} {
		p := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(p, []byte(base+s+`}`), 0o600)
		if _, _, err := loadConfig(p); (err == nil) != ok {
			t.Errorf("%s: err %v", s, err)
		}
	}
}
