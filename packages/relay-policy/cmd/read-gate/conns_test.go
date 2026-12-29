package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestSlots(t *testing.T) {
	now := time.Unix(1e9, 0)
	s := newSlots(&ConnectionsConfig{Max: 6, Reserve: 3}) // 3 outsiders, 2 newcomers on probation
	admit := func(key string, want slotState, wantOK bool) {
		t.Helper()
		if st, ok := s.admit(key, now); st != want || ok != wantOK {
			t.Errorf("admit %q: %v %v, want %v %v", key, st, ok, want, wantOK)
		}
	}
	for _, k := range []string{"a", "a", "b"} {
		admit(k, slotOutsider, true)
	}
	admit("c", slotProbation, true)
	admit("d", slotProbation, true)
	admit("e", 0, false) // probation-full
	// A stranger's AUTH changes nothing, a tiered one's ends probation.
	if st := s.authed("c", slotProbation, false, now); st != slotProbation {
		t.Error("a stranger got off probation")
	}
	if st := s.authed("c", slotProbation, true, now); st != slotTiered {
		t.Error("a tiered key is still on probation")
	}
	admit("e", slotProbation, true)
	admit("c", 0, false) // known, but all six are taken
	s.release("d", slotProbation, true, now)
	admit("d", 0, false) // cooldown
	admit("f", slotProbation, true)
	s.release("f", slotProbation, false, now)
	// A known address gets in while newcomers can't, and has no cooldown.
	admit("", slotProbation, true)
	s.release("", slotProbation, true, now)
	admit("c", slotProbation, true)
	s.release("c", slotProbation, false, now)
	admit("c", slotProbation, true)
	s.release("c", slotProbation, false, now)
	// An outsider who AUTHs frees a slot, even for an address cooling down.
	if st := s.authed("a", slotOutsider, true, now); st != slotTiered {
		t.Error("tiered")
	}
	admit("d", slotOutsider, true)
	s.release("d", slotOutsider, false, now)
	s.authed("a", slotTiered, false, now) // another AUTH, as a stranger
	now = now.Add(probationCooldown)
	admit("d", slotProbation, true)
	if s.open != [slotStates]int{3, 2, 1} {
		t.Errorf("open %v", s.open)
	}
	if s.refused["full"] != 1 || s.refused["probation-full"] != 1 || s.refused["cooldown"] != 1 ||
		s.probation["tiered"] != 1 || s.probation["expired"] != 2 || s.probation["left"] != 3 {
		t.Errorf("refused %v, probation %v", s.refused, s.probation)
	}
}

// A known address is admitted when probation is full of newcomers.
func TestSlotsKnown(t *testing.T) {
	now := time.Unix(1e9, 0)
	s := newSlots(&ConnectionsConfig{Max: 4, Reserve: 3})
	s.admit("m", now)
	s.authed("m", slotOutsider, true, now)
	s.release("m", slotTiered, false, now)
	for _, k := range []string{"a", "b", "c"} {
		if _, ok := s.admit(k, now); !ok {
			t.Fatal(k)
		}
	}
	if _, ok := s.admit("d", now); ok {
		t.Error("a third newcomer on probation")
	}
	if st, ok := s.admit("m", now); st != slotProbation || !ok {
		t.Error("a member's address was refused")
	}
	s.release("m", slotProbation, false, now)
	if _, ok := s.admit("m", now.Add(knownFor)); ok {
		t.Error("still known")
	}
}

const (
	memberIP = "192.0.2.1"
	otherIP  = "192.0.2.2"
)

// capped is a gate with a cap of max, reserve of them for tiers.
func capped(t *testing.T, max, reserve int, probation time.Duration) (*httptest.Server, chan string, *Gate) {
	srv, got, g := startGateG(t, false, nil)
	g.slots = newSlots(&ConnectionsConfig{Max: max, Reserve: reserve})
	g.metrics.slots = g.slots
	g.probationTime = probation
	up := fakeStrfryIP(t, got, memberIP, otherIP)
	t.Cleanup(up.Close)
	g.cfg.Upstream = "ws" + strings.TrimPrefix(up.URL, "http")
	return srv, got, g
}

// refusedIP dials and wants a 503.
func refusedIP(t *testing.T, srv *httptest.Server, ip string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{HTTPHeader: http.Header{"X-Real-Ip": {ip}}})
	if err == nil {
		c.CloseNow()
		t.Fatal("connected, want a 503")
	}
	if resp == nil || resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("refused with %v (%v), want a 503 with Retry-After", resp, err)
	}
}

func TestConnectionCap(t *testing.T) {
	srv, got, g := capped(t, 3, 2, time.Minute)
	first := dialIP(t, srv, otherIP)
	first.write([]any{"REQ", "a", map[string]any{"authors": []string{"x"}}})
	want(t, "within the cap", first.read(), "EVENT", "a", "stored")

	// Outsiders have their one slot: the next one is on probation.
	member := dialIP(t, srv, memberIP)
	req := []any{"REQ", "b", map[string]any{"authors": []string{"x"}}}
	member.write(req)
	want(t, "on probation", member.read(), "CLOSED", "b", fullAuth)
	member.write([]any{"NEG-OPEN", "n", map[string]any{}, "00"})
	want(t, "negentropy on probation", member.read(), "NEG-ERR", "n", fullAuth)
	// Writes go through: a full relay still takes events.
	member.write([]any{"EVENT", map[string]any{}})
	want(t, "a write on probation", member.read(), "OK", "id", "true", "ip 192.0.2.1")
	ev := member.authEvent(memberKey, member.challenge)
	member.write([]any{"AUTH", ev})
	want(t, "AUTH", member.read(), "OK", ev.ID, "true", "")
	member.write(req)
	want(t, "a member", member.read(), "EVENT", "b", "stored")

	stranger := dialIP(t, srv, otherIP)
	ev = stranger.authEvent(strangerKey, stranger.challenge)
	stranger.write([]any{"AUTH", ev})
	want(t, "stranger's AUTH", stranger.read(), "OK", ev.ID, "true", "")
	stranger.write(req)
	want(t, "a stranger", stranger.read(), "CLOSED", "b", fullRestricted)

	refusedIP(t, srv, otherIP) // all three taken
	waitMetrics(t, g, `read_gate_connections_max{who="total"} 3`, `read_gate_connections_max{who="outsiders"} 1`,
		`read_gate_connection_slots{state="outsider"} 1`, `read_gate_connection_slots{state="probation"} 1`, `read_gate_connection_slots{state="tiered"} 1`,
		`read_gate_connections_refused_total{reason="full"} 1`, `read_gate_probation_total{outcome="tiered"} 1`)

	// The stranger leaves: its address waits, though a slot is free.
	stranger.c.CloseNow()
	waitMetrics(t, g, `read_gate_connection_slots{state="probation"} 0`, `read_gate_probation_total{outcome="left"} 1`)
	refusedIP(t, srv, otherIP)
	waitMetrics(t, g, `read_gate_connections_refused_total{reason="cooldown"} 1`)

	// The first leaves too: an outsider's slot is free, for anyone.
	first.c.CloseNow()
	waitMetrics(t, g, `read_gate_connection_slots{state="outsider"} 0`)
	next := dialIP(t, srv, otherIP)
	next.write(req)
	want(t, "after a slot came free", next.read(), "EVENT", "b", "stored")

	next.c.CloseNow()
	member.c.CloseNow()
	waitMetrics(t, g, `read_gate_connection_slots{state="outsider"} 0`, `read_gate_connection_slots{state="tiered"} 0`)
	select {
	case f := <-got:
		t.Errorf("strfry got %q", f)
	default:
	}
}

func TestProbationExpires(t *testing.T) {
	srv, _, g := capped(t, 4, 3, 300*time.Millisecond)
	dialIP(t, srv, otherIP)
	member := dialIP(t, srv, memberIP)
	ev := member.authEvent(memberKey, member.challenge)
	member.write([]any{"AUTH", ev})
	want(t, "AUTH", member.read(), "OK", ev.ID, "true", "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), &websocket.DialOptions{HTTPHeader: http.Header{"X-Real-Ip": {otherIP}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	for err == nil {
		_, _, err = c.Read(ctx)
	}
	if websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
		t.Errorf("closed with %v, want 1013", err)
	}
	waitMetrics(t, g, `read_gate_probation_total{outcome="expired"} 1`, `read_gate_connection_slots{state="probation"} 0`)
	refusedIP(t, srv, otherIP)
	// The member's probation time is over as well, and it stays.
	member.write([]any{"REQ", "b", map[string]any{"authors": []string{"x"}}})
	want(t, "the member", member.read(), "EVENT", "b", "stored")
}

// The slot of a client strfry didn't answer comes back.
func TestCapUpstreamDown(t *testing.T) {
	srv, _, g := capped(t, 1, 0, time.Minute)
	g.cfg.Upstream = "ws://127.0.0.1:1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 3 {
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Read(ctx)
		c.CloseNow()
		waitMetrics(t, g, `read_gate_connection_slots{state="outsider"} 0`)
	}
}

func TestConnectionsConfig(t *testing.T) {
	for in, ok := range map[string]bool{
		`null`:                       true,
		`{"max": 10}`:                true,
		`{"max": 10, "reserve": 9}`:  true,
		`{"max": 10, "reserve": 10}`: false,
		`{"max": 0}`:                 false,
		`{"max": 10, "reserve": -1}`: false,
	} {
		path := filepath.Join(t.TempDir(), "c.json")
		cfg := map[string]any{"listen": "x", "upstream": "ws://x", "hosts": []string{"relay.example"},
			"tiers": []any{map[string]any{"name": "members"}}, "connections": json.RawMessage(in)}
		if err := os.WriteFile(path, mustJSON(cfg), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := loadConfig(path); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}
