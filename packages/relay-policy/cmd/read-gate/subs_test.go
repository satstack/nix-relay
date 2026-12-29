package main

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// Ids strfry would refuse are answered here and nothing is kept of them.
func TestSubIDLength(t *testing.T) {
	srv, got, g := startGateG(t, false, nil)
	cl := dial(t, srv)
	filter := map[string]any{"kinds": []int{1}}
	for _, sub := range []string{"", strings.Repeat("a", maxSubID+1), strings.Repeat("a", 100<<10)} {
		for _, verb := range []string{"REQ", "NEG-OPEN"} {
			cl.write([]any{verb, sub, filter})
			want(t, fmt.Sprintf("%s with an id of %d bytes", verb, len(sub)), cl.read(), "NOTICE", badSubID)
		}
	}
	select {
	case f := <-got:
		t.Errorf("strfry got %q", f)
	default:
	}
	long := strings.Repeat("a", maxSubID)
	cl.write([]any{"REQ", long, filter})
	want(t, "an id of 64 bytes", cl.read(), "EVENT", long, "stored")
	waitMetrics(t, g, `read_gate_subscriptions_refused_total{reason="id"} 6`)
}

// REQs that strfry never answers stop at maxSubs, until the client CLOSEs one.
func TestTooManyWaiting(t *testing.T) {
	srv, got, g := startGateG(t, false, nil)
	cl := dial(t, srv)
	filter := map[string]any{"kinds": []int{1}}
	for i := range maxSubs {
		cl.write([]any{"REQ", fmt.Sprint("mute", i), filter})
	}
	cl.write([]any{"REQ", "x", filter})
	want(t, "one too many", cl.read(), "CLOSED", "x", tooManySubs)
	cl.write([]any{"REQ", "mute0", filter}) // replaces itself
	cl.write([]any{"CLOSE", "mute1"})
	if f := <-got; f != "CLOSE mute1" {
		t.Errorf("strfry got %q", f)
	}
	cl.write([]any{"REQ", "x", filter})
	want(t, "after a CLOSE", cl.read(), "EVENT", "x", "stored")
	waitMetrics(t, g, `read_gate_subscriptions_refused_total{reason="many"} 1`)
}

// A client that never CLOSEs what was answered goes on being served, as by
// strfry.
func TestAnsweredMakeRoom(t *testing.T) {
	srv, _, _ := startMeteredGate(t, &MeteredConfig{BytesPerSat: 1, DryRun: true})
	cl := dialIP(t, srv, aliceIP)
	for i := range 2 * maxSubs {
		sub := fmt.Sprint("shut", i)
		cl.write([]any{"REQ", sub, map[string]any{"authors": []string{"ab"}}})
		want(t, sub, cl.read(), "CLOSED", sub, "auth-required: kind")
	}
	cl.write([]any{"REQ", "x", map[string]any{"authors": []string{"ab"}}})
	want(t, "x", cl.read(), "EVENT", "x", "stored")
}

func TestTrack(t *testing.T) {
	c := &conn{g: &Gate{cfg: &Config{Shed: &ShedConfig{QueueBytes: 1}}, metrics: newMetrics(false, nil, nil, nil, nil)}, out: newOutbox(1 << 20),
		watch: map[string]watched{}, ended: map[string]bool{}, live: map[string]liveSub{}, metered: map[string]meteredSub{}, caughtUp: map[string]bool{}, subs: map[string]bool{}}
	ctx := context.Background()
	size := func() int {
		return max(len(c.subs), len(c.watch), len(c.ended), len(c.live), len(c.metered), len(c.caughtUp))
	}

	// An EOSE after the client's CLOSE leaves nothing behind.
	c.track(ctx, "a")
	c.forget("a")
	c.settle("a", true)
	if size() != 0 {
		t.Errorf("a late EOSE is remembered: %d", size())
	}

	// Answered ones give way to new ones, in every map.
	for i := range 3 * maxSubs {
		sub := fmt.Sprint(i)
		if !c.track(ctx, sub) {
			t.Fatalf("%d refused", i)
		}
		c.settle(sub, true)
		c.live[sub], c.ended[sub], c.metered[sub] = liveSub{}, i%2 == 0, meteredSub{}
	}
	if size() != maxSubs {
		t.Errorf("%d remembered, want %d", size(), maxSubs)
	}

	// But not one still to be decided at its EOSE, whatever strfry said.
	clear(c.subs)
	for i := range maxSubs {
		sub := fmt.Sprint(i)
		c.track(ctx, sub)
		c.watch[sub] = watched{}
		c.settle(sub, false)
	}
	if c.track(ctx, "x") || len(c.watch) != maxSubs {
		t.Error("a watched subscription was forgotten")
	}
}
