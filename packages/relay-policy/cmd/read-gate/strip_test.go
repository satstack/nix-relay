package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"nix-relay/relay-policy/cashu/cashutest"
)

func TestStripMetered(t *testing.T) {
	kinds := map[int]bool{25050: true, 21421: true}
	for _, c := range []struct{ filters, narrow, full string }{
		{`[{"kinds":[1,25050],"#t":["r"]}]`,
			`["REQ","s",{"#t":["r"],"kinds":[1]}]`,
			`["REQ","s",{"#t":["r"],"kinds":[1,25050],"limit":0}]`},
		// A filter for nothing else goes.
		{`[{"kinds":[25050,21421]},{"kinds":[1],"limit":5}]`,
			`["REQ","s",{"kinds":[1],"limit":5}]`,
			`["REQ","s",{"kinds":[25050,21421],"limit":0},{"kinds":[1],"limit":0}]`},
		// One without kinds stays as it is.
		{`[{"kinds":[25050]},{"#t":["r"]}]`,
			`["REQ","s",{"#t":["r"]}]`,
			`["REQ","s",{"kinds":[25050],"limit":0},{"#t":["r"],"limit":0}]`},
		// Nothing grows by escaping.
		{`[{"kinds":[1,25050],"#t":["<&>"]}]`,
			`["REQ","s",{"#t":["<&>"],"kinds":[1]}]`,
			`["REQ","s",{"#t":["<&>"],"kinds":[1,25050],"limit":0}]`},
		// Left to strfry: nothing to strip, or not a filter.
		{`[{"kinds":[1]}]`, "", ""},
		{`[{"#t":["r"]}]`, "", ""},
		{`[{"kinds":[25050]}]`, "", ""},
		{`[{"kinds":[1,25050]},7]`, "", ""},
		{`[{"kinds":[1,25050]},null]`, "", ""},
		{`[{"kinds":[1,25050]},{"kinds":"x"}]`, "", ""},
	} {
		var f []json.RawMessage
		json.Unmarshal([]byte(c.filters), &f)
		narrow, full, ok := stripMetered("s", f, kinds)
		if string(narrow) != c.narrow || string(full) != c.full || ok != (c.narrow != "") {
			t.Errorf("stripMetered(%s) = %s, %s, %v", c.filters, narrow, full, ok)
		}
	}
}

var mixedFilter = map[string]any{"kinds": []int{1, 25050}, "#p": []string{"ab"}}

func gateWithMint(t *testing.T) (dialer func() *client, token func() string, g *Gate) {
	mint := cashutest.New(t)
	srv, _, g := startMeteredGate(t, &MeteredConfig{BytesPerSat: 1 << 20, Mint: mint.URL, StateDir: t.TempDir()})
	return func() *client { return dial(t, srv) }, func() string { return mint.Token(t, 1) }, g
}

// kindOf is the kind of the last event read (0: strfry was asked for no
// metered kind).
func kindOf(cl *client) int {
	ev, _ := cl.last[2].(map[string]any)
	k, _ := ev["kind"].(float64)
	return int(k)
}

// strfry isn't asked for metered kinds until the connection may have them;
// then they come live, with no second EOSE and nothing stored again.
func TestStripAndRestore(t *testing.T) {
	dial, token, g := gateWithMint(t)
	for _, how := range []string{"pay", "auth"} {
		cl := dial()
		cl.write([]any{"REQ", "m", mixedFilter})
		want(t, how+" told", cl.read()[:1], "NOTICE")
		want(t, how+" stored", cl.read(), "EVENT", "m", "stored")
		if k := kindOf(cl); k != 0 {
			t.Errorf("%s: strfry was asked for kind %d", how, k)
		}
		want(t, how+" eose", cl.read(), "EOSE", "m")
		want(t, how+" live", cl.read(), "EVENT", "m", "live")
		if how == "pay" {
			cl.write([]any{"PAY", token()})
			want(t, how, cl.read()[:1], "PAY-OK")
		} else {
			cl.write([]any{"AUTH", cl.authEvent(memberKey, cl.challenge)})
			want(t, how, cl.read()[:1], "OK")
		}
		want(t, how+" live after", cl.read(), "EVENT", "m", "live")
		if k := kindOf(cl); k != 25050 {
			t.Errorf("%s: kind %d after, want 25050", how, k)
		}
		want(t, how+" nothing more", cl.read(), "timeout")
		// A new REQ goes on whole, and has its own EOSE.
		cl.write([]any{"REQ", "m", mixedFilter})
		want(t, how+" again", cl.read(), "EVENT", "m", "stored")
		want(t, how+" again eose", cl.read(), "EOSE", "m")
	}
	// A stranger's AUTH restores nothing.
	cl := dial()
	cl.write([]any{"REQ", "m", mixedFilter})
	for range 4 {
		cl.read()
	}
	cl.write([]any{"AUTH", cl.authEvent(strangerKey, cl.challenge)})
	want(t, "stranger", cl.read()[:1], "OK")
	want(t, "stranger live", cl.read(), "timeout")
	waitMetrics(t, g,
		`read_gate_metered_stripped_total{class="anonymous"} 3`,
		`read_gate_metered_restored_total{class="anonymous"} 1`,
		`read_gate_metered_restored_total{class="members"} 1`,
	)
}

// Paid while stored events are still coming: they and their EOSE arrive
// first, then the kinds are restored.
func TestRestoreWaitsForEOSE(t *testing.T) {
	dial, token, _ := gateWithMint(t)
	cl := dial()
	cl.write([]any{"REQ", "slow", mixedFilter})
	want(t, "told", cl.read()[:1], "NOTICE")
	want(t, "stored", cl.read(), "EVENT", "slow", "stored")
	cl.write([]any{"PAY", token()})
	want(t, "paid", cl.read()[:1], "PAY-OK")
	want(t, "eose", cl.read(), "EOSE", "slow")
	metered := 0
	for m := cl.read(); m[0] != "timeout"; m = cl.read() {
		want(t, "live", m, "EVENT", "slow", "live")
		if kindOf(cl) == 25050 {
			metered++
		}
	}
	if metered != 1 {
		t.Errorf("%d live events of the metered kind, want 1", metered)
	}
}

// A CLOSEd or replaced subscription isn't brought back.
func TestNoRestoreAfterClose(t *testing.T) {
	dial, token, g := gateWithMint(t)
	cl := dial()
	cl.write([]any{"REQ", "m", mixedFilter})
	for range 4 {
		cl.read()
	}
	cl.write([]any{"CLOSE", "m"})
	cl.write([]any{"PAY", token()})
	want(t, "paid", cl.read()[:1], "PAY-OK")
	want(t, "closed", cl.read(), "timeout")
	waitMetrics(t, g, `read_gate_metered_stripped_total{class="anonymous"} 1`)
	g.metrics.mu.Lock()
	defer g.metrics.mu.Unlock()
	if len(g.metrics.unstrip) != 0 {
		t.Error("restored after CLOSE")
	}
}

// What is kept to restore is bounded, and freed with the subscriptions. Past
// the bound a REQ goes on whole and its metered events are withheld.
func TestHeldIsBounded(t *testing.T) {
	dial, _, g := gateWithMint(t)
	cl := dial()
	// Two fit, a third doesn't; each is under the fake strfry's frame limit.
	big := map[string]any{"kinds": []int{1, 25050}, "#p": []string{strings.Repeat("a", maxHeld*2/5)}}
	stripped := func(sub string) {
		t.Helper()
		want(t, sub, cl.read(), "EVENT", sub, "stored")
		want(t, sub+" eose", cl.read(), "EOSE", sub)
		want(t, sub+" live", cl.read(), "EVENT", sub, "live")
	}
	cl.write([]any{"REQ", "a", big})
	want(t, "told", cl.read()[:1], "NOTICE")
	stripped("a")
	cl.write([]any{"REQ", "b", big})
	stripped("b")
	cl.write([]any{"REQ", "c", big})
	want(t, "c: withheld", cl.read(), "EOSE", "c")
	want(t, "c: withheld live", cl.read(), "timeout")
	cl.write([]any{"CLOSE", "a"})
	cl.write([]any{"REQ", "d", big})
	stripped("d")
	waitMetrics(t, g, `read_gate_metered_stripped_total{class="anonymous"} 3`)
}

func TestHeldAccounting(t *testing.T) {
	c := &conn{held: 30, metered: map[string]meteredSub{"a": {full: make([]byte, 30)}, "b": {}}}
	for _, sub := range []string{"b", "none", "a", "a"} {
		c.unmeter(sub)
	}
	if c.held != 0 || len(c.metered) != 0 {
		t.Errorf("held %d with %d subscriptions", c.held, len(c.metered))
	}
	c.restore(context.Background(), "a") // forgotten: nothing to do
}
