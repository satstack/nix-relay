package main

import (
	"html"
	"strings"
	"testing"
)

func TestMeteringPage(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) {
		c.Policies = policiesConfig(t)
		c.Policies.Read.Metered.DryRun = false
		c.Metering = &MeteringConfig{Kinds: c.Policies.Read.Metered.Kinds, BytesPerSat: 64 << 20, Mint: "https://mint.example/Bitcoin/"}
	})
	h := srv.Handler()
	rec := get(t, h, "/metering")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := html.UnescapeString(rec.Body.String())
	for _, want := range []string{
		`href="/metering"`, "1 sat per 64 MiB",
		">25050</span>", "WebRTC Signaling", "OpenTune Connect", "AndroPack",
		"<code>https://mint.example/Bitcoin</code>",
		`["PAY","cashuB…"]`,
		`["PAY-OK",{"allotment":67108864,"left":67108864}]`,
		`["PAY-TERMS",{"kinds":[25050,21421,29333],"metric":"bytes","step_size":67108864,"price_per_step":["cashu","1","sat","https://mint.example/Bitcoin"],"left":0}]`,
		`["CLOSED","a","blocked: metered kind"]`,
		`(echo "[\"PAY\",\"$token\"]"` + "\n echo '[\"REQ\",\"a\",{\"kinds\":[25050]}]'\n cat) | websocat wss://relay.example",
		`href="/policies#reads"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metering page lacks %q", want)
		}
	}
	if strings.Contains(body, `href="/wot"`) {
		t.Error("links to /wot, which is off")
	}
	policies := get(t, h, "/policies").Body.String()
	if !strings.Contains(policies, `<a href="/metering"`) || strings.Contains(policies, "nobody pays") {
		t.Error("the policies page doesn't link to it, or calls it a trial")
	}

	srv, _ = testServer(t, func(c *Config) { c.Policies = policiesConfig(t) })
	h = srv.Handler()
	if rec := get(t, h, "/metering"); rec.Code != 404 {
		t.Errorf("/metering without a config: %d", rec.Code)
	}
	if strings.Contains(get(t, h, "/policies").Body.String(), `href="/metering"`) {
		t.Error("/policies links to a page that isn't there")
	}
}

func TestMeteringConfig(t *testing.T) {
	kinds := pKinds{{25050, 25050}}
	relay := []string{"wss://relay.example"}
	for _, c := range []struct {
		m     MeteringConfig
		relay []string
		ok    bool
	}{
		{MeteringConfig{Kinds: kinds, BytesPerSat: 1, Mint: "https://m.example"}, relay, true},
		{MeteringConfig{Kinds: kinds, BytesPerSat: 1, Mint: "https://m.example"}, nil, false},
		{MeteringConfig{BytesPerSat: 1, Mint: "https://m.example"}, relay, false},
		{MeteringConfig{Kinds: kinds, Mint: "https://m.example"}, relay, false},
		{MeteringConfig{Kinds: kinds, BytesPerSat: 1, Mint: "javascript:alert(1)"}, relay, false},
	} {
		if err := c.m.normalize(c.relay); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.m, err)
		}
	}
}
