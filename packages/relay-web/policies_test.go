package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// policiesJSON is what modules/relay-web.nix renders for the public
// profiles of strfry-policy and retention and read-gate's defaults, with Tor
// on: the settings minus membership and plumbing.
const policiesJSON = `{
  "write": {
    "dryRun": false,
    "tiers": [
      {"name": "members", "match": {"hop": 0}, "kinds": ["*"], "maxSize": "256k", "rate": {"perMinute": 120, "burst": 600}, "bytes": {"perMinute": "5M", "burst": "25M"}, "inbox": true},
      {"name": "members-hop1", "match": {"hop": 1}, "kinds": ["*"], "maxSize": "256k", "rate": {"perMinute": 120, "burst": 600}, "bytes": {"perMinute": "5M", "burst": "25M"}, "inbox": true},
      {"name": "trusted", "match": {"hop": 2, "status": "active"}, "kinds": ["*"], "maxSize": "256k", "maxBackdate": "30d", "maxPTags": 50, "rate": {"perMinute": 30, "burst": 120}, "bytes": {"perMinute": "2M", "burst": "10M"}, "inbox": true},
      {"name": "known", "match": {"hop": 2, "status": "inactive"}, "kinds": [0, 1, 3, "30000-39999"], "maxSize": "256k", "maxBackdate": "7d", "maxPTags": 20, "rate": {"perMinute": 15, "burst": 60}, "bytes": {"perMinute": "500k", "burst": "2M"}}
    ],
    "maxFuture": "15m", "blockScriptUris": true,
    "strangers": {"kinds": ["*"], "denyKinds": [1984], "maxSize": "256k", "maxBackdate": "3d", "maxPTags": 10,
      "rate": {"perMinute": 10, "burst": 30}, "ratePerIp": {"perMinute": 60, "burst": 120}, "bytes": {"perMinute": "500k", "burst": "2M"}, "bytesPerIp": {"perMinute": "1M", "burst": "4M"}, "duplicateWindow": "1h",
      "fanout": {"kinds": [1, 1111, 1244], "maxThreads": 6, "window": "1h"},
      "links": {"kinds": [1, 1111, 1244]}},
    "ephemeral": {"kinds": ["20000-29999"], "maxSize": "256k", "bytesPerIp": {"perMinute": "8M", "burst": "32M"}, "ratePerIp": {"perMinute": 600, "burst": 1200}, "dryRun": true}
  },
  "read": {
    "dryRun": true,
    "bulk": {"burstBytes": 16777216, "perMinuteBytes": 1048576, "refuseAnonymousAll": true, "dryRun": false},
    "tor": {"requireTier": false, "dryRun": true},
    "metered": {"kinds": [25050, 21421, 29333], "bytesPerSat": 67108864, "dryRun": true},
    "tiers": [
      {"name": "members", "match": {"hop": 0}, "firehose": true, "bulk": true},
      {"name": "trusted", "match": {"hop": 2, "status": "active"}, "firehose": false, "bulk": false}
    ]
  },
  "retention": {
    "budget": "3G", "ratio": 2.6, "dryRun": true,
    "tiers": [{"name": "members", "match": {"hop": 0}}, {"name": "trusted", "match": {"hop": 2, "status": "active"}}],
    "classes": [
      {"name": "nip69", "kinds": [38383], "rule": "nip69"},
      {"name": "directory", "who": ["members", "trusted", "untiered"], "kinds": [0, 3, 10002], "floor": "forever", "priority": 100},
      {"name": "members", "who": ["members"], "floor": "365d", "priority": 90},
      {"name": "others", "who": ["trusted", "untiered"], "cap": "90d", "priority": 40},
      {"name": "stranger-wraps", "who": ["stranger"], "kinds": [1059], "cap": "14d", "priority": 0},
      {"name": "strangers", "cap": "7d", "priority": 20}
    ]
  }
}`

func policiesConfig(t *testing.T) *PoliciesConfig {
	t.Helper()
	var p PoliciesConfig
	if err := json.Unmarshal([]byte(policiesJSON), &p); err != nil {
		t.Fatal(err)
	}
	return &p
}

func TestPoliciesPage(t *testing.T) {
	intro := filepath.Join(t.TempDir(), "terms.md")
	os.WriteFile(intro, []byte("## Terms\n\nBe **kind**. <script>alert(1)</script>\n"), 0o644)
	srv, _ := testServer(t, func(c *Config) {
		c.Policies = policiesConfig(t)
		c.Policies.Intro = intro
	})
	h := srv.Handler()
	rec := get(t, h, "/policies")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`href="/policies"`,
		"<h2>Terms</h2>", "Be <strong>kind</strong>",
		// Writes: the table, exact numbers.
		"members-hop1", "Keys the operator follows",
		"Follows of the operator&#39;s follows, followed widely enough to be crawled",
		"120 a minute", "bursts of 600", "5 MB a minute", "bursts of 25 MB", "256 kB", "30 days",
		`title="Short Text Note">1</span>`, `title="Addressable">30000–39999</span>`,
		"except", `>1984</span>`,
		`id="rule-kind"`, `id="rule-hellthread"`,
		// Rules for everyone and for strangers.
		`id="rule-future"`, "more than 15 minutes ahead",
		`id="rule-script-uri"`, `id="rule-denied"`,
		`id="rule-rate-ip"`, "60 events a minute, bursts of 120, however many keys",
		`id="rule-bytes-ip"`, "1 MB a minute, bursts of 4 MB",
		`id="rule-duplicate"`, "within 1 hour is dropped",
		`id="rule-fanout"`, "at most 6 threads per hour", "keys in members, members-hop1 and trusted",
		`id="rule-link-unknown"`, "relay list (NIP-65) or sent a zap",
		// Ephemeral: the per-address rate is on trial, the byte budget isn't.
		"Ephemeral events of kinds 20000–29999", "8 MB a minute, bursts of 32 MB",
		"600 events a minute, bursts of 1200.", "Measured, not enforced",
		// Reads.
		"Firehose limits are on trial", "except for keys in members.",
		"16 MiB at once, refilled at 1 MiB a minute", "keys in members are exempt",
		"refused (CLOSED auth-required)", "Over the onion address every read needs authentication.",
		`id="rule-metered"`, "kinds 25050 (WebRTC Signaling), 21421 (OpenTune Connect) and 29333 (AndroPack) costs 1 sat per 64 MiB",
		"keys in members and trusted read them free", "nobody pays.</p>",
		"Ended at EOSE", "Shared per address",
		// Retention.
		"Retention is on trial", "kept to about 3 GB, indexes included: about 1.2 GB of events",
		"Cancelled or expired: 2 days.", "In progress: 7 days.", "Anyone in the web of trust",
		"Follows of the operator", "crawled and other keys in the web of trust",
		"A zap receipt (9735)", "Events by keys the operator has blocked are deleted", "Forever",
		"365 days", "14 days", "7 days", "90 days", "Anyone", "Everyone else",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("policies page lacks %q", want)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Error("raw HTML from the intro reached the page")
	}
	if strings.Contains(body, "The write policy is on trial") {
		t.Error("an enforcing write policy is shown as on trial")
	}
	// One anchor per rule: the ephemeral rate-ip repeats the strangers' one.
	if n := strings.Count(body, `id="rule-rate-ip"`); n != 1 {
		t.Errorf("%d rule-rate-ip anchors", n)
	}
}

func TestPoliciesOffAndPartial(t *testing.T) {
	srv, _ := testServer(t, nil)
	h := srv.Handler()
	if rec := get(t, h, "/policies"); rec.Code != 404 {
		t.Errorf("/policies without a config: %d", rec.Code)
	}
	if strings.Contains(get(t, h, "/").Body.String(), `href="/policies"`) {
		t.Error("nav links to /policies without a config")
	}

	srv, _ = testServer(t, func(c *Config) {
		p := policiesConfig(t)
		p.Write, p.Retention = nil, nil
		c.Policies = p
	})
	body := get(t, srv.Handler(), "/policies").Body.String()
	if !strings.Contains(body, `id="reads"`) || strings.Contains(body, `id="writes"`) || strings.Contains(body, `id="retention"`) {
		t.Error("sections of disabled modules shown, or reads missing")
	}
}

// The status page links each write decision's rule to its description.
func TestPoliciesRuleURL(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) { c.Policies = policiesConfig(t) })
	url := srv.funcs()["ruleURL"].(func(string) string)
	if got := url("duplicate"); got != "/policies#rule-duplicate" {
		t.Errorf("duplicate: %q", got)
	}
	if got := url("malformed"); got != "" {
		t.Errorf("malformed: %q, want no link", got)
	}
	if got := url("not-addressed"); got != "" {
		t.Errorf("not-addressed without requireAddressed: %q", got)
	}
}

// A setting the page doesn't know fails the config check: the drift guard.
func TestPoliciesStrict(t *testing.T) {
	for name, cfg := range map[string]string{
		"write":     `{"write": {"tiers": [{"name": "a", "maxSize": 1}], "newRule": true}}`,
		"strangers": `{"write": {"tiers": [{"name": "a", "maxSize": 1}], "strangers": {"maxSize": 1, "newLimit": 3}}}`,
		"read":      `{"read": {"newGate": 1}}`,
		"retention": `{"retention": {"classes": [{"name": "x", "keepIf": "y"}]}}`,
		"bad age":   `{"retention": {"classes": [{"name": "x", "cap": "soon"}]}}`,
	} {
		path := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(path, []byte(`{"strfry": "http://127.0.0.1:7777", "policies": `+cfg+`}`), 0o644)
		if _, err := loadConfig(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	path := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(path, []byte(`{"strfry": "http://127.0.0.1:7777", "policies": `+policiesJSON+`}`), 0o644)
	if _, err := loadConfig(path); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyFormats(t *testing.T) {
	for in, want := range map[string]string{"15m": "15 minutes", "1h": "1 hour", "3d": "3 days", "90s": "1m30s"} {
		d, err := parseDur(in)
		if err != nil || fmtDur(d) != want {
			t.Errorf("%s: %q, %v", in, fmtDur(d), err)
		}
	}
	if got := fmtRate(&pRate{PerMinute: 0.5, Burst: 3}, "events"); got != "0.5 events a minute, bursts of 3" {
		t.Errorf("fmtRate: %q", got)
	}
}

// The retention view: owners in words, no priority for rule classes.
func TestRetentionView(t *testing.T) {
	hop := func(n int) *tierMatch { return &tierMatch{Hop: &n} }
	r := &RetentionConf{Budget: 3e9, Ratio: 2.6}
	r.Tiers = append(r.Tiers,
		struct {
			Name  string     `json:"name"`
			Match *tierMatch `json:"match"`
		}{"members", hop(0)},
		struct {
			Name  string     `json:"name"`
			Match *tierMatch `json:"match"`
		}{"members-hop1", hop(1)})
	for _, c := range []struct {
		name, rule string
		who        []string
		prio       int
	}{
		{"nip69", "nip69", nil, 0},
		{"directory", "", []string{"members", "members-hop1", "untiered"}, 100},
		{"members", "", []string{"members", "members-hop1"}, 90},
		{"wraps", "", []string{"stranger"}, 0},
		{"rest", "", nil, 20},
	} {
		r.Classes = append(r.Classes, struct {
			Name     string   `json:"name"`
			Who      []string `json:"who"`
			Kinds    pKinds   `json:"kinds"`
			Floor    string   `json:"floor"`
			Cap      string   `json:"cap"`
			Priority int      `json:"priority"`
			Rule     string   `json:"rule"`
		}{Name: c.name, Who: c.who, Priority: c.prio, Rule: c.rule})
	}
	v := buildRetention(r)
	if v.EventData != "1.2 GB" {
		t.Errorf("event data %q, want 1.2 GB", v.EventData)
	}
	want := []struct{ who, prio string }{
		{"Anyone", "—"},
		{"Anyone in the web of trust", "100"},
		{"The operator and the keys they pin, and keys the operator follows", "90"},
		{"Keys outside the web of trust", "0"},
		{"Everyone else", "20"},
	}
	for i, w := range want {
		if c := v.Classes[i]; c.Who != w.who || c.Priority != w.prio {
			t.Errorf("class %s: who %q priority %q, want %q %q", c.Name, c.Who, c.Priority, w.who, w.prio)
		}
	}
	if strings.Contains(v.Classes[2].Who, "members-hop1") {
		t.Errorf("tier name in who: %q", v.Classes[2].Who)
	}
}
