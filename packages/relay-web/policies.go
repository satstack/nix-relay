package main

// /policies: the relay's rules in words, built from the configs the NixOS
// modules generate (modules/relay-web.nix, docs/relay-web.md "Policies"), so
// the page describes what's enforced and can't drift from it.
//
// The config structs below are decoded strictly, as the whole relay-web
// config is (DisallowUnknownFields): when strfry-policy, read-gate or
// retention gains a setting, relay-web's build check (`-check`, run by the
// module) fails until this page describes it or the module leaves it out.
// That's the point: a rule the page doesn't know would be a rule it hides.

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

// PoliciesConfig is what the module passes: each module's settings minus who
// is in which tier (allow, deny, the snapshot) and its plumbing (files,
// sockets). A nil section is a module that isn't enabled.
type PoliciesConfig struct {
	// Intro is a markdown file shown above the generated part: terms,
	// contact, takedown requests. "" = none.
	Intro     string           `json:"intro"`
	Write     *WritePolicyConf `json:"write"`
	Read      *ReadPolicyConf  `json:"read"`
	Retention *RetentionConf   `json:"retention"`
}

// WritePolicyConf is strfry-policy's config (packages/relay-policy/cmd/
// strfry-policy/config.go).
type WritePolicyConf struct {
	Tiers           []WriteLimits   `json:"tiers"`
	DryRun          bool            `json:"dryRun"`
	MaxFuture       pDur            `json:"maxFuture"`
	BlockScriptURIs bool            `json:"blockScriptUris"`
	Strangers       WriteStrangers  `json:"strangers"`
	Ephemeral       *WriteEphemeral `json:"ephemeral"`
}

type WriteLimits struct {
	Name        string     `json:"name"`
	Match       *tierMatch `json:"match"`
	Kinds       pKinds     `json:"kinds"`
	DenyKinds   pKinds     `json:"denyKinds"`
	MaxSize     pSize      `json:"maxSize"`
	MaxBackdate pDur       `json:"maxBackdate"`
	MaxPTags    int        `json:"maxPTags"`
	Rate        *pRate     `json:"rate"`
	Bytes       *pByteRate `json:"bytes"`
	Inbox       bool       `json:"inbox"`
}

type WriteStrangers struct {
	WriteLimits
	RequireAddressed bool       `json:"requireAddressed"`
	OwnKinds         pKinds     `json:"ownKinds"`
	RatePerIP        *pRate     `json:"ratePerIp"`
	BytesPerIP       *pByteRate `json:"bytesPerIp"`
	DuplicateWindow  pDur       `json:"duplicateWindow"`
	Links            *struct {
		Kinds pKinds `json:"kinds"`
	} `json:"links"`
	Fanout *struct {
		Kinds      pKinds `json:"kinds"`
		MaxThreads int    `json:"maxThreads"`
		Window     pDur   `json:"window"`
	} `json:"fanout"`
}

type WriteEphemeral struct {
	Kinds      pKinds     `json:"kinds"`
	MaxSize    pSize      `json:"maxSize"`
	RatePerIP  *pRate     `json:"ratePerIp"`
	BytesPerIP *pByteRate `json:"bytesPerIp"`
	DryRun     bool       `json:"dryRun"`
}

// ReadPolicyConf is read-gate's config (packages/relay-policy/cmd/read-gate).
type ReadPolicyConf struct {
	DryRun bool `json:"dryRun"`
	Bulk   *struct {
		BurstBytes         int64 `json:"burstBytes"`
		PerMinuteBytes     int64 `json:"perMinuteBytes"`
		RefuseAnonymousAll bool  `json:"refuseAnonymousAll"`
		DryRun             bool  `json:"dryRun"`
	} `json:"bulk"`
	Tor *struct {
		RequireTier bool `json:"requireTier"`
		DryRun      bool `json:"dryRun"`
	} `json:"tor"`
	Metered *struct {
		Kinds       pKinds `json:"kinds"`
		BytesPerSat int64  `json:"bytesPerSat"`
		DryRun      bool   `json:"dryRun"`
	} `json:"metered"`
	Tiers []struct {
		Name     string     `json:"name"`
		Match    *tierMatch `json:"match"`
		Firehose bool       `json:"firehose"`
		Bulk     bool       `json:"bulk"`
	} `json:"tiers"`
}

// RetentionConf is retention's config (packages/relay-policy/cmd/retention).
type RetentionConf struct {
	// Budget is the target size of data.mdb, indexes included; Ratio is
	// data.mdb bytes per byte of event JSON, which turns it into events.
	Budget  pSize   `json:"budget"`
	Ratio   float64 `json:"ratio"`
	DryRun  bool    `json:"dryRun"`
	Classes []struct {
		Name     string   `json:"name"`
		Who      []string `json:"who"`
		Kinds    pKinds   `json:"kinds"`
		Floor    string   `json:"floor"`
		Cap      string   `json:"cap"`
		Priority int      `json:"priority"`
		Rule     string   `json:"rule"`
	} `json:"classes"`
	// Tiers name the owner classes in `who`: the write policy's, by default.
	Tiers []struct {
		Name  string     `json:"name"`
		Match *tierMatch `json:"match"`
	} `json:"tiers"`
}

// tierMatch selects web-of-trust snapshot rows (relay-policy's tiers.Match).
type tierMatch struct {
	Hop      *int    `json:"hop"`
	Status   *string `json:"status"`
	TopByPPR *int    `json:"topByPpr"`
}

// pSize is a byte count: a number, or a string like "256k" (decimal units),
// as relay-policy's tiers.Bytes.
type pSize int64

func (b *pSize) UnmarshalJSON(data []byte) error {
	var n int64
	if err := json.Unmarshal(data, &n); err == nil {
		*b = pSize(n)
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("size: want a number or a string like \"5M\"")
	}
	t := strings.TrimSuffix(strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", "")), "B")
	mult := 1.0
	for _, u := range []struct {
		suffix string
		mult   float64
	}{{"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"T", 1e12}} {
		if strings.HasSuffix(t, u.suffix) {
			t, mult = strings.TrimSuffix(t, u.suffix), u.mult
			break
		}
	}
	f, err := strconv.ParseFloat(t, 64)
	if err != nil || f < 0 {
		return fmt.Errorf("size %q: want a number with an optional unit K, M, G or T", s)
	}
	*b = pSize(f * mult)
	return nil
}

// pDur is a Go duration, or days like "3d", as tiers.Duration.
type pDur time.Duration

func (d *pDur) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("duration: want a string like \"72h\" or \"3d\"")
	}
	v, err := parseDur(s)
	*d = pDur(v)
	return err
}

func parseDur(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		f, err := strconv.ParseFloat(n, 64)
		if err != nil || f < 0 {
			return 0, fmt.Errorf("duration %q", s)
		}
		return time.Duration(f * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("duration %q", s)
	}
	return d, nil
}

// pKinds is a list of kinds and "lo-hi" ranges, or "*", as tiers.Kinds.
type pKinds [][2]int

const maxKind = math.MaxInt32

func (k *pKinds) UnmarshalJSON(data []byte) error {
	var items []json.RawMessage
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("kinds: want a list")
	}
	*k = nil
	for _, it := range items {
		var n int
		if err := json.Unmarshal(it, &n); err == nil {
			*k = append(*k, [2]int{n, n})
			continue
		}
		var s string
		if err := json.Unmarshal(it, &s); err != nil {
			return fmt.Errorf("kinds: %s is neither a number nor a string", it)
		}
		if s == "*" {
			*k = append(*k, [2]int{0, maxKind})
			continue
		}
		lo, hi, ok := strings.Cut(s, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := a, error(nil)
		if ok {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 0 || b < a {
			return fmt.Errorf("kinds: bad range %q", s)
		}
		*k = append(*k, [2]int{a, b})
	}
	return nil
}

func (k pKinds) all() bool {
	for _, r := range k {
		if r[0] == 0 && r[1] == maxKind {
			return true
		}
	}
	return false
}

type pRate struct {
	PerMinute float64 `json:"perMinute"`
	Burst     float64 `json:"burst"`
}

type pByteRate struct {
	PerMinute pSize `json:"perMinute"`
	Burst     pSize `json:"burst"`
}

func (p *PoliciesConfig) normalize() error {
	if p.Intro != "" {
		if _, err := os.Stat(p.Intro); err != nil {
			return fmt.Errorf("policies.intro: %w", err)
		}
	}
	if w := p.Write; w != nil && len(w.Tiers) == 0 {
		return fmt.Errorf("policies.write: no tiers")
	}
	if r := p.Retention; r != nil {
		for i, c := range r.Classes {
			for _, a := range []string{c.Floor, c.Cap} {
				if a != "" && a != "forever" {
					if _, err := parseDur(a); err != nil {
						return fmt.Errorf("policies.retention.classes[%d]: %w", i, err)
					}
				}
			}
		}
	}
	return nil
}

// empty: nothing to show, so no page and no nav link.
func (p *PoliciesConfig) empty() bool {
	return p == nil || p.Intro == "" && p.Write == nil && p.Read == nil && p.Retention == nil
}

// The view: everything worded in Go, so the template only lays it out.

type PoliciesView struct {
	Intro     any // template.HTML, set by the server
	Write     *WriteView
	Read      *ReadView
	Retention *RetentionView
	WoT       bool // link to the /wot lookup
	// Anchors are the rule ids on the page (rule-<reason>), for links from
	// the status page's write decisions.
	Anchors map[string]bool
}

// Rule is one line of a list. ID is its anchor (rule-<strfry-policy
// reason>), "" for none; Measured marks a rule under a dry run; More links a
// page with the rest.
type Rule struct {
	ID, Title, Text, More string
	Measured              bool
}

type KindChip struct {
	Label, Name string
}

type WriteView struct {
	DryRun    bool
	Classes   []WriteClass
	Everyone  []Rule
	Strangers []Rule
	Ephemeral []Rule
}

type WriteClass struct {
	Name, Who string
	AnyKind   bool
	Kinds     []KindChip
	DenyKinds []KindChip
	MaxSize   string
	// Rate and Bytes are the sustained rate ("120 a minute"), RateBurst and
	// BytesBurst its burst ("bursts of 600"); "" without a limit.
	Rate, RateBurst   string
	Bytes, BytesBurst string
	Backdate          string
	Mentions          string
}

type ReadView struct {
	DryRun  bool
	Classes []ReadClass
	Rules   []Rule
}

type ReadClass struct {
	Name, Who        string
	Firehose, Budget string
}

type RetentionView struct {
	DryRun bool
	Budget string
	// EventData is Budget in event JSON, "" without a ratio.
	EventData string
	// Rules: whose an event is, and what goes whatever the classes say.
	Rules   []Rule
	Classes []RetentionClass
}

type RetentionClass struct {
	Name, Who string
	AnyKind   bool
	Kinds     []KindChip
	Floor     string
	Cap       string
	// Priority: the number, or "—" for a rule class, which the budget
	// never cuts.
	Priority string
}

func buildPolicies(p *PoliciesConfig) *PoliciesView {
	v := &PoliciesView{Anchors: map[string]bool{}}
	if p.Write != nil {
		v.Write = buildWrite(p.Write)
		for _, rs := range [][]Rule{v.Write.Everyone, v.Write.Strangers, v.Write.Ephemeral} {
			for _, r := range rs {
				if r.ID != "" {
					v.Anchors[r.ID] = true
				}
			}
		}
		// The table's columns.
		for _, id := range []string{"kind", "size", "rate-author", "bytes-author", "backdated", "hellthread"} {
			v.Anchors[id] = true
		}
	}
	if p.Read != nil {
		v.Read = buildRead(p.Read)
	}
	if p.Retention != nil {
		v.Retention = buildRetention(p.Retention)
	}
	return v
}

func buildWrite(w *WritePolicyConf) *WriteView {
	v := &WriteView{DryRun: w.DryRun}
	for _, t := range w.Tiers {
		v.Classes = append(v.Classes, writeClass(t, t.Name, matchWho(t.Match)))
	}
	s := w.Strangers
	v.Classes = append(v.Classes, writeClass(s.WriteLimits, "Strangers", "Keys outside the web of trust"))

	if w.MaxFuture > 0 {
		v.Everyone = append(v.Everyone, Rule{ID: "future", Title: "Dated in the future",
			Text: "Events dated more than " + fmtDur(time.Duration(w.MaxFuture)) + " ahead of the relay's clock are refused."})
	}
	if w.BlockScriptURIs {
		v.Everyone = append(v.Everyone, Rule{ID: "script-uri", Title: "Script links",
			Text: "Events carrying a javascript: or vbscript: link are refused, whoever sends them: they attack clients, and keys get stolen."})
	}
	v.Everyone = append(v.Everyone, Rule{ID: "denied", Title: "Blocked keys",
		Text: "Keys the operator has blocked, and keys whose private key is known to have leaked, can't publish here."})

	inbox := []string{}
	for _, t := range w.Tiers {
		if t.Inbox {
			inbox = append(inbox, t.Name)
		}
	}
	to := "this relay's members"
	if len(inbox) > 0 {
		to = "keys in " + joinAnd(inbox)
	}
	if s.RequireAddressed {
		text := "Strangers' events must mention or reply to " + to + "."
		if len(s.OwnKinds) > 0 {
			text += " Their own " + kindsText(s.OwnKinds) + " are accepted without."
		}
		v.Strangers = append(v.Strangers, Rule{ID: "not-addressed", Title: "Addressed to the community", Text: text})
	}
	if s.RatePerIP != nil {
		v.Strangers = append(v.Strangers, Rule{ID: "rate-ip", Title: "Events per address",
			Text: "All strangers' events from one IP address (or IPv6 /64) together: " + fmtRate(s.RatePerIP, "events") + ", however many keys send them."})
	}
	if s.BytesPerIP != nil {
		v.Strangers = append(v.Strangers, Rule{ID: "bytes-ip", Title: "Data per address",
			Text: "All strangers' events from one IP address (or IPv6 /64) together: " + fmtByteRate(s.BytesPerIP) + "."})
	}
	if s.DuplicateWindow > 0 {
		v.Strangers = append(v.Strangers, Rule{ID: "duplicate", Title: "Repeated text",
			Text: "Text of 20 characters or more that a stranger already sent within " + fmtDur(time.Duration(s.DuplicateWindow)) +
				" is dropped: the client is told OK, and the event isn't stored."})
	}
	if f := s.Fanout; f != nil {
		v.Strangers = append(v.Strangers, Rule{ID: "fanout", Title: "Replies in many threads",
			Text: fmt.Sprintf("A stranger's replies and mentions (%s) addressed to %s may reach at most %d threads per %s.",
				kindsText(f.Kinds), to, f.MaxThreads, fmtDurSingular(time.Duration(f.Window)))})
	}
	if l := s.Links; l != nil {
		v.Strangers = append(v.Strangers, Rule{ID: "link-unknown", Title: "Links from new accounts",
			Text: "A reply or mention (" + kindsText(l.Kinds) + ") addressed to " + to + " that carries a link (not media) needs its author to have published a relay list (NIP-65) or sent a zap. " +
				"The relay looks up keys it refuses, so a retry a minute later usually passes."})
	}

	if e := w.Ephemeral; e != nil && len(e.Kinds) > 0 {
		v.Ephemeral = append(v.Ephemeral, Rule{Title: "Who",
			Text: "Ephemeral events of kinds " + rangesText(e.Kinds) + " are relayed for anyone, web of trust or not, and never stored. " +
				"They're limited by IP address (or IPv6 /64), not by key: the apps that use them make keys as they go."})
		v.Ephemeral = append(v.Ephemeral, Rule{ID: "size", Title: "Size", Text: "At most " + humanBytes(int(e.MaxSize)) + " each."})
		if e.BytesPerIP != nil {
			v.Ephemeral = append(v.Ephemeral, Rule{ID: "bytes-ip", Title: "Data per address", Text: fmtByteRate(e.BytesPerIP) + "."})
		}
		if e.RatePerIP != nil {
			v.Ephemeral = append(v.Ephemeral, Rule{ID: "rate-ip", Title: "Events per address", Text: fmtRate(e.RatePerIP, "events") + ".", Measured: e.DryRun})
		}
	}
	// Anchors go on the first rule with an id; the ephemeral section repeats
	// rate-ip and bytes-ip from the strangers' list, and size from the table.
	seen := map[string]bool{"size": true}
	for _, rs := range []*[]Rule{&v.Everyone, &v.Strangers, &v.Ephemeral} {
		for i := range *rs {
			r := &(*rs)[i]
			if r.ID == "" {
				continue
			}
			if seen[r.ID] {
				r.ID = ""
				continue
			}
			seen[r.ID] = true
		}
	}
	return v
}

func writeClass(l WriteLimits, name, who string) WriteClass {
	c := WriteClass{Name: name, Who: who, MaxSize: humanBytes(int(l.MaxSize)), Rate: "No limit", Bytes: "No limit",
		Backdate: "No limit", Mentions: "No limit"}
	if l.Kinds.all() {
		c.AnyKind = true
	} else {
		c.Kinds = kindChips(l.Kinds)
	}
	c.DenyKinds = kindChips(l.DenyKinds)
	if l.Rate != nil {
		c.Rate, c.RateBurst = fmtNum(l.Rate.PerMinute)+" a minute", "bursts of "+fmtNum(l.Rate.Burst)
	}
	if l.Bytes != nil {
		c.Bytes, c.BytesBurst = humanBytes(int(l.Bytes.PerMinute))+" a minute", "bursts of "+humanBytes(int(l.Bytes.Burst))
	}
	if l.MaxBackdate > 0 {
		c.Backdate = fmtDur(time.Duration(l.MaxBackdate))
	}
	if l.MaxPTags > 0 {
		c.Mentions = strconv.Itoa(l.MaxPTags)
	}
	return c
}

func buildRead(r *ReadPolicyConf) *ReadView {
	v := &ReadView{DryRun: r.DryRun}
	var firehose, exempt []string
	for _, t := range r.Tiers {
		c := ReadClass{Name: t.Name, Who: matchWho(t.Match), Firehose: "Kept open", Budget: "Own budget"}
		if !t.Firehose {
			c.Firehose = "Ended at EOSE"
		} else {
			firehose = append(firehose, t.Name)
		}
		if t.Bulk {
			c.Budget = "Exempt"
			exempt = append(exempt, t.Name)
		}
		if r.Bulk == nil {
			c.Budget = "No budget"
		}
		v.Classes = append(v.Classes, c)
	}
	shared := "Shared per address"
	if r.Bulk == nil {
		shared = "No budget"
	}
	v.Classes = append(v.Classes,
		ReadClass{Name: "Strangers", Who: "Authenticated with a key outside the web of trust", Firehose: "Ended at EOSE", Budget: shared},
		ReadClass{Name: "Anonymous", Who: "Not authenticated", Firehose: "Ended at EOSE", Budget: shared})

	v.Rules = append(v.Rules, Rule{Title: "Authentication",
		Text: "Every connection is asked to authenticate with a key (NIP-42 AUTH). Clients that don't can still read, within the limits below."})
	fh := "A subscription to every kind (a filter without kinds, authors, ids or tags) that stays open after the stored events (EOSE) is ended there"
	if len(firehose) > 0 {
		fh += ", except for keys in " + joinAnd(firehose)
	}
	v.Rules = append(v.Rules, Rule{Title: "Firehoses", Measured: r.DryRun,
		Text: fh + ". Subscriptions to some kinds, authors or tags stay open."})
	if b := r.Bulk; b != nil {
		text := "Reading through stored events without naming ids, authors or a tag, which is how crawlers page through a relay, draws on a budget per IP address (or IPv6 /64): " +
			humanBytes(int(b.BurstBytes)) + " at once, refilled at " + humanBytes(int(b.PerMinuteBytes)) + " a minute. " +
			"Over it, the subscription is closed as rate-limited until a quarter of the budget has refilled. Anonymous and stranger connections from one address share it"
		if len(exempt) > 0 {
			text += "; keys in " + joinAnd(exempt) + " are exempt"
		}
		text += "; other keys in the web of trust have a budget of their own. Sync with negentropy (NIP-77) instead."
		v.Rules = append(v.Rules, Rule{Title: "Bulk reads", Text: text, Measured: b.DryRun})
		if b.RefuseAnonymousAll {
			v.Rules = append(v.Rules, Rule{Title: "Everything, anonymously", Measured: b.DryRun,
				Text: "A request for every event without authenticating is refused (CLOSED auth-required)."})
		}
	}
	if t := r.Tor; t != nil {
		text := "Over the onion address every read needs authentication"
		if t.RequireTier {
			text += ", with a key in the web of trust"
		}
		text += ". Tor readers can't be told apart by address, so they share one bulk budget."
		v.Rules = append(v.Rules, Rule{Title: "Tor", Text: text, Measured: t.DryRun})
	}
	if m := r.Metered; m != nil && len(m.Kinds) > 0 {
		// read-gate's cmd/read-gate/metered.go: every key in a tier is
		// exempt, whatever the tier's bulk setting.
		var tiers []string
		for _, t := range r.Tiers {
			tiers = append(tiers, t.Name)
		}
		text := "Reading events of " + namedKinds(m.Kinds) + " costs 1 sat per " + humanBytes(int(m.BytesPerSat)) + ", paid ahead with ecash. " +
			"They cost the relay most to send: each one written goes out to many listeners. Publishing them is free"
		if len(tiers) > 0 {
			text += ", and keys in " + joinAnd(tiers) + " read them free"
		}
		text += ". Without credit they aren't delivered; other kinds are."
		if m.DryRun {
			text += " For now this is only measured: everyone gets them, and nobody pays."
		}
		v.Rules = append(v.Rules, Rule{ID: "metered", Title: "Metered kinds", Text: text, Measured: m.DryRun})
	}
	return v
}

// namedKinds: "kinds 25050 (WebRTC Signaling) and 21421 (OpenTune Connect)",
// naming the kinds the registry (or gen-kinds.py) knows.
func namedKinds(k pKinds) string {
	var parts []string
	for _, r := range k {
		if r[0] != r[1] {
			parts = append(parts, rangeLabel(r))
			continue
		}
		p := strconv.Itoa(r[0])
		if n, ok := kindNames[r[0]]; ok {
			p += " (" + n + ")"
		}
		parts = append(parts, p)
	}
	if len(parts) == 1 {
		return "kind " + parts[0]
	}
	return "kinds " + joinAnd(parts)
}

func buildRetention(r *RetentionConf) *RetentionView {
	v := &RetentionView{DryRun: r.DryRun}
	if r.Budget > 0 {
		v.Budget = humanBytes(int(r.Budget))
		if r.Ratio > 0 {
			v.EventData = approxBytes(float64(r.Budget) / r.Ratio)
		}
	}
	// retention's Owners (cmd/retention/classify.go).
	v.Rules = []Rule{
		{Title: "Whose an event is",
			Text: "Its author's, except a gift wrap (kind 1059), which is its recipients': its author is a throwaway key. " +
				"A zap receipt (9735) is the zapped person's and the sender's, since a lightning service signs it, and a direct message (4) is its author's and its recipients'. " +
				"When an event is several people's, the best placed of them decides."},
		{Title: "Blocked keys",
			Text: "Events by keys the operator has blocked are deleted, however old."},
	}
	tierWho := map[string]string{}
	var tierNames []string
	for _, t := range r.Tiers {
		tierWho[t.Name] = matchWho(t.Match)
		tierNames = append(tierNames, t.Name)
	}
	for i, c := range r.Classes {
		rc := RetentionClass{Name: c.Name, Priority: strconv.Itoa(c.Priority), Floor: "—", Cap: "Forever",
			Who: retentionWho(c.Who, tierWho, tierNames)}
		if rc.Who == "" {
			rc.Who = "Anyone"
			if i > 0 {
				// First match wins: everyone the classes above didn't take.
				rc.Who = "Everyone else"
			}
		}
		if c.Kinds.all() || len(c.Kinds) == 0 {
			rc.AnyKind = true
		} else {
			rc.Kinds = kindChips(c.Kinds)
		}
		switch {
		case c.Rule == "nip69":
			// retention's keepNIP69Order.
			rc.Priority = "—"
			rc.Cap = "Cancelled or expired: 2 days. Filled: 30 days. In progress: 7 days. " +
				"Open: until a day past its expiry, or 90 days without one. " +
				"Any order a week past its expiration tag is deleted."
		case c.Rule != "":
			rc.Priority = "—"
			rc.Floor, rc.Cap = "By rule "+c.Rule, ""
		default:
			if c.Floor != "" {
				rc.Floor = fmtAge(c.Floor)
			}
			if c.Cap != "" {
				rc.Cap = fmtAge(c.Cap)
			}
		}
		v.Classes = append(v.Classes, rc)
	}
	return v
}

// retentionWho words a class's owners with the Publishing table's
// descriptions, "" for no owners (anyone). Owners are tiers, "untiered" (in
// the snapshot, in no tier) and "stranger", in that order.
func retentionWho(who []string, tierWho map[string]string, tierNames []string) string {
	if len(who) == 0 {
		return ""
	}
	in := map[string]bool{}
	for _, w := range who {
		in[w] = true
	}
	all := in["untiered"]
	for _, t := range tierNames {
		all = all && in[t]
	}
	var parts []string
	if all {
		parts = append(parts, "anyone in the web of trust")
	} else {
		for _, t := range tierNames {
			if in[t] {
				parts = append(parts, lowerFirst(tierWho[t]))
			}
		}
		if in["untiered"] {
			parts = append(parts, "other keys in the web of trust")
		}
	}
	if in["stranger"] {
		parts = append(parts, "keys outside the web of trust")
	}
	// Owners the tiers don't name (the config check rules them out).
	for _, w := range who {
		if _, ok := tierWho[w]; !ok && w != "untiered" && w != "stranger" {
			parts = append(parts, w)
		}
	}
	// A serial comma when a part has an "and" of its own: "the operator and
	// the keys they pin, and keys the operator follows".
	if len(parts) > 1 && strings.Contains(strings.Join(parts, " "), " and ") {
		return upperFirst(strings.Join(parts[:len(parts)-1], ", ") + ", and " + parts[len(parts)-1])
	}
	return upperFirst(joinAnd(parts))
}

// matchWho describes a tier's snapshot match. Hop 0 is the snapshot's root,
// the operator, and any keys the snapshot puts beside it.
func matchWho(m *tierMatch) string {
	if m == nil {
		return "Keys the operator lists"
	}
	var s string
	if m.Hop != nil {
		switch *m.Hop {
		case 0:
			s = "The operator and the keys they pin"
		case 1:
			s = "Keys the operator follows"
		case 2:
			s = "Follows of the operator's follows"
		default:
			s = fmt.Sprintf("Keys %d follows away from the operator", *m.Hop)
		}
	} else {
		s = "Keys in the web of trust"
	}
	if m.Status != nil {
		switch *m.Status {
		case "active":
			s += ", followed widely enough to be crawled"
		case "inactive":
			s += ", not followed widely enough to be crawled"
		default:
			s += ", marked " + *m.Status
		}
	}
	if m.TopByPPR != nil {
		s += fmt.Sprintf(", the %d best ranked", *m.TopByPPR)
	}
	return s
}

func kindChips(k pKinds) []KindChip {
	var out []KindChip
	for _, r := range k {
		if r[0] == r[1] {
			out = append(out, KindChip{Label: strconv.Itoa(r[0]), Name: kindName(r[0])})
		} else {
			out = append(out, KindChip{Label: rangeLabel(r), Name: rangeName(r)})
		}
	}
	return out
}

func rangeLabel(r [2]int) string {
	if r[1] == maxKind {
		return strconv.Itoa(r[0]) + "+"
	}
	return fmt.Sprintf("%d–%d", r[0], r[1])
}

func rangeName(r [2]int) string {
	switch {
	case r[0] >= 20000 && r[1] <= 29999:
		return "Ephemeral"
	case r[0] >= 10000 && r[1] <= 19999:
		return "Replaceable"
	case r[0] >= 30000 && r[1] <= 39999:
		return "Addressable"
	}
	return "Kinds " + rangeLabel(r)
}

// kindsText names a few kinds in a sentence: "1, 1111 and 1244".
func kindsText(k pKinds) string {
	if k.all() {
		return "any kind"
	}
	var parts []string
	for _, r := range k {
		if r[0] == r[1] {
			parts = append(parts, strconv.Itoa(r[0]))
		} else {
			parts = append(parts, rangeLabel(r))
		}
	}
	return "kinds " + joinAnd(parts)
}

func rangesText(k pKinds) string {
	return strings.TrimPrefix(kindsText(k), "kinds ")
}

func joinAnd(xs []string) string {
	switch len(xs) {
	case 0:
		return ""
	case 1:
		return xs[0]
	}
	return strings.Join(xs[:len(xs)-1], ", ") + " and " + xs[len(xs)-1]
}

// lowerFirst: "Keys the operator follows" -> "keys the operator follows".
func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func plural(n int64, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// fmtDur: "15 minutes", "1 hour", "30 days".
func fmtDur(d time.Duration) string {
	switch {
	case d >= 24*time.Hour && d%(24*time.Hour) == 0:
		return plural(int64(d/(24*time.Hour)), "day")
	case d >= time.Hour && d%time.Hour == 0:
		return plural(int64(d/time.Hour), "hour")
	case d >= time.Minute && d%time.Minute == 0:
		return plural(int64(d/time.Minute), "minute")
	}
	return d.String()
}

// fmtDurSingular: "hour" for one, "6 hours" otherwise ("per hour").
func fmtDurSingular(d time.Duration) string {
	s := fmtDur(d)
	if n, ok := strings.CutPrefix(s, "1 "); ok {
		return n
	}
	return s
}

func fmtAge(a string) string {
	if a == "forever" {
		return "Forever"
	}
	d, _ := parseDur(a)
	return fmtDur(d)
}

func fmtNum(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// fmtRate: "120 a minute, bursts of 600"; with a noun, "120 events a minute, …".
func fmtRate(r *pRate, noun string) string {
	if noun != "" {
		noun += " "
	}
	return fmt.Sprintf("%s %sa minute, bursts of %s", fmtNum(r.PerMinute), noun, fmtNum(r.Burst))
}

func fmtByteRate(r *pByteRate) string {
	return fmt.Sprintf("%s a minute, bursts of %s", humanBytes(int(r.PerMinute)), humanBytes(int(r.Burst)))
}
