package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"nix-relay/relay-policy/payload"
	"nix-relay/relay-policy/signals"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// Request is one line strfry writes to the plugin.
type Request struct {
	Type       string          `json:"type"`
	Event      json.RawMessage `json:"event"`
	ReceivedAt int64           `json:"receivedAt"`
	SourceType string          `json:"sourceType"` // IP4, IP6, Import, Stream, Sync
	SourceInfo string          `json:"sourceInfo"` // the address for IP4/IP6
	Authed     string          `json:"authed"`
}

// Event: strfry has checked the id and signature before the plugin sees it.
type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
}

// Response is one line back to strfry.
type Response struct {
	ID     string `json:"id"`
	Action string `json:"action"` // accept, reject, shadowReject
	Msg    string `json:"msg,omitempty"`
}

// Decision is what the policy concluded, before dry-run turns it into an
// accept.
type Decision struct {
	Action string // accept, reject, shadowReject
	Msg    string // NIP-01 prefixed, sent to the client
	Reason string // short label for metrics and logs
	Class  string // tier name, "stranger", "ephemeral", "ours", "denied"
	// Dry: a refusal under a dry run of its own (ephemeral.dryRun, which
	// covers ratePerIp only): counted and logged as dry, then accepted.
	Dry bool
	// Eph describes a hosted ephemeral event, for the per-kind metrics.
	Eph *EphStat
}

// EphStat is a hosted ephemeral event: its kind, its author's class (a tier
// name or "stranger") and its size.
type EphStat struct {
	Kind   int
	Author string
	Size   int
}

type Policy struct {
	Cfg    *Config
	Limits []Limits // per tier, in Config.Tiers order
	Store  *tiers.Store

	authorRate, authorBytes []*buckets // per tier
	strangerAuthor,
	strangerIP,
	strangerAuthorBytes,
	strangerIPBytes,
	ephemeralIP,
	ephemeralIPBytes *buckets
	dups *seen
	fan  *threads

	// Signals is the real-user key set for Strangers.Links (nil when off);
	// Queue asks relay-signals to look up refused keys (nil: no lookups, as
	// in replays).
	Signals *signals.Store
	Queue   *signals.Queue
}

func NewPolicy(cfg *Config, limits []Limits, store *tiers.Store) *Policy {
	p := &Policy{
		Cfg: cfg, Limits: limits, Store: store,
		strangerAuthor: newBuckets(), strangerIP: newBuckets(), ephemeralIP: newBuckets(),
		strangerAuthorBytes: newBuckets(), strangerIPBytes: newBuckets(), ephemeralIPBytes: newBuckets(),
		dups: newSeen(), fan: newThreads(),
	}
	if l := cfg.Strangers.Links; l != nil {
		p.Signals = signals.NewStore(l.SignalsFile)
		p.Signals.Reload()
	}
	for range limits {
		p.authorRate = append(p.authorRate, newBuckets())
		p.authorBytes = append(p.authorBytes, newBuckets())
	}
	return p
}

func accept(class string) Decision { return Decision{Action: "accept", Reason: "ok", Class: class} }

func reject(class, reason, msg string, args ...any) Decision {
	return Decision{Action: "reject", Reason: reason, Class: class, Msg: fmt.Sprintf(msg, args...)}
}

// takeBytes spends size from key's budget in b; a nil budget, or no key (an
// unknown address, as in replays), passes.
func takeBytes(b *buckets, key string, r *ByteRate, size tiers.Bytes, now int64) (bool, int64) {
	if r == nil || key == "" {
		return true, 0
	}
	return b.takeBytes(key, r, size, now)
}

func isEphemeral(kind int) bool { return kind >= 20000 && kind < 30000 }

// hellthreadApplies: regular events only. Kind 3 and the replaceable and
// addressable lists (follows, mutes, follow sets, starter packs) are p tags by
// design.
func hellthreadApplies(kind int) bool {
	return kind != 3 && kind < 10000
}

// Decide judges one request. Order: bans, script URIs, then events that are ours
// (Import, Stream, Sync), clock, ephemeral kinds, then the author's class.
func (p *Policy) Decide(req *Request) (Decision, *Event) {
	var ev Event
	if err := json.Unmarshal(req.Event, &ev); err != nil {
		return reject("?", "malformed", "invalid: malformed event"), nil
	}
	pk, err := snapshot.ParsePubkey(ev.Pubkey)
	if err != nil {
		return reject("?", "malformed", "invalid: malformed pubkey"), &ev
	}
	tab := p.Store.Table()
	ti, why := tab.Lookup(pk)
	if why == tiers.Denied || why == tiers.Leaked {
		return reject("denied", why.String(), "blocked: %s%s", why, p.Cfg.LookupHint()), &ev
	}
	if p.Cfg.BlockScriptURIs && payload.InEvent(ev.Content, ev.Tags) {
		return reject(className(tab, ti), "script-uri", "blocked: script URIs (javascript:) are not accepted"), &ev
	}
	if req.SourceType != "IP4" && req.SourceType != "IP6" {
		return accept("ours"), &ev
	}
	now := req.ReceivedAt
	ip := ipKey(req.SourceInfo)
	if ev.CreatedAt > now+p.Cfg.MaxFuture.Seconds() {
		return reject(className(tab, ti), "future", "invalid: created_at is too far in the future"), &ev
	}
	size := tiers.Bytes(len(req.Event))

	if isEphemeral(ev.Kind) && p.Cfg.Ephemeral.Kinds.Has(ev.Kind) {
		e := &p.Cfg.Ephemeral
		d := accept("ephemeral")
		// The size cap is enforced even under ephemeral.dryRun: strfry's
		// events.maxEventSize is raised to the largest tier's maxSize
		// (modules/write-policy.nix), so this is the only cap these kinds
		// have, and throwaway keys must not get the tiers' room.
		if size > e.MaxSize {
			d = reject("ephemeral", "size", "invalid: event of %s is over the %s limit for kind %d", size, e.MaxSize, ev.Kind)
		} else if ok, wait := takeBytes(p.ephemeralIPBytes, ip, e.BytesPerIP, size, now); !ok {
			d = reject("ephemeral", "bytes-ip", "rate-limited: too much ephemeral data from your address (retry in %d s)", wait)
		} else if e.RatePerIP != nil && ip != "" {
			if ok, wait := p.ephemeralIP.take(ip, e.RatePerIP, now); !ok {
				d = reject("ephemeral", "rate-ip", "rate-limited: too many ephemeral events from your address (retry in %d s)", wait)
				d.Dry = e.DryRun
			}
		}
		d.Eph = &EphStat{Kind: ev.Kind, Author: className(tab, ti), Size: int(size)}
		return d, &ev
	}

	if ti >= 0 {
		return p.decideTier(ti, &ev, size, now), &ev
	}
	return p.decideStranger(tab, why, ip, &ev, size, now), &ev
}

// ipKey is the address limits are counted by: the IPv4 address, or the /64
// of an IPv6 one (a host gets a whole /64). "" when unknown (replays).
func ipKey(s string) string {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return s
	}
	a = a.Unmap()
	if a.Is6() {
		pfx, _ := a.Prefix(64)
		return pfx.String()
	}
	return a.String()
}

func className(tab *tiers.Table, ti int) string {
	if ti < 0 {
		return "stranger"
	}
	return tab.Name(ti)
}

// common applies a class's kind, size, backdate and hellthread limits.
func (p *Policy) common(class string, l *Limits, ev *Event, size tiers.Bytes, now int64) (Decision, bool) {
	if size > l.MaxSize {
		return reject(class, "size", "invalid: event of %s is over this relay's %s limit for you%s", size, l.MaxSize, p.Cfg.LookupHint()), false
	}
	if l.MaxBackdate > 0 && ev.CreatedAt < now-l.MaxBackdate.Seconds() {
		return reject(class, "backdated", "invalid: created_at is too far in the past"), false
	}
	if l.MaxPTags > 0 && hellthreadApplies(ev.Kind) {
		if n := countTags(ev, "p"); n > l.MaxPTags {
			return reject(class, "hellthread", "blocked: %d p tags, the limit is %d", n, l.MaxPTags), false
		}
	}
	return Decision{}, true
}

func (p *Policy) decideTier(ti int, ev *Event, size tiers.Bytes, now int64) Decision {
	l := &p.Limits[ti]
	if !l.Kinds.Has(ev.Kind) || l.DenyKinds.Has(ev.Kind) {
		return reject(l.Name, "kind", "blocked: kind %d is not accepted here", ev.Kind)
	}
	if d, ok := p.common(l.Name, l, ev, size, now); !ok {
		return d
	}
	if l.Rate != nil {
		if ok, wait := p.authorRate[ti].take(ev.Pubkey, l.Rate, now); !ok {
			return reject(l.Name, "rate-author", "rate-limited: slow down (retry in %d s)", wait)
		}
	}
	if ok, wait := takeBytes(p.authorBytes[ti], ev.Pubkey, l.Bytes, size, now); !ok {
		return reject(l.Name, "bytes-author", "rate-limited: too much data from you (retry in %d s)", wait)
	}
	return accept(l.Name)
}

func (p *Policy) decideStranger(tab *tiers.Table, why tiers.Reason, ip string, ev *Event, size tiers.Bytes, now int64) Decision {
	s := &p.Cfg.Strangers
	own := s.OwnKinds.Has(ev.Kind)
	if (!own && !s.Kinds.Has(ev.Kind)) || s.DenyKinds.Has(ev.Kind) {
		return reject("stranger", "kind", "blocked: kind %d is not accepted from outside this relay's web of trust%s", ev.Kind, p.Cfg.LookupHint())
	}
	if d, ok := p.common("stranger", &s.Limits, ev, size, now); !ok {
		return d
	}
	var targets []string
	if (s.RequireAddressed && !own) || s.Links != nil || s.Fanout != nil {
		targets = p.targets(tab, ev)
	}
	if s.RequireAddressed && !own && len(targets) == 0 {
		msg := "blocked: only events addressed to this relay's community are accepted from outside its web of trust" + p.Cfg.LookupHint()
		if why == tiers.NoSnapshot {
			msg = "restricted: web of trust not loaded yet, try again later"
		}
		return reject("stranger", "not-addressed", "%s", msg)
	}
	if s.Rate != nil {
		if ok, wait := p.strangerAuthor.take(ev.Pubkey, s.Rate, now); !ok {
			return reject("stranger", "rate-author", "rate-limited: slow down (retry in %d s)", wait)
		}
	}
	if s.RatePerIP != nil && ip != "" {
		if ok, wait := p.strangerIP.take(ip, s.RatePerIP, now); !ok {
			return reject("stranger", "rate-ip", "rate-limited: too many events from your address (retry in %d s)", wait)
		}
	}
	if ok, wait := takeBytes(p.strangerAuthorBytes, ev.Pubkey, s.Bytes, size, now); !ok {
		return reject("stranger", "bytes-author", "rate-limited: too much data from you (retry in %d s)", wait)
	}
	if ok, wait := takeBytes(p.strangerIPBytes, ip, s.BytesPerIP, size, now); !ok {
		return reject("stranger", "bytes-ip", "rate-limited: too much data from your address (retry in %d s)", wait)
	}
	if f := s.Fanout; f != nil && len(targets) > 0 && f.Kinds.Has(ev.Kind) {
		if !p.fan.add(ev.Pubkey, threadOf(ev), f.MaxThreads, f.Window.Seconds(), now) {
			return reject("stranger", "fanout", "rate-limited: replies in too many threads of this relay's members, try again later")
		}
	}
	if l := s.Links; l != nil && len(targets) > 0 && l.Kinds.Has(ev.Kind) && payload.HasLink(ev.Content, ev.Tags) {
		pk, _ := snapshot.ParsePubkey(ev.Pubkey)
		if !p.Signals.Set().Has(pk) {
			if p.Queue != nil {
				p.Queue.Ask(ev.Pubkey)
			}
			return reject("stranger", "link-unknown", "restricted: links in replies to this relay's members from new accounts need a relay list (NIP-65); try again in a minute")
		}
	}
	if s.DuplicateWindow > 0 && len(ev.Content) >= 20 && p.dups.check(ev.Content, s.DuplicateWindow.Seconds(), now) {
		return Decision{Action: "shadowReject", Reason: "duplicate", Class: "stranger"}
	}
	return accept("stranger")
}

// targets are the inbox keys the event names, lowercase, each once: a p tag,
// the pubkey in an a tag ("kind:pubkey:d"), or the author hint of an e tag
// (NIP-10: ["e", id, relay, marker, pubkey]). A bare e tag can't count: the
// plugin can't look up the referenced event.
func (p *Policy) targets(tab *tiers.Table, ev *Event) []string {
	var out []string
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		var target string
		switch t[0] {
		case "p":
			target = t[1]
		case "a":
			if _, rest, ok := strings.Cut(t[1], ":"); ok {
				target, _, _ = strings.Cut(rest, ":")
			}
		case "e":
			if len(t) >= 5 {
				target = t[4]
			}
		}
		target = strings.ToLower(target)
		if target != "" && !slices.Contains(out, target) && p.inbox(tab, target) {
			out = append(out, target)
		}
	}
	return out
}

// threadOf is the thread an event belongs to: its NIP-10 root (marked, or
// the first e tag), a NIP-22 root (E, A), or the event itself.
func threadOf(ev *Event) string {
	first := ""
	for _, t := range ev.Tags {
		if len(t) < 2 {
			continue
		}
		switch t[0] {
		case "E", "A":
			return t[1]
		case "e":
			if len(t) >= 4 && t[3] == "root" {
				return t[1]
			}
			if first == "" {
				first = t[1]
			}
		}
	}
	if first != "" {
		return first
	}
	return ev.ID
}

func (p *Policy) inbox(tab *tiers.Table, hexpk string) bool {
	pk, err := snapshot.ParsePubkey(strings.ToLower(hexpk))
	if err != nil {
		return false
	}
	ti, _ := tab.Lookup(pk)
	return ti >= 0 && p.Limits[ti].Inbox
}

func countTags(ev *Event, name string) int {
	n := 0
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == name {
			n++
		}
	}
	return n
}
