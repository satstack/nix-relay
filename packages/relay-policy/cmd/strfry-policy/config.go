package main

import (
	"fmt"
	"strconv"

	"nix-relay/relay-policy/tiers"
)

// Config is strfry-policy's JSON config (rendered from Nix). Tier membership
// (tiers[].name/match, allow, deny) is the shared tiers.Config; each tier
// object also carries the Limits below.
type Config struct {
	tiers.Config
	SnapshotFile string `json:"snapshotFile"` // "" = allow list only
	PollInterval string `json:"pollInterval"`
	StaleAfter   string `json:"staleAfter"`
	// MetricsFile, if set, gets Prometheus text every 30 s (for node_exporter's
	// textfile collector): strfry starts the plugin, so it can't own a port.
	MetricsFile string `json:"metricsFile"`
	// DryRun accepts everything and counts what would have been refused.
	DryRun bool `json:"dryRun"`
	// MaxFuture: how far ahead of the clock created_at may be.
	MaxFuture Duration `json:"maxFuture"`
	// BlockScriptURIs refuses events carrying a javascript: or vbscript: URI
	// (content or tag values) from every author and source: client exploits,
	// posted from compromised keys inside the web of trust too.
	BlockScriptURIs bool `json:"blockScriptUris"`

	Strangers Strangers `json:"strangers"`
	Ephemeral Ephemeral `json:"ephemeral"`
}

// Limits apply to the authors of one tier, and (embedded in Strangers) to
// everyone outside the tiers.
type Limits struct {
	Name string `json:"name"`
	// Kinds the class may publish. Ephemeral kinds listed in Ephemeral are
	// handled there and needn't be repeated.
	Kinds Kinds `json:"kinds"`
	// DenyKinds are refused even if Kinds (or, for strangers, OwnKinds)
	// lists them: for a class that may publish "*" but a few kinds.
	DenyKinds Kinds `json:"denyKinds"`
	// MaxSize of the whole event JSON (tags included).
	MaxSize tiers.Bytes `json:"maxSize"`
	// MaxBackdate: how far behind the clock created_at may be; 0 = no limit.
	MaxBackdate Duration `json:"maxBackdate"`
	// MaxPTags on regular events (not kind 3 or lists): the hellthread limit;
	// 0 = no limit.
	MaxPTags int `json:"maxPTags"`
	// Rate per author; nil = no limit.
	Rate *Rate `json:"rate"`
	// Bytes per author: event sizes spent from a budget; nil = no limit.
	Bytes *ByteRate `json:"bytes"`
	// Inbox: strangers' events addressed to this tier's keys are accepted.
	Inbox bool `json:"inbox"`
}

// Strangers are authors outside the tiers. By default they publish within
// their limits like anyone else (a public relay); with RequireAddressed they
// may only write to the community (a community relay).
type Strangers struct {
	Limits
	// RequireAddressed: strangers' events must name a key of an inbox tier,
	// except OwnKinds.
	RequireAddressed bool `json:"requireAddressed"`
	// OwnKinds strangers may publish about themselves without addressing
	// anyone (profile, relay list), whether or not Kinds lists them.
	OwnKinds Kinds `json:"ownKinds"`
	// RatePerIP across all strangers' events from one address; nil = none.
	RatePerIP *Rate `json:"ratePerIp"`
	// BytesPerIP: the byte budget of all strangers' events from one
	// address; nil = none.
	BytesPerIP *ByteRate `json:"bytesPerIp"`
	// DuplicateWindow: the same content from strangers within this window is
	// shadow-rejected; 0 = off.
	DuplicateWindow Duration `json:"duplicateWindow"`
	// Links: strangers' addressed replies carrying a link need a signal;
	// nil = off.
	Links *Links `json:"links"`
	// Fanout limits how many threads a stranger replies into; nil = off.
	Fanout *Fanout `json:"fanout"`
}

// Links is due diligence for strangers' links (docs/write-policy.md): an
// event of Kinds, addressed to an inbox key, with an http(s) link that isn't
// media, is refused unless its author is in the signals file (a relay list
// or a zap sent). Refused authors are sent to QueueSocket for relay-signals
// to look up, so that a retry passes.
type Links struct {
	Kinds        Kinds    `json:"kinds"`
	SignalsFile  string   `json:"signalsFile"`
	QueueSocket  string   `json:"queueSocket"`  // "" = no lookups
	PollInterval Duration `json:"pollInterval"` // default 5s
}

// Fanout: a stranger's addressed events of Kinds may reach at most
// MaxThreads distinct threads (root event, or the event itself when it
// replies to nothing) per Window. Reply bots answer one note after another;
// a person talks in a few threads. Counting threads, not p tags: a reply
// names everyone in its thread.
type Fanout struct {
	Kinds      Kinds    `json:"kinds"`
	MaxThreads int      `json:"maxThreads"`
	Window     Duration `json:"window"`
}

// Ephemeral kinds (20000-29999) hosted for anyone: utility protocols with
// throwaway keys, so they are metered per source address, not per author.
type Ephemeral struct {
	Kinds     Kinds       `json:"kinds"`
	MaxSize   tiers.Bytes `json:"maxSize"`
	RatePerIP *Rate       `json:"ratePerIp"`
	// BytesPerIP: the byte budget per address; always enforced, like
	// MaxSize; nil = none.
	BytesPerIP *ByteRate `json:"bytesPerIp"`
	// DryRun accepts what RatePerIP would have refused and counts it
	// (dry_run="1"), whatever the top-level DryRun is: to learn what these
	// kinds look like before limiting them. MaxSize is always enforced: it
	// stands in for strfry's events.maxEventSize, which is raised to the
	// largest tier's maxSize.
	DryRun bool `json:"dryRun"`
}

// Rate is a token bucket: PerMinute sustained, Burst at most.
type Rate struct {
	PerMinute float64 `json:"perMinute"`
	Burst     float64 `json:"burst"`
}

// ByteRate is a token bucket of bytes: each event spends its size.
// PerMinute sustained, Burst at most; Burst must hold the class's largest
// event, or that event could never pass.
type ByteRate struct {
	PerMinute tiers.Bytes `json:"perMinute"`
	Burst     tiers.Bytes `json:"burst"`
}

func (r *ByteRate) validate(what string, maxSize tiers.Bytes) error {
	if r == nil {
		return nil
	}
	if r.PerMinute <= 0 || r.Burst < maxSize {
		return fmt.Errorf("%s: bytes needs perMinute > 0 and burst >= maxSize (%d)", what, maxSize)
	}
	return nil
}

func (r *Rate) validate(what string) error {
	if r == nil {
		return nil
	}
	if r.PerMinute <= 0 || r.Burst < 1 {
		return fmt.Errorf("%s: rate needs perMinute > 0 and burst >= 1", what)
	}
	return nil
}

func (l *Limits) validate(what string) error {
	if l.MaxSize <= 0 {
		return fmt.Errorf("%s: maxSize must be > 0", what)
	}
	if l.MaxPTags < 0 || l.MaxBackdate < 0 {
		return fmt.Errorf("%s: negative limit", what)
	}
	if err := l.Bytes.validate(what+".bytes", l.MaxSize); err != nil {
		return err
	}
	return l.Rate.validate(what)
}

func (c *Config) Validate(limits []Limits) error {
	if err := c.Config.Validate(); err != nil {
		return err
	}
	for _, l := range limits {
		if err := l.validate("tier " + strconv.Quote(l.Name)); err != nil {
			return err
		}
	}
	if err := c.Strangers.validate("strangers"); err != nil {
		return err
	}
	if c.Strangers.Inbox {
		return fmt.Errorf("strangers: inbox makes no sense here")
	}
	if err := c.Strangers.RatePerIP.validate("strangers.ratePerIp"); err != nil {
		return err
	}
	if err := c.Strangers.BytesPerIP.validate("strangers.bytesPerIp", c.Strangers.MaxSize); err != nil {
		return err
	}
	if c.Strangers.DuplicateWindow < 0 || c.MaxFuture < 0 {
		return fmt.Errorf("negative duration")
	}
	if l := c.Strangers.Links; l != nil {
		if l.SignalsFile == "" || l.Kinds.Empty() {
			return fmt.Errorf("strangers.links: needs signalsFile and kinds")
		}
		if l.PollInterval < 0 {
			return fmt.Errorf("strangers.links: negative pollInterval")
		}
	}
	if f := c.Strangers.Fanout; f != nil {
		if f.MaxThreads < 1 || f.Window <= 0 || f.Kinds.Empty() {
			return fmt.Errorf("strangers.fanout: needs kinds, maxThreads >= 1 and a window")
		}
	}
	for _, r := range c.Ephemeral.Kinds.Ranges() {
		if r[0] < 20000 || r[1] > 29999 {
			return fmt.Errorf("ephemeral.kinds: %d-%d is outside 20000-29999", r[0], r[1])
		}
	}
	if !c.Ephemeral.Kinds.Empty() && c.Ephemeral.MaxSize <= 0 {
		return fmt.Errorf("ephemeral: maxSize must be > 0")
	}
	if err := c.Ephemeral.BytesPerIP.validate("ephemeral.bytesPerIp", c.Ephemeral.MaxSize); err != nil {
		return err
	}
	return c.Ephemeral.RatePerIP.validate("ephemeral.ratePerIp")
}

// Kinds and Duration are shared with retention (package tiers).
type (
	Kinds    = tiers.Kinds
	Duration = tiers.Duration
)

var ParseDuration = tiers.ParseDuration
