package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// Config is relay-web's JSON config, rendered by modules/relay-web.nix.
type Config struct {
	// Listen is the address to serve HTTP on, e.g. 127.0.0.1:8090.
	Listen string `json:"listen"`
	// Strfry is strfry's own listener (not read-gate), e.g. http://127.0.0.1:8080:
	// NIP-11 over HTTP and the profile subscription over websocket.
	Strfry string `json:"strfry"`
	// SiteName is shown until NIP-11 has been read, and when it has no name.
	SiteName string `json:"siteName"`
	// RelayURLs are the relay's public addresses (wss://…), first one primary.
	RelayURLs []string `json:"relayURLs"`
	// OnionURLs are its onion addresses (ws://….onion).
	OnionURLs []string `json:"onionURLs"`
	Theme     Theme    `json:"theme"`
	Admin     Admin    `json:"admin"`
	Apps      []App    `json:"apps"`
	Pages     []Page   `json:"pages"`
	// NostrViewer is prefixed to npubs and other NIP-19 codes to link them.
	NostrViewer string `json:"nostrViewer"`
	// MaxEventSize is strfry's events.maxEventSize, shown as "Max event":
	// NIP-11 has no field for it. 0 = not shown.
	MaxEventSize int `json:"maxEventSize"`
	// RefreshSeconds is how often NIP-11 is read again (default 300).
	RefreshSeconds int `json:"refreshSeconds"`
	// Status is the /status page; off without a Prometheus URL.
	Status StatusConfig `json:"status"`
	// Home is what / shows: "info" (default) or "publication:<name>", in
	// which case relay info moves to /relay.
	Home string `json:"home"`
	// SiteURL is the site's public base URL for feed links, e.g.
	// https://bitcoiner.social. Default: the first relay URL as https.
	SiteURL string `json:"siteURL"`
	// Publications are long-form feeds of one author's events, read from
	// strfry (docs/relay-web.md, "Publications").
	Publications []Publication `json:"publications"`
	// Policies is the /policies page, from the modules' policy configs
	// (policies.go). nil, or nothing in it, turns the page off.
	Policies *PoliciesConfig `json:"policies"`
	// WoT is the /wot page, from the same policy configs (wot.go). nil turns
	// it off.
	WoT *WoTConfig `json:"wot"`
	// Metering is the /metering page, on what read-gate charges for
	// (metering.go). nil turns it off.
	Metering *MeteringConfig `json:"metering"`
}

// Publication is one author's kind 30023 issues, with the episodes (kind 54)
// and show (kind 10154) that go with them, as pages and feeds under Path.
type Publication struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	// Description is used until the author's kind 10154 gives one.
	Description string `json:"description"`
	// Author is the publishing key, hex or npub.
	Author string `json:"author"`
	// Path is where the pages live, e.g. /lastweek. Podcast GUIDs derive
	// from the feed URL, so it never changes once a feed is out.
	Path string `json:"path"`
	// DPrefix keeps only kind 30023s whose d tag starts with it; the rest of
	// the d tag is the issue's slug.
	DPrefix string `json:"dPrefix"`
	// Feed serves Path/feed.xml (RSS, full content).
	Feed bool `json:"feed"`
	// Podcast serves Path/podcast.xml (RSS with itunes: and podcast: tags).
	Podcast    bool     `json:"podcast"`
	Language   string   `json:"language"`
	Categories []string `json:"categories"`
	Explicit   bool     `json:"explicit"`
}

// StatusConfig: the status page's Prometheus and which panels it shows.
type StatusConfig struct {
	// Prometheus is the base URL of the relay host's Prometheus HTTP API,
	// e.g. http://127.0.0.1:9090. Empty turns /status off.
	Prometheus string `json:"prometheus"`
	// CacheSeconds is how often the panels are queried again (default 300).
	CacheSeconds int `json:"cacheSeconds"`
	// LagSeconds is how far before now every window ends (default and
	// minimum 3600): live numbers would show a flood whether it works.
	LagSeconds int `json:"lagSeconds"`
	// Panels to show, from statusPanels; empty means all. The page's layout
	// keeps its own order.
	Panels []string `json:"panels"`
	// Selectors are the label matchers each source's series carry.
	Selectors StatusSelectors `json:"selectors"`
	// Classes orders read-gate's classes for colours: each keeps the same
	// colour in every panel. Classes not listed follow, by name.
	Classes []string `json:"classes"`
}

type StatusSelectors struct {
	Strfry      string `json:"strfry"`      // nostr_events_total
	ReadGate    string `json:"readGate"`    // read_gate_*
	WritePolicy string `json:"writePolicy"` // strfry_policy_decisions_total
}

type Theme struct {
	Accent      string `json:"accent"`
	Accent2     string `json:"accent2"`
	DefaultMode string `json:"defaultMode"` // "dark" or "light"
}

type Admin struct {
	// Admins are pubkeys, hex or npub. Empty means NIP-11's pubkey.
	Admins  []string  `json:"admins"`
	Contact []Contact `json:"contact"`
	// Notice is markdown shown at the top of the info page; empty hides it.
	Notice  string  `json:"notice"`
	Support Support `json:"support"`
}

type Contact struct {
	Label string `json:"label"`
	Value string `json:"value"`
	// URL is optional: an email address gets mailto:, an npub the viewer.
	URL string `json:"url"`
}

type Support struct {
	Lightning string `json:"lightning"`
}

type App struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Description string `json:"description"`
	Icon        string `json:"icon"` // an image URL; empty shows the name's initial
}

// Page is an operator's markdown page.
type Page struct {
	Path  string `json:"path"`
	Title string `json:"title"`
	File  string `json:"file"`
}

var (
	colorRe = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$`)
	pathRe  = regexp.MustCompile(`^(/[a-z0-9][a-z0-9._-]*)+$`)
	nameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	langRe  = regexp.MustCompile(`^[a-zA-Z]{2,3}(-[a-zA-Z0-9]{2,8})*$`)
	hexKey  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// LUD-16: the name part is a-z0-9-_. only.
	lightningRe = regexp.MustCompile(`^[a-z0-9._-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	// PromQL label matchers: name="value", comma-separated, no escapes.
	selectorRe = regexp.MustCompile(`^\s*[a-zA-Z_][a-zA-Z0-9_]*\s*(=|!=|=~|!~)\s*"[^"\\{}]*"(\s*,\s*[a-zA-Z_][a-zA-Z0-9_]*\s*(=|!=|=~|!~)\s*"[^"\\{}]*")*\s*$`)
)

// Paths relay-web serves itself, which pages can't take.
var reservedPaths = []string{"/", "/apps", "/assets", "/theme", "/healthz", "/relay", "/policies", "/status", "/wot", "/metering"}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.normalize(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// normalize fills defaults and checks every field, so a bad config fails at
// build time (`-check`) rather than on a page view.
func (c *Config) normalize() error {
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8090"
	}
	if c.Strfry == "" {
		return fmt.Errorf("strfry: required")
	}
	u, err := url.Parse(c.Strfry)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("strfry: want http://host:port, got %q", c.Strfry)
	}
	c.Strfry = strings.TrimRight(c.Strfry, "/")
	if c.SiteName == "" {
		c.SiteName = "nostr relay"
	}
	if c.MaxEventSize < 0 {
		return fmt.Errorf("maxEventSize: negative")
	}
	for _, r := range append(append([]string{}, c.RelayURLs...), c.OnionURLs...) {
		u, err := url.Parse(r)
		if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
			return fmt.Errorf("relay URL: want ws:// or wss://, got %q", r)
		}
	}

	if c.Theme.Accent == "" {
		c.Theme.Accent = "#60a5fa"
	}
	if c.Theme.Accent2 == "" {
		c.Theme.Accent2 = "#a1a1aa"
	}
	for _, col := range []string{c.Theme.Accent, c.Theme.Accent2} {
		if !colorRe.MatchString(col) {
			return fmt.Errorf("theme: colors are #rgb or #rrggbb, got %q", col)
		}
	}
	switch c.Theme.DefaultMode {
	case "":
		c.Theme.DefaultMode = "dark"
	case "dark", "light":
	default:
		return fmt.Errorf("theme.defaultMode: dark or light, got %q", c.Theme.DefaultMode)
	}

	for i, a := range c.Admin.Admins {
		hex, err := pubkeyHex(a)
		if err != nil {
			return fmt.Errorf("admin.admins[%d]: %w", i, err)
		}
		c.Admin.Admins[i] = hex
	}
	for i, ct := range c.Admin.Contact {
		if ct.Value == "" {
			return fmt.Errorf("admin.contact[%d]: value required", i)
		}
		if ct.URL != "" && !safeURL(ct.URL, "https", "http", "mailto", "nostr", "matrix", "xmpp") {
			return fmt.Errorf("admin.contact[%d].url: unsupported scheme in %q", i, ct.URL)
		}
	}

	if l := c.Admin.Support.Lightning; l != "" && !lightningRe.MatchString(l) {
		return fmt.Errorf("admin.support.lightning: want a lightning address (name@domain), got %q", l)
	}

	if c.NostrViewer == "" {
		c.NostrViewer = "https://njump.me/"
	}
	if !safeURL(c.NostrViewer, "https", "http") {
		return fmt.Errorf("nostrViewer: want an http(s) URL, got %q", c.NostrViewer)
	}

	for i, a := range c.Apps {
		if a.Name == "" {
			return fmt.Errorf("apps[%d]: name required", i)
		}
		if !safeURL(a.URL, "https", "http") {
			return fmt.Errorf("apps[%d] (%s): url must be http(s), got %q", i, a.Name, a.URL)
		}
		if a.Icon != "" && !safeURL(a.Icon, "https", "http") {
			return fmt.Errorf("apps[%d] (%s): icon must be an http(s) URL", i, a.Name)
		}
	}

	if err := c.normalizePublications(); err != nil {
		return err
	}
	if c.Policies != nil {
		if err := c.Policies.normalize(); err != nil {
			return err
		}
	}
	if c.WoT != nil {
		if err := c.WoT.normalize(c.Policies); err != nil {
			return err
		}
	}
	if c.Metering != nil {
		if err := c.Metering.normalize(c.RelayURLs); err != nil {
			return err
		}
	}

	seen := map[string]bool{}
	for i, p := range c.Pages {
		if !pathRe.MatchString(p.Path) {
			return fmt.Errorf("pages[%d]: path %q: lower-case segments like /about", i, p.Path)
		}
		for _, r := range reservedPaths {
			if p.Path == r || strings.HasPrefix(p.Path, r+"/") && r != "/" {
				return fmt.Errorf("pages[%d]: path %q is relay-web's own", i, p.Path)
			}
		}
		for _, pub := range c.Publications {
			if p.Path == pub.Path || strings.HasPrefix(p.Path, pub.Path+"/") {
				return fmt.Errorf("pages[%d]: path %q is publication %s's", i, p.Path, pub.Name)
			}
		}
		if seen[p.Path] {
			return fmt.Errorf("pages[%d]: path %q twice", i, p.Path)
		}
		seen[p.Path] = true
		if p.Title == "" {
			return fmt.Errorf("pages[%d]: title required", i)
		}
		if _, err := os.Stat(p.File); err != nil {
			return fmt.Errorf("pages[%d]: %w", i, err)
		}
	}

	if c.RefreshSeconds == 0 {
		c.RefreshSeconds = 300
	}
	if c.RefreshSeconds < 1 {
		return fmt.Errorf("refreshSeconds: positive, got %d", c.RefreshSeconds)
	}
	return c.Status.normalize()
}

func (c *Config) normalizePublications() error {
	if c.SiteURL == "" && len(c.RelayURLs) > 0 {
		u, _ := url.Parse(c.RelayURLs[0])
		scheme := "https"
		if u.Scheme == "ws" {
			scheme = "http"
		}
		c.SiteURL = scheme + "://" + u.Host
	}
	if c.SiteURL != "" {
		u, err := url.Parse(c.SiteURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") {
			return fmt.Errorf("siteURL: want https://host, got %q", c.SiteURL)
		}
		c.SiteURL = strings.TrimRight(c.SiteURL, "/")
	}
	names := map[string]bool{}
	for i := range c.Publications {
		p := &c.Publications[i]
		if !nameRe.MatchString(p.Name) {
			return fmt.Errorf("publications[%d]: name %q: lower-case letters, digits, - and _", i, p.Name)
		}
		if names[p.Name] {
			return fmt.Errorf("publications: %q twice", p.Name)
		}
		names[p.Name] = true
		if p.Title == "" {
			p.Title = p.Name
		}
		hex, err := pubkeyHex(p.Author)
		if err != nil {
			return fmt.Errorf("publications.%s.author: %w", p.Name, err)
		}
		p.Author = hex
		if p.Path == "" {
			p.Path = "/" + p.Name
		}
		if !pathRe.MatchString(p.Path) {
			return fmt.Errorf("publications.%s.path %q: lower-case segments like /blog", p.Name, p.Path)
		}
		for _, r := range reservedPaths {
			if r != "/" && (p.Path == r || strings.HasPrefix(p.Path, r+"/")) {
				return fmt.Errorf("publications.%s.path %q is relay-web's own", p.Name, p.Path)
			}
		}
		for _, q := range c.Publications[:i] {
			if p.Path == q.Path || strings.HasPrefix(p.Path, q.Path+"/") || strings.HasPrefix(q.Path, p.Path+"/") {
				return fmt.Errorf("publications.%s.path %q overlaps %s's", p.Name, p.Path, q.Name)
			}
		}
		if p.Language == "" {
			p.Language = "en"
		}
		if !langRe.MatchString(p.Language) {
			return fmt.Errorf("publications.%s.language: want a language tag like en, got %q", p.Name, p.Language)
		}
		for _, cat := range p.Categories {
			if strings.TrimSpace(cat) == "" {
				return fmt.Errorf("publications.%s.categories: empty category", p.Name)
			}
		}
		if (p.Feed || p.Podcast) && c.SiteURL == "" {
			return fmt.Errorf("publications.%s: feeds need siteURL or a relay URL", p.Name)
		}
	}
	switch name, ok := strings.CutPrefix(c.Home, "publication:"); {
	case c.Home == "":
		c.Home = "info"
	case c.Home == "info":
	case ok && names[name]:
	default:
		return fmt.Errorf("home: \"info\" or \"publication:<name>\" of a configured publication, got %q", c.Home)
	}
	return nil
}

// HomePublication is the publication / shows, or nil for the info page.
func (c *Config) HomePublication() *Publication {
	name, ok := strings.CutPrefix(c.Home, "publication:")
	if !ok {
		return nil
	}
	for i := range c.Publications {
		if c.Publications[i].Name == name {
			return &c.Publications[i]
		}
	}
	return nil
}

func (st *StatusConfig) normalize() error {
	if st.Prometheus == "" {
		return nil
	}
	u, err := url.Parse(st.Prometheus)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("status.prometheus: want http://host:port, got %q", st.Prometheus)
	}
	st.Prometheus = strings.TrimRight(st.Prometheus, "/")
	if st.CacheSeconds == 0 {
		st.CacheSeconds = 300
	}
	if st.CacheSeconds < 10 {
		return fmt.Errorf("status.cacheSeconds: 10 or more, got %d", st.CacheSeconds)
	}
	if st.LagSeconds == 0 {
		st.LagSeconds = 3600
	}
	if st.LagSeconds < 3600 {
		return fmt.Errorf("status.lagSeconds: windows end at least an hour before now (3600), got %d", st.LagSeconds)
	}
	if len(st.Panels) == 0 {
		st.Panels = append([]string{}, statusPanels...)
	}
	for _, p := range st.Panels {
		if !contains(statusPanels, p) {
			return fmt.Errorf("status.panels: %q, want one of %s", p, strings.Join(statusPanels, ", "))
		}
	}
	for _, sel := range []*string{&st.Selectors.Strfry, &st.Selectors.ReadGate, &st.Selectors.WritePolicy} {
		if *sel == "" {
			continue
		}
		if !selectorRe.MatchString(*sel) {
			return fmt.Errorf("status.selectors: want label matchers like job=\"strfry\", got %q", *sel)
		}
	}
	if st.Selectors.Strfry == "" {
		st.Selectors.Strfry = `job="strfry"`
	}
	if st.Selectors.ReadGate == "" {
		st.Selectors.ReadGate = `job="read-gate"`
	}
	if st.Selectors.WritePolicy == "" {
		st.Selectors.WritePolicy = `job="strfry-policy"`
	}
	return nil
}

func safeURL(s string, schemes ...string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	for _, sc := range schemes {
		if u.Scheme == sc {
			return u.Opaque != "" || u.Host != "" || sc == "mailto" || sc == "nostr"
		}
	}
	return false
}

// pubkeyHex accepts a hex pubkey or an npub.
func pubkeyHex(s string) (string, error) {
	s = strings.TrimSpace(s)
	if hexKey.MatchString(s) {
		return s, nil
	}
	if strings.HasPrefix(s, "npub1") {
		data, err := bech32Decode("npub", s)
		if err != nil {
			return "", err
		}
		if len(data) != 32 {
			return "", fmt.Errorf("npub: %d bytes, want 32", len(data))
		}
		return fmt.Sprintf("%x", data), nil
	}
	return "", fmt.Errorf("want a hex pubkey or an npub, got %q", s)
}
