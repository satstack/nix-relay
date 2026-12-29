package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const adminHex = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"

func TestBech32NIP19Vector(t *testing.T) {
	const want = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
	if got := npub(adminHex); got != want {
		t.Fatalf("npub = %s, want %s", got, want)
	}
	hex, err := pubkeyHex(want)
	if err != nil || hex != adminHex {
		t.Fatalf("pubkeyHex = %s, %v", hex, err)
	}
	if _, err := pubkeyHex(want[:len(want)-1] + "q"); err == nil {
		t.Fatal("bad checksum accepted")
	}
}

// fakeStrfry answers NIP-11 (only for the exact Accept, as strfry does) and
// a REQ for kind 0 with one profile.
func fakeStrfry(t *testing.T) *httptest.Server {
	return fakeStrfryWith(t, nil, nil)
}

// fakeStrfryWith also answers a REQ for kind 30023 with pubEvents, then
// sends whatever arrives on live.
func fakeStrfryWith(t *testing.T, pubEvents []map[string]any, live chan map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			_, msg, err := c.Read(r.Context())
			if err != nil {
				return
			}
			var req []json.RawMessage
			json.Unmarshal(msg, &req)
			var sub string
			json.Unmarshal(req[1], &sub)
			var filter struct {
				Kinds []int `json:"kinds"`
			}
			if len(req) > 2 {
				json.Unmarshal(req[2], &filter)
			}
			if slices.Contains(filter.Kinds, 30023) {
				for _, e := range pubEvents {
					b, _ := json.Marshal([]any{"EVENT", sub, e})
					c.Write(r.Context(), websocket.MessageText, b)
				}
				eose, _ := json.Marshal([]any{"EOSE", sub})
				c.Write(r.Context(), websocket.MessageText, eose)
				for {
					select {
					case <-r.Context().Done():
						return
					case e := <-live:
						b, _ := json.Marshal([]any{"EVENT", sub, e})
						c.Write(r.Context(), websocket.MessageText, b)
					}
				}
			}
			content, _ := json.Marshal(map[string]string{
				"name": "satoshi", "picture": "javascript:alert(1)", "nip05": "_@example.com",
			})
			ev, _ := json.Marshal([]any{"EVENT", sub, map[string]any{
				"id": strings.Repeat("a", 64), "pubkey": adminHex, "created_at": 100, "kind": 0, "tags": [][]string{}, "content": string(content),
			}})
			c.Write(r.Context(), websocket.MessageText, ev)
			eose, _ := json.Marshal([]any{"EOSE", sub})
			c.Write(r.Context(), websocket.MessageText, eose)
			<-r.Context().Done()
			return
		}
		if r.Header.Get("Accept") == "application/nostr+json" {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"name":"test relay","description":"for tests","pubkey":"`+adminHex+`","contact":"ops@example.com",
				"software":"git+https://github.com/hoytech/strfry.git","version":"1.0.4","supported_nips":[1,2,4,9,11,40,70,77],
				"limitation":{"max_message_length":131072,"max_subscriptions":20,"max_limit":500}}`)
			return
		}
		io.WriteString(w, "stock strfry page")
	}))
}

func testServer(t *testing.T, mutate func(*Config)) (*Server, *Source) {
	return testServerDev(t, mutate, "")
}

func testServerDev(t *testing.T, mutate func(*Config), devDir string) (*Server, *Source) {
	return testServerOn(t, fakeStrfry(t), mutate, devDir)
}

func testServerOn(t *testing.T, strfry *httptest.Server, mutate func(*Config), devDir string) (*Server, *Source) {
	t.Helper()
	t.Cleanup(strfry.Close)
	page := filepath.Join(t.TempDir(), "about.md")
	os.WriteFile(page, []byte("# About\n\nHello <script>alert(1)</script> [x](javascript:alert(1))\n"), 0o644)
	cfg := &Config{
		Strfry:         strfry.URL,
		SiteName:       "fallback",
		RelayURLs:      []string{"wss://relay.example"},
		OnionURLs:      []string{"ws://abc.onion"},
		Theme:          Theme{Accent: "#f7931a", Accent2: "#8b5cf6"},
		Admin:          Admin{Notice: "Maintenance **Sunday**", Support: Support{Lightning: "tips@example.com"}},
		Apps:           []App{{Name: "Blossom", URL: "https://blossom.example", Description: "Media"}},
		Pages:          []Page{{Path: "/about", Title: "About", File: page}},
		RefreshSeconds: 1,
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	src := newSource(cfg, log)
	srv, err := newServer(cfg, src, log, devDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	src.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := src.Profile(adminHex); ok && src.Info() != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("NIP-11 and profile not loaded")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return srv, src
}

func get(t *testing.T, h http.Handler, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestInfoPage(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) {
		c.MaxEventSize = 256000
	})
	h := srv.Handler()
	rec := get(t, h, "/")
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	for _, want := range []string{
		`<html lang="en" class="dark">`,
		"<title>test relay</title>",
		"for tests",
		"wss://relay.example",
		"ws://abc.onion",
		"satoshi",
		"_@example.com",
		"npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg",
		`href="https://njump.me/npub10elf`,
		`href="mailto:ops@example.com"`,
		`href="lightning:tips@example.com"`,
		"Maintenance <strong>Sunday</strong>",
		`href="https://github.com/hoytech/strfry"`,
		`Max event</dt><dd>256 kB</dd>`,
		`href="https://github.com/nostr-protocol/nips/blob/master/01.md"`,
		"blossom.example",
		`href="/about"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("info page lacks %q", want)
		}
	}
	if strings.Contains(body, "javascript:") {
		t.Error("javascript: URL from a profile reached the page")
	}
	if strings.Contains(body, "Max message") {
		t.Error("strfry's websocket limit is shown")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("CSP %q", csp)
	}
}

func TestThemeCookie(t *testing.T) {
	srv, _ := testServer(t, nil)
	h := srv.Handler()
	if body := get(t, h, "/", &http.Cookie{Name: "theme", Value: "light"}).Body.String(); strings.Contains(body, `class="dark"`) {
		t.Error("light cookie still renders dark")
	}

	post := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/theme", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := post(url.Values{"mode": {"light"}, "back": {"/about"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/about" {
		t.Fatalf("theme: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	if c := rec.Header().Get("Set-Cookie"); !strings.HasPrefix(c, "theme=light") {
		t.Fatalf("Set-Cookie %q", c)
	}
	for _, back := range []string{"//evil.example", "https://evil.example", `/\evil.example`} {
		if loc := post(url.Values{"mode": {"dark"}, "back": {back}}).Header().Get("Location"); loc != "/" {
			t.Errorf("back %q redirected to %q", back, loc)
		}
	}
	if post(url.Values{"mode": {"blue"}}).Code != http.StatusBadRequest {
		t.Error("bad mode accepted")
	}
}

func TestLightDefault(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) { c.Theme.DefaultMode = "light" })
	if body := get(t, srv.Handler(), "/").Body.String(); strings.Contains(body, `class="dark"`) {
		t.Error("defaultMode light renders dark")
	}
}

func TestPagesAssetsNotFound(t *testing.T) {
	srv, _ := testServer(t, nil)
	h := srv.Handler()

	body := get(t, h, "/about").Body.String()
	if !strings.Contains(body, "<h1>About</h1>") || strings.Contains(body, "<script>alert") || strings.Contains(body, "javascript:") {
		t.Errorf("markdown page not rendered safely:\n%s", body)
	}

	if rec := get(t, h, "/apps"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Blossom") {
		t.Errorf("/apps: %d", rec.Code)
	}

	theme := srv.assets["theme.css"]
	rec := get(t, h, theme.url)
	if rec.Body.String() != ":root{--accent:#f7931a;--accent2:#8b5cf6}\n" {
		t.Errorf("theme.css = %q", rec.Body.String())
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Errorf("versioned asset Cache-Control %q", rec.Header().Get("Cache-Control"))
	}
	if cc := get(t, h, "/assets/theme.css?v=old").Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("stale version Cache-Control %q", cc)
	}

	for _, p := range []string{"/nope", "/assets/nope.js", "/about/x"} {
		if rec := get(t, h, p); rec.Code != 404 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
}

func TestNoAppsNoNav(t *testing.T) {
	srv, _ := testServer(t, func(c *Config) { c.Apps = nil })
	h := srv.Handler()
	if get(t, h, "/apps").Code != 404 {
		t.Error("/apps without apps")
	}
	if strings.Contains(get(t, h, "/").Body.String(), `href="/apps"`) {
		t.Error("Apps in nav without apps")
	}
}

func TestConfigChecks(t *testing.T) {
	page := filepath.Join(t.TempDir(), "p.md")
	os.WriteFile(page, nil, 0o644)
	base := func() Config { return Config{Strfry: "http://127.0.0.1:8080"} }
	bad := map[string]func(*Config){
		"accent":       func(c *Config) { c.Theme.Accent = "red;}body{display:none" },
		"mode":         func(c *Config) { c.Theme.DefaultMode = "auto" },
		"admin":        func(c *Config) { c.Admin.Admins = []string{"bob"} },
		"app url":      func(c *Config) { c.Apps = []App{{Name: "x", URL: "javascript:alert(1)"}} },
		"reserved":     func(c *Config) { c.Pages = []Page{{Path: "/assets/x", Title: "x", File: page}} },
		"root":         func(c *Config) { c.Pages = []Page{{Path: "/", Title: "x", File: page}} },
		"missing file": func(c *Config) { c.Pages = []Page{{Path: "/x", Title: "x", File: "/nonexistent"}} },
		"relay url":    func(c *Config) { c.RelayURLs = []string{"https://relay.example"} },
		"lightning":    func(c *Config) { c.Admin.Support.Lightning = "not an address" },
		"contact":      func(c *Config) { c.Admin.Contact = []Contact{{Value: "x", URL: "javascript:alert(1)"}} },
		"strfry":       func(c *Config) { c.Strfry = "" },
	}
	for name, mutate := range bad {
		c := base()
		mutate(&c)
		if err := c.normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	c := base()
	c.Admin.Admins = []string{"npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"}
	c.Pages = []Page{{Path: "/about", Title: "About", File: page}}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	if c.Admin.Admins[0] != adminHex || c.Theme.DefaultMode != "dark" || c.NostrViewer != "https://njump.me/" {
		t.Errorf("normalized: %+v", c)
	}
}

func TestDevMode(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"templates", "static"} {
		os.MkdirAll(filepath.Join(dir, sub), 0o755)
		entries, _ := os.ReadDir(sub)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(sub, e.Name()))
			os.WriteFile(filepath.Join(dir, sub, e.Name()), b, 0o644)
		}
	}
	srv, _ := testServerDev(t, nil, dir)
	h := srv.Handler()

	body := get(t, h, "/").Body.String()
	if !strings.Contains(body, `src="/dev/reload.js"`) {
		t.Fatal("dev page lacks the reload script")
	}
	v1 := get(t, h, "/dev/version").Body.String()

	// An edited template shows on the next request, and the version moves.
	info := filepath.Join(dir, "templates", "info.html")
	b, _ := os.ReadFile(info)
	os.WriteFile(info, []byte(strings.Replace(string(b), "Supported NIPs", "Edited heading", 1)), 0o644)
	os.Chtimes(info, time.Now().Add(time.Second), time.Now().Add(time.Second))
	if !strings.Contains(get(t, h, "/").Body.String(), "Edited heading") {
		t.Error("template edit not picked up")
	}
	if v2 := get(t, h, "/dev/version").Body.String(); v2 == v1 {
		t.Error("version unchanged after an edit")
	}

	// A broken template shows its error instead of a blank 500.
	os.WriteFile(info, []byte(`{{define "content"}}{{.Nope`), 0o644)
	if rec := get(t, h, "/"); rec.Code != 500 || !strings.Contains(rec.Body.String(), "template error") {
		t.Errorf("broken template: %d %q", rec.Code, rec.Body.String())
	}

	// Static files come fresh from disk, uncached.
	os.WriteFile(filepath.Join(dir, "static", "app.css"), []byte("body{}"), 0o644)
	rec := get(t, h, "/assets/app.css?v=whatever")
	if rec.Body.String() != "body{}" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("dev asset: %q %q", rec.Body.String(), rec.Header().Get("Cache-Control"))
	}
}

func TestNoDevRoutesInProduction(t *testing.T) {
	srv, _ := testServer(t, nil)
	h := srv.Handler()
	if get(t, h, "/dev/version").Code != 404 || strings.Contains(get(t, h, "/").Body.String(), "reload.js") {
		t.Error("dev routes served without -dev")
	}
}
