package main

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
)

// embedded holds templates/ and static/: app.js and, in a package build,
// app.css (written by the Tailwind CLI before `go build`; see
// packages/relay-web.nix). With -dev the same two folders are read from disk.
//
//go:embed templates/*.html static
var embedded embed.FS

type asset struct {
	data  []byte
	ctype string
	url   string // /assets/<name>?v=<hash>
}

type navItem struct {
	Path, Title string
	// Prefix also lights the item for pages under it (a publication's
	// issues); empty matches Path only.
	Prefix string
	Active bool
}

// headData is what a page adds to <head>: feeds, canonical URL, previews.
type headData struct {
	Description string
	Canonical   string
	Image       string
	Alternates  []alternate
}

type alternate struct {
	Title, Href string
}

type renderedPage struct {
	Title string
	HTML  template.HTML
}

type Server struct {
	// files has templates/ and static/: embedded, or the source folder in dev.
	files fs.FS
	// dev re-reads templates and static files on every request and adds the
	// browser auto-reload (dev.go).
	dev     bool
	started int64

	cfg    *Config
	src    *Source
	status *statusSource // nil without status.prometheus
	pubs   []*publication
	home   *publication // what / shows, nil for the info page
	log    *slog.Logger
	tmpl   map[string]*template.Template
	assets map[string]asset
	pages  map[string]renderedPage
	notice template.HTML
	nav    []navItem
	// policies is the /policies page, built once from the config; nil
	// without one.
	policies *PoliciesView
	wot      *wotSource    // nil without /wot
	metering *MeteringView // the /metering page, as policies; nil without one
}

var md = goldmark.New(goldmark.WithExtensions(extension.GFM))

// renderMarkdown renders operator markdown. Raw HTML stays out (goldmark's
// default), as do javascript: and similar links.
func renderMarkdown(src []byte) (template.HTML, error) {
	var buf bytes.Buffer
	if err := md.Convert(src, &buf); err != nil {
		return "", err
	}
	return template.HTML(buf.String()), nil
}

// newServer serves the embedded templates and assets, or with devDir set,
// those in devDir (the package source), read again on every request.
func newServer(cfg *Config, src *Source, log *slog.Logger, devDir string) (*Server, error) {
	s := &Server{cfg: cfg, src: src, log: log, files: embedded, assets: map[string]asset{}, pages: map[string]renderedPage{}}
	if devDir != "" {
		s.files, s.dev, s.started = os.DirFS(devDir), true, time.Now().UnixNano()
	}

	if err := s.loadAssets(); err != nil {
		return nil, err
	}
	if err := s.loadTemplates(); err != nil {
		return nil, err
	}

	if strings.TrimSpace(cfg.Admin.Notice) != "" {
		n, err := renderMarkdown([]byte(cfg.Admin.Notice))
		if err != nil {
			return nil, fmt.Errorf("admin.notice: %w", err)
		}
		s.notice = n
	}

	for i := range cfg.Publications {
		pc := &cfg.Publications[i]
		p := newPublication(pc, cfg, log)
		s.pubs = append(s.pubs, p)
		if hp := cfg.HomePublication(); hp != nil && hp.Name == pc.Name {
			s.home = p
		}
	}
	if s.home != nil {
		s.nav = []navItem{{Path: "/", Title: s.home.cfg.Title, Prefix: s.home.cfg.Path}, {Path: "/relay", Title: "Relay"}}
	} else {
		s.nav = []navItem{{Path: "/", Title: "Relay"}}
	}
	for _, p := range s.pubs {
		if p != s.home {
			s.nav = append(s.nav, navItem{Path: p.cfg.Path + "/", Title: p.cfg.Title, Prefix: p.cfg.Path})
		}
	}
	if len(cfg.Apps) > 0 {
		s.nav = append(s.nav, navItem{Path: "/apps", Title: "Apps"})
	}
	if cfg.Status.Prometheus != "" {
		s.status = newStatusSource(&cfg.Status, log)
		s.nav = append(s.nav, navItem{Path: "/status", Title: "Status"})
	}
	if !cfg.Policies.empty() {
		s.policies = buildPolicies(cfg.Policies)
		if cfg.Policies.Intro != "" {
			b, err := os.ReadFile(cfg.Policies.Intro)
			if err != nil {
				return nil, err
			}
			h, err := renderMarkdown(b)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", cfg.Policies.Intro, err)
			}
			s.policies.Intro = h
		}
		s.nav = append(s.nav, navItem{Path: "/policies", Title: "Policies"})
	}
	if cfg.WoT != nil {
		s.wot = newWoTSource(cfg.WoT)
		s.nav = append(s.nav, navItem{Path: "/wot", Title: "Web of trust"})
		if s.policies != nil {
			s.policies.WoT = true
		}
	}
	if cfg.Metering != nil {
		s.metering = buildMetering(cfg.Metering, cfg.RelayURLs[0])
		s.metering.WoT, s.metering.Policies = s.wot != nil, s.policies != nil && s.policies.Read != nil
		s.nav = append(s.nav, navItem{Path: "/metering", Title: "Metering"})
		if s.metering.Policies {
			for i, r := range s.policies.Read.Rules {
				if r.ID == "metered" {
					s.policies.Read.Rules[i].More = "/metering"
				}
			}
		}
	}
	for _, p := range cfg.Pages {
		b, err := os.ReadFile(p.File)
		if err != nil {
			return nil, err
		}
		h, err := renderMarkdown(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.File, err)
		}
		s.pages[p.Path] = renderedPage{Title: p.Title, HTML: h}
		s.nav = append(s.nav, navItem{Path: p.Path, Title: p.Title})
	}
	return s, nil
}

func (s *Server) addAsset(name string, data []byte) {
	sum := sha256.Sum256(data)
	ctype := mime.TypeByExtension(path.Ext(name))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	s.assets[name] = asset{data: data, ctype: ctype, url: "/assets/" + name + "?v=" + hex.EncodeToString(sum[:6])}
}

func (s *Server) loadAssets() error {
	err := fs.WalkDir(s.files, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(s.files, p)
		if err != nil {
			return err
		}
		s.addAsset(path.Base(p), b)
		return nil
	})
	if err != nil {
		return err
	}
	if _, ok := s.assets["app.css"]; !ok {
		s.log.Warn("static/app.css not embedded: pages are unstyled (build it with the Tailwind CLI, see README)")
		s.addAsset("app.css", nil)
	}
	// The accents, as CSS variables the Tailwind build refers to. Both are
	// checked against #rgb/#rrggbb in normalize, so nothing else gets in.
	s.addAsset("theme.css", fmt.Appendf(nil, ":root{--accent:%s;--accent2:%s}\n", s.cfg.Theme.Accent, s.cfg.Theme.Accent2))
	s.addAsset("chart.css", chartCSS())
	return nil
}

func (s *Server) funcs() template.FuncMap {
	return template.FuncMap{
		"npub": npub,
		"shortNpub": func(hex string) string {
			n := npub(hex)
			if len(n) < 20 {
				return n
			}
			return n[:12] + "…" + n[len(n)-6:]
		},
		"viewer": func(code string) string { return s.cfg.NostrViewer + code },
		"nipURL": func(n int) string {
			return fmt.Sprintf("https://github.com/nostr-protocol/nips/blob/master/%02d.md", n)
		},
		"nip": func(n int) string { return fmt.Sprintf("%02d", n) },
		"initial": func(name string) string {
			r, _ := utf8.DecodeRuneInString(name)
			if r == utf8.RuneError {
				return "?"
			}
			return string(unicode.ToUpper(r))
		},
		"bytes": humanBytes,
		"mb":    func(n int64) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) },
		"clock": clock,
		"date":  func(t time.Time) string { return t.UTC().Format("Jan 2, 2006") },
		"utc":   func(t time.Time) string { return t.UTC().Format("Jan 2, 15:04 UTC") },
		"iso":   func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
		"tip": func(id, label, desc string) map[string]string {
			return map[string]string{"id": id, "label": label, "desc": desc}
		},
		"last": func(xs []Column) int { return len(xs) - 1 },
		// ruleURL links a write-policy reason on /status to its rule on
		// /policies, or "" when that page doesn't describe it.
		"ruleURL": func(reason string) string {
			if s.policies == nil || !s.policies.Anchors[reason] {
				return ""
			}
			return "/policies#rule-" + reason
		},
		"host": func(u string) string {
			_, rest, ok := strings.Cut(u, "://")
			if !ok {
				return u
			}
			return strings.TrimSuffix(rest, "/")
		},
	}
}

func (s *Server) loadTemplates() error {
	t, err := s.parseTemplates()
	s.tmpl = t
	return err
}

func (s *Server) parseTemplates() (map[string]*template.Template, error) {
	out := map[string]*template.Template{}
	pages, err := fs.Glob(s.files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, p := range pages {
		name := strings.TrimSuffix(path.Base(p), ".html")
		if name == "layout" || strings.HasPrefix(name, "_") {
			continue
		}
		// Shared partials (templates/_*.html) go with every page.
		t, err := template.New("layout.html").Funcs(s.funcs()).ParseFS(s.files, "templates/layout.html", "templates/_*.html", p)
		if err != nil {
			return nil, err
		}
		out[name] = t
	}
	return out, nil
}

// approxBytes: an estimate, one decimal ("1.2 GB", "350 MB").
func approxBytes(f float64) string {
	for _, u := range []struct {
		div  float64
		unit string
	}{{1e12, "TB"}, {1e9, "GB"}, {1e6, "MB"}, {1e3, "kB"}} {
		if f >= u.div {
			n := f / u.div
			if n >= 100 {
				return fmt.Sprintf("%.0f %s", n, u.unit)
			}
			return strings.TrimSuffix(fmt.Sprintf("%.1f", n), ".0") + " " + u.unit
		}
	}
	return fmt.Sprintf("%.0f bytes", f)
}

// humanBytes: decimal units for round decimal sizes (the write policy's
// "256k"), binary ones for strfry's powers of two.
func humanBytes(n int) string {
	switch {
	case n >= 1e9 && n%1e9 == 0:
		return fmt.Sprintf("%d GB", n/1e9)
	case n >= 1e6 && n%1e6 == 0:
		return fmt.Sprintf("%d MB", n/1e6)
	case n >= 1e3 && n%1e3 == 0:
		return fmt.Sprintf("%d kB", n/1e3)
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	default:
		return fmt.Sprintf("%d bytes", n)
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	if s.home != nil {
		mux.HandleFunc("GET /{$}", s.handleHome)
		mux.HandleFunc("GET /relay", s.handleInfo)
	} else {
		mux.HandleFunc("GET /{$}", s.handleInfo)
		mux.HandleFunc("GET /relay", func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/", http.StatusMovedPermanently)
		})
	}
	for _, p := range s.pubs {
		s.routePublication(mux, p)
	}
	mux.HandleFunc("GET /apps", s.handleApps)
	if s.status != nil {
		mux.HandleFunc("GET /status", s.handleStatus)
	}
	if s.policies != nil {
		mux.HandleFunc("GET /policies", s.handlePolicies)
	}
	if s.wot != nil {
		mux.HandleFunc("GET /wot", s.handleWoT)
	}
	if s.metering != nil {
		mux.HandleFunc("GET /metering", s.handleMetering)
	}
	mux.HandleFunc("GET /assets/{name}", s.handleAsset)
	mux.HandleFunc("POST /theme", s.handleTheme)
	if s.dev {
		mux.HandleFunc("GET /dev/version", s.handleDevVersion)
		mux.HandleFunc("GET /dev/reload.js", s.handleDevScript)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
	for p := range s.pages {
		mux.HandleFunc("GET "+p, s.handlePage)
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusNotFound, "notfound", "Not found", nil)
	})
	return securityHeaders(mux)
}

func securityHeaders(next http.Handler) http.Handler {
	// Images may come from anywhere https (profile pictures, app icons);
	// everything else is served by relay-web itself.
	// Audio comes from Blossom (publications).
	const csp = "default-src 'self'; img-src 'self' https: data:; media-src https:; style-src 'self'; script-src 'self'; " +
		"object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}

type layoutData struct {
	SiteName string
	SiteIcon string
	Title    string
	Path     string
	Dark     bool
	Nav      []navItem
	CSS      string
	ThemeCSS string
	ChartCSS string
	JS       string
	DevJS    string
	Privacy  string
	Terms    string
	Head     headData
	Body     any
}

func (s *Server) dark(r *http.Request) bool {
	if c, err := r.Cookie("theme"); err == nil {
		switch c.Value {
		case "dark":
			return true
		case "light":
			return false
		}
	}
	return s.cfg.Theme.DefaultMode == "dark"
}

func (s *Server) siteName() string {
	if info := s.src.Info(); info != nil && info.Name != "" {
		return info.Name
	}
	return s.cfg.SiteName
}

func (s *Server) siteIcon() string {
	if info := s.src.Info(); info != nil && safeURL(info.Icon, "https", "http") {
		return info.Icon
	}
	return ""
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name, title string, body any) {
	s.renderHead(w, r, status, name, title, body, headData{})
}

func (s *Server) renderHead(w http.ResponseWriter, r *http.Request, status int, name, title string, body any, head headData) {
	tmpl := s.tmpl
	if s.dev {
		var err error
		if tmpl, err = s.parseTemplates(); err != nil {
			// Show the template error in the browser, as a dev server would.
			http.Error(w, "template error:\n\n"+err.Error(), http.StatusInternalServerError)
			return
		}
	}
	t, ok := tmpl[name]
	if !ok {
		http.Error(w, "no template "+name, http.StatusInternalServerError)
		return
	}
	d := layoutData{
		SiteName: s.siteName(),
		SiteIcon: s.siteIcon(),
		Title:    title,
		Path:     r.URL.Path,
		Dark:     s.dark(r),
		Nav:      s.navFor(r.URL.Path),
		Head:     head,
		CSS:      s.assets["app.css"].url,
		ThemeCSS: s.assets["theme.css"].url,
		ChartCSS: s.assets["chart.css"].url,
		JS:       s.assets["app.js"].url,
		Body:     body,
	}
	if s.dev {
		d.DevJS = "/dev/reload.js"
	}
	if info := s.src.Info(); info != nil {
		if safeURL(info.PrivacyPolicy, "https", "http") {
			d.Privacy = info.PrivacyPolicy
		}
		if safeURL(info.TermsOfService, "https", "http") {
			d.Terms = info.TermsOfService
		}
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		s.log.Error("render", "template", name, "err", err)
		msg := "internal error"
		if s.dev {
			msg = "template error:\n\n" + err.Error()
		}
		http.Error(w, msg, http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("Vary", "Cookie")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// navFor marks the item for the current page.
func (s *Server) navFor(p string) []navItem {
	nav := slices.Clone(s.nav)
	for i, n := range nav {
		nav[i].Active = p == n.Path || n.Prefix != "" && (p == n.Prefix || strings.HasPrefix(p, n.Prefix+"/"))
	}
	return nav
}

func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	a, ok := s.assets[name]
	if s.dev && name != "theme.css" && name != "chart.css" { // those two are generated, not on disk
		// Fresh from disk: Tailwind --watch rewrites app.css as you edit.
		b, err := fs.ReadFile(s.files, "static/"+name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mime.TypeByExtension(path.Ext(name)))
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	if strings.HasSuffix(a.url, "?v="+r.URL.Query().Get("v")) {
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		h.Set("Cache-Control", "no-cache")
	}
	w.Write(a.data)
}

// handleTheme sets the mode cookie. The toggle is a form, so it works
// without JS; app.js sets the same cookie without the round trip.
func (s *Server) handleTheme(w http.ResponseWriter, r *http.Request) {
	mode := r.FormValue("mode")
	if mode != "dark" && mode != "light" {
		http.Error(w, "mode: dark or light", http.StatusBadRequest)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "theme", Value: mode, Path: "/", MaxAge: 365 * 24 * 3600,
		SameSite: http.SameSiteLaxMode, Secure: r.Header.Get("X-Forwarded-Proto") == "https",
	})
	back := r.FormValue("back")
	// Only a local path: no open redirect.
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.Contains(back, "\\") {
		back = "/"
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.pages[r.URL.Path]
	if !ok {
		s.render(w, r, http.StatusNotFound, "notfound", "Not found", nil)
		return
	}
	s.render(w, r, http.StatusOK, "page", p.Title, p)
}

func (s *Server) handleApps(w http.ResponseWriter, r *http.Request) {
	if len(s.cfg.Apps) == 0 {
		s.render(w, r, http.StatusNotFound, "notfound", "Not found", nil)
		return
	}
	s.render(w, r, http.StatusOK, "apps", "Apps", s.cfg.Apps)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "status", "Status", s.status.View())
}

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "policies", "Policies", s.policies)
}

// chartCSS sizes and places chart marks in half-percent steps. The CSP has
// no 'unsafe-inline', so lengths can't go in style attributes; templates use
// these classes instead (cw- width, ch- height, cl- left, ct- top).
func chartCSS() []byte {
	var b bytes.Buffer
	for _, p := range []struct{ prefix, prop string }{{"cw", "width"}, {"ch", "height"}, {"cl", "left"}, {"ct", "top"}} {
		for i := 0; i <= 200; i++ {
			fmt.Fprintf(&b, ".%s-%d{%s:%g%%}", p.prefix, i, p.prop, float64(i)/2)
		}
		b.WriteByte('\n')
	}
	return b.Bytes()
}
