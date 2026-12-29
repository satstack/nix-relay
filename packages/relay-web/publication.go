package main

// Publications (docs/relay-web.md, "Publications"): one author's long-form
// issues (kind 30023), the podcast episodes that go with them (kind 54,
// NIP-F4) and the show (kind 10154), read from the local strfry over one
// live subscription and held in memory. A new issue shows as soon as it
// reaches the relay. Pages and feeds are rendered when the events change,
// not per request.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

const (
	kindDeletion = 5
	kindEpisode  = 54
	kindArticle  = 30023
	kindShow     = 10154
)

var (
	slugRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	// A Blossom URL names the blob's sha256.
	blobHashRe = regexp.MustCompile(`^([0-9a-f]{64})(\.[a-z0-9]+)?$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

// Show is the author's kind 10154, or the config until there is one.
type Show struct {
	Title, Description, Image, Website string
	GUID                               string // podcast:guid
}

// Audio is an issue's MP3, from the 30023's imeta or the 54's audio tag.
type Audio struct {
	URL, Type, SHA256 string
	Size              int64
	Duration          int // seconds
}

// Chapter is a Podcasting 2.0 chapter, with the issue section it reads.
type Chapter struct {
	Start  int
	Title  string
	Anchor string // heading id on the issue page, "" if no heading matches
}

// Issue is a kind 30023 with its episode, ready to render.
type Issue struct {
	Slug, D, Title, Summary string
	Byline                  string
	Published               time.Time
	Topics                  []string
	Body                    template.HTML
	Audio                   *Audio
	ChaptersURL             string
	TranscriptURL           string
	Image                   string
	Chapters                []Chapter
	ItemGUID                string
	Naddr                   string
	URL                     string // the issue page, absolute when siteURL is known
	Path                    string
	headings                map[string]string // heading text → id
}

// pubView is everything the pages and feeds show, rebuilt on change.
type pubView struct {
	Show    Show
	Issues  []*Issue // newest first
	bySlug  map[string]*Issue
	Ready   bool // the first EOSE has arrived
	feed    feedDoc
	podcast feedDoc
}

type feedDoc struct {
	body []byte
	etag string
}

type renderedBody struct {
	html     template.HTML
	byline   string
	headings map[string]string
}

type chapterState struct {
	chapters []chapterJSON
	ok       bool
	fetching bool
}

type publication struct {
	cfg    *Publication
	site   *Config
	log    *slog.Logger
	client *http.Client // Blossom fetches (chapters.json)
	ctx    context.Context
	md     goldmark.Markdown

	mu       sync.RWMutex
	events   map[string]event // by id
	ready    bool
	rendered map[string]renderedBody // by 30023 event id
	chapters map[string]*chapterState
	view     *pubView
}

func newPublication(cfg *Publication, site *Config, log *slog.Logger) *publication {
	p := &publication{
		cfg:      cfg,
		site:     site,
		log:      log.With("publication", cfg.Name),
		client:   &http.Client{Timeout: 10 * time.Second},
		ctx:      context.Background(),
		events:   map[string]event{},
		rendered: map[string]renderedBody{},
		chapters: map[string]*chapterState{},
	}
	p.md = goldmark.New(
		goldmark.WithExtensions(extension.GFM),
		goldmark.WithParserOptions(parser.WithAutoHeadingID()),
	)
	p.view = p.build()
	return p
}

// View is the current state; callers must not modify it.
func (p *publication) View() *pubView {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.view
}

func (p *publication) Run(ctx context.Context, wsURL string) {
	p.ctx = ctx
	go p.subscribe(ctx, wsURL)
}

func (p *publication) subscribe(ctx context.Context, wsURL string) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := p.session(ctx, wsURL)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		p.log.Warn("publication subscription", "err", err, "retry", backoff)
		sleep(ctx, backoff)
		backoff = min(backoff*2, time.Minute)
	}
}

func (p *publication) session(ctx context.Context, wsURL string) error {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, wsURL, nil)
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	// An issue with its citations is about 60 KB; strfry's own cap is far below this.
	conn.SetReadLimit(4 << 20)
	filter := map[string]any{
		"kinds":   []int{kindArticle, kindEpisode, kindShow, kindDeletion},
		"authors": []string{p.cfg.Author},
	}
	req, _ := json.Marshal([]any{"REQ", "pub", filter})
	if err := conn.Write(ctx, websocket.MessageText, req); err != nil {
		return err
	}
	for {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var frame []json.RawMessage
		if json.Unmarshal(msg, &frame) != nil || len(frame) < 2 {
			continue
		}
		var typ string
		json.Unmarshal(frame[0], &typ)
		switch typ {
		case "EVENT":
			if len(frame) < 3 {
				continue
			}
			var ev event
			if json.Unmarshal(frame[2], &ev) == nil {
				p.add(ev)
			}
		case "EOSE":
			p.mu.Lock()
			p.ready = true
			p.mu.Unlock()
			p.rebuild()
		case "CLOSED":
			return fmt.Errorf("closed by relay: %s", msg)
		}
	}
}

// add stores an event from the author. Until the first EOSE events are only
// collected; after it, each one rebuilds the view.
func (p *publication) add(ev event) {
	if ev.Pubkey != p.cfg.Author || !hexKey.MatchString(ev.ID) {
		return
	}
	switch ev.Kind {
	case kindArticle, kindEpisode, kindShow, kindDeletion:
	default:
		return
	}
	p.mu.Lock()
	_, seen := p.events[ev.ID]
	p.events[ev.ID] = ev
	ready := p.ready
	p.mu.Unlock()
	if ready && !seen {
		p.rebuild()
	}
}

func (p *publication) rebuild() {
	p.mu.Lock()
	v := p.build()
	p.view = v
	p.mu.Unlock()
}

func tag(ev event, name string) []string {
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == name {
			return t
		}
	}
	return nil
}

func tagValue(ev event, name string) string {
	if t := tag(ev, name); t != nil {
		return strings.TrimSpace(t[1])
	}
	return ""
}

// iTag finds an i tag value with the given prefix (NIP-73), e.g. the GUID
// in ["i", "podcast:guid:<uuid>"].
func iTag(ev event, prefix string) string {
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == "i" {
			if v, ok := strings.CutPrefix(t[1], prefix); ok && uuidRe.MatchString(v) {
				return v
			}
		}
	}
	return ""
}

func httpURL(s string) string {
	if safeURL(s, "https", "http") {
		return s
	}
	return ""
}

// imeta reads a NIP-92 imeta tag: space-separated "key value" entries.
func imeta(ev event) map[string]string {
	for _, t := range ev.Tags {
		if len(t) < 2 || t[0] != "imeta" {
			continue
		}
		m := map[string]string{}
		for _, kv := range t[1:] {
			if k, v, ok := strings.Cut(kv, " "); ok {
				if _, dup := m[k]; !dup {
					m[k] = strings.TrimSpace(v)
				}
			}
		}
		if strings.HasPrefix(m["m"], "audio/") && httpURL(m["url"]) != "" {
			return m
		}
	}
	return nil
}

func newer(a, b event) bool {
	if a.CreatedAt != b.CreatedAt {
		return a.CreatedAt > b.CreatedAt
	}
	return a.ID < b.ID // NIP-01: the lowest id wins a tie
}

// build derives the view from the events. Called with p.mu held.
func (p *publication) build() *pubView {
	author := p.cfg.Author
	// Kind 5 deletions: by id, and by address up to the deletion's time.
	deletedID := map[string]bool{}
	deletedAddr := map[string]int64{}
	for _, ev := range p.events {
		if ev.Kind != kindDeletion {
			continue
		}
		for _, t := range ev.Tags {
			if len(t) < 2 {
				continue
			}
			switch t[0] {
			case "e":
				deletedID[t[1]] = true
			case "a":
				if strings.HasPrefix(t[1], fmt.Sprintf("%d:%s:", kindArticle, author)) {
					deletedAddr[t[1]] = max(deletedAddr[t[1]], ev.CreatedAt)
				}
			}
		}
	}
	gone := func(ev event, addr string) bool {
		if deletedID[ev.ID] {
			return true
		}
		at, ok := deletedAddr[addr]
		return ok && ev.CreatedAt <= at
	}

	var show *event
	articles := map[string]event{} // by d
	episodesByAddr := map[string]event{}
	episodesByID := map[string]event{}
	for _, ev := range p.events {
		switch ev.Kind {
		case kindShow:
			if !deletedID[ev.ID] && (show == nil || newer(ev, *show)) {
				e := ev
				show = &e
			}
		case kindArticle:
			d := tagValue(ev, "d")
			slug, ok := strings.CutPrefix(d, p.cfg.DPrefix)
			if !ok || !slugRe.MatchString(slug) || gone(ev, fmt.Sprintf("%d:%s:%s", kindArticle, author, d)) {
				continue
			}
			if old, ok := articles[d]; !ok || newer(ev, old) {
				articles[d] = ev
			}
		case kindEpisode:
			if deletedID[ev.ID] {
				continue
			}
			episodesByID[ev.ID] = ev
			if a := tagValue(ev, "a"); a != "" {
				if old, ok := episodesByAddr[a]; !ok || newer(ev, old) {
					episodesByAddr[a] = ev
				}
			}
		}
	}

	v := &pubView{Ready: p.ready, bySlug: map[string]*Issue{}}
	v.Show = Show{Title: p.cfg.Title, Description: p.cfg.Description}
	if show != nil {
		if t := tagValue(*show, "title"); t != "" {
			v.Show.Title = t
		}
		if d := tagValue(*show, "description"); d != "" {
			v.Show.Description = d
		}
		v.Show.Image = httpURL(tagValue(*show, "image"))
		v.Show.Website = httpURL(tagValue(*show, "website"))
		v.Show.GUID = iTag(*show, "podcast:guid:")
	}

	live := map[string]bool{}
	for d, ev := range articles {
		live[ev.ID] = true
		addr := fmt.Sprintf("%d:%s:%s", kindArticle, author, d)
		ep, hasEp := episodesByAddr[addr]
		if !hasEp {
			if t := tag(ev, "e"); t != nil {
				ep, hasEp = episodesByID[t[1]]
			}
		}
		is := p.issue(ev, d, ep, hasEp)
		if v.Show.GUID == "" {
			v.Show.GUID = iTag(ev, "podcast:guid:")
		}
		v.Issues = append(v.Issues, is)
		v.bySlug[is.Slug] = is
	}
	// Rendered bodies of replaced or deleted versions go.
	for id := range p.rendered {
		if !live[id] {
			delete(p.rendered, id)
		}
	}
	slices.SortFunc(v.Issues, func(a, b *Issue) int {
		if c := b.Published.Compare(a.Published); c != 0 {
			return c
		}
		return strings.Compare(b.Slug, a.Slug)
	})
	if p.cfg.Feed {
		v.feed = p.blogFeed(v)
	}
	if p.cfg.Podcast {
		v.podcast = p.podcastFeed(v)
	}
	return v
}

func (p *publication) issue(ev event, d string, ep event, hasEp bool) *Issue {
	slug := strings.TrimPrefix(d, p.cfg.DPrefix)
	is := &Issue{
		Slug:    slug,
		D:       d,
		Title:   tagValue(ev, "title"),
		Summary: tagValue(ev, "summary"),
		Path:    p.cfg.Path + "/" + slug + "/",
	}
	is.URL = p.site.SiteURL + is.Path
	if is.Title == "" {
		is.Title = slug
	}
	is.Published = time.Unix(ev.CreatedAt, 0).UTC()
	if s, err := strconv.ParseInt(tagValue(ev, "published_at"), 10, 64); err == nil && s > 0 {
		is.Published = time.Unix(s, 0).UTC()
	}
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == "t" && t[1] != "" && !slices.Contains(is.Topics, t[1]) {
			is.Topics = append(is.Topics, t[1])
		}
	}
	if m := imeta(ev); m != nil {
		is.Audio = &Audio{URL: m["url"], Type: m["m"], SHA256: m["x"]}
		is.Audio.Size, _ = strconv.ParseInt(m["size"], 10, 64)
		is.Audio.Duration, _ = strconv.Atoi(m["duration"])
	}
	if hasEp {
		if is.Audio == nil {
			if t := tag(ep, "audio"); t != nil && httpURL(t[1]) != "" {
				is.Audio = &Audio{URL: t[1], Type: "audio/mpeg"}
				if len(t) >= 3 && strings.HasPrefix(t[2], "audio/") {
					is.Audio.Type = t[2]
				}
				if m := imeta(ep); m != nil && m["url"] == t[1] {
					is.Audio.SHA256 = m["x"]
					is.Audio.Size, _ = strconv.ParseInt(m["size"], 10, 64)
				}
			}
		}
		if is.Audio != nil && is.Audio.Duration == 0 {
			is.Audio.Duration, _ = strconv.Atoi(tagValue(ep, "duration"))
		}
		is.ChaptersURL = httpURL(tagValue(ep, "chapters"))
		is.TranscriptURL = httpURL(tagValue(ep, "transcript"))
		is.Image = httpURL(tagValue(ep, "image"))
		if is.Summary == "" {
			is.Summary = tagValue(ep, "description")
		}
		is.ItemGUID = iTag(ep, "podcast:item:guid:")
	}
	if is.ItemGUID == "" {
		is.ItemGUID = iTag(ev, "podcast:item:guid:")
	}
	relay := ""
	if len(p.site.RelayURLs) > 0 {
		relay = p.site.RelayURLs[0]
	}
	is.Naddr = naddr(kindArticle, p.cfg.Author, d, relay)

	audioURL := ""
	if is.Audio != nil {
		audioURL = is.Audio.URL
	}
	r, ok := p.rendered[ev.ID]
	if !ok {
		r = p.render(ev.Content, audioURL)
		p.rendered[ev.ID] = r
	}
	is.Body, is.Byline, is.headings = r.html, r.byline, r.headings

	if is.ChaptersURL != "" {
		is.Chapters = p.chapterList(is)
	}
	return is
}

// chapterList is the issue's chapters, or nil while chapters.json hasn't
// been fetched (the fetch starts here). Called with p.mu held.
func (p *publication) chapterList(is *Issue) []Chapter {
	st, ok := p.chapters[is.ChaptersURL]
	if !ok {
		st = &chapterState{}
		p.chapters[is.ChaptersURL] = st
	}
	if !st.ok {
		if !st.fetching {
			st.fetching = true
			dur := 0
			if is.Audio != nil {
				dur = is.Audio.Duration
			}
			go p.fetchChapters(is.ChaptersURL, dur)
		}
		return nil
	}
	var out []Chapter
	for _, c := range st.chapters {
		out = append(out, Chapter{Start: int(c.StartTime), Title: c.Title, Anchor: is.headings[c.Title]})
	}
	return out
}

type chapterJSON struct {
	StartTime float64 `json:"startTime"`
	Title     string  `json:"title"`
	TOC       *bool   `json:"toc"`
}

// fetchChapters gets a Podcasting 2.0 chapters.json from Blossom, checks it
// against the sha256 its URL names, and retries with backoff until it has
// it. The URL comes from the configured author's own event.
func (p *publication) fetchChapters(u string, duration int) {
	backoff := 30 * time.Second
	for {
		chapters, err := p.getChapters(u, duration)
		if err == nil {
			p.mu.Lock()
			st := p.chapters[u]
			st.chapters, st.ok, st.fetching = chapters, true, false
			p.mu.Unlock()
			p.rebuild()
			return
		}
		p.log.Warn("chapters", "url", u, "err", err, "retry", backoff)
		if p.ctx.Err() != nil {
			return
		}
		sleep(p.ctx, backoff)
		if p.ctx.Err() != nil {
			return
		}
		backoff = min(backoff*2, time.Hour)
	}
}

const maxChaptersBytes = 256 << 10

func (p *publication) getChapters(u string, duration int) ([]chapterJSON, error) {
	pu, err := url.Parse(u)
	if err != nil || (pu.Scheme != "https" && pu.Scheme != "http") {
		return nil, fmt.Errorf("not an http(s) URL")
	}
	m := blobHashRe.FindStringSubmatch(path.Base(pu.Path))
	if m == nil {
		return nil, fmt.Errorf("URL names no sha256, so the file can't be checked")
	}
	ctx, cancel := context.WithTimeout(p.ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxChaptersBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxChaptersBytes {
		return nil, fmt.Errorf("over %d bytes", maxChaptersBytes)
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != m[1] {
		return nil, fmt.Errorf("sha256 doesn't match the URL")
	}
	var doc struct {
		Chapters []chapterJSON `json:"chapters"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []chapterJSON
	last := -1.0
	for _, c := range doc.Chapters {
		c.Title = strings.Join(strings.Fields(c.Title), " ")
		if c.TOC != nil && !*c.TOC {
			continue
		}
		if math.IsNaN(c.StartTime) || math.IsInf(c.StartTime, 0) || c.StartTime < 0 || c.StartTime < last ||
			(duration > 0 && c.StartTime > float64(duration)+1) {
			return nil, fmt.Errorf("chapter %q: bad startTime %v", c.Title, c.StartTime)
		}
		if c.Title == "" || len(c.Title) > 300 {
			return nil, fmt.Errorf("chapter at %v: title empty or too long", c.StartTime)
		}
		last = c.StartTime
		out = append(out, c)
		if len(out) > 500 {
			return nil, fmt.Errorf("over 500 chapters")
		}
	}
	return out, nil
}

// clock formats seconds as m:ss or h:mm:ss.
func clock(s int) string {
	if s >= 3600 {
		return fmt.Sprintf("%d:%02d:%02d", s/3600, s/60%60, s%60)
	}
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// ---- Markdown -------------------------------------------------------------

var (
	nip19Re     = regexp.MustCompile(`^(npub|note|nevent|naddr|nprofile)1[02-9ac-hj-np-z]+$`)
	bareNostrRe = regexp.MustCompile(`nostr:((?:npub|note|nevent|naddr|nprofile)1[02-9ac-hj-np-z]{6,})`)
)

// render turns a kind 30023's markdown into HTML: raw HTML stays out (the
// issue quotes untrusted notes), nostr: links go to the viewer, links and
// images keep safe schemes only, the leading italic line becomes the byline,
// and a paragraph linking to the audio ("Listen: …") gives way to the player.
func (p *publication) render(src, audioURL string) renderedBody {
	source := []byte(src)
	doc := p.md.Parser().Parse(text.NewReader(source))
	out := renderedBody{headings: map[string]string{}}

	// Byline: a first paragraph that is one emphasis.
	if first, ok := doc.FirstChild().(*ast.Paragraph); ok && first.ChildCount() == 1 {
		if em, ok := first.FirstChild().(*ast.Emphasis); ok {
			out.byline = plainText(em, source)
			doc.RemoveChild(doc, first)
		}
	}

	var drop []ast.Node
	var unwrap []ast.Node
	var bare []*ast.Text
	ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Heading:
			if id, ok := n.AttributeString("id"); ok {
				if b, ok := id.([]byte); ok {
					out.headings[plainText(n, source)] = string(b)
				}
			}
		case *ast.Link:
			dest := string(n.Destination)
			if audioURL != "" && dest == audioURL {
				if para := n.Parent(); para != nil && para.Kind() == ast.KindParagraph {
					drop = append(drop, para)
				}
				return ast.WalkSkipChildren, nil
			}
			if u, ok := p.linkURL(dest); ok {
				n.Destination = []byte(u)
			} else {
				unwrap = append(unwrap, n)
			}
			return ast.WalkSkipChildren, nil
		case *ast.AutoLink:
			if _, ok := p.linkURL(string(n.URL(source))); !ok {
				drop = append(drop, n)
			}
		case *ast.Image:
			if !safeURL(string(n.Destination), "https", "http") {
				drop = append(drop, n)
			} else {
				n.SetAttributeString("loading", []byte("lazy"))
			}
			return ast.WalkSkipChildren, nil
		case *ast.Text:
			if bareNostrRe.Match(n.Segment.Value(source)) {
				bare = append(bare, n)
			}
		case *ast.CodeSpan, *ast.FencedCodeBlock, *ast.CodeBlock:
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	for _, n := range drop {
		if n.Parent() != nil {
			n.Parent().RemoveChild(n.Parent(), n)
		}
	}
	for _, n := range unwrap {
		parent := n.Parent()
		if parent == nil {
			continue
		}
		for c := n.FirstChild(); c != nil; {
			next := c.NextSibling()
			parent.InsertBefore(parent, n, c)
			c = next
		}
		parent.RemoveChild(parent, n)
	}
	for _, t := range bare {
		p.linkBareNostr(t, source)
	}

	var buf bytes.Buffer
	if err := p.md.Renderer().Render(&buf, source, doc); err != nil {
		p.log.Error("markdown", "err", err)
	}
	out.html = template.HTML(buf.String())
	return out
}

// linkURL maps a markdown link destination to what the page links to:
// nostr: URIs (NIP-27) through the viewer, http(s), mailto and in-page
// anchors as they are. Anything else is refused.
func (p *publication) linkURL(dest string) (string, bool) {
	if code, ok := strings.CutPrefix(dest, "nostr:"); ok {
		if nip19Re.MatchString(code) {
			return p.site.NostrViewer + code, true
		}
		return "", false
	}
	if strings.HasPrefix(dest, "#") || safeURL(dest, "https", "http", "mailto") {
		return dest, true
	}
	return "", false
}

// linkBareNostr splits a text node around nostr: URIs written out in the
// text and links each to the viewer.
func (p *publication) linkBareNostr(t *ast.Text, source []byte) {
	parent := t.Parent()
	if parent == nil {
		return
	}
	if _, inLink := parent.(*ast.Link); inLink {
		return
	}
	seg := t.Segment
	val := seg.Value(source)
	locs := bareNostrRe.FindAllSubmatchIndex(val, -1)
	pos := 0
	for _, l := range locs {
		if l[0] > pos {
			parent.InsertBefore(parent, t, ast.NewTextSegment(text.NewSegment(seg.Start+pos, seg.Start+l[0])))
		}
		code := string(val[l[2]:l[3]])
		link := ast.NewLink()
		link.Destination = []byte(p.site.NostrViewer + code)
		label := code
		if len(label) > 24 {
			label = label[:14] + "…" + label[len(label)-6:]
		}
		link.AppendChild(link, ast.NewString([]byte(label)))
		parent.InsertBefore(parent, t, link)
		pos = l[1]
	}
	rest := ast.NewTextSegment(text.NewSegment(seg.Start+pos, seg.Stop))
	rest.SetSoftLineBreak(t.SoftLineBreak())
	rest.SetHardLineBreak(t.HardLineBreak())
	parent.InsertBefore(parent, t, rest)
	parent.RemoveChild(parent, t)
}

// plainText is a node's text without markup.
func plainText(n ast.Node, source []byte) string {
	var b strings.Builder
	ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch c := c.(type) {
		case *ast.Text:
			b.Write(c.Segment.Value(source))
			if c.SoftLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(c.Value)
		}
		return ast.WalkContinue, nil
	})
	return strings.TrimSpace(b.String())
}
