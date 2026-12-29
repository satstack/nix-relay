package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The show key and GUIDs of Last Week's first issue (frenometer
// state/publish/2026-W50/pushed-*.json): the feeds must carry these GUIDs
// exactly as the events do.
const (
	showHex      = "b1f04abf9f44ff8d3dd14c9d534eaff9a3d9bd6a28302349c478afe45e97039d"
	showNpub     = "npub1k8cy40ulgnlc60w3fjw4xn40lx3an0t29qczxjwy0zh7gh5hqwwsxx73cw"
	feedGUID     = "d97a7544-4db2-5c93-b730-844f46040238"
	itemGUIDW50  = "5b67859a-c1bc-50b3-a46c-c76530d110a0"
	testNevent   = "nevent1qqsxyzqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
	audioW50     = "https://blossom.example/8b6795c56da56942b23e238c43fadcf1d76ef7e05df146dde6340f676db9807b.mp3"
	coverURL     = "https://blossom.example/f5516e6115056b3261665bfdfc9635dddbffdf1e4213656ae4dd63684e5c0b4e.png"
	transcriptW5 = "https://blossom.example/b9fde7d7d4fd812f8a582c8cf47cd192ef5d2234ccb01d7da2a8e82d5ed11bf1.vtt"
)

const chaptersJSON = `{"version":"1.2.0","chapters":[{"startTime":0,"title":"Intro"},` +
	`{"startTime":68.8,"title":"Post-quantum design fight"},{"startTime":205,"title":"You might have missed"}]}`

const issueW50 = `*Week 50 of 2026, Dec 7 to Dec 13, 2026 · the web of trust of pleb*

Listen: [Last Week, 24:37](` + audioW50 + `)

Security was the theme. A [cited note](nostr:` + testNevent + `) and a bare nostr:npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg mention.
Inline <script>alert(1)</script> html, [bad](javascript:alert(1)) and [nip](https://nostrhub.io/nip/5a).

<script>alert(2)</script>

## Post-quantum design fight

Text. ![funnel chart](https://blossom.example/abc.png) ![evil](javascript:alert(1))

## You might have missed

- one ` + "`nostr:npub1notalink`" + `
`

var evSeq int

func ev(kind int, createdAt int64, content string, tags ...[]string) map[string]any {
	evSeq++
	if tags == nil {
		tags = [][]string{}
	}
	return map[string]any{
		"id":         fmt.Sprintf("%064x", evSeq),
		"pubkey":     showHex,
		"created_at": createdAt,
		"kind":       kind,
		"tags":       tags,
		"content":    content,
	}
}

func addr(d string) string { return "30023:" + showHex + ":" + d }

// lastWeekEvents is W50 as published (with this test's Blossom for the
// chapters), W49 replaced once and without audio, W48 deleted, and an
// article outside the publication's d prefix.
func lastWeekEvents(chaptersURL string) []map[string]any {
	show := ev(10154, 1797639996, "",
		[]string{"title", "Last Week"},
		[]string{"image", coverURL},
		[]string{"description", "Thoughtful conversations and news from pleb's web of trust, every week."},
		[]string{"website", "https://bitcoiner.social/lastweek/"},
		[]string{"i", "podcast:guid:" + feedGUID}, []string{"k", "podcast:guid"})
	imeta := []string{"imeta", "url " + audioW50, "m audio/mpeg", "x 8b6795c56da56942b23e238c43fadcf1d76ef7e05df146dde6340f676db9807b", "size 17865198", "duration 1477"}
	ep := ev(54, 1797640013, "show notes",
		[]string{"title", "Post-quantum fights, a Primal worm and a drained node"},
		[]string{"image", coverURL},
		[]string{"description", "Security was the main theme this week."},
		[]string{"audio", audioW50, "audio/mpeg"},
		[]string{"published_at", "1797206400"},
		[]string{"duration", "1477"},
		[]string{"chapters", chaptersURL, "application/json+chapters"},
		[]string{"transcript", transcriptW5, "text/vtt"},
		imeta,
		[]string{"i", "podcast:item:guid:" + itemGUIDW50}, []string{"k", "podcast:item:guid"},
		[]string{"i", "podcast:guid:" + feedGUID}, []string{"k", "podcast:guid"},
		[]string{"a", addr("last-week-2026-W50"), "wss://bitcoiner.social"})
	w50 := ev(30023, 1797644818, issueW50,
		[]string{"d", "last-week-2026-W50"},
		[]string{"title", "Post-quantum fights, a Primal worm and a drained node"},
		[]string{"summary", "Security was the main theme this week."},
		[]string{"published_at", "1797206400"},
		[]string{"t", "nostr"}, []string{"t", "bitcoin"},
		imeta,
		[]string{"e", ep["id"].(string), "wss://bitcoiner.social"},
		[]string{"i", "podcast:item:guid:" + itemGUIDW50}, []string{"k", "podcast:item:guid"},
		[]string{"i", "podcast:guid:" + feedGUID}, []string{"k", "podcast:guid"})
	w49old := ev(30023, 1797000000, "old text", []string{"d", "last-week-2026-W49"}, []string{"title", "W49 first draft"},
		[]string{"published_at", "1796601600"})
	w49 := ev(30023, 1797000100, "Week 49 text.", []string{"d", "last-week-2026-W49"}, []string{"title", "Week forty-nine"},
		[]string{"published_at", "1796601600"}, []string{"summary", "W49 summary"})
	w48 := ev(30023, 1796000000, "gone", []string{"d", "last-week-2026-W48"}, []string{"title", "Deleted issue"},
		[]string{"published_at", "1795996800"})
	del := ev(5, 1796000500, "", []string{"a", addr("last-week-2026-W48")})
	other := ev(30023, 1797000000, "x", []string{"d", "my-other-post"}, []string{"title", "Not an issue"})
	return []map[string]any{show, ep, w50, w49old, w49, w48, del, other}
}

func blossom(t *testing.T, files map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(b))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sha(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type pubFixture struct {
	srv  *Server
	h    http.Handler
	pub  *publication
	live chan map[string]any
}

func lastWeekServer(t *testing.T, home bool, mutate func(*Config)) pubFixture {
	t.Helper()
	bl := blossom(t, map[string]string{"/" + sha(chaptersJSON) + ".json": chaptersJSON})
	live := make(chan map[string]any, 4)
	strfry := fakeStrfryWith(t, lastWeekEvents(bl.URL+"/"+sha(chaptersJSON)+".json"), live)
	srv, _ := testServerOn(t, strfry, func(c *Config) {
		c.RelayURLs = []string{"wss://bitcoiner.social"}
		c.Publications = []Publication{{
			Name: "lastweek", Title: "Last Week", Author: showNpub, Path: "/lastweek", DPrefix: "last-week-",
			Feed: true, Podcast: true, Categories: []string{"Technology", "News"},
		}}
		if home {
			c.Home = "publication:lastweek"
		}
		if mutate != nil {
			mutate(c)
		}
	}, "")
	p := srv.pubs[0]
	p.client = bl.Client()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	p.Run(ctx, "ws://"+strings.TrimPrefix(strfry.URL, "http://"))
	waitFor(t, "issues and chapters", func() bool {
		v := p.View()
		is, ok := v.bySlug["2026-W50"]
		return v.Ready && ok && len(is.Chapters) > 0
	})
	return pubFixture{srv: srv, h: srv.Handler(), pub: p, live: live}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func mustContain(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(body, w) {
			t.Errorf("%s lacks %q", where, w)
		}
	}
}

func mustNotContain(t *testing.T, where, body string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(body, b) {
			t.Errorf("%s has %q", where, b)
		}
	}
}

func TestPublicationHome(t *testing.T) {
	f := lastWeekServer(t, true, nil)
	rec := get(t, f.h, "/")
	if rec.Code != 200 {
		t.Fatalf("/: %d", rec.Code)
	}
	body := rec.Body.String()
	mustContain(t, "home", body,
		`href="/lastweek/2026-W50/"`,
		"Post-quantum fights, a Primal worm and a drained node",
		"Security was the main theme this week.",
		"24:37",
		"Dec 14, 2026",
		`src="`+audioW50+`"`,
		`href="/lastweek/2026-W50/#post-quantum-design-fight"`,
		`data-seek="68"`,
		"Week forty-nine",
		`href="/lastweek/"`,
		`href="/lastweek/podcast.xml"`,
		`<link rel="alternate" type="application/rss+xml" title="Last Week (RSS)" href="/lastweek/feed.xml">`,
		`<link rel="canonical" href="https://bitcoiner.social/">`,
		"wss://bitcoiner.social",
		`href="/relay"`,
		`aria-current="page">Last Week</a>`,
	)
	// Not the full issue.
	mustNotContain(t, "home", body, "Text. ", "W49 first draft", "Deleted issue", "Not an issue")
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "media-src https:") {
		t.Errorf("CSP %q lets no audio play", csp)
	}

	info := get(t, f.h, "/relay").Body.String()
	mustContain(t, "/relay", info, "for tests", `aria-current="page">Relay</a>`)
}

func TestPublicationIndexAndIssue(t *testing.T) {
	f := lastWeekServer(t, true, nil)
	if rec := get(t, f.h, "/lastweek"); rec.Code != 301 || rec.Header().Get("Location") != "/lastweek/" {
		t.Errorf("/lastweek: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	idx := get(t, f.h, "/lastweek/").Body.String()
	mustContain(t, "index", idx, "Thoughtful conversations", coverURL, "W49 summary")
	if strings.Index(idx, "Post-quantum fights") > strings.Index(idx, "Week forty-nine") {
		t.Error("index not newest first")
	}
	mustNotContain(t, "index", idx, "W49 first draft", "Deleted issue", "Not an issue")

	rec := get(t, f.h, "/lastweek/2026-W50/")
	if rec.Code != 200 {
		t.Fatalf("issue: %d", rec.Code)
	}
	body := rec.Body.String()
	mustContain(t, "issue", body,
		"Week 50 of 2026, Dec 7 to Dec 13, 2026 · the web of trust of pleb",
		`<h2 id="post-quantum-design-fight">`,
		`href="https://njump.me/`+testNevent+`"`,
		`href="https://njump.me/npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"`,
		`href="https://nostrhub.io/nip/5a"`,
		`<img src="https://blossom.example/abc.png" alt="funnel chart" loading="lazy">`,
		`<code>nostr:npub1notalink</code>`,
		`href="`+transcriptW5+`"`,
		"17.9 MB",
		"3 chapters",
		`href="https://njump.me/naddr1`,
		"#nostr", "#bitcoin",
		`<link rel="canonical" href="https://bitcoiner.social/lastweek/2026-W50/">`,
		`<meta property="og:image" content="`+coverURL+`">`,
	)
	mustNotContain(t, "issue", body, "Listen:", "<script>alert", "javascript:")
	if !strings.Contains(body, "bad") {
		t.Error("unsafe link's text dropped along with its link")
	}

	if rec := get(t, f.h, "/lastweek/2026-W50"); rec.Code != 301 || rec.Header().Get("Location") != "/lastweek/2026-W50/" {
		t.Errorf("no slash: %d %q", rec.Code, rec.Header().Get("Location"))
	}
	for _, p := range []string{"/lastweek/2026-W48/", "/lastweek/nope", "/lastweek/my-other-post/", "/lastweek/2026-W50/x"} {
		if rec := get(t, f.h, p); rec.Code != 404 {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	// The replaced version's text is gone.
	if b := get(t, f.h, "/lastweek/2026-W49/").Body.String(); !strings.Contains(b, "Week 49 text.") || strings.Contains(b, "old text") {
		t.Error("W49 doesn't show its newest version")
	}
}

type podcastRSS struct {
	Channel struct {
		Title string `xml:"title"`
		GUID  string `xml:"https://podcastindex.org/namespace/1.0 guid"`
		Self  struct {
			Href string `xml:"href,attr"`
		} `xml:"http://www.w3.org/2005/Atom link"`
		Image struct {
			Href string `xml:"href,attr"`
		} `xml:"http://www.itunes.com/dtds/podcast-1.0.dtd image"`
		Items []struct {
			Title     string `xml:"title"`
			Link      string `xml:"link"`
			GUID      string `xml:"guid"`
			PubDate   string `xml:"pubDate"`
			Content   string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
			Enclosure struct {
				URL    string `xml:"url,attr"`
				Length int64  `xml:"length,attr"`
				Type   string `xml:"type,attr"`
			} `xml:"enclosure"`
			Duration string `xml:"http://www.itunes.com/dtds/podcast-1.0.dtd duration"`
			Chapters struct {
				URL  string `xml:"url,attr"`
				Type string `xml:"type,attr"`
			} `xml:"https://podcastindex.org/namespace/1.0 chapters"`
			Transcript struct {
				URL string `xml:"url,attr"`
			} `xml:"https://podcastindex.org/namespace/1.0 transcript"`
		} `xml:"item"`
	} `xml:"channel"`
}

func TestPodcastFeed(t *testing.T) {
	f := lastWeekServer(t, false, nil)
	rec := get(t, f.h, "/lastweek/podcast.xml")
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/rss+xml") {
		t.Fatalf("podcast.xml: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var doc podcastRSS
	if err := xml.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("podcast.xml doesn't parse: %v\n%s", err, rec.Body.String())
	}
	ch := doc.Channel
	if ch.Title != "Last Week" || ch.GUID != feedGUID || ch.Self.Href != "https://bitcoiner.social/lastweek/podcast.xml" || ch.Image.Href != coverURL {
		t.Errorf("channel: %+v", ch)
	}
	// W49 has no audio: blog feed only.
	if len(ch.Items) != 1 {
		t.Fatalf("%d items, want 1", len(ch.Items))
	}
	it := ch.Items[0]
	if it.GUID != itemGUIDW50 || it.Link != "https://bitcoiner.social/lastweek/2026-W50/" ||
		it.Enclosure.URL != audioW50 || it.Enclosure.Length != 17865198 || it.Enclosure.Type != "audio/mpeg" ||
		it.Duration != "1477" || it.Chapters.Type != "application/json+chapters" || it.Transcript.URL != transcriptW5 ||
		it.PubDate != "Mon, 14 Dec 2026 00:00:00 +0000" {
		t.Errorf("item: %+v", it)
	}
	if !strings.Contains(it.Content, "1:08 Post-quantum design fight") {
		t.Errorf("show notes lack the chapters: %q", it.Content)
	}
	body := rec.Body.String()
	mustContain(t, "podcast.xml", body, `<itunes:category text="Technology">`, `<itunes:explicit>false</itunes:explicit>`, `<podcast:locked>yes</podcast:locked>`)

	etag := rec.Header().Get("ETag")
	req := httptest.NewRequest(http.MethodGet, "/lastweek/podcast.xml", nil)
	req.Header.Set("If-None-Match", etag)
	rec2 := httptest.NewRecorder()
	f.h.ServeHTTP(rec2, req)
	if etag == "" || rec2.Code != http.StatusNotModified {
		t.Errorf("If-None-Match %q: %d", etag, rec2.Code)
	}

	blog := get(t, f.h, "/lastweek/feed.xml")
	var bdoc podcastRSS
	if err := xml.Unmarshal(blog.Body.Bytes(), &bdoc); err != nil {
		t.Fatal(err)
	}
	if len(bdoc.Channel.Items) != 2 || bdoc.Channel.Items[1].GUID != "https://bitcoiner.social/lastweek/2026-W49/" {
		t.Errorf("blog feed items: %+v", bdoc.Channel.Items)
	}
	if c := bdoc.Channel.Items[0].Content; !strings.Contains(c, `<h2 id="post-quantum-design-fight">`) || strings.Contains(c, "<script>") {
		t.Errorf("blog feed content: %q", c)
	}

	// Without home, / is the info page and the publication is in the nav.
	home := get(t, f.h, "/").Body.String()
	mustContain(t, "/", home, "for tests", `href="/lastweek/"`)
	if rec := get(t, f.h, "/relay"); rec.Code != 301 {
		t.Errorf("/relay without a publication home: %d", rec.Code)
	}
}

func TestPublicationLive(t *testing.T) {
	f := lastWeekServer(t, true, nil)
	f.live <- ev(30023, 1797900000, "New week.", []string{"d", "last-week-2026-W51"}, []string{"title", "Week fifty-one"},
		[]string{"published_at", "1797811200"})
	waitFor(t, "W51", func() bool { _, ok := f.pub.View().bySlug["2026-W51"]; return ok })
	if body := get(t, f.h, "/").Body.String(); !strings.Contains(body, "Week fifty-one") {
		t.Error("home doesn't lead with the new issue")
	}
	// A deletion by id takes it away again.
	var id string
	for _, e := range f.pub.events {
		if tagValue(e, "d") == "last-week-2026-W51" {
			id = e.ID
		}
	}
	f.live <- ev(5, 1797900100, "", []string{"e", id})
	waitFor(t, "W51 deleted", func() bool { _, ok := f.pub.View().bySlug["2026-W51"]; return !ok })
}

func TestFeedsWaitForEOSE(t *testing.T) {
	cfg := &Config{Strfry: "http://127.0.0.1:1", RelayURLs: []string{"wss://r.example"},
		Publications: []Publication{{Name: "b", Author: showHex, Feed: true}}}
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(cfg, newSource(cfg, discardLog()), discardLog(), "")
	if err != nil {
		t.Fatal(err)
	}
	if rec := get(t, srv.Handler(), "/b/feed.xml"); rec.Code != 503 {
		t.Errorf("feed before EOSE: %d", rec.Code)
	}
	if body := get(t, srv.Handler(), "/b/").Body.String(); !strings.Contains(body, "Loading issues") {
		t.Error("index before EOSE doesn't say it's loading")
	}
}

func TestChaptersChecks(t *testing.T) {
	good := chaptersJSON
	big := `{"chapters":[` + strings.Repeat(`{"startTime":1,"title":"x"},`, 20000) + `{"startTime":1,"title":"x"}]}`
	backwards := `{"chapters":[{"startTime":10,"title":"b"},{"startTime":5,"title":"a"}]}`
	bl := blossom(t, map[string]string{
		"/" + sha(good) + ".json":      good,
		"/" + sha(good+" ") + ".json":  good, // wrong hash for its bytes
		"/" + sha(big) + ".json":       big,
		"/" + sha(backwards) + ".json": backwards,
		"/chapters.json":               good,
	})
	p := newPublication(&Publication{Name: "x", Author: showHex}, &Config{}, discardLog())
	p.client = bl.Client()
	if c, err := p.getChapters(bl.URL+"/"+sha(good)+".json", 1477); err != nil || len(c) != 3 || c[1].StartTime != 68.8 {
		t.Errorf("good chapters: %v %v", c, err)
	}
	for name, u := range map[string]string{
		"wrong hash": bl.URL + "/" + sha(good+" ") + ".json",
		"too big":    bl.URL + "/" + sha(big) + ".json",
		"backwards":  bl.URL + "/" + sha(backwards) + ".json",
		"no hash":    bl.URL + "/chapters.json",
		"scheme":     "file:///etc/passwd",
	} {
		if _, err := p.getChapters(u, 0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := p.getChapters(bl.URL+"/"+sha(good)+".json", 100); err == nil {
		t.Error("chapter past the audio's end accepted")
	}
}

func TestNaddr(t *testing.T) {
	// nak encode naddr --identifier last-week-2026-W50 --pubkey <show> --kind 30023 --relay wss://bitcoiner.social
	const want = "naddr1qqfxcctnwskhwet9dvknyvpjxck4wdfsqyt8wumn8ghj7cnfw33k76twv4ezuum0vd5kzmqzyzclqj4lnaz0lrfa69xf656w4lu68kdadg5rqg6fc3u2lez7jupe6qcyqqq823cdmpl2q"
	got := naddr(30023, showHex, "last-week-2026-W50", "wss://bitcoiner.social")
	if got != want {
		t.Fatalf("naddr = %q, want %q", got, want)
	}
	data, err := bech32Decode("naddr", got)
	if err != nil {
		t.Fatal(err)
	}
	// TLV: 0 d, 1 relay, 2 author, 3 kind.
	want0 := append([]byte{0, byte(len("last-week-2026-W50"))}, "last-week-2026-W50"...)
	if !strings.HasPrefix(string(data), string(want0)) || !strings.HasSuffix(string(data), "\x03\x04\x00\x00\x75\x47") {
		t.Errorf("naddr TLV % x", data)
	}
}

func TestPublicationConfigChecks(t *testing.T) {
	page := filepath.Join(t.TempDir(), "p.md")
	os.WriteFile(page, nil, 0o644)
	pub := func() Publication {
		return Publication{Name: "lastweek", Author: showNpub, Path: "/lastweek", Feed: true}
	}
	bad := map[string]func(*Config){
		"home unknown":  func(c *Config) { c.Home = "publication:nope" },
		"home garbage":  func(c *Config) { c.Home = "blog" },
		"author":        func(c *Config) { p := pub(); p.Author = "bob"; c.Publications = []Publication{p} },
		"reserved path": func(c *Config) { p := pub(); p.Path = "/status"; c.Publications = []Publication{p} },
		"bad path":      func(c *Config) { p := pub(); p.Path = "/Last Week"; c.Publications = []Publication{p} },
		"page clash": func(c *Config) {
			c.Publications = []Publication{pub()}
			c.Pages = []Page{{Path: "/lastweek/about", Title: "x", File: page}}
		},
		"twice": func(c *Config) { c.Publications = []Publication{pub(), pub()} },
		"overlap": func(c *Config) {
			p := pub()
			q := pub()
			q.Name, q.Path = "x", "/lastweek/x"
			c.Publications = []Publication{p, q}
		},
		"no site":  func(c *Config) { c.RelayURLs = nil; c.Publications = []Publication{pub()} },
		"language": func(c *Config) { p := pub(); p.Language = "english!"; c.Publications = []Publication{p} },
		"site url": func(c *Config) { c.SiteURL = "https://x.example/blog" },
	}
	for name, mutate := range bad {
		c := Config{Strfry: "http://127.0.0.1:8080", RelayURLs: []string{"wss://bitcoiner.social"}}
		mutate(&c)
		if err := c.normalize(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := Config{Strfry: "http://127.0.0.1:8080", RelayURLs: []string{"wss://bitcoiner.social"},
		Publications: []Publication{{Name: "lastweek", Author: showNpub, Feed: true}}, Home: "publication:lastweek"}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	p := c.Publications[0]
	if p.Author != showHex || p.Path != "/lastweek" || p.Title != "lastweek" || p.Language != "en" || c.SiteURL != "https://bitcoiner.social" {
		t.Errorf("normalized: %+v %q", p, c.SiteURL)
	}
	if c.HomePublication() == nil {
		t.Error("HomePublication")
	}
}

func discardLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
