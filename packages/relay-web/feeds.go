package main

// A publication's feeds: feed.xml (RSS 2.0, full content) and podcast.xml
// (RSS 2.0 with the itunes: and podcast: namespaces). GUIDs are read from the
// events' NIP-73 i tags, never computed here: frenometer derives them from
// the feed URL, and a podcast app treats a new GUID as a new episode.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"html"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type rssDoc struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Atom    string     `xml:"xmlns:atom,attr"`
	Content string     `xml:"xmlns:content,attr"`
	Itunes  string     `xml:"xmlns:itunes,attr,omitempty"`
	Podcast string     `xml:"xmlns:podcast,attr,omitempty"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title       string       `xml:"title"`
	Link        string       `xml:"link"`
	Description string       `xml:"description"`
	Language    string       `xml:"language"`
	Generator   string       `xml:"generator"`
	LastBuild   string       `xml:"lastBuildDate,omitempty"`
	Self        atomLink     `xml:"atom:link"`
	Image       *rssImage    `xml:"image,omitempty"`
	Author      string       `xml:"itunes:author,omitempty"`
	ItImage     *hrefAttr    `xml:"itunes:image,omitempty"`
	Categories  []itCategory `xml:"itunes:category,omitempty"`
	Explicit    string       `xml:"itunes:explicit,omitempty"`
	Type        string       `xml:"itunes:type,omitempty"`
	Locked      string       `xml:"podcast:locked,omitempty"`
	GUID        string       `xml:"podcast:guid,omitempty"`
	Items       []rssItem    `xml:"item"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

type rssImage struct {
	URL   string `xml:"url"`
	Title string `xml:"title"`
	Link  string `xml:"link"`
}

type hrefAttr struct {
	Href string `xml:"href,attr"`
}

type itCategory struct {
	Text string `xml:"text,attr"`
}

type rssGUID struct {
	PermaLink string `xml:"isPermaLink,attr"`
	Value     string `xml:",chardata"`
}

type rssItem struct {
	Title       string        `xml:"title"`
	Link        string        `xml:"link"`
	GUID        rssGUID       `xml:"guid"`
	PubDate     string        `xml:"pubDate"`
	Description string        `xml:"description"`
	Content     string        `xml:"content:encoded,omitempty"`
	Categories  []string      `xml:"category,omitempty"`
	Enclosure   *rssEnclosure `xml:"enclosure,omitempty"`
	Duration    string        `xml:"itunes:duration,omitempty"`
	ItImage     *hrefAttr     `xml:"itunes:image,omitempty"`
	EpisodeType string        `xml:"itunes:episodeType,omitempty"`
	Chapters    *typedURL     `xml:"podcast:chapters,omitempty"`
	Transcript  *typedURL     `xml:"podcast:transcript,omitempty"`
}

type rssEnclosure struct {
	URL    string `xml:"url,attr"`
	Length int64  `xml:"length,attr"`
	Type   string `xml:"type,attr"`
}

type typedURL struct {
	URL  string `xml:"url,attr"`
	Type string `xml:"type,attr"`
}

func (p *publication) channel(v *pubView, file string) rssChannel {
	link := p.site.SiteURL + p.cfg.Path + "/"
	ch := rssChannel{
		Title:       v.Show.Title,
		Link:        link,
		Description: v.Show.Description,
		Language:    p.cfg.Language,
		Generator:   "relay-web",
		Self:        atomLink{Href: p.site.SiteURL + p.cfg.Path + "/" + file, Rel: "self", Type: "application/rss+xml"},
	}
	if ch.Description == "" {
		ch.Description = v.Show.Title
	}
	if v.Show.Image != "" {
		ch.Image = &rssImage{URL: v.Show.Image, Title: ch.Title, Link: link}
	}
	if len(v.Issues) > 0 {
		ch.LastBuild = v.Issues[0].Published.Format(time.RFC1123Z)
	}
	return ch
}

func marshalFeed(doc rssDoc) feedDoc {
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		// Only strings and ints go in; this can't fail short of a bug.
		panic(err)
	}
	buf.WriteByte('\n')
	sum := sha256.Sum256(buf.Bytes())
	return feedDoc{body: buf.Bytes(), etag: `"` + hex.EncodeToString(sum[:12]) + `"`}
}

func (p *publication) blogFeed(v *pubView) feedDoc {
	ch := p.channel(v, "feed.xml")
	for _, is := range v.Issues {
		ch.Items = append(ch.Items, rssItem{
			Title:       is.Title,
			Link:        is.URL,
			GUID:        rssGUID{PermaLink: "true", Value: is.URL},
			PubDate:     is.Published.Format(time.RFC1123Z),
			Description: is.Summary,
			Content:     feedContent(is),
			Categories:  is.Topics,
		})
	}
	return marshalFeed(rssDoc{Version: "2.0", Atom: "http://www.w3.org/2005/Atom", Content: "http://purl.org/rss/1.0/modules/content/", Channel: ch})
}

// feedContent is the issue as feed readers show it: byline, a listen link,
// the body.
func feedContent(is *Issue) string {
	var b strings.Builder
	if is.Byline != "" {
		fmt.Fprintf(&b, "<p><em>%s</em></p>\n", html.EscapeString(is.Byline))
	}
	if is.Audio != nil {
		fmt.Fprintf(&b, "<p>Listen: <a href=\"%s\">%s</a></p>\n", html.EscapeString(is.Audio.URL), clockOrListen(is.Audio))
	}
	b.WriteString(string(is.Body))
	return b.String()
}

func clockOrListen(a *Audio) string {
	if a.Duration > 0 {
		return "audio, " + clock(a.Duration)
	}
	return "audio"
}

// showNotes is the podcast item's HTML: the summary, the chapters with
// their times, and a link to the full issue.
func showNotes(is *Issue) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<p>%s</p>\n", html.EscapeString(is.Summary))
	if len(is.Chapters) > 0 {
		b.WriteString("<ul>\n")
		for _, c := range is.Chapters {
			fmt.Fprintf(&b, "<li>%s %s</li>\n", clock(c.Start), html.EscapeString(c.Title))
		}
		b.WriteString("</ul>\n")
	}
	fmt.Fprintf(&b, "<p>The full issue, with links to every conversation: <a href=\"%s\">%s</a></p>\n",
		html.EscapeString(is.URL), html.EscapeString(is.URL))
	return b.String()
}

func (p *publication) podcastFeed(v *pubView) feedDoc {
	ch := p.channel(v, "podcast.xml")
	ch.Author = v.Show.Title
	if v.Show.Image != "" {
		ch.ItImage = &hrefAttr{Href: v.Show.Image}
	}
	for _, c := range p.cfg.Categories {
		ch.Categories = append(ch.Categories, itCategory{Text: c})
	}
	ch.Explicit = strconv.FormatBool(p.cfg.Explicit)
	ch.Type = "episodic"
	ch.Locked = "yes"
	ch.GUID = v.Show.GUID
	for _, is := range v.Issues {
		if is.Audio == nil || is.Audio.Size <= 0 {
			// An enclosure needs its exact length; an issue without one
			// stays in the blog feed only.
			continue
		}
		guid := rssGUID{PermaLink: "false", Value: is.ItemGUID}
		if guid.Value == "" {
			guid.Value = fmt.Sprintf("%d:%s:%s", kindArticle, p.cfg.Author, is.D)
		}
		it := rssItem{
			Title:       is.Title,
			Link:        is.URL,
			GUID:        guid,
			PubDate:     is.Published.Format(time.RFC1123Z),
			Description: is.Summary,
			Content:     showNotes(is),
			Enclosure:   &rssEnclosure{URL: is.Audio.URL, Length: is.Audio.Size, Type: is.Audio.Type},
			EpisodeType: "full",
		}
		if is.Audio.Duration > 0 {
			it.Duration = strconv.Itoa(is.Audio.Duration)
		}
		if img := firstNonEmpty(is.Image, v.Show.Image); img != "" {
			it.ItImage = &hrefAttr{Href: img}
		}
		if is.ChaptersURL != "" {
			it.Chapters = &typedURL{URL: is.ChaptersURL, Type: "application/json+chapters"}
		}
		if is.TranscriptURL != "" {
			it.Transcript = &typedURL{URL: is.TranscriptURL, Type: "text/vtt"}
		}
		ch.Items = append(ch.Items, it)
	}
	return marshalFeed(rssDoc{
		Version: "2.0",
		Atom:    "http://www.w3.org/2005/Atom",
		Content: "http://purl.org/rss/1.0/modules/content/",
		Itunes:  "http://www.itunes.com/dtds/podcast-1.0.dtd",
		Podcast: "https://podcastindex.org/namespace/1.0",
		Channel: ch,
	})
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// serveFeed answers with the feed, or 304 when the reader has it. Before the
// first EOSE it answers 503: an empty feed could make a podcast app drop
// episodes it has.
func serveFeed(w http.ResponseWriter, r *http.Request, v *pubView, f feedDoc) {
	if !v.Ready {
		w.Header().Set("Retry-After", "30")
		http.Error(w, "feed not loaded yet", http.StatusServiceUnavailable)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/rss+xml; charset=utf-8")
	h.Set("Cache-Control", "public, max-age=300")
	h.Set("ETag", f.etag)
	if match := r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, f.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Write(f.body)
}
