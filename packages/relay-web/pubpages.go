package main

// A publication's pages: the index at Path/, an issue at Path/<slug>/, the
// feeds, and the home page when / is the publication (docs/relay-web.md).

import (
	"net/http"
)

type pubIndexData struct {
	Pub    *Publication
	View   *pubView
	Feeds  []alternate
	Latest *Issue
	// Earlier is the next few issues after Latest, for the home page.
	Earlier  []*Issue
	More     bool // more issues than the home page lists
	RelayURL string
}

type issueData struct {
	Pub   *Publication
	Show  Show
	Issue *Issue
	Feeds []alternate
	// NostrURL opens the issue in the configured viewer.
	NostrURL string
}

const homeEarlier = 4

func (s *Server) feeds(p *publication) []alternate {
	var out []alternate
	if p.cfg.Feed {
		out = append(out, alternate{Title: p.cfg.Title + " (RSS)", Href: p.cfg.Path + "/feed.xml"})
	}
	if p.cfg.Podcast {
		out = append(out, alternate{Title: p.cfg.Title + " (podcast)", Href: p.cfg.Path + "/podcast.xml"})
	}
	return out
}

func (s *Server) routePublication(mux *http.ServeMux, p *publication) {
	base := p.cfg.Path
	mux.HandleFunc("GET "+base, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, base+"/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET "+base+"/{$}", func(w http.ResponseWriter, r *http.Request) {
		s.handlePubIndex(w, r, p)
	})
	if p.cfg.Feed {
		mux.HandleFunc("GET "+base+"/feed.xml", func(w http.ResponseWriter, r *http.Request) {
			v := p.View()
			serveFeed(w, r, v, v.feed)
		})
	}
	if p.cfg.Podcast {
		mux.HandleFunc("GET "+base+"/podcast.xml", func(w http.ResponseWriter, r *http.Request) {
			v := p.View()
			serveFeed(w, r, v, v.podcast)
		})
	}
	mux.HandleFunc("GET "+base+"/{slug}/{$}", func(w http.ResponseWriter, r *http.Request) {
		s.handleIssue(w, r, p, r.PathValue("slug"))
	})
	mux.HandleFunc("GET "+base+"/{slug}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := p.View().bySlug[r.PathValue("slug")]; ok {
			http.Redirect(w, r, base+"/"+r.PathValue("slug")+"/", http.StatusMovedPermanently)
			return
		}
		s.render(w, r, http.StatusNotFound, "notfound", "Not found", nil)
	})
}

func (s *Server) indexData(p *publication) pubIndexData {
	v := p.View()
	d := pubIndexData{Pub: p.cfg, View: v, Feeds: s.feeds(p)}
	if len(v.Issues) > 0 {
		d.Latest = v.Issues[0]
		rest := v.Issues[1:]
		if len(rest) > homeEarlier {
			rest, d.More = rest[:homeEarlier], true
		}
		d.Earlier = rest
	}
	if len(s.cfg.RelayURLs) > 0 {
		d.RelayURL = s.cfg.RelayURLs[0]
	}
	return d
}

func (s *Server) pubHead(p *publication, v *pubView, canonicalPath string) headData {
	return headData{
		Description: v.Show.Description,
		Canonical:   s.absolute(canonicalPath),
		Image:       v.Show.Image,
		Alternates:  s.feeds(p),
	}
}

func (s *Server) absolute(p string) string {
	if s.cfg.SiteURL == "" {
		return ""
	}
	return s.cfg.SiteURL + p
}

func (s *Server) handlePubIndex(w http.ResponseWriter, r *http.Request, p *publication) {
	d := s.indexData(p)
	s.renderHead(w, r, http.StatusOK, "pubindex", d.View.Show.Title, d, s.pubHead(p, d.View, p.cfg.Path+"/"))
}

func (s *Server) handleHome(w http.ResponseWriter, r *http.Request) {
	p := s.home
	d := s.indexData(p)
	head := s.pubHead(p, d.View, "/")
	s.renderHead(w, r, http.StatusOK, "home", "", d, head)
}

func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request, p *publication, slug string) {
	v := p.View()
	is, ok := v.bySlug[slug]
	if !ok {
		s.render(w, r, http.StatusNotFound, "notfound", "Not found", nil)
		return
	}
	d := issueData{Pub: p.cfg, Show: v.Show, Issue: is, Feeds: s.feeds(p)}
	if is.Naddr != "" {
		d.NostrURL = s.cfg.NostrViewer + is.Naddr
	}
	head := headData{
		Description: is.Summary,
		Canonical:   s.absolute(is.Path),
		Image:       firstNonEmpty(is.Image, v.Show.Image),
		Alternates:  s.feeds(p),
	}
	s.renderHead(w, r, http.StatusOK, "issue", is.Title, d, head)
}
