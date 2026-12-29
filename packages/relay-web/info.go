package main

import (
	"html/template"
	"net/http"
	"net/mail"
	"strings"
)

type adminView struct {
	Pubkey  string
	Profile Profile
	Loaded  bool
}

type contactView struct {
	Label, Value string
	// URL's scheme was checked (config.go, contactURL), so the template may
	// keep schemes html/template would drop (nostr:, matrix:).
	URL template.URL
}

type infoData struct {
	Name         string
	Description  string
	Icon         string
	RelayURLs    []string
	OnionURLs    []string
	Notice       template.HTML
	Admins       []adminView
	Contacts     []contactView
	Lightning    string
	LightningURL template.URL
	Apps         []App
	Info         *RelayInfo
	MaxEventSize int
	Software     string
	SoftwareURL  string
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	info := s.src.Info()
	d := infoData{
		Name:      s.siteName(),
		Icon:      s.siteIcon(),
		RelayURLs: s.cfg.RelayURLs,
		OnionURLs: s.cfg.OnionURLs,
		Notice:    s.notice,
		Lightning: s.cfg.Admin.Support.Lightning,
		Apps:      s.cfg.Apps,
		Info:      info,

		MaxEventSize: s.cfg.MaxEventSize,
	}
	if d.Lightning != "" {
		d.LightningURL = template.URL("lightning:" + d.Lightning)
	}
	if info != nil {
		d.Description = info.Description
		d.Software, d.SoftwareURL = software(info.Software)
	}
	for _, k := range s.src.AdminKeys() {
		p, ok := s.src.Profile(k)
		d.Admins = append(d.Admins, adminView{Pubkey: k, Profile: p, Loaded: ok})
	}
	d.Contacts = s.contacts(info)
	s.render(w, r, http.StatusOK, "info", "", d)
}

// contacts is the configured list, or NIP-11's contact.
func (s *Server) contacts(info *RelayInfo) []contactView {
	list := s.cfg.Admin.Contact
	if len(list) == 0 && info != nil && info.Contact != "" {
		list = []Contact{{Label: "Contact", Value: info.Contact}}
	}
	var out []contactView
	for _, c := range list {
		v := contactView{Label: c.Label, Value: c.Value, URL: template.URL(c.URL)}
		if v.Label == "" {
			v.Label = "Contact"
		}
		if v.URL == "" {
			v.URL = template.URL(s.contactURL(c.Value))
		}
		out = append(out, v)
	}
	return out
}

func (s *Server) contactURL(v string) string {
	switch {
	case safeURL(v, "https", "http"):
		return v
	case strings.HasPrefix(v, "npub1"):
		if _, err := pubkeyHex(v); err == nil {
			return s.cfg.NostrViewer + v
		}
	case !strings.ContainsAny(v, " <>"):
		if a, err := mail.ParseAddress(v); err == nil && a.Address == v {
			return "mailto:" + v
		}
	}
	return ""
}

// software turns NIP-11's software into a name and a link:
// git+https://github.com/hoytech/strfry.git → strfry.
func software(sw string) (name, link string) {
	u := strings.TrimPrefix(sw, "git+")
	if !safeURL(u, "https", "http") {
		return sw, ""
	}
	u = strings.TrimSuffix(u, ".git")
	name = u[strings.LastIndexByte(u, '/')+1:]
	return name, u
}
