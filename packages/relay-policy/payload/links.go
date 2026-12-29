package payload

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// linkRe finds clickable links: an http(s) scheme, as clients linkify them.
// Bare domains ("gm-bot.v2.site") are not counted: most clients don't make
// them clickable.
var linkRe = regexp.MustCompile(`(?i)https?://[^\s<>"'()\[\]{}]+`)

var mediaExt = map[string]bool{
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".avif": true,
	".heic": true, ".heif": true, ".svg": true,
	".mp4": true, ".mov": true, ".webm": true, ".m4v": true,
	".mp3": true, ".m4a": true, ".ogg": true, ".oga": true, ".opus": true, ".wav": true, ".flac": true,
}

// Links are the http(s) links in content that aren't media: an image, video
// or audio file by extension, a blossom blob (a path of 64 hex digits), or a
// URL the event's imeta tags describe. Those are what a reply spammer needs
// people to click (docs/write-policy.md, "Links from strangers").
func Links(content string, tags [][]string) []string {
	if !strings.Contains(content, "://") {
		return nil
	}
	var imeta map[string]bool
	var out []string
	for _, m := range linkRe.FindAllString(content, -1) {
		m = strings.TrimRight(m, ".,;:!?…*_~")
		u, err := url.Parse(m)
		if err != nil || u.Hostname() == "" {
			continue
		}
		if isMedia(u) {
			continue
		}
		if imeta == nil {
			imeta = imetaURLs(tags)
		}
		if imeta[m] {
			continue
		}
		out = append(out, m)
	}
	return out
}

// HasLink reports whether Links would return any.
func HasLink(content string, tags [][]string) bool { return len(Links(content, tags)) > 0 }

func isMedia(u *url.URL) bool {
	base := path.Base(u.Path)
	ext := strings.ToLower(path.Ext(base))
	if mediaExt[ext] {
		return true
	}
	return isHex64(strings.TrimSuffix(base, path.Ext(base)))
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// imetaURLs are the url fields of NIP-92 imeta tags: ["imeta", "url https://…", "m image/jpeg", …].
func imetaURLs(tags [][]string) map[string]bool {
	m := map[string]bool{}
	for _, t := range tags {
		if len(t) < 2 || t[0] != "imeta" {
			continue
		}
		for _, f := range t[1:] {
			if u, ok := strings.CutPrefix(f, "url "); ok {
				m[strings.TrimSpace(u)] = true
			}
		}
	}
	return m
}
