// Package payload recognizes content that tries to run code in a client:
// script URIs such as the `javascript:fetch(…).then(eval)` notes a worm posted
// from compromised keys in December 2026 (docs/write-policy.md, "How an event is judged").
// It is a signature for code, not a keyword filter: prose that mentions
// "javascript: the good parts" passes.
package payload

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ScriptURI reports whether s holds a javascript: or vbscript: URI with
// something after the colon. Browsers ignore tabs and newlines inside a URL
// and the scheme's case, and clients render zero-width characters as nothing,
// so those are removed before matching.
func ScriptURI(s string) bool {
	// Cheap prefilter: no colon, no URI. (Not "script": a zero-width
	// character can split that word.)
	if !strings.Contains(s, ":") {
		return false
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	n := b.String()
	for _, scheme := range []string{"javascript:", "vbscript:"} {
		for i := 0; ; {
			j := strings.Index(n[i:], scheme)
			if j < 0 {
				break
			}
			rest := n[i+j+len(scheme):]
			if r, _ := utf8.DecodeRuneInString(rest); rest != "" && !unicode.IsSpace(r) {
				return true
			}
			i += j + len(scheme)
		}
	}
	return false
}

// InEvent checks the content and every tag value (profile JSON, imeta urls,
// r tags are all places a client may turn into a link).
func InEvent(content string, tags [][]string) bool {
	if ScriptURI(content) {
		return true
	}
	for _, t := range tags {
		for _, v := range t[min(1, len(t)):] {
			if ScriptURI(v) {
				return true
			}
		}
	}
	return false
}
