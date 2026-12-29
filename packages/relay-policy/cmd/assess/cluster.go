package main

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	urlRe   = regexp.MustCompile(`https?://[^\s<>"')\]]+`)
	nostrRe = regexp.MustCompile(`(?i)nostr:[a-z0-9]+`)
)

// hosts are the link hosts in a note, lowercased, without "www.".
func hosts(content string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range urlRe.FindAllString(content, -1) {
		u, err := url.Parse(strings.TrimRight(m, ".,;:!?…"))
		if err != nil || u.Host == "" {
			continue
		}
		h := strings.TrimPrefix(strings.ToLower(u.Hostname()), "www.")
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// normalize keeps the words of a note: links and nostr: references removed,
// letters lowercased, digits, punctuation and emoji turned into spaces. Spam
// templates that swap numbers, emoji or links still normalize alike.
func normalize(content string) string {
	s := urlRe.ReplaceAllString(content, " ")
	s = nostrRe.ReplaceAllString(s, " ")
	var b strings.Builder
	space := true
	for _, r := range s {
		if unicode.IsLetter(r) {
			b.WriteRune(unicode.ToLower(r))
			space = false
		} else if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

// shingles are a text's word pairs (single words for one-word texts).
func shingles(norm string) map[string]bool {
	w := strings.Fields(norm)
	out := map[string]bool{}
	if len(w) == 1 {
		out[w[0]] = true
	}
	for i := 0; i+1 < len(w); i++ {
		out[w[i]+" "+w[i+1]] = true
	}
	return out
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	in := 0
	for s := range a {
		if b[s] {
			in++
		}
	}
	return float64(in) / float64(len(a)+len(b)-in)
}

type unionFind []int

func newUnionFind(n int) unionFind {
	u := make(unionFind, n)
	for i := range u {
		u[i] = i
	}
	return u
}

func (u unionFind) find(i int) int {
	for u[i] != i {
		u[i] = u[u[i]]
		i = u[i]
	}
	return i
}

func (u unionFind) union(a, b int) { u[u.find(a)] = u.find(b) }

// linkSimilar joins texts whose shingle sets overlap by at least minSim.
// Candidates come from an inverted index of shingles; shingles shared by more
// than maxPostings texts ("of the") are too common to suggest a pair.
func linkSimilar(u unionFind, sh []map[string]bool, minSim float64, maxPostings int) {
	idx := map[string][]int{}
	for i, s := range sh {
		for k := range s {
			idx[k] = append(idx[k], i)
		}
	}
	for i, s := range sh {
		if len(s) == 0 {
			continue
		}
		tried := map[int]bool{}
		for k := range s {
			p := idx[k]
			if len(p) > maxPostings {
				continue
			}
			for _, j := range p {
				if j <= i || tried[j] {
					continue
				}
				tried[j] = true
				if u.find(i) != u.find(j) && jaccard(s, sh[j]) >= minSim {
					u.union(i, j)
				}
			}
		}
	}
}
