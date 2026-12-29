package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Labels are a person's verdicts: event id or pubkey -> "spam" or "ham".
// An event's own label wins over its author's.
type Labels map[string]string

// readLabels reads TSV lines "key<TAB>label[<TAB>note]"; # starts a comment.
func readLabels(path string) (Labels, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	l := Labels{}
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		fs := strings.Split(line, "\t")
		if len(fs) < 2 {
			return nil, fmt.Errorf("%s line %d: want key<TAB>label", path, n)
		}
		key, lab := strings.ToLower(fs[0]), strings.TrimSpace(fs[1])
		if !validPubkey(key) {
			return nil, fmt.Errorf("%s line %d: key is not 64 hex characters", path, n)
		}
		if lab != "spam" && lab != "ham" {
			return nil, fmt.Errorf("%s line %d: label %q, want spam or ham", path, n, lab)
		}
		l[key] = lab
	}
	return l, sc.Err()
}

func (l Labels) of(it *Item) string {
	if v, ok := l[it.Ev.ID]; ok {
		return v
	}
	return l[it.Ev.Pubkey]
}

// Decisions are one profile's replay: event id -> action and reason, from
// `strfry-policy -replay` (measure.sh's <profile>.tsv).
type Decisions struct {
	Name string
	By   map[string][2]string
}

func readDecisions(name, path string) (*Decisions, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := &Decisions{Name: name, By: map[string][2]string{}}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	col := map[string]int{}
	for sc.Scan() {
		fs := strings.Split(sc.Text(), "\t")
		if len(col) == 0 {
			for i, c := range fs {
				col[c] = i
			}
			for _, c := range []string{"id", "action", "reason"} {
				if _, ok := col[c]; !ok {
					return nil, fmt.Errorf("%s: no %q column (want strfry-policy -replay output)", path, c)
				}
			}
			continue
		}
		if len(fs) <= col["reason"] || len(fs) <= col["action"] {
			continue
		}
		d.By[fs[col["id"]]] = [2]string{fs[col["action"]], fs[col["reason"]]}
	}
	return d, sc.Err()
}

func itoa(n int) string { return strconv.Itoa(n) }
