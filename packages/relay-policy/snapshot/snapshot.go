// Package snapshot reads the web-of-trust snapshot (docs/wot.md "Snapshot
// input"): `# frenometer wot v1`, `#` header lines, a column header, then one
// tab-separated row per pubkey.
//
// The format may grow without breaking readers already deployed: columns are
// found by name and unknown ones ignored, and a status this package doesn't
// know is kept as it is (package tiers gives it no tier unless one names it).
package snapshot

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unique"
)

const Magic = "# frenometer wot v1"

// Pubkey is a 32-byte x-only nostr public key.
type Pubkey [32]byte

func ParsePubkey(s string) (Pubkey, error) {
	var pk Pubkey
	if len(s) != 64 {
		return pk, fmt.Errorf("pubkey %q: want 64 hex chars", s)
	}
	if _, err := hex.Decode(pk[:], []byte(s)); err != nil {
		return pk, fmt.Errorf("pubkey %q: %w", s, err)
	}
	return pk, nil
}

func (p Pubkey) String() string { return hex.EncodeToString(p[:]) }

// The statuses this package knows; a snapshot may have others.
const (
	Active   = "active"   // in the crawl's scope
	Inactive = "inactive" // followed by the scope, not crawled
	Leaked   = "leaked"   // its nsec was published: always refused
)

// KnownStatus reports whether s is one of the statuses above. What another
// one means is for a config that names it to say.
func KnownStatus(s string) bool { return s == Active || s == Inactive || s == Leaked }

// Row is one key. A field whose column the snapshot lacks is zero (see Has).
type Row struct {
	Pubkey        Pubkey
	Hop           int
	Status        string
	Followers     int
	Hop1Followers int
	PPR           float64
}

type Snapshot struct {
	Root      string    // "# root" header, may be empty
	Generated time.Time // "# generated" header, zero if absent
	Rows      []Row     // file order (best first by ppr)
	columns   []string
}

// Has reports whether the snapshot has a column.
func (s *Snapshot) Has(column string) bool { return slices.Contains(s.columns, column) }

// required are the columns no reader can do without.
var required = []string{"pubkey", "hop", "status"}

// setters read the columns this package knows into a Row; others are skipped.
var setters = map[string]func(*Row, string) error{
	"pubkey": func(r *Row, v string) (err error) {
		r.Pubkey, err = ParsePubkey(v)
		return err
	},
	"hop":            func(r *Row, v string) error { return parseInt(&r.Hop, v) },
	"status":         func(r *Row, v string) error { return parseStatus(&r.Status, v) },
	"followers":      func(r *Row, v string) error { return parseInt(&r.Followers, v) },
	"hop1_followers": func(r *Row, v string) error { return parseInt(&r.Hop1Followers, v) },
	"ppr": func(r *Row, v string) (err error) {
		r.PPR, err = strconv.ParseFloat(v, 64)
		return err
	},
}

func parseInt(dst *int, v string) (err error) {
	*dst, err = strconv.Atoi(v)
	return err
}

// parseStatus accepts any lower-case word, but nothing else: "Leaked" or
// "leaked " taken for a new status would no longer be refused.
func parseStatus(dst *string, v string) error {
	if v == "" || strings.Trim(v, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
		return fmt.Errorf("%q: want a lower-case word", v)
	}
	// One copy per status, not a slice of every line.
	*dst = unique.Make(v).Value()
	return nil
}

// Parse reads a whole snapshot. need names the columns this reader can't do
// without, besides pubkey, hop and status. A missing column or any malformed
// line fails the parse: a reader keeps its last good snapshot rather than use
// part of a bad one.
func Parse(r io.Reader, need ...string) (*Snapshot, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	s := &Snapshot{}
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if line == 1 {
			if text != Magic {
				return nil, fmt.Errorf("line 1: want %q, got %q", Magic, text)
			}
			continue
		}
		if strings.HasPrefix(text, "#") {
			key, val, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(text, "#")), " ")
			switch key {
			case "root":
				s.Root = val
			case "generated":
				t, err := time.Parse(time.RFC3339, val)
				if err != nil {
					return nil, fmt.Errorf("line %d: generated: %w", line, err)
				}
				s.Generated = t
			}
			continue
		}
		if text == "" {
			continue
		}
		if s.columns == nil {
			columns, err := parseHeader(text, need)
			if err != nil {
				return nil, fmt.Errorf("line %d: column header: %w", line, err)
			}
			s.columns = columns
			continue
		}
		row, err := parseRow(text, s.columns)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		s.Rows = append(s.Rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if line == 0 {
		return nil, fmt.Errorf("empty file")
	}
	if s.columns == nil {
		return nil, fmt.Errorf("no column header")
	}
	return s, nil
}

func parseHeader(text string, need []string) ([]string, error) {
	columns := strings.Split(text, "\t")
	for i, c := range columns {
		if slices.Contains(columns[:i], c) {
			return nil, fmt.Errorf("%q twice", c)
		}
	}
	for _, c := range slices.Concat(required, need) {
		if !slices.Contains(columns, c) {
			return nil, fmt.Errorf("no %q in %q", c, text)
		}
	}
	return columns, nil
}

func parseRow(text string, columns []string) (Row, error) {
	var r Row
	if n := strings.Count(text, "\t") + 1; n != len(columns) {
		return r, fmt.Errorf("%d fields, want %d", n, len(columns))
	}
	for _, c := range columns {
		var v string
		v, text, _ = strings.Cut(text, "\t")
		if set := setters[c]; set != nil {
			if err := set(&r, v); err != nil {
				return r, fmt.Errorf("%s: %w", c, err)
			}
		}
	}
	return r, nil
}

func ParseFile(path string, need ...string) (*Snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s, err := Parse(f, need...)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Index finds a snapshot's rows by pubkey, at four bytes a row where a map
// would take about fifty.
type Index struct {
	rows  []Row
	order []uint32 // row numbers, by pubkey
}

func (s *Snapshot) Index() *Index {
	x := &Index{rows: s.Rows, order: make([]uint32, len(s.Rows))}
	for i := range x.order {
		x.order[i] = uint32(i)
	}
	slices.SortStableFunc(x.order, func(a, b uint32) int {
		return bytes.Compare(x.rows[a].Pubkey[:], x.rows[b].Pubkey[:])
	})
	return x
}

// Find returns the key's row, the first in the file if it has several, or nil.
func (x *Index) Find(pk Pubkey) *Row {
	i, ok := slices.BinarySearchFunc(x.order, pk, func(row uint32, pk Pubkey) int {
		return bytes.Compare(x.rows[row].Pubkey[:], pk[:])
	})
	if !ok {
		return nil
	}
	return &x.rows[x.order[i]]
}
