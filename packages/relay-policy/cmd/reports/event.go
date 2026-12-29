package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"nix-relay/relay-policy/snapshot"
)

// Event is a nostr event as relays and `strfry scan` return it.
type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
}

// readEvents reads JSON lines; f is called once per event, in file order.
// Lines that aren't events (relay notices, blank lines) are skipped.
func readEvents(path string, f func(*Event)) error {
	var in io.Reader = os.Stdin
	if path != "-" {
		fh, err := os.Open(path)
		if err != nil {
			return err
		}
		defer fh.Close()
		in = fh
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Bytes()
		if len(line) == 0 || line[0] != '{' {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("%s line %d: %w", path, n, err)
		}
		if !validHex(ev.ID) || !validHex(ev.Pubkey) {
			continue
		}
		ev.ID, ev.Pubkey = strings.ToLower(ev.ID), strings.ToLower(ev.Pubkey)
		f(&ev)
	}
	return sc.Err()
}

func validHex(s string) bool {
	_, err := snapshot.ParsePubkey(strings.ToLower(s))
	return err == nil
}

// Labels are a person's verdicts: event id or pubkey -> "spam" or "ham", in
// assess's labels.tsv format, so one file serves both tools.
type Labels map[string]string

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
		if len(fs) < 2 || !validHex(fs[0]) {
			return nil, fmt.Errorf("%s line %d: want 64-hex key<TAB>label", path, n)
		}
		l[strings.ToLower(fs[0])] = strings.TrimSpace(fs[1])
	}
	return l, sc.Err()
}
