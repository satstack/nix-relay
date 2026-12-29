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

// Event is a stored nostr event as `strfry export` writes it.
type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	size      int
}

func (e *Event) hasTag(name string) bool {
	for _, t := range e.Tags {
		if len(t) >= 1 && t[0] == name {
			return true
		}
	}
	return false
}

// readEvents reads JSON lines; f is called once per event, in file order.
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
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return fmt.Errorf("%s line %d: %w", path, n, err)
		}
		ev.size = len(line)
		f(&ev)
	}
	return sc.Err()
}

// Group is what an event is, from its addressee's point of view.
func group(e *Event) string {
	switch {
	case e.Kind == 1 && e.hasTag("e"):
		return "reply"
	case e.Kind == 1:
		return "mention"
	case e.Kind == 1111:
		return "comment"
	case e.Kind == 7:
		return "reaction"
	case e.Kind == 6 || e.Kind == 16:
		return "repost"
	case e.Kind == 9735:
		return "zap"
	case e.Kind == 4 || e.Kind == 14 || e.Kind == 1059:
		return "dm"
	case e.Kind >= 20000 && e.Kind < 30000:
		return "ephemeral"
	case e.Kind == 3 || (e.Kind >= 10000 && e.Kind < 20000) || (e.Kind >= 30000 && e.Kind < 40000):
		// Follow lists, mute lists, sets: they name people by design.
		return "replaceable"
	}
	return "other"
}

// textual groups are the ones people read in their notifications, and the
// ones clustered, labelled and scored.
func textual(g string) bool { return g == "reply" || g == "mention" || g == "comment" }

// zapSender is the zapper of a kind 9735 receipt: its P tag (NIP-57), or the
// pubkey of the zap request in its description tag.
func zapSender(e *Event) string {
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == "P" {
			return strings.ToLower(t[1])
		}
	}
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == "description" {
			var req struct {
				Pubkey string `json:"pubkey"`
			}
			if json.Unmarshal([]byte(t[1]), &req) == nil {
				return strings.ToLower(req.Pubkey)
			}
		}
	}
	return ""
}

func validPubkey(s string) bool {
	_, err := snapshot.ParsePubkey(s)
	return err == nil
}
