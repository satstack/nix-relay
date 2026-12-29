package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/nostrauth"
)

type event struct {
	ID        string      `json:"id"`
	Pubkey    string      `json:"pubkey"`
	CreatedAt json.Number `json:"created_at"`
	Kind      int         `json:"kind"`
	Tags      [][]string  `json:"tags"`
	Content   string      `json:"content"`
	Sig       string      `json:"sig"`
}

func (e *event) verify() bool {
	created, err := e.CreatedAt.Int64()
	if err != nil {
		return false
	}
	ne := nostrauth.Event{ID: e.ID, Pubkey: e.Pubkey, CreatedAt: e.CreatedAt, Kind: e.Kind, Tags: e.Tags, Content: e.Content, Sig: e.Sig}
	return ne.Verify(created) == nil
}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// blobHash is the sha256 a Blossom URL names: the last path segment without
// its extension (BUD-01 `/<sha256>[.ext]`). "" if the URL isn't one.
func blobHash(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	seg := u.Path[strings.LastIndex(u.Path, "/")+1:]
	if i := strings.IndexByte(seg, '.'); i >= 0 {
		seg = seg[:i]
	}
	seg = strings.ToLower(seg)
	if !sha256Re.MatchString(seg) {
		return ""
	}
	return seg
}

// pictureHashes reads kind 0 metadata and returns the blob hashes its fields
// (e.g. "picture") point at.
func pictureHashes(content string, fields []string) []string {
	var md map[string]any
	if json.Unmarshal([]byte(content), &md) != nil {
		return nil
	}
	var out []string
	for _, f := range fields {
		if s, ok := md[f].(string); ok {
			if h := blobHash(s); h != "" {
				out = append(out, h)
			}
		}
	}
	return out
}

// fetchAvatars asks the relay for the kind 0 of every author, in chunks, and
// returns the protected blob hashes. Any failed chunk fails the whole fetch:
// a run that doesn't know the avatars mustn't delete.
func fetchAvatars(ctx context.Context, relayURL string, authors []string, fields []string, chunk int) (map[string]bool, int, error) {
	c, _, err := websocket.Dial(ctx, relayURL, nil)
	if err != nil {
		return nil, 0, err
	}
	defer c.CloseNow()
	c.SetReadLimit(4 << 20)

	newest := map[string]*event{}
	for start := 0; start < len(authors); start += chunk {
		end := min(start+chunk, len(authors))
		evs, err := queryOnce(ctx, c, fmt.Sprintf("k0-%d", start), map[string]any{
			"kinds":   []int{0},
			"authors": authors[start:end],
			"limit":   end - start,
		})
		if err != nil {
			return nil, 0, err
		}
		for i := range evs {
			e := &evs[i]
			if e.Kind != 0 {
				continue
			}
			if cur, ok := newest[e.Pubkey]; ok {
				a, _ := cur.CreatedAt.Int64()
				b, _ := e.CreatedAt.Int64()
				if b <= a {
					continue
				}
			}
			newest[e.Pubkey] = e
		}
	}
	c.Close(websocket.StatusNormalClosure, "")

	out := map[string]bool{}
	for _, e := range newest {
		for _, h := range pictureHashes(e.Content, fields) {
			out[h] = true
		}
	}
	return out, len(newest), nil
}

// queryOnce sends one REQ on an open connection and reads until its EOSE.
func queryOnce(ctx context.Context, c *websocket.Conn, sub string, filter map[string]any) ([]event, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, _ := json.Marshal([]any{"REQ", sub, filter})
	if err := c.Write(ctx, websocket.MessageText, req); err != nil {
		return nil, err
	}
	var evs []event
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return nil, err
		}
		var msg []json.RawMessage
		if json.Unmarshal(data, &msg) != nil || len(msg) < 2 {
			continue
		}
		var typ, id string
		json.Unmarshal(msg[0], &typ)
		json.Unmarshal(msg[1], &id)
		if typ == "NOTICE" || id != sub {
			continue
		}
		switch typ {
		case "EVENT":
			if len(msg) < 3 {
				continue
			}
			var e event
			if json.Unmarshal(msg[2], &e) == nil && e.verify() {
				evs = append(evs, e)
			}
		case "EOSE":
			close, _ := json.Marshal([]any{"CLOSE", sub})
			c.Write(ctx, websocket.MessageText, close)
			return evs, nil
		case "CLOSED":
			var why string
			if len(msg) >= 3 {
				json.Unmarshal(msg[2], &why)
			}
			return nil, fmt.Errorf("relay closed %s: %s", sub, strings.TrimSpace(why))
		}
	}
}
