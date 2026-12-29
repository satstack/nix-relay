package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/nostrauth"
)

// Event is the part of a nostr event the lookups read, plus what checking
// its signature needs.
type Event struct {
	ID        string      `json:"id"`
	Pubkey    string      `json:"pubkey"`
	CreatedAt json.Number `json:"created_at"`
	Kind      int         `json:"kind"`
	Tags      [][]string  `json:"tags"`
	Content   string      `json:"content"`
	Sig       string      `json:"sig"`
}

// verify checks the id and signature: a relay could hand us anything.
func (e *Event) verify() bool {
	created, err := e.CreatedAt.Int64()
	if err != nil {
		return false
	}
	ne := nostrauth.Event{ID: e.ID, Pubkey: e.Pubkey, CreatedAt: e.CreatedAt, Kind: e.Kind, Tags: e.Tags, Content: e.Content, Sig: e.Sig}
	return ne.Verify(created) == nil
}

// zapSender is the zapper of a kind 9735 receipt: its P tag (NIP-57), or the
// pubkey of the zap request in its description tag.
func zapSender(e *Event) string {
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == "P" {
			return t[1]
		}
	}
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == "description" {
			var req struct {
				Pubkey string `json:"pubkey"`
			}
			if json.Unmarshal([]byte(t[1]), &req) == nil {
				return req.Pubkey
			}
		}
	}
	return ""
}

// queryRelay sends one REQ and collects events until EOSE, CLOSED or the
// context ends. Events that fail verification are dropped.
func queryRelay(ctx context.Context, url string, filter map[string]any) ([]Event, error) {
	c, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		return nil, err
	}
	defer c.CloseNow()
	c.SetReadLimit(4 << 20)
	req, _ := json.Marshal([]any{"REQ", "signals", filter})
	if err := c.Write(ctx, websocket.MessageText, req); err != nil {
		return nil, err
	}
	var evs []Event
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return evs, err
		}
		var msg []json.RawMessage
		if json.Unmarshal(data, &msg) != nil || len(msg) < 2 {
			continue
		}
		var typ string
		json.Unmarshal(msg[0], &typ)
		switch typ {
		case "EVENT":
			if len(msg) < 3 {
				continue
			}
			var e Event
			if json.Unmarshal(msg[2], &e) == nil && e.verify() {
				evs = append(evs, e)
			}
		case "EOSE":
			c.Write(ctx, websocket.MessageText, []byte(`["CLOSE","signals"]`))
			c.Close(websocket.StatusNormalClosure, "")
			return evs, nil
		case "CLOSED":
			var why string
			if len(msg) >= 3 {
				json.Unmarshal(msg[2], &why)
			}
			return evs, fmt.Errorf("closed: %s", strings.TrimSpace(why))
		}
	}
}
