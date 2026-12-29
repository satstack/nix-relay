package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/nostrauth"
	"nix-relay/relay-policy/signals"
)

func hexKey(n int) string { return fmt.Sprintf("%016x", n) + strings.Repeat("0", 48) }

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fileHas(path, key string) bool {
	data, _ := os.ReadFile(path)
	return strings.Contains(string(data), key+"\n")
}

// TestService: the scan seeds the file; a key sent on the socket is looked
// up, and added when a relay vouches for it; a key nobody vouches for isn't.
func TestService(t *testing.T) {
	dir := t.TempDir()
	o := Options{
		File: filepath.Join(dir, "signals.txt"), Socket: filepath.Join(dir, "q.sock"),
		Strfry: []string{"strfry"}, ScanEvery: time.Hour,
		Indexers: []string{"wss://index"}, ZapRelays: []string{"wss://zaps"},
		BatchWait: 20 * time.Millisecond, BatchMax: 100, RetryAfter: time.Hour, Timeout: time.Second,
	}
	s, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	s.scan = func(ctx context.Context, f map[string]any, fn func(*Event)) error {
		if _, ok := f["authors"]; ok {
			return nil // nothing new in the database
		}
		if _, ok := f["#P"]; ok {
			return nil
		}
		fn(&Event{Kind: 10002, Pubkey: hexKey(1)})
		desc, _ := json.Marshal(map[string]string{"pubkey": hexKey(2)})
		fn(&Event{Kind: 9735, Pubkey: hexKey(99), Tags: [][]string{{"description", string(desc)}}})
		return nil
	}
	asked := make(chan string, 10)
	s.query = func(ctx context.Context, url string, f map[string]any) ([]Event, error) {
		asked <- url
		if url == "wss://zaps" {
			for _, k := range f["#P"].([]string) {
				if k == hexKey(3) {
					return []Event{{Kind: 9735, Pubkey: hexKey(98), Tags: [][]string{{"P", strings.ToUpper(k)}}}}, nil
				}
			}
		}
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	waitFor(t, "scan", func() bool { return fileHas(o.File, hexKey(1)) && fileHas(o.File, hexKey(2)) })

	waitFor(t, "socket", func() bool { _, err := os.Stat(o.Socket); return err == nil })
	c, err := net.Dial("unixgram", o.Socket)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{hexKey(3), hexKey(4), hexKey(1), "junk"} {
		c.Write([]byte(k))
	}
	waitFor(t, "lookup", func() bool { return fileHas(o.File, hexKey(3)) })
	if fileHas(o.File, hexKey(4)) {
		t.Error("unvouched key added")
	}
	if n := s.lookedUp.Load(); n != 2 {
		t.Errorf("looked up %d keys, want 2 (key 1 is known, junk isn't a key)", n)
	}
	// Retried at once: no second lookup.
	c.Write([]byte(hexKey(4)))
	time.Sleep(100 * time.Millisecond)
	if n := s.lookedUp.Load(); n != 2 {
		t.Errorf("retry looked up again: %d", n)
	}

	// A restart keeps what the lookups found.
	s2, err := New(o)
	if err != nil || !s2.known[mustKey(hexKey(3))] {
		t.Errorf("restart lost the found key: %v", err)
	}
	// An unreadable file stops the service rather than being overwritten.
	os.WriteFile(o.File, []byte("garbage\n"), 0o644)
	if _, err := New(o); err == nil {
		t.Error("started over an unreadable file")
	}
}

func mustKey(s string) [32]byte { k, _ := signals.ParseKey(s); return k }

// TestQueryRelay: a REQ to a relay, events checked for their signature.
func TestQueryRelay(t *testing.T) {
	secret := make([]byte, 32)
	secret[31] = 7
	good := &nostrauth.Event{CreatedAt: "1800000000", Kind: 10002, Tags: [][]string{{"r", "wss://x"}}}
	if err := nostrauth.Sign(good, secret); err != nil {
		t.Fatal(err)
	}
	forged := *good
	forged.Pubkey = hexKey(5)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		_, data, err := c.Read(r.Context())
		if err != nil {
			return
		}
		var req []json.RawMessage
		json.Unmarshal(data, &req)
		for _, e := range []*nostrauth.Event{good, &forged} {
			msg, _ := json.Marshal([]any{"EVENT", "signals", e})
			c.Write(r.Context(), websocket.MessageText, msg)
		}
		c.Write(r.Context(), websocket.MessageText, []byte(`["EOSE","signals"]`))
		c.Read(r.Context())
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	evs, err := queryRelay(ctx, "ws"+strings.TrimPrefix(srv.URL, "http"), map[string]any{"kinds": []int{10002}})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Pubkey != good.Pubkey {
		t.Fatalf("got %d events, want the signed one only", len(evs))
	}
}
