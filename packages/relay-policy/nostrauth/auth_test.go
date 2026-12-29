package nostrauth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Real events signed by other software: the id must match their serialization.
func TestRealEvents(t *testing.T) {
	data, err := os.ReadFile("testdata/events.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		ID, Pubkey, Tags, Content, Sig string
		CreatedAt                      int64 `json:"created_at"`
		Kind                           int
	}
	if err := json.Unmarshal(data, &rows); err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		ev := Event{ID: r.ID, Pubkey: r.Pubkey, CreatedAt: json.Number(strconv.FormatInt(r.CreatedAt, 10)), Kind: r.Kind, Content: r.Content, Sig: r.Sig}
		if err := json.Unmarshal([]byte(r.Tags), &ev.Tags); err != nil {
			t.Fatal(err)
		}
		if err := ev.Verify(r.CreatedAt); err != nil {
			t.Errorf("kind %d %s: %v", r.Kind, r.ID, err)
		}
		ev.Content += " "
		if ev.Verify(r.CreatedAt) == nil {
			t.Errorf("kind %d: tampered content verified", r.Kind)
		}
	}
}

func TestEscaping(t *testing.T) {
	var b strings.Builder
	writeString(&b, "a\"b\\c\nd\re\tf\bg\fh\x01i</>& é😀")
	want := `"a\"b\\c\nd\re\tf\bg\fh\u0001i</>&` + " é😀\""
	if b.String() != want {
		t.Errorf("got %s\nwant %s", b.String(), want)
	}
}

var secret = bytes.Repeat([]byte{7}, 32)

func authEvent(t *testing.T, now time.Time, edit func(*Event)) *Event {
	t.Helper()
	ev := &Event{
		CreatedAt: json.Number(strconv.FormatInt(now.Unix(), 10)),
		Kind:      Kind,
		Tags:      [][]string{{"t", "upload"}, {"expiration", strconv.FormatInt(now.Add(time.Minute).Unix(), 10)}},
		Content:   "Upload \"x\"\n",
	}
	if edit != nil {
		edit(ev)
	}
	if err := Sign(ev, secret); err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestCheck(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	good := authEvent(t, now, nil)
	if ev, err := Check(Header(good), "upload", now); err != nil || ev.Pubkey != good.Pubkey {
		t.Fatalf("good event: %v", err)
	}
	// Standard base64 with padding, as older clients send.
	raw, _ := json.Marshal(good)
	if _, err := Check("Nostr "+base64.StdEncoding.EncodeToString(raw), "upload", now); err != nil {
		t.Errorf("std base64: %v", err)
	}

	tampered := *good
	tampered.Tags = append([][]string{}, good.Tags...)
	tampered.Tags[0] = []string{"t", "media"}

	cases := []struct {
		name, header, verb, want string
	}{
		{"missing", "", "upload", "authorization required"},
		{"not nostr", "Bearer x", "upload", "must be a Nostr event"},
		{"garbage", "Nostr !!!", "upload", "encoding"},
		{"wrong verb", Header(good), "media", "does not match"},
		{"tampered", Header(&tampered), "media", "id does not match"},
		{"expired", Header(authEvent(t, now, func(e *Event) { e.Tags[1][1] = strconv.FormatInt(now.Unix()-1, 10) })), "upload", "expired"},
		{"no expiration", Header(authEvent(t, now, func(e *Event) { e.Tags = e.Tags[:1] })), "upload", "missing expiration"},
		{"future", Header(authEvent(t, now.Add(2*time.Minute), nil)), "upload", "future"},
		{"kind", Header(authEvent(t, now, func(e *Event) { e.Kind = 1 })), "upload", "kind"},
	}
	for _, c := range cases {
		_, err := Check(c.header, c.verb, now)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
		}
	}

	badSig := *good
	badSig.Sig = strings.Repeat("0", 128)
	if _, err := Check(Header(&badSig), "upload", now); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Errorf("bad sig: %v", err)
	}
}
