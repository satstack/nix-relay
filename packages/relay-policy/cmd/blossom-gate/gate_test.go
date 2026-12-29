package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/nostrauth"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

type fakeUsage map[snapshot.Pubkey]int64

func (f fakeUsage) Used(pk snapshot.Pubkey) (int64, error) { return f[pk], nil }

type fakeDisk float64

func (d fakeDisk) UsedPercent() (float64, error) { return float64(d), nil }

var now = time.Unix(1_800_000_000, 0)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func pubOf(t *testing.T, secret []byte) string {
	ev := &nostrauth.Event{CreatedAt: "0", Kind: 1}
	if err := nostrauth.Sign(ev, secret); err != nil {
		t.Fatal(err)
	}
	return ev.Pubkey
}

func auth(t *testing.T, secret []byte, verb string) string {
	ev := &nostrauth.Event{
		CreatedAt: json.Number(strconv.FormatInt(now.Unix(), 10)),
		Kind:      nostrauth.Kind,
		Tags:      [][]string{{"t", verb}, {"expiration", strconv.FormatInt(now.Unix()+60, 10)}},
	}
	if err := nostrauth.Sign(ev, secret); err != nil {
		t.Fatal(err)
	}
	return nostrauth.Header(ev)
}

// Keys: 1 operator (hop 0), 2 hop 1, 3 hop 2 active, 4 hop 2 inactive, 5 hop 3, 6 not in snapshot.
func newGate(t *testing.T, disk float64, withSnapshot bool) (*Gate, fakeUsage) {
	cfgJSON := []byte(`{"tiers": [
	  {"name": "tier0", "match": {"hop": 0}, "quota": null, "types": ["*"], "maxDiskUsedPercent": 100},
	  {"name": "hop1", "match": {"hop": 1}, "quota": "5G", "maxSize": "210M", "types": ["*"], "maxDiskUsedPercent": 95},
	  {"name": "hop2", "match": {"hop": 2, "status": "active"}, "quota": "100M", "maxSize": 21000000, "types": ["image/*", "video/*", "audio/*"], "maxDiskUsedPercent": 70},
	  {"name": "hop2-inactive", "match": {"hop": 2, "status": "inactive"}, "quota": "10M", "types": ["image/*"], "maxDiskUsedPercent": 70}
	]}`)
	cfg := &tiers.Config{}
	if err := json.Unmarshal(cfgJSON, cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	limits, err := tiers.DecodeLimits[Limits](cfgJSON)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLimits(limits); err != nil {
		t.Fatal(err)
	}
	path := ""
	if withSnapshot {
		var b strings.Builder
		b.WriteString(snapshot.Magic + "\npubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n")
		for i, r := range []string{"0\tactive", "1\tactive", "2\tactive", "2\tinactive", "3\tinactive"} {
			b.WriteString(pubOf(t, key(byte(i+1))) + "\t" + r + "\t1\t1\t0.1\t0.1\n")
		}
		path = filepath.Join(t.TempDir(), "wot.tsv")
		os.WriteFile(path, []byte(b.String()), 0o644)
	}
	store := tiers.NewStore(cfg, path)
	store.Reload()
	usage := fakeUsage{}
	return &Gate{Store: store, Limits: limits, Usage: usage, Disk: fakeDisk(disk), MaxBlobSize: 1e9, StaleAfter: time.Hour, Now: func() time.Time { return now }}, usage
}

type req struct {
	method, uri string
	secret      []byte
	verb        string
	length      string
	mime        string
}

func (g *Gate) do(t *testing.T, r req) *httptest.ResponseRecorder {
	t.Helper()
	hr := httptest.NewRequest("GET", "/check", nil)
	hr.Header.Set("X-Forwarded-Method", r.method)
	hr.Header.Set("X-Forwarded-Uri", r.uri)
	if r.secret != nil {
		verb := r.verb
		if verb == "" {
			verb = "upload"
		}
		hr.Header.Set("Authorization", auth(t, r.secret, verb))
	}
	lh, th := hdrLength, hdrType
	if r.method == "HEAD" {
		lh, th = "X-Content-Length", "X-Content-Type"
	}
	if r.length != "" {
		hr.Header.Set(lh, r.length)
	}
	if r.mime != "" {
		hr.Header.Set(th, r.mime)
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, hr)
	return w
}

func TestGate(t *testing.T) {
	g, usage := newGate(t, 50, true)
	usage[mustPub(t, 3)] = 95e6

	cases := []struct {
		name   string
		r      req
		status int
		reason string
	}{
		{"operator any type", req{"PUT", "/upload", key(1), "", "5000000000", "application/zip"}, 200, ""},
		{"hop1", req{"PUT", "/upload", key(2), "", "1000", "application/pdf"}, 200, ""},
		{"inactive too big for quota", req{"PUT", "/upload", key(4), "", "11000000", "image/png"}, 413, "larger than your tier's quota of 10 MB"},
		{"hop1 at size limit", req{"PUT", "/upload", key(2), "", "210000000", "video/mp4"}, 200, ""},
		{"hop1 over size limit", req{"PUT", "/upload", key(2), "", "210000001", "video/mp4"}, 413, "larger than your tier's limit of 210 MB"},
		{"hop2 over size limit", req{"PUT", "/upload", key(3), "", "21000001", "video/mp4"}, 413, "limit of 21 MB"},
		{"preflight over size limit", req{"HEAD", "/upload", key(3), "", "22000000", "video/mp4"}, 413, "limit of 21 MB"},
		{"hop2 image", req{"PUT", "/upload", key(3), "", "1000000", "image/png"}, 200, ""},
		{"hop2 over quota", req{"PUT", "/upload", key(3), "", "6000000", "image/png"}, 429, "quota of 100 MB reached (95 MB used)"},
		{"hop2 wrong type", req{"PUT", "/upload", key(3), "", "1000", "application/zip"}, 415, "application/zip is not allowed"},
		{"hop2 no type", req{"PUT", "/upload", key(3), "", "1000", ""}, 415, "application/octet-stream"},
		{"hop2 no length", req{"PUT", "/upload", key(3), "", "", "image/png"}, 411, ""},
		{"inactive video", req{"PUT", "/upload", key(4), "", "1000", "video/mp4"}, 415, ""},
		{"inactive image", req{"PUT", "/upload", key(4), "", "1000", "image/jpeg"}, 200, ""},
		{"hop3", req{"PUT", "/upload", key(5), "", "1000", "image/png"}, 403, "not in this server's web of trust"},
		{"unknown", req{"PUT", "/upload", key(6), "", "1000", "image/png"}, 403, "web of trust"},
		{"no auth", req{"PUT", "/upload", nil, "", "1000", "image/png"}, 401, "authorization required"},
		{"media verb on upload", req{"PUT", "/upload", key(2), "media", "1000", "image/png"}, 401, "does not match"},
		{"media", req{"PUT", "/media", key(3), "media", "1000", "image/png"}, 200, ""},
		{"preflight", req{"HEAD", "/upload", key(3), "", "1000", "image/png"}, 200, ""},
		{"preflight over quota", req{"HEAD", "/upload", key(3), "", "9000000", "image/png"}, 429, ""},
		{"query string", req{"PUT", "/upload?x=1", key(3), "", "1000", "image/png"}, 200, ""},
		{"mirror hop1", req{"PUT", "/mirror", key(2), "", "", ""}, 200, ""},
		{"mirror hop2", req{"PUT", "/mirror", key(3), "", "", ""}, 403, "mirror is not available"},
		{"report passes", req{"PUT", "/report", nil, "", "", ""}, 200, ""},
		{"other PUT", req{"PUT", "//upload", key(2), "", "1000", "image/png"}, 403, "not an upload endpoint"},
		{"other PUT case", req{"PUT", "/Upload", key(2), "", "1000", "image/png"}, 403, "not an upload endpoint"},
		{"not gated", req{"DELETE", "/abc", key(2), "", "", ""}, 403, "not an upload endpoint"},
	}
	for _, c := range cases {
		w := g.do(t, c.r)
		if w.Code != c.status || !strings.Contains(w.Header().Get("X-Reason"), c.reason) {
			t.Errorf("%s: %d %q, want %d %q", c.name, w.Code, w.Header().Get("X-Reason"), c.status, c.reason)
		}
		if w.Header().Get("Access-Control-Allow-Origin") != "*" || w.Header().Get("Access-Control-Expose-Headers") != "X-Reason" {
			t.Errorf("%s: CORS headers missing", c.name)
		}
	}

	// Mirror needs MaxBlobSize of headroom.
	usage[mustPub(t, 2)] = 4.5e9
	if w := g.do(t, req{"PUT", "/mirror", key(2), "", "", ""}); w.Code != 429 {
		t.Errorf("mirror without headroom: %d", w.Code)
	}
}

func TestWatermarks(t *testing.T) {
	for _, c := range []struct {
		disk    float64
		allowed []byte // keys whose image upload passes
	}{
		{60, []byte{1, 2, 3, 4}},
		{75, []byte{1, 2}},
		{96, []byte{1}},
	} {
		g, _ := newGate(t, c.disk, true)
		for k := byte(1); k <= 4; k++ {
			w := g.do(t, req{"PUT", "/upload", key(k), "", "1000", "image/png"})
			want := 507
			if bytes.IndexByte(c.allowed, k) >= 0 {
				want = 200
			}
			if w.Code != want {
				t.Errorf("disk %v%% key %d: %d, want %d", c.disk, k, w.Code, want)
			}
		}
	}
}

func TestNoSnapshot(t *testing.T) {
	g, _ := newGate(t, 10, false)
	if w := g.do(t, req{"PUT", "/upload", key(2), "", "1000", "image/png"}); w.Code != 503 {
		t.Errorf("no snapshot: %d", w.Code)
	}
}

func mustPub(t *testing.T, k byte) snapshot.Pubkey {
	pk, err := snapshot.ParsePubkey(pubOf(t, key(k)))
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

// The usage query against blossom-server's own migrations, when the source is
// at hand (BLOSSOM_SRC, the blossom-server checkout).
func TestSQLiteUsage(t *testing.T) {
	src := os.Getenv("BLOSSOM_SRC")
	if src == "" {
		t.Skip("BLOSSOM_SRC not set")
	}
	files, _ := filepath.Glob(filepath.Join(src, "src/db/migrations/*.sql"))
	if len(files) == 0 {
		t.Fatal("no migrations in", src)
	}
	dbPath := filepath.Join(t.TempDir(), "sqlite.db")
	rw, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(wal)")
	if err != nil {
		t.Fatal(err)
	}
	defer rw.Close()
	for _, f := range files {
		data, _ := os.ReadFile(f)
		if _, err := rw.Exec(string(data)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, s := range []string{
		`INSERT INTO blobs (sha256, size, type, uploaded) VALUES ('1', 100, 'image/png', 0), ('2', 50, 'image/png', 0), ('3', 7, NULL, 0)`,
		`INSERT INTO owners (blob, pubkey, uploaded) VALUES ('1', '` + a + `', 0), ('2', '` + a + `', 0), ('2', '` + b + `', 0)`,
	} {
		if _, err := rw.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	ro, err := sql.Open("sqlite", "file:"+dbPath+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	u := &sqliteUsage{db: ro}
	for hexpk, want := range map[string]int64{a: 150, b: 50, strings.Repeat("c", 64): 0} {
		pk, _ := snapshot.ParsePubkey(hexpk)
		if got, err := u.Used(pk); err != nil || got != want {
			t.Errorf("%s…: %d %v, want %d", hexpk[:4], got, err, want)
		}
	}
}

func TestTypes(t *testing.T) {
	l := Limits{Types: []string{"image/*", "video/mp4"}}
	for mime, want := range map[string]bool{
		"image/png": true, "IMAGE/JPEG; charset=x": true, "video/mp4": true,
		"video/webm": false, "application/zip": false, "imagex/png": false, "": false,
	} {
		if l.AllowsType(mime) != want {
			t.Errorf("%q: want %v", mime, want)
		}
	}
	if l.AllTypes() || !(&Limits{Types: []string{"*"}}).AllTypes() {
		t.Error("AllTypes")
	}
}

func TestValidateLimits(t *testing.T) {
	for _, bad := range []string{
		`{"tiers": [{"name": "a", "types": ["*"], "maxDiskUsedPercent": 0}]}`,
		`{"tiers": [{"name": "a", "types": [], "maxDiskUsedPercent": 50}]}`,
	} {
		l, err := tiers.DecodeLimits[Limits]([]byte(bad))
		if err == nil && validateLimits(l) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Refusals that depend on the key's tier say where to look it up; the others
// don't.
func TestLookupURL(t *testing.T) {
	g, usage := newGate(t, 50, true)
	g.Store.Config().LookupURL = "https://relay.example/wot"
	usage[mustPub(t, 3)] = 95e6
	for _, c := range []struct {
		name   string
		r      req
		status int
		hint   bool
	}{
		{"outside", req{"PUT", "/upload", key(6), "", "1000", "image/png"}, 403, true},
		{"type", req{"PUT", "/upload", key(3), "", "1000", "application/zip"}, 415, true},
		{"size", req{"PUT", "/upload", key(3), "", "21000001", "video/mp4"}, 413, true},
		{"quota", req{"PUT", "/upload", key(3), "", "6000000", "image/png"}, 429, true},
		{"mirror", req{"PUT", "/mirror", key(3), "", "", ""}, 403, true},
		{"no auth", req{"PUT", "/upload", nil, "", "1000", "image/png"}, 401, false},
		{"no length", req{"PUT", "/upload", key(3), "", "", "image/png"}, 411, false},
		{"other PUT", req{"PUT", "//upload", key(2), "", "1000", "image/png"}, 403, false},
	} {
		w := g.do(t, c.r)
		reason := w.Header().Get("X-Reason")
		if w.Code != c.status || strings.HasSuffix(reason, " https://relay.example/wot") != c.hint {
			t.Errorf("%s: %d %q", c.name, w.Code, reason)
		}
		if w.Body.String() != reason+"\n" {
			t.Errorf("%s: body %q, X-Reason %q", c.name, w.Body.String(), reason)
		}
	}
}
