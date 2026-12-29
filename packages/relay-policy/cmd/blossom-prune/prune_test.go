package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

const day = 24 * time.Hour

func dur(d time.Duration) *time.Duration { return &d }
func intp(i int) *int                    { return &i }

var (
	root   = strings.Repeat("a", 64)
	friend = strings.Repeat("b", 64)
	fof    = strings.Repeat("c", 64)
	nobody = strings.Repeat("d", 64)
)

func testTable(t *testing.T) *tiers.Table {
	t.Helper()
	snap, err := snapshot.Parse(strings.NewReader(snapshot.Magic + "\n" +
		"pubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n" +
		root + "\t0\tactive\t0\t0\t1\t1\n" +
		friend + "\t1\tactive\t1\t1\t0.5\t0.5\n" +
		fof + "\t2\tactive\t1\t1\t0.1\t0.1\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tiers.Config{Tiers: []tiers.Tier{
		{Name: "tier0", Match: &tiers.Match{Hop: intp(0)}},
		{Name: "hop1", Match: &tiers.Match{Hop: intp(1)}},
		{Name: "hop2", Match: &tiers.Match{Hop: intp(2)}},
	}}
	return tiers.NewTable(cfg, snap)
}

func testPolicy() *Policy {
	return &Policy{
		Keep:         []*time.Duration{nil, dur(730 * day), dur(180 * day)},
		StrangerKeep: 30 * day,
		SmallSize:    2_100_000,
		SizeExponent: 1,
		MinKeep:      day,
	}
}

func TestKeep(t *testing.T) {
	p := testPolicy()
	for _, c := range []struct {
		tier    int
		size    int64
		want    time.Duration
		forever bool
	}{
		{0, 21_000_000, 0, true},         // tier 0 keeps everything
		{1, 1_000_000, 730 * day, false}, // small: full keep
		{1, 2_100_000, 730 * day, false}, // at the threshold: full keep
		{1, 21_000_000, 73 * day, false}, // 10× the threshold: a tenth
		{2, 21_000_000, 18 * day, false}, // hop 2, 10×
		{-1, 21_000_000, 3 * day, false}, // stranger, 10×
		{-1, 2_100_000_000, day, false},  // floor
	} {
		got, forever := p.keep(c.tier, c.size)
		if forever != c.forever || got != c.want {
			t.Errorf("keep(%d, %d) = %v %v, want %v %v", c.tier, c.size, got, forever, c.want, c.forever)
		}
	}
}

func TestPlan(t *testing.T) {
	now := time.Unix(1_000_000_000, 0)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	blobs := []Blob{
		{SHA256: "small-friend", Size: 500_000, Uploaded: ago(400 * day), Owners: []string{friend}},
		{SHA256: "big-friend", Size: 21_000_000, Uploaded: ago(400 * day), Accessed: ago(80 * day), Owners: []string{friend}},
		{SHA256: "big-fof-fresh", Size: 21_000_000, Uploaded: ago(10 * day), Owners: []string{fof}},
		{SHA256: "big-fof-old", Size: 21_000_000, Uploaded: ago(20 * day), Owners: []string{fof}},
		// Co-owned: the best owner's tier counts.
		{SHA256: "shared", Size: 21_000_000, Uploaded: ago(20 * day), Owners: []string{nobody, friend}},
		{SHA256: "root-huge", Size: 21_000_000, Uploaded: ago(3000 * day), Owners: []string{root}},
		{SHA256: "stranger", Size: 100_000, Uploaded: ago(31 * day), Owners: []string{nobody}},
		{SHA256: "ownerless", Size: 100_000, Uploaded: ago(31 * day)},
		// A stranger now, but a web-of-trust key's avatar.
		{SHA256: "avatar", Size: 100_000, Uploaded: ago(3000 * day), Owners: []string{nobody}},
		{SHA256: "thumb", Size: 10_000, Uploaded: ago(3000 * day), Thumbnail: true},
	}
	avatars := map[string]bool{"avatar": true}
	got := map[string]string{}
	for _, v := range Plan(blobs, testTable(t), testPolicy(), avatars, now, 0) {
		got[v.Blob.SHA256] = v.Reason
	}
	want := map[string]string{
		"small-friend":  "",
		"big-friend":    "expired", // 80 d since access > 73 d
		"big-fof-fresh": "",
		"big-fof-old":   "expired", // 20 d > 18 d
		"shared":        "",
		"root-huge":     "",
		"stranger":      "expired",
		"ownerless":     "expired",
		"avatar":        "",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: %q, want %q", k, got[k], w)
		}
	}
	if _, ok := got["thumb"]; ok {
		t.Error("thumbnail judged on its own")
	}

	// A budget takes the most overdue of the rest, never root's or the avatar.
	got = map[string]string{}
	for _, v := range Plan(blobs, testTable(t), testPolicy(), avatars, now, 2*21_000_000+200_000+1) {
		got[v.Blob.SHA256] = v.Reason
	}
	// big-fof-fresh: 10/18 ≈ 0.56; shared: 20/73 ≈ 0.27; small-friend: 400/730 ≈ 0.55.
	if got["big-fof-fresh"] != "disk" || got["small-friend"] != "" || got["root-huge"] != "" || got["avatar"] != "" {
		t.Errorf("budget: %v", got)
	}
	got = map[string]string{}
	for _, v := range Plan(blobs, testTable(t), testPolicy(), avatars, now, 1<<40) {
		got[v.Blob.SHA256] = v.Reason
	}
	if got["root-huge"] != "" || got["avatar"] != "" || got["small-friend"] != "disk" {
		t.Errorf("huge budget: %v", got)
	}
}

func TestBlobHash(t *testing.T) {
	h := strings.Repeat("0f", 32)
	for in, want := range map[string]string{
		"https://blossom.example.com/" + h + ".jpg":           h,
		"https://cdn.example.com/media/" + strings.ToUpper(h): h,
		"https://blossom.example.com/" + h + ".jpg?x=1":       h,
		"https://example.com/avatar.png":                      "",
		"https://example.com/" + h[:63] + ".png":              "",
		"ftp://example.com/" + h:                              "",
		"":                                                    "",
	} {
		if got := blobHash(in); got != want {
			t.Errorf("blobHash(%q) = %q, want %q", in, got, want)
		}
	}
	got := pictureHashes(`{"name":"x","picture":"https://b.example/`+h+`.png","banner":"https://b.example/`+strings.Repeat("1", 64)+`"}`, []string{"picture"})
	if len(got) != 1 || got[0] != h {
		t.Errorf("pictureHashes: %v", got)
	}
}

// The blob query against blossom-server's own migrations (BLOSSOM_SRC).
func TestLoadBlobs(t *testing.T) {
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
	for _, s := range []string{
		`INSERT INTO blobs (sha256, size, type, uploaded) VALUES ('p', 100, 'video/mp4', 10), ('t', 5, 'image/webp', 10), ('n', 7, NULL, 20)`,
		`INSERT INTO owners (blob, pubkey, uploaded) VALUES ('p', '` + friend + `', 10), ('p', '` + fof + `', 11)`,
		`INSERT INTO accessed (blob, timestamp) VALUES ('p', 50)`,
		`INSERT INTO media_thumbnails (parent_sha256, thumbnail_sha256) VALUES ('p', 't')`,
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
	blobs, th, err := loadBlobs(ro)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Blob{}
	for _, b := range blobs {
		by[b.SHA256] = b
	}
	if p := by["p"]; p.Size != 100 || p.Accessed != 50 || len(p.Owners) != 2 || p.Thumbnail {
		t.Errorf("p: %+v", p)
	}
	if !by["t"].Thumbnail || by["n"].Type != "" || len(by["n"].Owners) != 0 {
		t.Errorf("t/n: %+v %+v", by["t"], by["n"])
	}
	if th.byParent["p"] != "t" || th.users["t"] != 1 {
		t.Errorf("thumbnails: %+v", th)
	}
}
