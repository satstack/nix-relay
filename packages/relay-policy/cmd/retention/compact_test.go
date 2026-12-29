package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"nix-relay/relay-policy/tiers"
)

const gb = int64(1) << 30

func TestDecideCompact(t *testing.T) {
	on := Compaction{Enable: true, MinBloat: 1.5, MinReclaim: tiers.Bytes(gb), MinInterval: tiers.Duration(85 * time.Hour)}
	recent := &compactRecord{Time: testNow.Add(-48 * time.Hour), Before: 6 * gb, After: 3 * gb}
	old := &compactRecord{Time: testNow.Add(-90 * time.Hour), Before: 6 * gb, After: 3 * gb}
	learned := &compactRecord{Time: testNow.Add(-90 * time.Hour), Before: 6 * gb, After: 3 * gb, Kept: 1 * gb}
	for _, tc := range []struct {
		name           string
		c              Compaction
		db, kept, free int64
		rec            *compactRecord
		want           bool
		reason         string
		ratio          float64
		learned        bool
	}{
		// 4.5 GB for 908 MB kept at 2.6.
		{"bloated", on, 4500 << 20, 908 << 20, 60 * gb, nil, true, "bloat 1.91", 2.6, false},
		{"off", Compaction{}, 4500 << 20, 908 << 20, 60 * gb, nil, false, "compaction off", 2.6, false},
		{"dense enough", on, 3 * gb, 1 * gb, 60 * gb, nil, false, "bloat 1.15 under 1.50", 2.6, false},
		// 1.6x of a small file frees too little to drop every client.
		{"small", on, 1 * gb, 240 << 20, 60 * gb, nil, false, "under 1.1 GB", 2.6, false},
		{"too soon", on, 4500 << 20, 908 << 20, 60 * gb, recent, false, "last compact 48h0m0s ago", 2.6, false},
		{"interval passed", on, 4500 << 20, 908 << 20, 60 * gb, old, true, "bloat", 2.6, false},
		{"no disk", on, 4500 << 20, 908 << 20, 2 * gb, nil, false, "free on disk", 2.6, false},
		{"unknown disk", on, 4500 << 20, 908 << 20, -1, nil, true, "bloat", 2.6, false},
		// A requested compact left 3 GB for 1 GB kept: ratio 3, so 8 GB for
		// 2 GB kept is 1.33, under the threshold that 2.6 would have passed.
		{"learned ratio", on, 8 * gb, 2 * gb, 60 * gb, learned, false, "bloat 1.33", 3, true},
		{"absurd record", on, 4500 << 20, 908 << 20, 60 * gb, &compactRecord{Time: old.Time, After: 3 * gb, Kept: 10}, true, "bloat", 2.6, false},
		{"nothing kept", on, 4500 << 20, 0, 60 * gb, nil, false, "no data.mdb size", 2.6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := decideCompact(tc.c, testNow, tc.db, tc.kept, tc.free, tc.rec, 2.6)
			if d.Want != tc.want || !strings.Contains(d.Reason, tc.reason) {
				t.Errorf("want=%v reason=%q, expected %v containing %q", d.Want, d.Reason, tc.want, tc.reason)
			}
			if d.Ratio != tc.ratio || d.RatioLearned != tc.learned {
				t.Errorf("ratio %v learned %v, expected %v %v", d.Ratio, d.RatioLearned, tc.ratio, tc.learned)
			}
		})
	}
}

func TestCompactRecord(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "compact-record")
	if rec, err := readCompactRecord(p); rec != nil || err != nil {
		t.Fatalf("missing file: %v %v", rec, err)
	}
	os.WriteFile(p, []byte("1800000000 4043649024 3885993984 - 1\n"), 0o644)
	rec, err := readCompactRecord(p)
	if err != nil || rec.Time.Unix() != 1800000000 || rec.Before != 4043649024 || rec.After != 3885993984 || rec.Kept != 0 || rec.Down != 1 {
		t.Fatalf("%+v %v", rec, err)
	}
	os.WriteFile(p, []byte("1800000000 6 3 1 7\n"), 0o644)
	if rec, err = readCompactRecord(p); err != nil || rec.Kept != 1 || rec.Down != 7 {
		t.Fatalf("%+v %v", rec, err)
	}
	os.WriteFile(p, []byte("garbage\n"), 0o644)
	if _, err = readCompactRecord(p); err == nil {
		t.Fatal("garbage accepted")
	}

	req := filepath.Join(dir, "compact-request")
	if err := writeCompactRequest(req, 952107008); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(req); string(b) != "952107008\n" {
		t.Fatalf("request %q", b)
	}
}

func TestValidateCompact(t *testing.T) {
	base := `"classes": [{"name": "all", "cap": "7d"}], "dbFile": "/db/data.mdb"`
	for _, tc := range []struct{ extra, err string }{
		{`, "ratio": 2.6, "compact": {"enable": true, "requestFile": "/db/r"}`, ""},
		{`, "compact": {"enable": true, "requestFile": "/db/r"}`, "needs ratio"},
		{`, "ratio": 2.6, "compact": {"enable": true}`, "needs requestFile"},
		{`, "ratio": 2.6, "compact": {"enable": true, "requestFile": "/db/r", "minBloat": 0.5}`, "minBloat"},
		{`, "compact": {"enable": false}`, ""},
	} {
		path := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(path, []byte(testConfig(base+tc.extra)), 0o644)
		cfg, err := loadConfig(path)
		if tc.err == "" {
			if err != nil {
				t.Errorf("%s: %v", tc.extra, err)
			} else if cfg.Compact.Enable && cfg.Compact.MinBloat != 1.5 {
				t.Errorf("%s: default minBloat %v", tc.extra, cfg.Compact.MinBloat)
			}
		} else if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err %v, want %q", tc.extra, err, tc.err)
		}
	}
}
