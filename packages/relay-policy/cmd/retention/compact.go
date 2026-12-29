package main

// Compaction (docs/retention.md, "Compaction"). Deleting frees LMDB pages
// for reuse but never shrinks data.mdb, and pages left half full stay that
// way, so the file drifts away from the size its live events would take
// freshly compacted. After a pass, retention compares the two and, when the
// gap is worth a restart of strfry, asks for a compact.
//
// retention runs as strfry in a sandbox and can't stop strfry, so it only
// writes RequestFile (the live JSON bytes it kept, one number). The unit's
// privileged second step starts compact-strfry-database when that file
// exists; the compact reads it, removes it, and writes RecordFile, which
// the next pass reads for the last compact's time and the dense ratio.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"nix-relay/relay-policy/tiers"
)

type Compaction struct {
	// Enable: decide and request. Off, the pass still reports the bloat.
	Enable bool `json:"enable"`
	// MinBloat: compact when data.mdb is at least this many times the size
	// its live events would take freshly compacted.
	MinBloat float64 `json:"minBloat"`
	// MinReclaim: and only if that frees at least this much.
	MinReclaim tiers.Bytes `json:"minReclaim"`
	// MinInterval: and only this long after the last compact (from
	// RecordFile), whoever ran it. A floor on how often clients are dropped.
	MinInterval tiers.Duration `json:"minInterval"`
	RequestFile string         `json:"requestFile"`
	RecordFile  string         `json:"recordFile"`
}

// compactRecord is RecordFile: one line "unix before after kept down", sizes
// in bytes, down in seconds; kept is "-" when the compact wasn't requested
// by retention (the weekly timer, by hand).
type compactRecord struct {
	Time          time.Time
	Before, After int64
	Kept          int64 // 0 = unknown
	Down          int64
}

func readCompactRecord(path string) (*compactRecord, error) {
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := strings.Fields(string(data))
	if len(f) < 5 {
		return nil, fmt.Errorf("%s: want \"unix before after kept down\", got %q", path, strings.TrimSpace(string(data)))
	}
	var n [5]int64
	for i, s := range f[:5] {
		if i == 3 && s == "-" {
			continue
		}
		if n[i], err = strconv.ParseInt(s, 10, 64); err != nil {
			return nil, fmt.Errorf("%s: field %d: %w", path, i+1, err)
		}
	}
	return &compactRecord{Time: time.Unix(n[0], 0), Before: n[1], After: n[2], Kept: n[3], Down: n[4]}, nil
}

// Dense ratios outside this range mean the record is wrong, not the file.
const minDenseRatio, maxDenseRatio = 1.0, 10.0

type compactDecision struct {
	Want   bool
	Reason string
	// Ratio is data.mdb bytes per live JSON byte right after a compact:
	// learned from the last requested compact, else the config's ratio.
	Ratio        float64
	RatioLearned bool
	// Dense is the live JSON times Ratio; Bloat the file over that.
	Dense int64
	Bloat float64
}

// decideCompact: dbSize is data.mdb now, kept the live JSON bytes after the
// pass, free the disk space free next to data.mdb (the copy needs room).
func decideCompact(c Compaction, now time.Time, dbSize, kept, free int64, rec *compactRecord, fallbackRatio float64) compactDecision {
	d := compactDecision{Ratio: fallbackRatio}
	if rec != nil && rec.Kept > 0 && rec.After > 0 {
		if r := float64(rec.After) / float64(rec.Kept); r >= minDenseRatio && r <= maxDenseRatio {
			d.Ratio, d.RatioLearned = r, true
		}
	}
	if d.Ratio <= 0 || dbSize <= 0 || kept <= 0 {
		d.Reason = "no data.mdb size, live bytes or ratio to compare"
		return d
	}
	d.Dense = int64(float64(kept) * d.Ratio)
	d.Bloat = float64(dbSize) / float64(d.Dense)
	reclaim := dbSize - d.Dense
	switch {
	case !c.Enable:
		d.Reason = "compaction off"
	case d.Bloat < c.MinBloat:
		d.Reason = fmt.Sprintf("bloat %.2f under %.2f", d.Bloat, c.MinBloat)
	case reclaim < int64(c.MinReclaim):
		d.Reason = fmt.Sprintf("would free %s, under %s", tiers.Bytes(max(reclaim, 0)), c.MinReclaim)
	case rec != nil && c.MinInterval > 0 && now.Sub(rec.Time) < time.Duration(c.MinInterval):
		d.Reason = fmt.Sprintf("last compact %s ago, under minInterval %s",
			now.Sub(rec.Time).Round(time.Minute), time.Duration(c.MinInterval))
	case free >= 0 && free < d.Dense+d.Dense/5:
		d.Reason = fmt.Sprintf("%s free on disk, the copy needs about %s", tiers.Bytes(free), tiers.Bytes(d.Dense+d.Dense/5))
	default:
		d.Want = true
		d.Reason = fmt.Sprintf("bloat %.2f, would free about %s", d.Bloat, tiers.Bytes(reclaim))
	}
	return d
}

// freeBytes is the space available to an unprivileged writer in dir's
// filesystem, -1 if unknown.
func freeBytes(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize)
}

func writeCompactRequest(path string, kept int64) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(kept, 10)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
