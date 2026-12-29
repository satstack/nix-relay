package main

import (
	"math"
	"slices"
	"time"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// Blob is one row of blossom-server's blobs table with what the plan needs.
type Blob struct {
	SHA256    string
	Size      int64
	Type      string
	Uploaded  int64 // unix seconds, first upload
	Accessed  int64 // unix seconds, last access; 0 if never
	Owners    []string
	Thumbnail bool // a generated thumbnail: goes with its parent, never on its own
}

// Policy is how long blobs are kept (docs/blossom.md "Pruning").
type Policy struct {
	// Keep per tier, in tier order; nil keeps the tier's blobs forever.
	Keep []*time.Duration
	// Keep for blobs no owner of which has a tier (dropped out of the web of
	// trust, denied, leaked, or ownerless).
	StrangerKeep time.Duration
	// Blobs above SmallSize are kept Keep × (SmallSize/size)^SizeExponent.
	SmallSize    int64
	SizeExponent float64
	// Never shorter than this, however large the blob.
	MinKeep time.Duration
}

// Verdict is what the plan decided for one blob.
type Verdict struct {
	Blob    *Blob
	Tier    int           // best owner tier, -1 for none
	Keep    time.Duration // 0 with Forever
	Forever bool
	Avatar  bool    // a web-of-trust profile picture
	Age     float64 // seconds since last access (or upload)
	Overdue float64 // Age / Keep; ≥ 1 is expired
	Reason  string  // "expired", "disk", or "" (kept)
}

// keep is the blob's keep time for its best tier.
func (p *Policy) keep(tier int, size int64) (time.Duration, bool) {
	var base time.Duration
	if tier < 0 {
		base = p.StrangerKeep
	} else if tier < len(p.Keep) {
		if p.Keep[tier] == nil {
			return 0, true
		}
		base = *p.Keep[tier]
	} else {
		return 0, true // can't happen with a validated config; keep, to be safe
	}
	k := float64(base)
	if p.SmallSize > 0 && size > p.SmallSize {
		k *= math.Pow(float64(p.SmallSize)/float64(size), p.SizeExponent)
	}
	return max(time.Duration(k), p.MinKeep), false
}

// bestTier is the most trusted tier among the owners (lowest index), -1 if none.
func bestTier(t *tiers.Table, owners []string) int {
	best := -1
	for _, o := range owners {
		pk, err := snapshot.ParsePubkey(o)
		if err != nil {
			continue
		}
		if i, _ := t.Lookup(pk); i >= 0 && (best < 0 || i < best) {
			best = i
		}
	}
	return best
}

// Plan judges every blob. Expired blobs (Overdue ≥ 1) are marked "expired";
// then, while toFree > 0 bytes remain, the most overdue of the rest are
// marked "disk". Thumbnails, forever-kept blobs and avatars are never marked.
func Plan(blobs []Blob, t *tiers.Table, p *Policy, avatars map[string]bool, now time.Time, toFree int64) []Verdict {
	out := make([]Verdict, 0, len(blobs))
	for i := range blobs {
		b := &blobs[i]
		if b.Thumbnail {
			continue
		}
		v := Verdict{Blob: b, Tier: bestTier(t, b.Owners), Avatar: avatars[b.SHA256]}
		v.Keep, v.Forever = p.keep(v.Tier, b.Size)
		last := max(b.Accessed, b.Uploaded)
		v.Age = max(0, float64(now.Unix()-last))
		if !v.Forever && v.Keep > 0 {
			v.Overdue = v.Age / v.Keep.Seconds()
		}
		if !v.Forever && !v.Avatar && v.Overdue >= 1 {
			v.Reason = "expired"
			toFree -= b.Size
		}
		out = append(out, v)
	}
	if toFree > 0 {
		var rest []int
		for i, v := range out {
			if v.Reason == "" && !v.Forever && !v.Avatar {
				rest = append(rest, i)
			}
		}
		slices.SortStableFunc(rest, func(a, b int) int {
			// Most overdue first; larger first on ties.
			if out[a].Overdue != out[b].Overdue {
				if out[a].Overdue > out[b].Overdue {
					return -1
				}
				return 1
			}
			return int(out[b].Blob.Size - out[a].Blob.Size)
		})
		for _, i := range rest {
			if toFree <= 0 {
				break
			}
			out[i].Reason = "disk"
			toFree -= out[i].Blob.Size
		}
	}
	return out
}
