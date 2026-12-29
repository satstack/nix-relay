package main

import (
	"strconv"
	"strings"
	"time"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// Event is the part of a scanned event retention reads.
type Event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	Kind      int        `json:"kind"`
	CreatedAt int64      `json:"created_at"`
	Tags      [][]string `json:"tags"`
}

func (e *Event) tag(name string) (string, bool) {
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == name {
			return t[1], true
		}
	}
	return "", false
}

// Owners ranks owner classes: tier i is rank i, untiered after the tiers,
// strangers last.
type Owners struct {
	table    *tiers.Table
	untiered map[snapshot.Pubkey]bool
	names    []string // by rank
}

func NewOwners(cfg *tiers.Config, table *tiers.Table) *Owners {
	o := &Owners{table: table, untiered: map[snapshot.Pubkey]bool{}}
	for _, t := range cfg.Tiers {
		o.names = append(o.names, t.Name)
	}
	o.names = append(o.names, OwnerUntiered, OwnerStranger)
	if snap := table.Snapshot(); snap != nil {
		for _, r := range snap.Rows {
			if r.Status == "leaked" {
				continue
			}
			if i, _ := table.Lookup(r.Pubkey); i < 0 {
				o.untiered[r.Pubkey] = true
			}
		}
	}
	return o
}

func (o *Owners) stranger() int { return len(o.names) - 1 }

// rank of one hex pubkey, and whether it is denied.
func (o *Owners) rank(hexpk string) (int, bool) {
	pk, err := snapshot.ParsePubkey(hexpk)
	if err != nil {
		return o.stranger(), false
	}
	i, reason := o.table.Lookup(pk)
	switch {
	case i >= 0:
		return i, false
	case reason == tiers.Denied:
		return o.stranger(), true
	case reason == tiers.NotFound && o.untiered[pk]:
		return len(o.names) - 2, false
	}
	return o.stranger(), false
}

// Owner is whose data the event is: the best rank among the keys it
// belongs to. Most events belong to their author. A gift wrap's author is a
// throwaway key, so it belongs to its recipients (p); a zap receipt's author
// is the lightning service, so it belongs to the zapped (p) and the sender
// (P); a NIP-04 DM to its author and recipients. denied: the author is on
// the deny list (wraps excepted: their author is random).
func (o *Owners) Owner(e *Event) (rank int, denied bool) {
	var tags []string
	useAuthor := true
	switch e.Kind {
	case 1059:
		tags, useAuthor = []string{"p"}, false
	case 9735:
		tags, useAuthor = []string{"p", "P"}, false
	case 4:
		tags = []string{"p"}
	}
	rank = o.stranger()
	if useAuthor || e.Kind == 9735 {
		r, d := o.rank(e.Pubkey)
		if d {
			return o.stranger(), true
		}
		if useAuthor {
			rank = r
		}
	}
	for _, t := range e.Tags {
		if len(t) < 2 || !containsTag(tags, t[0]) {
			continue
		}
		if r, d := o.rank(t[1]); !d && r < rank {
			rank = r
		}
	}
	return rank, false
}

func containsTag(names []string, n string) bool {
	for _, x := range names {
		if x == n {
			return true
		}
	}
	return false
}

// isNIP69Order: kind 38383 with z=order (NIP-69 P2P orders).
func isNIP69Order(e *Event) bool {
	if e.Kind != 38383 {
		return false
	}
	z, _ := e.tag("z")
	return z == "order"
}

// keepNIP69Order is lib/nip69-order.ts's rule: finished, cancelled and
// expired orders go after a grace period; open ones stay.
func keepNIP69Order(e *Event, now time.Time) bool {
	age := now.Sub(time.Unix(e.CreatedAt, 0))
	day := 24 * time.Hour
	status, _ := e.tag("s")
	status = strings.ToLower(status)
	unix := func(name string) (time.Time, bool) {
		v, ok := e.tag(name)
		if !ok {
			return time.Time{}, false
		}
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(int64(n), 0), true
	}
	expiration, hasExpiration := unix("expiration")
	expiresAt, hasExpiresAt := unix("expires_at")

	if hasExpiration && expiration.Before(now) && age > 7*day {
		return false
	}
	switch status {
	case "canceled", "expired":
		return age <= 48*time.Hour
	case "success":
		return age <= 30*day
	case "pending":
		if hasExpiresAt && expiresAt.Before(now) && age > day {
			return false
		}
		if !hasExpiresAt && !hasExpiration && age > 90*day {
			return false
		}
	case "in-progress":
		return age <= 7*day
	}
	return true
}
