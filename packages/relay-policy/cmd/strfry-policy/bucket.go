package main

import (
	"crypto/sha256"

	"nix-relay/relay-policy/tiers"
)

// buckets are token buckets by key (pubkey, address). Time is the request's
// receivedAt in seconds, so a replay runs on the events' own clock.
type buckets struct {
	m         map[string]*bucket
	lastPrune int64
}

type bucket struct {
	tokens float64
	last   int64
}

func newBuckets() *buckets { return &buckets{m: map[string]*bucket{}} }

// take spends one token for key, reporting false (and the seconds until a
// token is back) when the bucket is empty.
func (b *buckets) take(key string, r *Rate, now int64) (bool, int64) {
	return b.spend(key, r.PerMinute, r.Burst, 1, now)
}

// takeBytes spends an event's size from key's byte budget.
func (b *buckets) takeBytes(key string, r *ByteRate, size tiers.Bytes, now int64) (bool, int64) {
	return b.spend(key, float64(r.PerMinute), float64(r.Burst), float64(size), now)
}

// spend takes cost tokens from key's bucket (perMinute refill, burst at
// most), or none and the seconds until there are enough. One refill rate per
// buckets value: each limit gets its own.
func (b *buckets) spend(key string, perMinute, burst, cost float64, now int64) (bool, int64) {
	b.prune(perMinute, burst, now)
	k, ok := b.m[key]
	if !ok {
		k = &bucket{tokens: burst, last: now}
		b.m[key] = k
	}
	if dt := now - k.last; dt > 0 {
		k.tokens = min(burst, k.tokens+float64(dt)*perMinute/60)
		k.last = now
	}
	if k.tokens < cost {
		wait := int64((cost-k.tokens)*60/perMinute) + 1
		return false, wait
	}
	k.tokens -= cost
	return true, 0
}

// prune drops buckets that have refilled completely, once a minute.
func (b *buckets) prune(perMinute, burst float64, now int64) {
	if now-b.lastPrune < 60 {
		return
	}
	b.lastPrune = now
	full := int64(burst*60/perMinute) + 1
	for key, k := range b.m {
		if now-k.last > full {
			delete(b.m, key)
		}
	}
}

// seen remembers content hashes for the duplicate filter.
type seen struct {
	m         map[[32]byte]int64 // hash -> expiry
	lastPrune int64
}

func newSeen() *seen { return &seen{m: map[[32]byte]int64{}} }

// check reports whether content was seen before its window ran out, and
// (re)starts the window either way.
func (s *seen) check(content string, window, now int64) bool {
	if now-s.lastPrune >= 60 {
		s.lastPrune = now
		for h, exp := range s.m {
			if exp < now {
				delete(s.m, h)
			}
		}
	}
	h := sha256.Sum256([]byte(content))
	exp, ok := s.m[h]
	s.m[h] = now + window
	return ok && exp >= now
}

// threads remembers, per stranger, the threads they replied into and when,
// for the fan-out limit.
type threads struct {
	m         map[string]map[string]int64 // author -> thread -> last seen
	lastPrune int64
	window    int64
}

func newThreads() *threads { return &threads{m: map[string]map[string]int64{}} }

// add records thread for author and reports whether that keeps them within
// max distinct threads in the window. A refused event isn't recorded, so a
// bot that is refused doesn't lock itself out for longer.
func (f *threads) add(author, thread string, max int, window, now int64) bool {
	f.window = window
	if now-f.lastPrune >= 60 {
		f.lastPrune = now
		for a, ts := range f.m {
			f.expire(ts, now)
			if len(ts) == 0 {
				delete(f.m, a)
			}
		}
	}
	ts := f.m[author]
	if ts == nil {
		ts = map[string]int64{}
		f.m[author] = ts
	}
	f.expire(ts, now)
	if _, ok := ts[thread]; !ok && len(ts) >= max {
		return false
	}
	ts[thread] = now
	return true
}

func (f *threads) expire(ts map[string]int64, now int64) {
	for t, at := range ts {
		if now-at >= f.window {
			delete(ts, t)
		}
	}
}
