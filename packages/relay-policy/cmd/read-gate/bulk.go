package main

import (
	"log/slog"
	"net/netip"
	"sync"
	"time"
)

// buckets are byte budgets: token buckets of bytes, one per key (an
// address or a pubkey), refilled continuously. A bucket that runs dry is
// exhausted until it has refilled to a quarter of its burst, so a crawler
// gets its budget in chunks, a few minutes apart, and each episode is logged
// once. The bulk budget is one; another counts payments that fail (pay.go).
type buckets struct {
	name   string // for the log; "" doesn't log
	mu     sync.Mutex
	m      map[string]*bucket
	burst  float64 // bytes
	rate   float64 // bytes per second
	resume float64 // bytes needed to leave exhaustion
}

type bucket struct {
	tokens    float64
	at        time.Time
	exhausted bool
	taken     int64 // bytes since the bucket was made, for the log
	// The current exhaustion episode: when it began and how many REQs were
	// refused in it (clients that ignore "retry in" send many).
	since   time.Time
	refused int
}

func newBuckets(name string, burstBytes, perMinuteBytes int64) *buckets {
	burst := float64(burstBytes)
	return &buckets{name: name, m: map[string]*bucket{}, burst: burst, rate: float64(perMinuteBytes) / 60, resume: burst / 4}
}

// get refills key's bucket to now; b.mu must be held.
func (b *buckets) get(key string, now time.Time) *bucket {
	bk := b.m[key]
	if bk == nil {
		bk = &bucket{tokens: b.burst, at: now}
		b.m[key] = bk
		return bk
	}
	if dt := now.Sub(bk.at).Seconds(); dt > 0 {
		bk.tokens = min(b.burst, bk.tokens+dt*b.rate)
		bk.at = now
	}
	if bk.exhausted && bk.tokens >= b.resume {
		bk.exhausted = false
		if b.name != "" {
			slog.Info(b.name+" resumed", "key", key, "refused", bk.refused, "after", now.Sub(bk.since).Round(time.Second), "bytes", bk.taken)
		}
		bk.refused = 0
	}
	return bk
}

// retry is how long until an exhausted bucket opens again; b.mu must be held.
func (b *buckets) retry(bk *bucket) time.Duration {
	return time.Duration((b.resume - bk.tokens) / b.rate * float64(time.Second)).Round(time.Second)
}

// admit reports whether key may start an unscoped REQ, and if not, when to
// retry.
func (b *buckets) admit(key string, now time.Time) (ok bool, retry time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	bk := b.get(key, now)
	if bk.exhausted {
		bk.refused++
		return false, b.retry(bk)
	}
	return true, 0
}

// take spends n bytes from key's bucket. cut: the bucket is dry, so the
// subscription should end; first: this take is what emptied it (log it).
func (b *buckets) take(key string, n int, now time.Time) (cut, first bool, taken int64, retry time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	bk := b.get(key, now)
	bk.tokens -= float64(n)
	bk.taken += int64(n)
	if bk.tokens > 0 {
		return false, false, bk.taken, 0
	}
	bk.tokens = 0
	first = !bk.exhausted
	if first {
		bk.since = now
	}
	bk.exhausted = true
	return true, first, bk.taken, b.retry(bk)
}

// stats counts the buckets and the exhausted ones, refilled to now.
func (b *buckets) stats(now time.Time) (n, exhausted int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for k := range b.m {
		if b.get(k, now).exhausted {
			exhausted++
		}
	}
	return len(b.m), exhausted
}

// sweep drops full buckets every interval, so idle addresses cost nothing.
func (b *buckets) sweep(every time.Duration, now func() time.Time) {
	for range time.Tick(every) {
		b.mu.Lock()
		t := now()
		for k := range b.m {
			if b.get(k, t).tokens >= b.burst {
				delete(b.m, k)
			}
		}
		b.mu.Unlock()
	}
}

// ipKey is an address's bulk key: the IPv4 address, or the IPv6 /64 (one
// host's usual allocation).
func ipKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "ip " + ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
