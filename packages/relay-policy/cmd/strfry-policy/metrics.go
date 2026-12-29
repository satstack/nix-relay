package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"nix-relay/relay-policy/signals"
	"nix-relay/relay-policy/tiers"
)

type metricKey struct {
	class, action, reason string
	dry                   bool
}

// ephKey is a hosted ephemeral event's kind, author class and decision
// reason ("ok", "size", "rate-ip").
type ephKey struct {
	kind           string
	author, reason string
}

type ephCount struct{ n, bytes int64 }

// maxEphKinds bounds the kind label: kinds past the first this many seen are
// counted as "other".
const maxEphKinds = 200

type metrics struct {
	// sig and queue are reported when the links rule is on.
	sig   *signals.Store
	queue *signals.Queue
	dry   bool
	mu    sync.Mutex
	n     map[metricKey]int64
	eph   map[ephKey]*ephCount
	kinds map[int]bool // kinds with their own label
}

func newMetrics(dry bool) *metrics {
	return &metrics{dry: dry, n: map[metricKey]int64{}, eph: map[ephKey]*ephCount{}, kinds: map[int]bool{}}
}

func (m *metrics) count(d Decision) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.n[metricKey{d.Class, d.Action, d.Reason, m.dry || d.Dry}]++
	if e := d.Eph; e != nil {
		kind := "other"
		if m.kinds[e.Kind] || len(m.kinds) < maxEphKinds {
			m.kinds[e.Kind] = true
			kind = strconv.Itoa(e.Kind)
		}
		k := ephKey{kind, e.Author, d.Reason}
		c := m.eph[k]
		if c == nil {
			c = &ephCount{}
			m.eph[k] = c
		}
		c.n++
		c.bytes += int64(e.Size)
	}
}

func (m *metrics) keys() []metricKey {
	ks := make([]metricKey, 0, len(m.n))
	for k := range m.n {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b metricKey) int {
		return strings.Compare(a.class+a.action+a.reason, b.class+b.action+b.reason)
	})
	return ks
}

func (m *metrics) ephKeys() []ephKey {
	ks := make([]ephKey, 0, len(m.eph))
	for k := range m.eph {
		ks = append(ks, k)
	}
	slices.SortFunc(ks, func(a, b ephKey) int {
		return strings.Compare(a.kind+" "+a.author+" "+a.reason, b.kind+" "+b.author+" "+b.reason)
	})
	return ks
}

// write renders Prometheus text. Under dry run (dry_run="1"), action is
// what the policy decided; strfry accepted the event.
func (m *metrics) write(w io.Writer, store *tiers.Store) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fmt.Fprintln(w, "# HELP strfry_policy_decisions_total Write-policy decisions by author class, action and reason.")
	fmt.Fprintln(w, "# TYPE strfry_policy_decisions_total counter")
	for _, k := range m.keys() {
		dry := 0
		if k.dry {
			dry = 1
		}
		fmt.Fprintf(w, "strfry_policy_decisions_total{class=%q,action=%q,reason=%q,dry_run=\"%d\"} %d\n", k.class, k.action, k.reason, dry, m.n[k])
	}
	if len(m.eph) > 0 {
		ks := m.ephKeys()
		fmt.Fprintln(w, "# HELP strfry_policy_ephemeral_events_total Hosted ephemeral events by kind, author class (tier or stranger) and decision reason (ok, size, rate-ip; under ephemeral.dryRun the refusals were accepted).")
		fmt.Fprintln(w, "# TYPE strfry_policy_ephemeral_events_total counter")
		for _, k := range ks {
			fmt.Fprintf(w, "strfry_policy_ephemeral_events_total{kind=%q,author=%q,reason=%q} %d\n", k.kind, k.author, k.reason, m.eph[k].n)
		}
		fmt.Fprintln(w, "# HELP strfry_policy_ephemeral_bytes_total Bytes of hosted ephemeral events (whole event JSON), labelled as strfry_policy_ephemeral_events_total.")
		fmt.Fprintln(w, "# TYPE strfry_policy_ephemeral_bytes_total counter")
		for _, k := range ks {
			fmt.Fprintf(w, "strfry_policy_ephemeral_bytes_total{kind=%q,author=%q,reason=%q} %d\n", k.kind, k.author, k.reason, m.eph[k].bytes)
		}
	}
	fmt.Fprintln(w, "# TYPE strfry_policy_snapshot_age_seconds gauge")
	if s := store.Table().Snapshot(); s != nil {
		fmt.Fprintf(w, "strfry_policy_snapshot_age_seconds %d\n", int64(time.Since(s.Generated).Seconds()))
	}
	fmt.Fprintln(w, "# TYPE strfry_policy_snapshot_load_errors_total counter")
	fmt.Fprintf(w, "strfry_policy_snapshot_load_errors_total %d\n", store.LoadErrors.Load())
	if m.sig != nil {
		fmt.Fprintln(w, "# HELP strfry_policy_signals_keys Keys in the real-user signals set (relay list or zap sent).")
		fmt.Fprintln(w, "# TYPE strfry_policy_signals_keys gauge")
		fmt.Fprintf(w, "strfry_policy_signals_keys %d\n", m.sig.Set().Len())
		if at := m.sig.LoadedAt.Load(); at > 0 {
			fmt.Fprintln(w, "# TYPE strfry_policy_signals_loaded_age_seconds gauge")
			fmt.Fprintf(w, "strfry_policy_signals_loaded_age_seconds %d\n", time.Now().Unix()-at)
		}
	}
	if m.queue != nil {
		fmt.Fprintln(w, "# HELP strfry_policy_lookups_total Keys sent to relay-signals for lookup, or dropped (queue full, no listener).")
		fmt.Fprintln(w, "# TYPE strfry_policy_lookups_total counter")
		fmt.Fprintf(w, "strfry_policy_lookups_total{result=\"sent\"} %d\n", m.queue.Sent.Load())
		fmt.Fprintf(w, "strfry_policy_lookups_total{result=\"dropped\"} %d\n", m.queue.Dropped.Load())
	}
}

// writeEvery replaces path with the current metrics, written to a temporary
// file and renamed so the collector never reads half of it.
func (m *metrics) writeEvery(path string, every time.Duration, store *tiers.Store) {
	for {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".strfry-policy-*.prom")
		if err == nil {
			m.write(tmp, store)
			tmp.Chmod(0o644) // node_exporter runs as another user
			tmp.Close()
			err = os.Rename(tmp.Name(), path)
			if err != nil {
				os.Remove(tmp.Name())
			}
		}
		if err != nil {
			slog.Error("metrics file", "err", err)
		}
		time.Sleep(every)
	}
}

func (m *metrics) summary(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.keys() {
		fmt.Fprintf(w, "%-16s %-13s %-14s %d\n", k.class, k.action, k.reason, m.n[k])
	}
}
