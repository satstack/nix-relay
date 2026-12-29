package tiers

import (
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"nix-relay/relay-policy/snapshot"
)

// Store keeps the current Table and reloads the snapshot when its file
// changes. A file that can't be read or parsed leaves the last good table in
// place; before the first good load only the allow list works.
type Store struct {
	cfg  *Config
	path string
	cur  atomic.Pointer[Table]

	mu         sync.Mutex
	mtime      time.Time
	size       int64
	loadedAt   time.Time
	lastErr    error
	LoadErrors atomic.Int64
}

func NewStore(cfg *Config, path string) *Store {
	s := &Store{cfg: cfg, path: path}
	s.cur.Store(NewTable(cfg, nil))
	return s
}

func (s *Store) Table() *Table { return s.cur.Load() }

// Reload loads the snapshot if its mtime or size changed since the last
// attempt. It reports whether a new table is in place.
func (s *Store) Reload() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return false
	}
	fi, err := os.Stat(s.path)
	if err != nil {
		if s.lastErr == nil || s.lastErr.Error() != err.Error() {
			slog.Error("snapshot unreadable, keeping last good", "err", err)
		}
		s.lastErr = err
		return false
	}
	if fi.ModTime().Equal(s.mtime) && fi.Size() == s.size {
		return false
	}
	s.mtime, s.size = fi.ModTime(), fi.Size()
	snap, err := snapshot.ParseFile(s.path, s.cfg.Needs()...)
	if err != nil {
		s.lastErr = err
		s.LoadErrors.Add(1)
		slog.Error("snapshot rejected, keeping last good", "err", err)
		return false
	}
	if snap.Generated.IsZero() {
		snap.Generated = fi.ModTime()
	}
	t := NewTable(s.cfg, snap)
	s.cur.Store(t)
	s.loadedAt, s.lastErr = time.Now(), nil
	attrs := []any{"entries", len(snap.Rows), "generated", snap.Generated.UTC().Format(time.RFC3339)}
	for i, tr := range s.cfg.Tiers {
		attrs = append(attrs, "tier_"+tr.Name, t.Counts[i])
	}
	slog.Info("snapshot loaded", attrs...)
	if len(t.Unknown) > 0 {
		slog.Warn("snapshot has statuses no tier names, so these keys have no tier", "keys", t.Unknown)
	}
	return true
}

// Watch polls for changes until stop is closed.
func (s *Store) Watch(every time.Duration, stop <-chan struct{}) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			s.Reload()
		}
	}
}

func (s *Store) Config() *Config { return s.cfg }
