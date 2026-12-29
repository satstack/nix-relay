// Package signals is the set of keys that show signs of a real user: a relay
// list (kind 10002) or a zap they sent (docs/write-policy.md, "Links
// from strangers"). relay-signals writes the file; strfry-policy reads it
// and, for keys it refuses for want of a signal, asks relay-signals to look
// them up.
//
// The file is one hex pubkey per line ("#" lines are comments). In memory a
// key is its first 8 bytes, in a sorted slice: 8 bytes per key. Grinding a
// throwaway key to match one of n prefixes takes about 2^64/n tries.
package signals

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Set is an immutable set of key prefixes.
type Set struct{ keys []uint64 }

func prefix(pk [32]byte) uint64 { return binary.BigEndian.Uint64(pk[:8]) }

// NewSet builds a set from full keys.
func NewSet(pks [][32]byte) *Set {
	s := &Set{keys: make([]uint64, len(pks))}
	for i, pk := range pks {
		s.keys[i] = prefix(pk)
	}
	slices.Sort(s.keys)
	s.keys = slices.Compact(s.keys)
	return s
}

func (s *Set) Has(pk [32]byte) bool {
	if s == nil {
		return false
	}
	_, ok := slices.BinarySearch(s.keys, prefix(pk))
	return ok
}

func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.keys)
}

// ParseKey reads a 64-digit hex pubkey, either case.
func ParseKey(s string) ([32]byte, bool) {
	var pk [32]byte
	if len(s) != 64 {
		return pk, false
	}
	_, err := hex.Decode(pk[:], []byte(strings.ToLower(s)))
	return pk, err == nil
}

// Read parses a signals file. A line that isn't a key is an error: a file
// cut short or mixed up is refused whole, and the last good set stays.
func Read(r io.Reader) ([][32]byte, error) {
	var out [][32]byte
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		pk, ok := ParseKey(line)
		if !ok {
			return nil, fmt.Errorf("line %d: not a hex pubkey", n)
		}
		out = append(out, pk)
	}
	return out, sc.Err()
}

func ReadFile(path string) ([][32]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// WriteFile replaces path atomically (temp file and rename in its
// directory), sorted, so a reader never sees half a file.
func WriteFile(path string, pks [][32]byte, header string) error {
	lines := make([]string, len(pks))
	for i, pk := range pks {
		lines[i] = hex.EncodeToString(pk[:])
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp)
	if header != "" {
		fmt.Fprintf(w, "# %s\n", header)
	}
	for _, l := range lines {
		w.WriteString(l)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Store holds the current Set and reloads the file when its mtime or size
// changes. A file that can't be read leaves the last good set in place;
// before the first good load the set is empty (every stranger needs a
// lookup: the rule fails closed, like the tiers).
type Store struct {
	path string
	cur  atomic.Pointer[Set]

	mu       sync.Mutex
	mtime    time.Time
	size     int64
	lastErr  string
	Loaded   atomic.Bool
	LoadedAt atomic.Int64 // unix seconds of the last good load
}

func NewStore(path string) *Store { return &Store{path: path} }

func (s *Store) Set() *Set { return s.cur.Load() }

// Reload reports whether a new set is in place.
func (s *Store) Reload() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Stat(s.path)
	if err != nil {
		s.logErr("signals file unreadable, keeping last good", err)
		return false
	}
	if fi.ModTime().Equal(s.mtime) && fi.Size() == s.size {
		return false
	}
	pks, err := ReadFile(s.path)
	if err != nil {
		s.logErr("signals file rejected, keeping last good", err)
		return false
	}
	s.mtime, s.size, s.lastErr = fi.ModTime(), fi.Size(), ""
	set := NewSet(pks)
	s.cur.Store(set)
	s.Loaded.Store(true)
	s.LoadedAt.Store(time.Now().Unix())
	slog.Info("signals loaded", "keys", set.Len())
	return true
}

func (s *Store) logErr(msg string, err error) {
	if s.lastErr != err.Error() {
		slog.Error(msg, "path", s.path, "err", err)
	}
	s.lastErr = err.Error()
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
