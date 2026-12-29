package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nix-relay/relay-policy/signals"
)

type Options struct {
	File, Socket string
	Strfry       []string // command and its config flag; nil = no scans
	ScanEvery    time.Duration
	Indexers     []string
	ZapRelays    []string
	BatchWait    time.Duration
	BatchMax     int
	RetryAfter   time.Duration
	Timeout      time.Duration
	MetricsFile  string
}

// Service holds the key set and writes it out on change.
type Service struct {
	o Options

	mu    sync.Mutex
	known map[[32]byte]bool
	tried map[[32]byte]time.Time

	// query asks one relay (overridable in tests).
	query func(ctx context.Context, url string, filter map[string]any) ([]Event, error)
	// scan runs `strfry scan`, calling fn for each event (overridable in
	// tests). Streamed: a full scan of zap receipts is too big to hold.
	scan func(ctx context.Context, filter map[string]any, fn func(*Event)) error

	received, lookedUp, found, dropped atomic.Int64
	lastScan, lastScanKeys             atomic.Int64
}

func New(o Options) (*Service, error) {
	s := &Service{o: o, known: map[[32]byte]bool{}, tried: map[[32]byte]time.Time{}}
	s.query = queryRelay
	s.scan = s.strfryScan
	pks, err := signals.ReadFile(o.File)
	switch {
	case err == nil:
		for _, pk := range pks {
			s.known[pk] = true
		}
		slog.Info("signals file read", "keys", len(pks))
	case errors.Is(err, os.ErrNotExist):
		slog.Info("no signals file yet", "path", o.File)
	default:
		// Refuse to start over a file we can't read: rewriting it would
		// drop every key that the lookups found.
		return nil, fmt.Errorf("%s: %w", o.File, err)
	}
	return s, nil
}

func (s *Service) Run(ctx context.Context) error {
	if s.o.MetricsFile != "" {
		go s.writeMetricsEvery(ctx, 30*time.Second)
	}
	if len(s.o.Strfry) > 0 {
		go func() {
			for {
				s.scanAll(ctx)
				select {
				case <-ctx.Done():
					return
				case <-time.After(s.o.ScanEvery):
				}
			}
		}()
	} else if err := s.save(); err != nil { // give the plugin a file to load
		return err
	}
	if s.o.Socket == "" {
		<-ctx.Done()
		return nil
	}
	os.Remove(s.o.Socket)
	conn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: s.o.Socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	go func() { <-ctx.Done(); conn.Close() }()
	keys := make(chan [32]byte, 4096)
	go s.batcher(ctx, keys)
	buf := make([]byte, 256)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		pk, ok := signals.ParseKey(strings.TrimSpace(string(buf[:n])))
		if !ok {
			continue
		}
		s.received.Add(1)
		select {
		case keys <- pk:
		default:
			s.dropped.Add(1)
		}
	}
}

// batcher gathers keys for BatchWait (or BatchMax of them) and looks them up.
func (s *Service) batcher(ctx context.Context, in <-chan [32]byte) {
	for {
		var batch [][32]byte
		var timer <-chan time.Time
	gather:
		for {
			select {
			case <-ctx.Done():
				return
			case pk := <-in:
				if !s.wanted(pk) {
					continue
				}
				batch = append(batch, pk)
				if timer == nil {
					timer = time.After(s.o.BatchWait)
				}
				if len(batch) >= s.o.BatchMax {
					break gather
				}
			case <-timer:
				break gather
			}
		}
		s.lookup(ctx, batch)
	}
}

// wanted: not known, and not tried within RetryAfter (a refused bot retries
// at once; each key costs one lookup per RetryAfter). Marks it tried.
func (s *Service) wanted(pk [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known[pk] {
		return false
	}
	now := time.Now()
	if t, ok := s.tried[pk]; ok && now.Sub(t) < s.o.RetryAfter {
		return false
	}
	if len(s.tried) > 100_000 {
		for k, t := range s.tried {
			if now.Sub(t) >= s.o.RetryAfter {
				delete(s.tried, k)
			}
		}
	}
	s.tried[pk] = now
	return true
}

// lookup asks the relay's database, the indexers (10002) and the zap relays
// (9735 #P), all at once, and adds the keys any of them vouches for.
func (s *Service) lookup(ctx context.Context, batch [][32]byte) {
	if len(batch) == 0 {
		return
	}
	s.lookedUp.Add(int64(len(batch)))
	want := map[string]bool{}
	hexes := make([]string, len(batch))
	for i, pk := range batch {
		hexes[i] = fmt.Sprintf("%x", pk)
		want[hexes[i]] = true
	}
	lists := map[string]any{"kinds": []int{10002}, "authors": hexes, "limit": len(hexes)}
	zaps := map[string]any{"kinds": []int{9735}, "#P": hexes, "limit": 5 * len(hexes)}

	var mu sync.Mutex
	found := map[string]string{} // key -> where
	var wg sync.WaitGroup
	ask := func(where string, f func() ([]Event, error)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			evs, err := f()
			if err != nil {
				slog.Warn("lookup source failed", "source", where, "err", err)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, k := range vouched(evs, want) {
				if _, ok := found[k]; !ok {
					found[k] = where
				}
			}
		}()
	}
	if len(s.o.Strfry) > 0 {
		ask("db", func() ([]Event, error) { return s.scanBoth(ctx, lists, zaps) })
	}
	qctx, cancel := context.WithTimeout(ctx, s.o.Timeout)
	defer cancel()
	for _, u := range s.o.Indexers {
		ask(u, func() ([]Event, error) { return s.query(qctx, u, lists) })
	}
	for _, u := range s.o.ZapRelays {
		ask(u, func() ([]Event, error) { return s.query(qctx, u, zaps) })
	}
	wg.Wait()

	var add [][32]byte
	for k, where := range found {
		pk, _ := signals.ParseKey(k)
		add = append(add, pk)
		slog.Info("signal found", "pubkey", k, "source", where)
	}
	s.found.Add(int64(len(add)))
	slog.Info("lookup", "keys", len(batch), "found", len(add))
	if s.add(add) > 0 {
		if err := s.save(); err != nil {
			slog.Error("signals file", "err", err)
		}
	}
}

func (s *Service) scanBoth(ctx context.Context, a, b map[string]any) ([]Event, error) {
	var evs []Event
	keep := func(e *Event) { evs = append(evs, *e) }
	err1 := s.scan(ctx, a, keep)
	err2 := s.scan(ctx, b, keep)
	return evs, errors.Join(err1, err2)
}

// vouched are the keys in want (all of them when want is nil) that evs show
// a signal for: the author of a relay list, the sender of a zap receipt.
// Events from other relays are checked for a valid id and signature.
func vouched(evs []Event, want map[string]bool) []string {
	var out []string
	for i := range evs {
		e := &evs[i]
		var k string
		switch e.Kind {
		case 10002:
			k = e.Pubkey
		case 9735:
			k = zapSender(e)
		}
		k = strings.ToLower(k)
		if k == "" || (want != nil && !want[k]) {
			continue
		}
		if _, ok := signals.ParseKey(k); ok {
			out = append(out, k)
		}
	}
	return out
}

// scanAll seeds the set from everything the relay holds.
func (s *Service) scanAll(ctx context.Context) {
	start := time.Now()
	var add [][32]byte
	for _, kind := range []int{10002, 9735} {
		err := s.scan(ctx, map[string]any{"kinds": []int{kind}}, func(e *Event) {
			for _, k := range vouched([]Event{*e}, nil) {
				pk, _ := signals.ParseKey(k)
				add = append(add, pk)
			}
		})
		if err != nil {
			// Keep what was read: every key in it is genuine.
			slog.Error("scan failed", "kind", kind, "err", err)
		}
	}
	n := s.add(add)
	s.lastScan.Store(time.Now().Unix())
	s.lastScanKeys.Store(int64(len(add)))
	slog.Info("scan", "keys", len(add), "new", n, "took", time.Since(start).Round(time.Millisecond))
	if err := s.save(); err != nil {
		slog.Error("signals file", "err", err)
	}
}

func (s *Service) add(pks [][32]byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, pk := range pks {
		if !s.known[pk] {
			s.known[pk] = true
			n++
		}
	}
	return n
}

func (s *Service) save() error {
	s.mu.Lock()
	pks := make([][32]byte, 0, len(s.known))
	for pk := range s.known {
		pks = append(pks, pk)
	}
	s.mu.Unlock()
	return signals.WriteFile(s.o.File, pks, "relay-signals: keys with a relay list (10002) or a zap sent (9735 P)")
}

// strfryScan runs `strfry scan FILTER` and keeps the kinds and tags it needs.
// The scan only reads; LMDB lets it run beside the relay.
func (s *Service) strfryScan(ctx context.Context, filter map[string]any, fn func(*Event)) error {
	f, _ := json.Marshal(filter)
	timeout := s.o.Timeout
	if _, ok := filter["authors"]; !ok {
		if _, ok := filter["#P"]; !ok {
			timeout = time.Hour // a full scan of every relay list or receipt
		}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := append(append([]string{}, s.o.Strfry[1:]...), "scan", string(f))
	cmd := exec.CommandContext(ctx, s.o.Strfry[0], args...)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			e.Content = "" // not needed; receipts' descriptions are in tags
			fn(&e)
		}
	}
	err = errors.Join(sc.Err(), cmd.Wait())
	if err != nil {
		err = fmt.Errorf("strfry scan: %w: %s", err, lastLine(stderr.String()))
	}
	return err
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func (s *Service) writeMetricsEvery(ctx context.Context, every time.Duration) {
	for {
		s.writeMetrics()
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (s *Service) writeMetrics() {
	s.mu.Lock()
	keys := len(s.known)
	s.mu.Unlock()
	var b strings.Builder
	fmt.Fprintln(&b, "# HELP relay_signals_keys Keys with a relay list or a zap sent, in the signals file.")
	fmt.Fprintln(&b, "# TYPE relay_signals_keys gauge")
	fmt.Fprintf(&b, "relay_signals_keys %d\n", keys)
	fmt.Fprintln(&b, "# HELP relay_signals_keys_total Keys handled by the lookup: received from the plugin, dropped (queue full), looked up, found.")
	fmt.Fprintln(&b, "# TYPE relay_signals_keys_total counter")
	for _, m := range []struct {
		name string
		v    *atomic.Int64
	}{{"received", &s.received}, {"dropped", &s.dropped}, {"looked_up", &s.lookedUp}, {"found", &s.found}} {
		fmt.Fprintf(&b, "relay_signals_keys_total{stage=%q} %d\n", m.name, m.v.Load())
	}
	if t := s.lastScan.Load(); t > 0 {
		fmt.Fprintln(&b, "# TYPE relay_signals_last_scan_timestamp_seconds gauge")
		fmt.Fprintf(&b, "relay_signals_last_scan_timestamp_seconds %d\n", t)
		fmt.Fprintln(&b, "# TYPE relay_signals_last_scan_keys gauge")
		fmt.Fprintf(&b, "relay_signals_last_scan_keys %d\n", s.lastScanKeys.Load())
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.o.MetricsFile), ".relay-signals-*.prom")
	if err == nil {
		tmp.WriteString(b.String())
		tmp.Chmod(0o644)
		tmp.Close()
		if err = os.Rename(tmp.Name(), s.o.MetricsFile); err != nil {
			os.Remove(tmp.Name())
		}
	}
	if err != nil {
		slog.Error("metrics file", "err", err)
	}
}
