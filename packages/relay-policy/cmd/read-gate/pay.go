package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"nix-relay/relay-policy/cashu"
)

// Paying for metered kinds, over the websocket (docs/ecash.md):
//
//	["PAY"]              -> ["PAY-TERMS", {...}]
//	["PAY", "cashuB..."] -> ["PAY-OK", {...}] or ["PAY-ERROR", {...}]
//
// The token is the receipt. Whoever sends one that was paid here before
// draws on what is left of it, so a dropped connection, a lost answer and a
// second device are all the same case: send the token again.

const (
	// maxCredits is how many tokens one connection can draw on at a time.
	maxCredits = 10
	saveEvery  = 5 * time.Minute
	// codeNotNeeded: nothing is charged for, so no money is taken.
	codeNotNeeded = "payment-not-needed"
)

// credit is what is left of one token. Bytes are held when queued for a
// client and spent once written to it, so those a dropped connection never
// got aren't charged.
type credit struct {
	key    string // cashu.Token.Key
	bought int64
	sats   uint64
	at     time.Time
	left   atomic.Int64
	held   atomic.Int64
	dirty  *atomic.Bool // the ledger's
}

// available may be below zero: the event that uses up a credit goes out whole.
func (cr *credit) available() int64 { return cr.left.Load() - cr.held.Load() }

// settle ends a hold; nil for a frame nobody pays for.
func (cr *credit) settle(n int, sent bool) {
	if cr == nil {
		return
	}
	if sent {
		cr.left.Add(-int64(n))
		cr.dirty.Store(true)
	}
	cr.held.Add(-int64(n))
}

// left is the connection's credit in bytes; c.mu must be held.
func (c *conn) left() int64 {
	var sum int64
	for _, cr := range c.credits {
		sum += max(0, cr.available())
	}
	return sum
}

// hold sets n bytes of the connection's credit aside, from its oldest token
// with any left; nil when none has. c.mu must be held.
func (c *conn) hold(n int) *credit {
	for _, cr := range c.credits {
		if cr.available() > 0 {
			cr.held.Add(int64(n))
			return cr
		}
	}
	return nil
}

// pay answers a PAY message.
func (c *conn) pay(ctx context.Context, args []json.RawMessage) {
	cfg, l := c.g.cfg.Metered, c.g.ledger
	c.mu.Lock()
	c.credits = slices.DeleteFunc(c.credits, func(cr *credit) bool { return cr.left.Load() <= 0 })
	tiered, left, held := c.tiered, c.left(), len(c.credits)
	c.mu.Unlock()
	fail := func(err error) {
		var e *cashu.Error
		if !errors.As(err, &e) {
			e = &cashu.Error{Code: cashu.CodeFailed, Message: "internal error", Err: err}
		}
		c.g.metrics.payment(e.Code)
		if e.Err != nil {
			slog.Warn("payment", "result", e.Code, "err", e.Err)
		}
		c.send(mustJSON([]any{"PAY-ERROR", map[string]string{"code": e.Code, "message": e.Message}}))
	}
	switch {
	case l == nil:
		fail(&cashu.Error{Code: codeNotNeeded, Message: "this relay isn't charging for anything now"})
		return
	case tiered:
		fail(&cashu.Error{Code: codeNotNeeded, Message: "your key isn't charged for anything here"})
		return
	case len(args) == 0:
		c.send(mustJSON([]any{"PAY-TERMS", map[string]any{
			"kinds": cfg.Kinds, "metric": "bytes", "step_size": cfg.BytesPerSat,
			"price_per_step": []string{"cashu", "1", "sat", l.mint.URL}, "left": left,
		}}))
		return
	case held >= maxCredits:
		fail(&cashu.Error{Code: cashu.CodeRateLimited, Message: "this connection has several tokens to use up first; the token was not spent"})
		return
	}
	var raw string
	json.Unmarshal(args[0], &raw)
	t, err := cashu.Decode(raw)
	var cr *credit
	if err == nil {
		cr = l.find(t.Key())
	}
	if cr != nil && cr.left.Load() <= 0 { // what the mint says once save forgets it
		fail(&cashu.Error{Code: cashu.CodeSpent, Message: "this token is used up"})
		return
	}
	result := "resumed" // not held up by payments that failed
	if cr == nil {
		result = "ok"
		if ok, retry := l.failed.admit(c.addrKey, c.g.now()); !ok {
			fail(&cashu.Error{Code: cashu.CodeRateLimited, Message: fmt.Sprintf("too many failed payments (retry in %s)", retry)})
			return
		}
		if err == nil {
			cr, err = l.buy(ctx, t)
		}
		if err != nil {
			l.failed.take(c.addrKey, 1, c.g.now())
			fail(err)
			return
		}
	}
	c.mu.Lock()
	if !slices.Contains(c.credits, cr) {
		c.credits = append(c.credits, cr)
	}
	c.mu.Unlock()
	c.g.metrics.payment(result)
	c.send(mustJSON([]any{"PAY-OK", map[string]int64{"allotment": cr.bought, "left": max(0, cr.available())}}))
	c.restoreAll(ctx)
}

// ledger is the credit bought here, by token. In StateDir:
//
//   - credits.json, what is left of each token: written at each purchase, at
//     most saveEvery after a change, and at exit. A crash gives back what was
//     spent since.
//   - tokens.txt, the money: one cashuB token per line, for the operator to
//     take. It is opened anew for each line, so it can be moved away.
type ledger struct {
	mint     *cashu.Mint
	perSat   int64
	dir      string
	now      func() time.Time
	received func(sats uint64) // for metrics
	// failed limits payments that fail, per address (all of Tor is one):
	// about 5 at once, then one a minute.
	failed *buckets
	dirty  atomic.Bool

	mu      sync.Mutex
	credits map[string]*credit
	buying  map[string]chan struct{} // closed when done
	unsaved []string                 // tokens that aren't in tokens.txt yet
	closed  bool

	saving sync.Mutex // held while writing credits.json
}

type savedCredit struct {
	Left   int64     `json:"left"`
	Bought int64     `json:"bought"`
	Sats   uint64    `json:"sats"`
	At     time.Time `json:"at"`
}

// openLedger reads the credit bought before.
func openLedger(cfg *MeteredConfig, now func() time.Time, received func(sats uint64)) (*ledger, error) {
	l := &ledger{mint: cashu.NewMint(cfg.Mint), perSat: cfg.BytesPerSat, dir: cfg.StateDir, now: now, received: received,
		failed: newBuckets("", 5, 1), credits: map[string]*credit{}, buying: map[string]chan struct{}{}}
	path := filepath.Join(l.dir, "credits.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return l, l.save() // so that a folder we can't write to shows now
	}
	if err != nil {
		return nil, err
	}
	saved := map[string]savedCredit{}
	if err := json.Unmarshal(data, &saved); err != nil {
		// Better to lose balances than to keep the relay down over them.
		slog.Error("credits.json is broken, starting without the credit in it; kept as credits.json.bad", "err", err)
		if err := os.Rename(path, path+".bad"); err != nil {
			return nil, err
		}
		clear(saved)
	}
	for key, s := range saved {
		cr := &credit{key: key, bought: s.Bought, sats: s.Sats, at: s.At, dirty: &l.dirty}
		cr.left.Store(s.Left)
		l.credits[key] = cr
	}
	return l, l.save()
}

func (l *ledger) find(key string) *credit {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.credits[key]
}

// outstanding is all the credit not used yet, in bytes.
func (l *ledger) outstanding() (tokens int, bytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, cr := range l.credits {
		if n := cr.left.Load(); n > 0 {
			tokens++
			bytes += n
		}
	}
	return tokens, bytes
}

// buy takes a token's money and makes a credit of it.
func (l *ledger) buy(ctx context.Context, t *cashu.Token) (*credit, error) {
	key := t.Key()
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, &cashu.Error{Code: cashu.CodeFailed, Message: "the relay is restarting; the token was not spent, send it again"}
	}
	if done := l.buying[key]; done != nil { // sent twice at once
		l.mu.Unlock()
		<-done
		if cr := l.find(key); cr != nil {
			return cr, nil
		}
		return nil, &cashu.Error{Code: cashu.CodeRateLimited, Message: "this token is being paid already; send it again"}
	}
	done := make(chan struct{})
	l.buying[key] = done
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.buying, key)
		l.mu.Unlock()
		close(done)
	}()

	ours, err := l.mint.Receive(ctx, t)
	if err != nil {
		return nil, err
	}
	sats := ours.Amount()
	cr := &credit{key: key, bought: int64(sats) * l.perSat, sats: sats, at: l.now().UTC(), dirty: &l.dirty}
	cr.left.Store(cr.bought)
	line, err := ours.Encode()
	if err != nil {
		slog.Error("a payment was received but can't be written down", "sats", sats, "err", err)
	}
	l.mu.Lock()
	if line != "" {
		l.unsaved = append(l.unsaved, line)
	}
	l.keepTokens()
	l.credits[key] = cr
	l.mu.Unlock()
	if err := l.save(); err != nil {
		slog.Error("credits.json", "err", err)
	}
	l.received(sats)
	slog.Info("payment", "result", "ok", "sats", sats, "bytes", cr.bought)
	return cr, nil
}

// keepTokens appends unsaved tokens to tokens.txt; those it can't write wait
// for the next try. l.mu must be held.
func (l *ledger) keepTokens() {
	if len(l.unsaved) == 0 {
		return
	}
	err := func() error {
		f, err := os.OpenFile(filepath.Join(l.dir, "tokens.txt"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		for len(l.unsaved) > 0 {
			if n, err := f.WriteString(l.unsaved[0] + "\n"); err != nil {
				if n > 0 {
					l.unsaved[0] = "\n" + l.unsaved[0] // after half a line
				}
				return err
			}
			l.unsaved = l.unsaved[1:]
		}
		return f.Sync()
	}()
	if err != nil {
		slog.Error("tokens.txt: money received is only in memory", "tokens", len(l.unsaved), "err", err)
	}
}

// save writes credits.json, without the credits that are used up. Their
// tokens are then unknown here, and the mint calls them spent.
//
// TODO: unused credit never expires, so the file only grows.
func (l *ledger) save() error {
	l.saving.Lock()
	defer l.saving.Unlock()
	l.dirty.Store(false)
	l.mu.Lock()
	l.keepTokens()
	out := map[string]savedCredit{}
	for key, cr := range l.credits {
		left := cr.left.Load()
		if left <= 0 {
			delete(l.credits, key)
			continue
		}
		out[key] = savedCredit{Left: left, Bought: cr.bought, Sats: cr.sats, At: cr.at}
	}
	l.mu.Unlock()
	data, _ := json.MarshalIndent(out, "", " ")
	err := writeAtomic(filepath.Join(l.dir, "credits.json"), data)
	if err != nil {
		l.dirty.Store(true)
	}
	return err
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(append(data, '\n'))
	if err := cmp.Or(werr, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (l *ledger) run() {
	go l.failed.sweep(time.Minute, l.now)
	for range time.Tick(saveEvery) {
		l.mu.Lock()
		pending := len(l.unsaved) > 0
		l.mu.Unlock()
		if !l.dirty.Load() && !pending {
			continue
		}
		if err := l.save(); err != nil {
			slog.Error("credits.json", "err", err)
		}
	}
}

// close lets payments under way finish, takes no more, and saves.
func (l *ledger) close() error {
	l.mu.Lock()
	l.closed = true
	var wait []chan struct{}
	for _, done := range l.buying {
		wait = append(wait, done)
	}
	l.mu.Unlock()
	for _, done := range wait {
		<-done // the mint has a time limit
	}
	return l.save()
}
