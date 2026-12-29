package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"nix-relay/relay-policy/nostrauth"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

const (
	// Those that name the web of trust go out with tiers.Config's LookupHint
	// after them.
	//
	// Unauthenticated connections get auth-required, which clients answer by
	// AUTHing and resubscribing; AUTHed keys outside the allowed tiers get
	// restricted.
	firehoseAuth       = "auth-required: live subscriptions to every kind need AUTH from this relay's web of trust; to sync, use NIP-77 negentropy"
	firehoseRestricted = "restricted: live subscriptions to every kind are for this relay's web of trust; to sync, use NIP-77 negentropy"
	// Over the bulk budget (%s is the wait). As with firehoses, a client
	// that holds a key answers auth-required by AUTHing and retrying, so
	// members get through; a stranger's AUTH doesn't help.
	bulkAuth    = "auth-required: bulk reads of this relay's history are limited without AUTH from its web of trust (retry in %s); to sync, use NIP-77 negentropy"
	bulkLimited = "rate-limited: bulk reads of this relay's history are limited outside its web of trust (retry in %s); to sync, use NIP-77 negentropy"
	// Anonymous REQs for every kind (with RefuseAnonymousAll): no ordinary
	// client sends them, pollers and dumpers do.
	anonAllAuth = "auth-required: reading every kind at once needs AUTH; to sync, use NIP-77 negentropy"
	// On the Tor listener every read (REQ, NEG-OPEN) needs AUTH; with
	// RequireTier, AUTH as a key of the web of trust.
	torAuth           = "auth-required: reading this relay over Tor needs AUTH"
	torAuthTier       = "auth-required: reading this relay over Tor needs AUTH from its web of trust"
	torRestricted     = "restricted: reading this relay over Tor is for its web of trust"
	upstreamRead      = 64 << 20  // strfry's frames are events and notices
	upstreamBuf       = 4 << 10   // read buffer kept between strfry's frames, per connection
	defaultMaxMessage = 128 << 10 // strfry's relay.maxWebsocketPayloadSize default
	pingEvery         = 45 * time.Second
)

// Gate proxies client websockets to strfry.
type Gate struct {
	cfg        *Config
	torHosts   []string // Hosts and the onion's, for AUTH on the Tor listener
	limits     []Limits
	store      *tiers.Store
	sliceTags  map[string]bool
	bulk       *buckets // nil: no bulk budget
	meterKinds map[int]bool
	ledger     *ledger // nil: nothing is charged for
	slots      *slots  // nil: no cap on connections
	metrics    *metrics
	now        func() time.Time
	// probationTime is the constant, but for tests.
	probationTime time.Duration
}

func NewGate(cfg *Config, limits []Limits, store *tiers.Store) *Gate {
	slice := map[string]bool{}
	for _, k := range cfg.SliceTags {
		slice[k] = true
	}
	g := &Gate{cfg: cfg, limits: limits, store: store, sliceTags: slice, metrics: newMetrics(cfg.DryRun, cfg.Bulk, cfg.Tor, cfg.Metered, cfg.Shed), now: time.Now, probationTime: probationTime}
	if cfg.Connections != nil {
		g.slots = newSlots(cfg.Connections)
		g.metrics.slots = g.slots
	}
	if cfg.Tor != nil {
		g.torHosts = append(append([]string{}, cfg.Hosts...), cfg.Tor.Hosts...)
	}
	if cfg.Bulk != nil {
		g.bulk = newBuckets("bulk", cfg.Bulk.BurstBytes, cfg.Bulk.PerMinuteBytes)
		g.metrics.bulkStats = func() (int, int) { return g.bulk.stats(g.now()) }
	}
	if cfg.Metered != nil {
		g.meterKinds = map[int]bool{}
		for _, k := range cfg.Metered.Kinds {
			g.meterKinds[k] = true
		}
	}
	if cfg.SnapshotFile != "" {
		g.metrics.store = store
		g.metrics.now = func() time.Time { return g.now() }
	}
	return g
}

// startLedger reads the credit bought so far, and takes payments from then
// on. Not in a dry run, which charges for nothing.
func (g *Gate) startLedger() error {
	if g.cfg.Metered == nil || g.cfg.Metered.DryRun {
		return nil
	}
	l, err := openLedger(g.cfg.Metered, func() time.Time { return g.now() }, g.metrics.received)
	if err != nil {
		return fmt.Errorf("metered: stateDir: %w", err)
	}
	g.ledger, g.metrics.outstanding = l, l.outstanding
	return nil
}

// conn is one client connection and its upstream twin.
type conn struct {
	g         *Gate
	client    *websocket.Conn
	out       *outbox // frames for client; only writeLoop writes them
	up        *websocket.Conn
	ip        string
	challenge string
	// tor: the connection came in on the Tor listener.
	tor bool
	// writeUp: on the Tor listener, a second upstream connection for the
	// EVENTs of an AUTHed client, dialed with that key's torAddr in the
	// real IP header, so strfry's write policy meters each key on its own
	// rather than every Tor client as one 127.0.0.1. writeKey is the key it
	// was dialed for. Only clientLoop touches them.
	writeUp  *websocket.Conn
	writeKey string

	// upMu is held while a client's frame is looked at and passed on, and by
	// restore. Taken before mu; upstreamLoop never waits for it.
	upMu sync.Mutex

	class atomic.Pointer[string] // "anonymous" until AUTH, then a tier name or "stranger"
	mu    sync.Mutex
	// slot is what the connection counts as under the connection cap;
	// expired: its probation ran out.
	slot    slotState
	expired bool
	slotKey string // the address's cooldown, "" for none
	// firehose may keep live unscoped subscriptions (set on AUTH).
	firehose bool
	pubkey   string
	tiered   bool // the AUTHed key is in a tier
	// reads counts REQs and NEG-OPENs; authAt is reads when AUTH succeeded
	// (-1 until then), so the close can tell whether a client AUTHs before
	// reading, after, or never. torRefused: reads over Tor refused for
	// want of AUTH (or that would be, in dry run).
	reads, authAt, torRefused int
	// asked: read-gate sent this connection CLOSED auth-required;
	// answered: a valid AUTH came after it.
	asked, answered bool
	// bulkKey is the bulk budget this connection draws on: its address
	// until a tiered key AUTHs. bulkExempt: the tier has none.
	bulkKey    string
	bulkExempt bool
	// addrKey is its address as ipKey has it, "tor" for every Tor client.
	// Set once.
	addrKey string
	// credits are the tokens it draws on for metered kinds, oldest first;
	// told: it has been told how to pay.
	credits []*credit
	told    bool
	// anonAllLogged: an anonymous REQ for every kind was logged (once per
	// connection; the metric counts them all).
	anonAllLogged bool
	// watch: unscoped subscriptions (historic, kinds, all) waiting for
	// EOSE, whose stored events count toward the bulk budget.
	// ended: subscriptions we closed upstream, whose late frames are
	// dropped. live: firehoses (kinds, all) past EOSE that stay open, whose
	// events are counted.
	watch map[string]watched
	ended map[string]bool
	live  map[string]liveSub
	// metered: subscriptions that could get a metered kind.
	// held: bytes of REQs in it to restore (strip.go).
	metered map[string]meteredSub
	held    int
	// caughtUp: with Shed, subscriptions past EOSE, whose ephemeral events
	// may be shed.
	caughtUp map[string]bool
	// subs has every id in the maps above, at most maxSubs (subs.go): true
	// once strfry has answered it, or it was ended here.
	subs map[string]bool
	// shedLogged: only upstreamLoop touches it.
	shedLogged bool
	// peek is set while watch, ended or live is non-empty: only then, or
	// with Shed or Metered, are upstream frames parsed at all.
	peek atomic.Bool
}

type watched struct {
	scope, filters string // filters: for the log
	cut            bool   // dry run: already counted as over the bulk budget
}

// liveSub: outcome is "kept", or "ended" in dry run.
type liveSub struct{ scope, outcome string }

// setPeek updates peek; c.mu must be held.
func (c *conn) setPeek() {
	c.peek.Store(len(c.watch)+len(c.ended)+len(c.live) > 0)
}

// ServeHTTP serves the main listener, behind Caddy.
func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) { g.serve(w, r, false) }

// serve proxies one client websocket. tor: it came in on the Tor listener,
// where every client is the local tor daemon and any real-IP header is the
// client's own invention, so it is ignored and none is passed on (strfry
// sees 127.0.0.1, as it did with the onion mapped straight to it). Once a
// Tor client AUTHs, its EVENTs go over a second upstream connection with
// an address made from its key (writeConn).
func (g *Gate) serve(w http.ResponseWriter, r *http.Request, tor bool) {
	ip := "tor"
	if !tor {
		ip = clientIP(r, g.cfg.RealIPHeader)
	}
	slot, slotKey := slotOutsider, ""
	if g.slots != nil {
		if !tor {
			slotKey = ipKey(ip)
		}
		var ok bool
		if slot, ok = g.slots.admit(slotKey, g.now()); !ok {
			refuseFull(w)
			return
		}
	}
	var c *conn // nil until strfry has answered
	defer func() {
		if g.slots == nil {
			return
		}
		expired := false
		if c != nil {
			c.mu.Lock()
			slot, expired = c.slot, c.expired
			c.mu.Unlock()
		} else if slot == slotProbation {
			slotKey = "" // the client had no chance to AUTH
		}
		g.slots.release(slotKey, slot, expired, g.now())
	}()
	client, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // any web client may connect
		// Shared compressors: context takeover would hold ~1 MB per connection.
		CompressionMode: websocket.CompressionNoContextTakeover,
	})
	if err != nil {
		return
	}
	client.SetReadLimit(cmp.Or(g.cfg.MaxMessage, defaultMaxMessage))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	hdr := http.Header{}
	if g.cfg.RealIPHeader != "" && ip != "" && !tor {
		hdr.Set(g.cfg.RealIPHeader, ip)
	}
	up, _, err := websocket.Dial(ctx, g.cfg.Upstream, &websocket.DialOptions{HTTPHeader: hdr, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		slog.Error("upstream dial", "err", err)
		client.Close(websocket.StatusTryAgainLater, "relay unavailable")
		return
	}
	up.SetReadLimit(upstreamRead)

	limit := outboxBytes
	if g.cfg.Shed != nil {
		limit += int(g.cfg.Shed.QueueBytes)
	}
	c = &conn{g: g, slot: slot, slotKey: slotKey, client: client, out: newOutbox(limit), up: up, ip: ip, challenge: newChallenge(), tor: tor, authAt: -1, watch: map[string]watched{}, ended: map[string]bool{}, live: map[string]liveSub{}, metered: map[string]meteredSub{}, caughtUp: map[string]bool{}, subs: map[string]bool{}}
	c.bulkKey = ipKey(ip)
	if tor {
		c.bulkKey = "tor" // one budget for every Tor client
	}
	c.addrKey = c.bulkKey
	anon := "anonymous"
	c.class.Store(&anon)
	g.metrics.connOpen(anon, tor)
	defer func() { c.closeStats(r) }()

	c.send(mustJSON([]any{"AUTH", c.challenge}))

	done := make(chan struct{}, 3)
	go func() { c.clientLoop(ctx); done <- struct{}{} }()
	// When strfry closes, what it sent before that still goes out: writeLoop
	// ends after the last frame.
	go func() { c.upstreamLoop(ctx); c.out.finish() }()
	go func() { c.writeLoop(ctx); done <- struct{}{} }()
	go func() { c.pingLoop(ctx); done <- struct{}{} }()
	if slot == slotProbation {
		go c.probationLoop(ctx) // closing the client ends clientLoop
	}
	<-done
	cancel()
	c.out.stop()
	client.Close(websocket.StatusNormalClosure, "")
	up.Close(websocket.StatusNormalClosure, "")
}

// closeStats records how the connection went with AUTH, at its end.
func (c *conn) closeStats(r *http.Request) {
	c.mu.Lock()
	reads, authAt, refused, asked, answered := c.reads, c.authAt, c.torRefused, c.asked, c.answered
	c.mu.Unlock()
	c.g.metrics.connClose(*c.class.Load(), c.tor)
	if asked {
		c.g.metrics.authAsked(c.tor, answered)
	}
	if !c.tor {
		return
	}
	auth := "idle"
	switch {
	case reads == 0:
	case authAt < 0:
		auth = "never"
	case authAt == 0:
		auth = "first"
	default:
		auth = "later"
	}
	c.g.metrics.torSession(auth)
	if reads > 0 {
		slog.Info("tor", "auth", auth, "class", *c.class.Load(), "reads", reads, "refused", refused,
			"origin", clip(r.Header.Get("Origin")), "ua", clip(r.Header.Get("User-Agent")), "dryRun", c.g.cfg.Tor.DryRun)
	}
}

func clip(s string) string {
	if len(s) > 100 {
		return s[:100] + "..."
	}
	return s
}

func newChallenge() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// clientIP takes the first address of the header Caddy sets.
func clientIP(r *http.Request, header string) string {
	if header != "" {
		if v := r.Header.Get(header); v != "" {
			ip, _, _ := strings.Cut(v, ",")
			return strings.TrimSpace(ip)
		}
	}
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

// closed answers sub with a CLOSED (or for negentropy, NEG-ERR) read-gate
// decided, noting an auth-required.
func (c *conn) closed(ctx context.Context, verb, sub, reason string) {
	if strings.HasPrefix(reason, "auth-required:") {
		c.mu.Lock()
		c.asked = true
		c.mu.Unlock()
	}
	c.send(mustJSON([]any{verb, sub, reason}))
}

// send queues a text frame for the client.
func (c *conn) send(msg []byte) bool {
	return c.out.put(frame{typ: websocket.MessageText, data: msg})
}

// writeLoop sends the client what is queued for it.
func (c *conn) writeLoop(ctx context.Context) {
	for {
		f, ok := c.out.take()
		if !ok {
			return
		}
		c.g.metrics.bytesOut(*c.class.Load(), len(f.data))
		err := c.client.Write(ctx, f.typ, f.data)
		f.credit.settle(len(f.data), err == nil)
		if err != nil {
			return
		}
	}
}

func (c *conn) pingLoop(ctx context.Context) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			err := c.client.Ping(pctx)
			cancel()
			if err != nil {
				return
			}
		}
	}
}

// clientLoop forwards the client's frames, looking at REQ, CLOSE and AUTH.
func (c *conn) clientLoop(ctx context.Context) {
	for {
		typ, data, err := c.client.Read(ctx)
		if err != nil {
			return
		}
		if c.pass(ctx, typ, data) != nil {
			return
		}
	}
}

// pass forwards one client frame, unless it is answered here.
func (c *conn) pass(ctx context.Context, typ websocket.MessageType, data []byte) error {
	c.upMu.Lock()
	defer c.upMu.Unlock()
	if typ == websocket.MessageText && c.inspect(ctx, data) {
		return nil
	}
	dst := c.up
	if c.tor && typ == websocket.MessageText {
		if verb, _ := head(data); verb == "EVENT" {
			if w := c.writeConn(ctx); w != nil {
				dst = w
			}
		}
	}
	return dst.Write(ctx, typ, data)
}

// writeConn is the upstream for a Tor client's EVENTs once it has AUTHed
// (nil before, or without a real IP header: the EVENT goes the usual way,
// from 127.0.0.1). A new AUTH with another key gets a new connection.
func (c *conn) writeConn(ctx context.Context) *websocket.Conn {
	if c.g.cfg.RealIPHeader == "" {
		return nil
	}
	c.mu.Lock()
	pk := c.pubkey
	c.mu.Unlock()
	if pk == "" {
		return nil
	}
	if c.writeUp != nil && c.writeKey == pk {
		return c.writeUp
	}
	if c.writeUp != nil {
		c.writeUp.Close(websocket.StatusNormalClosure, "")
		c.writeUp = nil
	}
	hdr := http.Header{}
	hdr.Set(c.g.cfg.RealIPHeader, torAddr(pk))
	w, _, err := websocket.Dial(ctx, c.g.cfg.Upstream, &websocket.DialOptions{HTTPHeader: hdr, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		slog.Error("upstream dial for tor writes", "err", err)
		return nil
	}
	w.SetReadLimit(upstreamRead)
	c.writeUp, c.writeKey = w, pk
	go c.forwardWrites(ctx, w)
	return w
}

// forwardWrites passes strfry's answers to EVENTs (OK, NOTICE) on a write
// connection back to the client. It ends when that connection closes,
// without ending the client's.
func (c *conn) forwardWrites(ctx context.Context, w *websocket.Conn) {
	for {
		typ, data, err := w.Read(ctx)
		if err != nil {
			return
		}
		if !c.out.put(frame{typ: typ, data: data}) {
			return
		}
	}
}

// torAddr is the address an AUTHed Tor key's EVENTs come from, as strfry
// and its write policy see them: one per key, in 240.0.0.0/4, which is
// reserved and never routed, so it can't be mistaken for a real client.
func torAddr(pubkey string) string {
	h := sha256.Sum256([]byte(strings.ToLower(pubkey)))
	return netip.AddrFrom4([4]byte{0xf0 | h[0]&0x0f, h[1], h[2], h[3]}).String()
}

// inspect looks at one client frame and reports whether it was handled
// here (not forwarded as it is).
func (c *conn) inspect(ctx context.Context, data []byte) bool {
	var msg []json.RawMessage
	if json.Unmarshal(data, &msg) != nil || len(msg) == 0 {
		return false // strfry answers malformed frames
	}
	var verb, sub string
	json.Unmarshal(msg[0], &verb)
	if verb == "PAY" && c.g.cfg.Metered != nil {
		c.pay(ctx, msg[1:])
		return true
	}
	if len(msg) < 2 {
		return false
	}
	switch verb {
	case "NEG-OPEN":
		if json.Unmarshal(msg[1], &sub) != nil {
			return false
		}
		if c.badSub(sub) {
			return true
		}
		c.mu.Lock()
		c.reads++
		c.mu.Unlock()
		return c.probationGate(ctx, "NEG-ERR", sub) || c.torGate(ctx, "NEG-ERR", sub, scopeNegentropy)
	case "REQ":
		if json.Unmarshal(msg[1], &sub) != nil {
			return false
		}
		if c.badSub(sub) {
			return true
		}
		scope := c.g.scope(msg[2:])
		class := *c.class.Load()
		c.g.metrics.req(class, scope)
		c.mu.Lock()
		c.reads++
		c.forget(sub)
		key, exempt, pubkey := c.bulkKey, c.bulkExempt, c.pubkey
		c.mu.Unlock()
		if c.probationGate(ctx, "CLOSED", sub) || c.torGate(ctx, "CLOSED", sub, scope) {
			return true
		}
		metered, refused := c.meterGate(ctx, sub, msg[2:])
		if refused {
			return true
		}
		if scope == scopeScoped {
			// Without either, nothing is remembered of it, nor its EOSE seen.
			if (c.g.cfg.Shed != nil || c.g.cfg.Metered != nil) && !c.track(ctx, sub) {
				return true
			}
			return c.meter(ctx, sub, metered, msg[2:])
		}
		if scope == scopeAll && pubkey == "" && c.g.bulk != nil && c.g.cfg.Bulk.RefuseAnonymousAll {
			dry := c.g.cfg.Bulk.DryRun
			c.g.metrics.anonAllRefused()
			c.mu.Lock()
			first := !c.anonAllLogged
			c.anonAllLogged = true
			c.mu.Unlock()
			if first {
				slog.Info("anonymous-all", "ip", c.ip, "sub", sub, "filters", filtersForLog(msg[2:]), "dryRun", dry)
			}
			if !dry {
				c.closed(ctx, "CLOSED", sub, anonAllAuth)
				return true
			}
		}
		cut := false // in dry run: counted here, not again while streaming
		if c.g.bulk != nil && !exempt {
			if ok, retry := c.g.bulk.admit(key, c.g.now()); !ok {
				c.g.metrics.bulkRefused(class, scope, "req")
				if !c.g.cfg.Bulk.DryRun {
					c.closed(ctx, "CLOSED", sub, bulkMessage(pubkey, retry)+c.g.cfg.LookupHint())
					return true
				}
				cut = true
			}
		}
		if !c.track(ctx, sub) {
			return true
		}
		c.mu.Lock()
		c.watch[sub] = watched{scope: scope, filters: filtersForLog(msg[2:]), cut: cut}
		c.setPeek()
		c.mu.Unlock()
		return c.meter(ctx, sub, metered, msg[2:])
	case "CLOSE":
		if json.Unmarshal(msg[1], &sub) == nil {
			c.mu.Lock()
			c.forget(sub)
			c.mu.Unlock()
		}
	case "AUTH":
		return c.auth(ctx, msg[1])
	}
	return false
}

// torGate refuses a read on the Tor listener from a connection that hasn't
// AUTHed (or, with RequireTier, AUTHed outside the tiers); true when it
// answered the client itself. In dry run it counts and lets it through.
func (c *conn) torGate(ctx context.Context, verb, sub, scope string) bool {
	if !c.tor {
		return false
	}
	t := c.g.cfg.Tor
	c.mu.Lock()
	pubkey, tiered := c.pubkey, c.tiered
	if pubkey != "" && (tiered || !t.RequireTier) {
		c.mu.Unlock()
		return false
	}
	c.torRefused++
	c.mu.Unlock()
	c.g.metrics.torRefused(*c.class.Load(), scope)
	if t.DryRun {
		return false
	}
	reason := torAuth
	switch {
	case pubkey != "":
		reason = torRestricted + c.g.cfg.LookupHint()
	case t.RequireTier:
		reason = torAuthTier + c.g.cfg.LookupHint()
	}
	c.closed(ctx, verb, sub, reason)
	return true
}

// auth answers an AUTH for our challenge; one for strfry's goes on to strfry.
func (c *conn) auth(ctx context.Context, raw json.RawMessage) bool {
	var peek struct {
		ID   string     `json:"id"`
		Tags [][]string `json:"tags"`
	}
	if json.Unmarshal(raw, &peek) != nil {
		return false
	}
	ours := false
	for _, t := range peek.Tags {
		if len(t) >= 2 && t[0] == "challenge" && t[1] == c.challenge {
			ours = true
		}
	}
	if !ours {
		return false
	}
	hosts := c.g.cfg.Hosts
	if c.tor {
		hosts = c.g.torHosts
	}
	ev, err := nostrauth.CheckAuth(raw, c.challenge, hosts, c.g.now())
	if err != nil {
		c.g.metrics.auth("invalid", c.tor)
		c.send(mustJSON([]any{"OK", peek.ID, false, "invalid: " + err.Error()}))
		return true
	}
	class, firehose, tiered, bulk := "stranger", false, false, false
	if pk, err := snapshot.ParsePubkey(ev.Pubkey); err == nil {
		if i, _ := c.g.store.Table().Lookup(pk); i >= 0 {
			class, firehose, tiered, bulk = c.g.limits[i].Name, c.g.limits[i].Firehose, true, c.g.limits[i].Bulk
		}
	}
	c.mu.Lock()
	c.pubkey, c.firehose, c.tiered = ev.Pubkey, firehose, tiered
	if c.g.slots != nil && !c.expired {
		c.slot = c.g.slots.authed(c.slotKey, c.slot, tiered, c.g.now())
	}
	if c.authAt < 0 {
		c.authAt = c.reads
	}
	if c.asked {
		c.answered = true
	}
	// Strangers' keys cost nothing to make, so they stay on the address's
	// budget; a tiered key has its own, or none.
	if tiered {
		c.bulkKey, c.bulkExempt = "pubkey "+ev.Pubkey, bulk
	}
	c.mu.Unlock()
	old := c.class.Swap(&class)
	c.g.metrics.reclass(*old, class)
	c.g.metrics.auth("ok", c.tor)
	c.send(mustJSON([]any{"OK", ev.ID, true, ""}))
	c.restoreAll(ctx)
	return true
}

// REQ scopes, in metrics and decisions, narrowest first. A REQ takes the
// broadest scope of its filters. kinds and all are firehoses once past EOSE;
// only all, the greediest, is ended. historic, kinds and all draw on the
// bulk budget until EOSE.
const (
	scopeScoped   = "scoped"   // every filter names something (an author, an id, a tag value)
	scopeHistoric = "historic" // not scoped, but every unscoped filter has an until in the past
	scopeKinds    = "kinds"    // a live unscoped filter, narrowed to some kinds or a category tag
	scopeAll      = "all"      // a live filter on every kind: the whole relay
	// NEG-OPEN, a negentropy sync: only the Tor listener looks at it.
	scopeNegentropy = "negentropy"
)

// scope classes a REQ's filters the way strfry reads them (src/filters.h):
// an empty ids, authors, kinds or tag list matches nothing, and any
// single-letter tag, either case, is an indexed filter. A tag scopes unless
// it is a slice tag (a category). A filter whose until is already past can't
// match anything new (barring backdated events), so it is no firehose; it is
// what history crawlers page with.
func (g *Gate) scope(filters []json.RawMessage) string {
	if len(filters) == 0 {
		return scopeAll
	}
	now := g.now().Unix()
	historic, kinds := false, false
	for _, f := range filters {
		var m map[string]json.RawMessage
		if json.Unmarshal(f, &m) != nil {
			continue // strfry will refuse it
		}
		scoped, sliced, never := false, false, false
		for k, v := range m {
			tag := len(k) == 2 && k[0] == '#'
			if k != "ids" && k != "authors" && k != "kinds" && !tag {
				continue
			}
			if isEmptyArray(v) {
				never = true
				break
			}
			switch {
			case k == "kinds" || g.sliceTags[k]:
				sliced = true
			default:
				scoped = true
			}
		}
		if never || scoped {
			continue // matches nothing, or names something
		}
		var until int64
		if v, has := m["until"]; has && json.Unmarshal(v, &until) == nil && until < now {
			historic = true
			continue
		}
		if sliced {
			kinds = true
			continue
		}
		return scopeAll
	}
	if kinds {
		return scopeKinds
	}
	if historic {
		return scopeHistoric
	}
	return scopeScoped
}

// isEmptyArray: an empty list, or not a list (strfry refuses that).
func isEmptyArray(v json.RawMessage) bool {
	var a []json.RawMessage
	return json.Unmarshal(v, &a) != nil || len(a) == 0
}

func filtersForLog(f []json.RawMessage) string {
	b, _ := json.Marshal(f)
	if len(b) > 300 {
		b = append(b[:300], "..."...)
	}
	return string(b)
}

// upstreamLoop queues strfry's frames for the client, ending watched
// firehoses at EOSE and shedding ephemeral events the client is behind on.
func (c *conn) upstreamLoop(ctx context.Context) {
	// Reading has to stay cheap: in a burst most of what is read is shed, and
	// the CPU it takes is then missing for writing. So one buffer for every
	// frame (what is queued is copied), and one hook on ctx instead of the
	// library's per read, which it skips for a context that can't end.
	stop := context.AfterFunc(ctx, func() { c.up.CloseNow() })
	defer stop()
	var buf bytes.Buffer
	for {
		typ, rd, err := c.up.Reader(context.Background())
		if err != nil {
			return
		}
		if buf.Reset(); buf.Cap() > upstreamBuf {
			buf = bytes.Buffer{} // don't keep a big event's buffer
		}
		if _, err := buf.ReadFrom(rd); err != nil {
			return
		}
		data := buf.Bytes() // until the next read
		eph := false        // a live ephemeral event
		var paid *credit    // what it is charged to
		if typ == websocket.MessageText && (c.g.cfg.Shed != nil || c.g.cfg.Metered != nil || c.peek.Load()) {
			verb, sub := head(data)
			switch verb {
			case "EVENT":
				kind, hasKind := frameKind(data)
				c.mu.Lock()
				drop := c.ended[sub]
				eph = c.caughtUp[sub] && hasKind && isEphemeral(kind)
				ls, live := c.live[sub]
				w, stored := c.watch[sub]
				c.mu.Unlock()
				if drop || eph && c.shed(sub, kind, len(data)) {
					continue
				}
				if hasKind && c.g.meterKinds[kind] {
					deliver, cr := c.meterEvent(ctx, sub, kind, len(data))
					if !deliver {
						continue
					}
					paid = cr
				}
				if live {
					c.g.metrics.firehoseBytes(*c.class.Load(), ls.scope, ls.outcome, len(data))
				}
				if stored && c.storedEvent(ctx, sub, w, len(data)) {
					paid.settle(len(data), false)
					continue
				}
			case "EOSE":
				c.mu.Lock()
				drop := c.ended[sub] || c.restored(sub)
				if !drop {
					c.settle(sub, true)
				}
				c.mu.Unlock()
				if drop || c.eose(ctx, sub, data) {
					continue
				}
				c.mu.Lock()
				due := c.metered[sub].full != nil && c.free()
				c.mu.Unlock()
				if due { // paid or AUTHed since the REQ
					go func() {
						c.upMu.Lock()
						defer c.upMu.Unlock()
						c.restore(ctx, sub)
					}()
				}
			case "CLOSED":
				c.mu.Lock()
				c.settle(sub, false)
				c.mu.Unlock()
			}
		}
		if !c.out.put(frame{typ: typ, data: bytes.Clone(data), eph: eph, credit: paid}) {
			paid.settle(len(data), false)
			return
		}
	}
}

// storedEvent counts a stored event of an unscoped subscription against
// the bulk budget; true when the budget ran dry and the subscription was
// ended here (the event is dropped).
func (c *conn) storedEvent(ctx context.Context, sub string, w watched, n int) bool {
	class := *c.class.Load()
	c.g.metrics.bulkBytes(class, w.scope, n)
	c.mu.Lock()
	key, exempt, pubkey := c.bulkKey, c.bulkExempt, c.pubkey
	c.mu.Unlock()
	if c.g.bulk == nil || exempt {
		return false
	}
	cut, first, taken, retry := c.g.bulk.take(key, n, c.g.now())
	if !cut || w.cut {
		return false
	}
	dry := c.g.cfg.Bulk.DryRun
	c.g.metrics.bulkRefused(class, w.scope, "stream")
	if first {
		slog.Info("bulk", "ip", c.ip, "class", class, "pubkey", pubkey, "key", key, "bytes", taken, "sub", sub, "scope", w.scope, "filters", w.filters, "dryRun", dry)
	}
	c.mu.Lock()
	if _, still := c.watch[sub]; !still {
		c.mu.Unlock()
		return false // closed or replaced meanwhile
	}
	if dry {
		w.cut = true
		c.watch[sub] = w
		c.mu.Unlock()
		return false
	}
	delete(c.watch, sub)
	c.unmeter(sub)
	c.ended[sub], c.subs[sub] = true, true
	c.setPeek()
	c.mu.Unlock()
	c.up.Write(ctx, websocket.MessageText, mustJSON([]any{"CLOSE", sub}))
	c.closed(ctx, "CLOSED", sub, bulkMessage(pubkey, retry)+c.g.cfg.LookupHint())
	return true
}

func bulkMessage(pubkey string, retry time.Duration) string {
	if pubkey == "" {
		return fmt.Sprintf(bulkAuth, retry)
	}
	return fmt.Sprintf(bulkLimited, retry)
}

// eose decides a watched subscription at its EOSE; true when it sent the
// client EOSE and CLOSED itself.
func (c *conn) eose(ctx context.Context, sub string, data []byte) bool {
	c.mu.Lock()
	w, isWatched := c.watch[sub]
	delete(c.watch, sub)
	if w.scope == scopeHistoric {
		// Paging can't get anything new: nothing to decide past EOSE.
		c.setPeek()
		c.mu.Unlock()
		return false
	}
	// Only firehoses on every kind are ended; kind-filtered ones are counted.
	keep := c.firehose || w.scope != scopeAll
	pubkey := c.pubkey
	if isWatched {
		switch {
		case keep:
			c.live[sub] = liveSub{w.scope, "kept"}
		case c.g.cfg.DryRun:
			c.live[sub] = liveSub{w.scope, "ended"}
		default:
			c.ended[sub] = true
			c.unmeter(sub)
			delete(c.caughtUp, sub)
		}
	}
	c.setPeek()
	c.mu.Unlock()
	if !isWatched {
		return false
	}
	class := *c.class.Load()
	if keep {
		c.g.metrics.firehose(class, w.scope, "kept")
		return false
	}
	c.g.metrics.firehose(class, w.scope, "ended")
	slog.Info("firehose", "ip", c.ip, "class", class, "pubkey", pubkey, "sub", sub, "filters", w.filters, "dryRun", c.g.cfg.DryRun)
	if c.g.cfg.DryRun {
		return false
	}
	c.up.Write(ctx, websocket.MessageText, mustJSON([]any{"CLOSE", sub}))
	c.send(bytes.Clone(data)) // upstreamLoop's buffer
	msg := firehoseAuth
	if pubkey != "" {
		msg = firehoseRestricted
	}
	c.closed(ctx, "CLOSED", sub, msg+c.g.cfg.LookupHint())
	return true
}

// head reads the verb and subscription id of a relay frame,
// ["EVENT","sub",{...}] or ["EOSE","sub"], without decoding the event.
func head(data []byte) (verb, sub string) {
	if sub, ok := eventSub(data); ok {
		return "EVENT", sub // nearly every frame, so no decoder for it
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return "", ""
	}
	if t, err := dec.Token(); err == nil {
		verb, _ = t.(string)
	}
	if t, err := dec.Token(); err == nil {
		sub, _ = t.(string)
	}
	return verb, sub
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
