package main

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"nix-relay/relay-policy/tiers"
)

// metrics are Prometheus counters and gauges, written by hand as in
// blossom-gate. Classes: "anonymous", "stranger" (AUTHed, no tier) or a
// tier name.
type metrics struct {
	mu     sync.Mutex
	dryRun bool
	conns  map[string]int64
	bytes  map[string]int64
	reqs   map[[2]string]int64 // class, scoped|unscoped
	fires  map[[3]string]int64 // class, scope, ended|kept
	fireB  map[[3]string]int64 // class, scope, ended|kept: live-phase bytes
	auths  map[string]int64    // ok|invalid
	bulk   *BulkConfig         // nil: no bulk budget
	bulkB  map[[2]string]int64 // class, scope: stored-phase bytes of unscoped REQs
	bulkR  map[[3]string]int64 // class, scope, req|stream
	// bulkStats: buckets tracked and exhausted now; nil without a budget.
	bulkStats func() (buckets, exhausted int)
	anonAll   int64 // anonymous REQs of scope all refused (or that would be)
	// asked: connections read-gate sent CLOSED auth-required, by listener
	// and whether they AUTHed after it.
	asked map[[2]string]int64
	// Tor listener; tor nil without one.
	tor      *TorConfig
	torConns int64
	torAuths map[string]int64    // ok|invalid
	torSess  map[string]int64    // first|later|never|idle
	torRef   map[[2]string]int64 // class, scope
	// Metered kinds; metered nil without them.
	metered *MeteredConfig
	meterB  map[[4]string]int64 // class, kind, phase, outcome: bytes
	meterN  map[[4]string]int64 // the same, events
	meterR  map[[3]string]int64 // class, kind, req|stream
	told    int64               // connections told how to pay
	strips  map[string]int64    // class: REQs passed on without their metered kinds
	unstrip map[string]int64    // class: those given them back
	pays    map[string]int64    // PAYs with a token, by result
	sats    int64               // received
	// outstanding: tokens with credit left, and how much; nil in dry run.
	outstanding func() (tokens int, bytes int64)
	subRef      map[string]int64 // id|many: REQs refused by subs.go
	// Shedding; shed nil when off.
	shed  *ShedConfig
	shedB map[[2]string]int64 // class, kind (a metered one, or "other"): bytes
	shedN map[[2]string]int64 // the same, events
	slots *slots              // the connection cap; nil without one
	// store: the tier store, when a snapshot file is configured; nil without.
	store *tiers.Store
	now   func() time.Time
}

func newMetrics(dry bool, bulk *BulkConfig, tor *TorConfig, metered *MeteredConfig, shed *ShedConfig) *metrics {
	return &metrics{dryRun: dry, conns: map[string]int64{}, bytes: map[string]int64{},
		reqs: map[[2]string]int64{}, fires: map[[3]string]int64{}, fireB: map[[3]string]int64{}, auths: map[string]int64{},
		bulk: bulk, bulkB: map[[2]string]int64{}, bulkR: map[[3]string]int64{}, asked: map[[2]string]int64{},
		tor: tor, torAuths: map[string]int64{}, torSess: map[string]int64{}, torRef: map[[2]string]int64{},
		metered: metered, meterB: map[[4]string]int64{}, meterN: map[[4]string]int64{}, meterR: map[[3]string]int64{}, pays: map[string]int64{}, strips: map[string]int64{}, unstrip: map[string]int64{}, subRef: map[string]int64{},
		shed: shed, shedB: map[[2]string]int64{}, shedN: map[[2]string]int64{}}
}

func (m *metrics) connOpen(class string, tor bool) {
	m.mu.Lock()
	m.conns[class]++
	if tor {
		m.torConns++
	}
	m.mu.Unlock()
}
func (m *metrics) connClose(class string, tor bool) {
	m.mu.Lock()
	m.conns[class]--
	if tor {
		m.torConns--
	}
	m.mu.Unlock()
}
func (m *metrics) authAsked(tor, answered bool) {
	k := [2]string{"main", "no"}
	if tor {
		k[0] = "tor"
	}
	if answered {
		k[1] = "yes"
	}
	m.mu.Lock()
	m.asked[k]++
	m.mu.Unlock()
}
func (m *metrics) torSession(auth string) { m.mu.Lock(); m.torSess[auth]++; m.mu.Unlock() }
func (m *metrics) torRefused(class, scope string) {
	m.mu.Lock()
	m.torRef[[2]string{class, scope}]++
	m.mu.Unlock()
}
func (m *metrics) reclass(from, to string) {
	m.mu.Lock()
	m.conns[from]--
	m.conns[to]++
	m.mu.Unlock()
}
func (m *metrics) bytesOut(class string, n int) {
	m.mu.Lock()
	m.bytes[class] += int64(n)
	m.mu.Unlock()
}
func (m *metrics) req(class, scope string) {
	m.mu.Lock()
	m.reqs[[2]string{class, scope}]++
	m.mu.Unlock()
}
func (m *metrics) firehoseBytes(class, scope, outcome string, n int) {
	m.mu.Lock()
	m.fireB[[3]string{class, scope, outcome}] += int64(n)
	m.mu.Unlock()
}
func (m *metrics) firehose(class, scope, outcome string) {
	m.mu.Lock()
	m.fires[[3]string{class, scope, outcome}]++
	m.mu.Unlock()
}
func (m *metrics) auth(result string, tor bool) {
	m.mu.Lock()
	m.auths[result]++
	if tor {
		m.torAuths[result]++
	}
	m.mu.Unlock()
}
func (m *metrics) bulkBytes(class, scope string, n int) {
	m.mu.Lock()
	m.bulkB[[2]string{class, scope}] += int64(n)
	m.mu.Unlock()
}
func (m *metrics) anonAllRefused() { m.mu.Lock(); m.anonAll++; m.mu.Unlock() }
func (m *metrics) bulkRefused(class, scope, at string) {
	m.mu.Lock()
	m.bulkR[[3]string{class, scope, at}]++
	m.mu.Unlock()
}

func (m *metrics) meterBytes(class, kind, phase, outcome string, n int) {
	k := [4]string{class, kind, phase, outcome}
	m.mu.Lock()
	m.meterB[k] += int64(n)
	m.meterN[k]++
	m.mu.Unlock()
}
func (m *metrics) meterRefused(class, kind, at string) {
	m.mu.Lock()
	m.meterR[[3]string{class, kind, at}]++
	m.mu.Unlock()
}
func (m *metrics) subRefused(why string)      { m.mu.Lock(); m.subRef[why]++; m.mu.Unlock() }
func (m *metrics) meterTold()                 { m.mu.Lock(); m.told++; m.mu.Unlock() }
func (m *metrics) meterStripped(class string) { m.mu.Lock(); m.strips[class]++; m.mu.Unlock() }
func (m *metrics) meterRestored(class string) { m.mu.Lock(); m.unstrip[class]++; m.mu.Unlock() }

func (m *metrics) payment(result string) { m.mu.Lock(); m.pays[result]++; m.mu.Unlock() }
func (m *metrics) received(sats uint64)  { m.mu.Lock(); m.sats += int64(sats); m.mu.Unlock() }

func (m *metrics) shedEvent(class, kind string, n int) {
	k := [2]string{class, kind}
	m.mu.Lock()
	m.shedB[k] += int64(n)
	m.shedN[k]++
	m.mu.Unlock()
}

func (m *metrics) serve(w http.ResponseWriter, _ *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	dry := 0
	if m.dryRun {
		dry = 1
	}
	fmt.Fprintf(w, "# HELP read_gate_dry_run 1 while firehoses are only counted, not ended.\n# TYPE read_gate_dry_run gauge\nread_gate_dry_run %d\n", dry)
	fmt.Fprintln(w, "# HELP read_gate_connections Open client connections by class.\n# TYPE read_gate_connections gauge")
	for _, k := range sortedKeys(m.conns) {
		fmt.Fprintf(w, "read_gate_connections{class=%q} %d\n", k, m.conns[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_sent_bytes_total Bytes sent to clients by class.\n# TYPE read_gate_sent_bytes_total counter")
	for _, k := range sortedKeys(m.bytes) {
		fmt.Fprintf(w, "read_gate_sent_bytes_total{class=%q} %d\n", k, m.bytes[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_reqs_total REQs by class and scope: scoped, historic (until in the past), kinds (unscoped but for kinds) or all.\n# TYPE read_gate_reqs_total counter")
	for _, k := range sortedPairs(m.reqs) {
		fmt.Fprintf(w, "read_gate_reqs_total{class=%q,scope=%q} %d\n", k[0], k[1], m.reqs[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_firehoses_total Live subscriptions of scope kinds or all at EOSE: ended (or would be, in dry run) or kept.\n# TYPE read_gate_firehoses_total counter")
	for _, k := range sortedTriples(m.fires) {
		fmt.Fprintf(w, "read_gate_firehoses_total{class=%q,scope=%q,outcome=%q} %d\n", k[0], k[1], k[2], m.fires[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_firehose_bytes_total Bytes of events sent to live subscriptions of scope kinds or all after EOSE: kept, or ended in dry run (what ending them would save).\n# TYPE read_gate_firehose_bytes_total counter")
	for _, k := range sortedTriples(m.fireB) {
		fmt.Fprintf(w, "read_gate_firehose_bytes_total{class=%q,scope=%q,outcome=%q} %d\n", k[0], k[1], k[2], m.fireB[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_bulk_bytes_total Bytes of stored events sent before EOSE to unscoped REQs (historic, kinds, all), by class and scope.\n# TYPE read_gate_bulk_bytes_total counter")
	for _, k := range sortedPairs(m.bulkB) {
		fmt.Fprintf(w, "read_gate_bulk_bytes_total{class=%q,scope=%q} %d\n", k[0], k[1], m.bulkB[k])
	}
	if m.bulk != nil {
		dry := 0
		if m.bulk.DryRun {
			dry = 1
		}
		fmt.Fprintf(w, "# HELP read_gate_bulk_dry_run 1 while the bulk budget only counts, refuses nothing.\n# TYPE read_gate_bulk_dry_run gauge\nread_gate_bulk_dry_run %d\n", dry)
		fmt.Fprintf(w, "# HELP read_gate_anonymous_all_refused_total Anonymous REQs for every kind refused at once with CLOSED auth-required (or that would be, in dry run).\n# TYPE read_gate_anonymous_all_refused_total counter\nread_gate_anonymous_all_refused_total %d\n", m.anonAll)
		if m.bulkStats != nil {
			n, ex := m.bulkStats()
			fmt.Fprintf(w, "# HELP read_gate_bulk_buckets Addresses and keys whose bulk budget is partly spent.\n# TYPE read_gate_bulk_buckets gauge\nread_gate_bulk_buckets %d\n", n)
			fmt.Fprintf(w, "# HELP read_gate_bulk_exhausted Addresses and keys over the bulk budget now, whose unscoped REQs are refused.\n# TYPE read_gate_bulk_exhausted gauge\nread_gate_bulk_exhausted %d\n", ex)
		}
		fmt.Fprintf(w, "# HELP read_gate_bulk_budget_bytes The bulk budget per address or key: burst, and refill per minute.\n# TYPE read_gate_bulk_budget_bytes gauge\nread_gate_bulk_budget_bytes{kind=\"burst\"} %d\nread_gate_bulk_budget_bytes{kind=\"per_minute\"} %d\n", m.bulk.BurstBytes, m.bulk.PerMinuteBytes)
	}
	fmt.Fprintln(w, "# HELP read_gate_bulk_refused_total Unscoped REQs over the bulk budget (or that would be, in dry run): refused at the REQ, or ended while streaming stored events.\n# TYPE read_gate_bulk_refused_total counter")
	for _, k := range sortedTriples(m.bulkR) {
		fmt.Fprintf(w, "read_gate_bulk_refused_total{class=%q,scope=%q,at=%q} %d\n", k[0], k[1], k[2], m.bulkR[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_subscriptions_refused_total REQs and NEG-OPENs refused for their subscription id (id: empty or over 64 bytes), or because the connection has too many waiting for an answer (many).\n# TYPE read_gate_subscriptions_refused_total counter")
	for _, k := range sortedKeys(m.subRef) {
		fmt.Fprintf(w, "read_gate_subscriptions_refused_total{reason=%q} %d\n", k, m.subRef[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_auth_total AUTH answers to read-gate's challenge.\n# TYPE read_gate_auth_total counter")
	for _, k := range sortedKeys(m.auths) {
		fmt.Fprintf(w, "read_gate_auth_total{result=%q} %d\n", k, m.auths[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_auth_required_connections_total Connections read-gate sent CLOSED auth-required, at their close, by listener (main, tor) and whether they AUTHed after it.\n# TYPE read_gate_auth_required_connections_total counter")
	for _, k := range sortedPairs(m.asked) {
		fmt.Fprintf(w, "read_gate_auth_required_connections_total{listener=%q,answered=%q} %d\n", k[0], k[1], m.asked[k])
	}
	if m.tor != nil {
		m.serveTor(w)
	}
	if m.metered != nil {
		m.serveMetered(w)
	}
	if m.shed != nil {
		fmt.Fprintf(w, "# HELP read_gate_shed_queue_bytes Live ephemeral events that may wait for one client before more are dropped.\n# TYPE read_gate_shed_queue_bytes gauge\nread_gate_shed_queue_bytes %d\n", m.shed.QueueBytes)
		fmt.Fprintln(w, "# HELP read_gate_shed_bytes_total Bytes of live ephemeral events dropped for clients that were behind, by class and kind (a metered kind, or other).\n# TYPE read_gate_shed_bytes_total counter")
		for _, k := range sortedPairs(m.shedB) {
			fmt.Fprintf(w, "read_gate_shed_bytes_total{class=%q,kind=%q} %d\n", k[0], k[1], m.shedB[k])
		}
		fmt.Fprintln(w, "# HELP read_gate_shed_events_total The same, in events.\n# TYPE read_gate_shed_events_total counter")
		for _, k := range sortedPairs(m.shedN) {
			fmt.Fprintf(w, "read_gate_shed_events_total{class=%q,kind=%q} %d\n", k[0], k[1], m.shedN[k])
		}
	}
	if m.slots != nil {
		m.slots.serve(w)
	}
	if m.store != nil {
		m.serveSnapshot(w)
	}
}

// serveTor writes the Tor listener's metrics. Its connections are in the
// class metrics above as well.
func (m *metrics) serveTor(w io.Writer) {
	dry := 0
	if m.tor.DryRun {
		dry = 1
	}
	fmt.Fprintf(w, "# HELP read_gate_tor_dry_run 1 while reads over Tor without AUTH are only counted, not refused.\n# TYPE read_gate_tor_dry_run gauge\nread_gate_tor_dry_run %d\n", dry)
	fmt.Fprintf(w, "# HELP read_gate_tor_connections Open connections on the Tor listener.\n# TYPE read_gate_tor_connections gauge\nread_gate_tor_connections %d\n", m.torConns)
	fmt.Fprintln(w, "# HELP read_gate_tor_sessions_total Closed Tor connections by when they AUTHed: first (before any read), later (after reading), never (read without AUTH), idle (no reads).\n# TYPE read_gate_tor_sessions_total counter")
	for _, k := range []string{"first", "later", "never", "idle"} {
		fmt.Fprintf(w, "read_gate_tor_sessions_total{auth=%q} %d\n", k, m.torSess[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_tor_auth_total AUTH answers on the Tor listener.\n# TYPE read_gate_tor_auth_total counter")
	for _, k := range sortedKeys(m.torAuths) {
		fmt.Fprintf(w, "read_gate_tor_auth_total{result=%q} %d\n", k, m.torAuths[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_tor_refused_total Reads over Tor refused for want of AUTH (or that would be, in dry run), by class and scope (negentropy for NEG-OPEN).\n# TYPE read_gate_tor_refused_total counter")
	for _, k := range sortedPairs(m.torRef) {
		fmt.Fprintf(w, "read_gate_tor_refused_total{class=%q,scope=%q} %d\n", k[0], k[1], m.torRef[k])
	}
}

// serveMetered writes the metered kinds' metrics.
func (m *metrics) serveMetered(w io.Writer) {
	dry := 0
	if m.metered.DryRun {
		dry = 1
	}
	fmt.Fprintf(w, "# HELP read_gate_metered_dry_run 1 while metered kinds are only counted, not charged for.\n# TYPE read_gate_metered_dry_run gauge\nread_gate_metered_dry_run %d\n", dry)
	fmt.Fprintf(w, "# HELP read_gate_metered_bytes_per_sat What a sat buys.\n# TYPE read_gate_metered_bytes_per_sat gauge\nread_gate_metered_bytes_per_sat %d\n", m.metered.BytesPerSat)
	if m.outstanding != nil {
		n, left := m.outstanding()
		fmt.Fprintf(w, "# HELP read_gate_metered_credits Tokens paid here with credit left.\n# TYPE read_gate_metered_credits gauge\nread_gate_metered_credits %d\n", n)
		fmt.Fprintf(w, "# HELP read_gate_metered_credit_bytes Their credit: bytes paid for and not delivered yet.\n# TYPE read_gate_metered_credit_bytes gauge\nread_gate_metered_credit_bytes %d\n", left)
	}
	fmt.Fprintf(w, "# HELP read_gate_metered_sats_total Sats received.\n# TYPE read_gate_metered_sats_total counter\nread_gate_metered_sats_total %d\n", m.sats)
	fmt.Fprintln(w, "# HELP read_gate_metered_payments_total Answers to PAY, but for the terms, by result: ok, resumed (a token paid here before), or the error code.\n# TYPE read_gate_metered_payments_total counter")
	for _, k := range sortedKeys(m.pays) {
		fmt.Fprintf(w, "read_gate_metered_payments_total{result=%q} %d\n", k, m.pays[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_metered_refused_total Subscriptions to nothing but metered kinds refused for want of credit (or that would be, in dry run), by class and kind (several, if they name more): at the REQ, or while streaming, when the credit ran out.\n# TYPE read_gate_metered_refused_total counter")
	for _, k := range sortedTriples(m.meterR) {
		fmt.Fprintf(w, "read_gate_metered_refused_total{class=%q,kind=%q,at=%q} %d\n", k[0], k[1], k[2], m.meterR[k])
	}
	fmt.Fprintf(w, "# HELP read_gate_metered_told_total Connections told how to pay, which happens once each.\n# TYPE read_gate_metered_told_total counter\nread_gate_metered_told_total %d\n", m.told)
	fmt.Fprintln(w, "# HELP read_gate_metered_stripped_total REQs passed on to strfry without the metered kinds they named, for want of a tier or credit.\n# TYPE read_gate_metered_stripped_total counter")
	for _, k := range sortedKeys(m.strips) {
		fmt.Fprintf(w, "read_gate_metered_stripped_total{class=%q} %d\n", k, m.strips[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_metered_restored_total Of those, subscriptions given the kinds back after a payment or an AUTH.\n# TYPE read_gate_metered_restored_total counter")
	for _, k := range sortedKeys(m.unstrip) {
		fmt.Fprintf(w, "read_gate_metered_restored_total{class=%q} %d\n", k, m.unstrip[k])
	}
	keys := make([][4]string, 0, len(m.meterB))
	for k := range m.meterB {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		for x := range 4 {
			if keys[i][x] != keys[j][x] {
				return keys[i][x] < keys[j][x]
			}
		}
		return false
	})
	fmt.Fprintln(w, "# HELP read_gate_metered_bytes_total Bytes of metered kinds, by class, kind, phase (stored before EOSE, live after) and outcome: paid, withheld (or would be, in dry run: sent; not counting what strfry was never asked for), or exempt (a key in a tier).\n# TYPE read_gate_metered_bytes_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "read_gate_metered_bytes_total{class=%q,kind=%q,phase=%q,outcome=%q} %d\n", k[0], k[1], k[2], k[3], m.meterB[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_metered_events_total Events of metered kinds, labelled as read_gate_metered_bytes_total.\n# TYPE read_gate_metered_events_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "read_gate_metered_events_total{class=%q,kind=%q,phase=%q,outcome=%q} %d\n", k[0], k[1], k[2], k[3], m.meterN[k])
	}
}

// serveSnapshot writes the snapshot's state, as blossom-gate does. Until a
// snapshot loads, only `allow` keys have tiers and everyone else is a
// stranger, so loaded 0 is worth an alert.
func (m *metrics) serveSnapshot(w io.Writer) {
	t := m.store.Table()
	snap := t.Snapshot()
	loaded := 0
	if snap != nil {
		loaded = 1
	}
	fmt.Fprintf(w, "# HELP read_gate_snapshot_loaded 1 once a web-of-trust snapshot has loaded; 0 while only allow keys have tiers.\n# TYPE read_gate_snapshot_loaded gauge\nread_gate_snapshot_loaded %d\n", loaded)
	fmt.Fprintf(w, "# HELP read_gate_snapshot_load_errors_total Snapshot files rejected (the last good one is kept).\n# TYPE read_gate_snapshot_load_errors_total counter\nread_gate_snapshot_load_errors_total %d\n", m.store.LoadErrors.Load())
	if snap == nil {
		return
	}
	fmt.Fprintf(w, "# HELP read_gate_snapshot_age_seconds Age of the loaded snapshot, from its generated header (else the file's mtime).\n# TYPE read_gate_snapshot_age_seconds gauge\nread_gate_snapshot_age_seconds %.0f\n", m.now().Sub(snap.Generated).Seconds())
	fmt.Fprintf(w, "# HELP read_gate_snapshot_entries Rows in the loaded snapshot.\n# TYPE read_gate_snapshot_entries gauge\nread_gate_snapshot_entries %d\n", len(snap.Rows))
	fmt.Fprintln(w, "# HELP read_gate_tier_members Keys the snapshot puts in each tier (allow keys not counted).\n# TYPE read_gate_tier_members gauge")
	for i, n := range t.Counts {
		fmt.Fprintf(w, "read_gate_tier_members{tier=%q} %d\n", m.store.Config().Tiers[i].Name, n)
	}
}

// serve writes the connection cap's metrics.
func (s *slots) serve(w io.Writer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fmt.Fprintf(w, "# HELP read_gate_connections_max The connection cap: for everyone (total), and for connections without a tier (outsiders).\n# TYPE read_gate_connections_max gauge\nread_gate_connections_max{who=\"total\"} %d\nread_gate_connections_max{who=\"outsiders\"} %d\n", s.max, s.outsider)
	fmt.Fprintln(w, "# HELP read_gate_connection_slots Connection slots in use: outsider, probation (let in while outsiders are at their limit, to AUTH) or tiered.\n# TYPE read_gate_connection_slots gauge")
	for st, name := range [slotStates]string{"outsider", "probation", "tiered"} {
		fmt.Fprintf(w, "read_gate_connection_slots{state=%q} %d\n", name, s.open[st])
	}
	fmt.Fprintln(w, "# HELP read_gate_connections_refused_total Websocket handshakes answered 503: every slot taken (full), every slot for probation taken (probation-full), or an address that recently left probation without a tier (cooldown).\n# TYPE read_gate_connections_refused_total counter")
	for _, k := range []string{"cooldown", "full", "probation-full"} {
		fmt.Fprintf(w, "read_gate_connections_refused_total{reason=%q} %d\n", k, s.refused[k])
	}
	fmt.Fprintln(w, "# HELP read_gate_probation_total Connections whose probation ended: AUTHed as a tiered key (tiered), closed by read-gate (expired) or by the client (left).\n# TYPE read_gate_probation_total counter")
	for _, k := range []string{"expired", "left", "tiered"} {
		fmt.Fprintf(w, "read_gate_probation_total{outcome=%q} %d\n", k, s.probation[k])
	}
}

func sortedKeys(m map[string]int64) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func sortedPairs(m map[[2]string]int64) [][2]string {
	k := make([][2]string, 0, len(m))
	for p := range m {
		k = append(k, p)
	}
	sort.Slice(k, func(i, j int) bool { return k[i][0]+k[i][1] < k[j][0]+k[j][1] })
	return k
}

func sortedTriples(m map[[3]string]int64) [][3]string {
	k := make([][3]string, 0, len(m))
	for p := range m {
		k = append(k, p)
	}
	sort.Slice(k, func(i, j int) bool {
		a, b := k[i], k[j]
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		if a[1] != b[1] {
			return a[1] < b[1]
		}
		return a[2] < b[2]
	})
	return k
}
