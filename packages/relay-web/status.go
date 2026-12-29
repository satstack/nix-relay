package main

import (
	"bufio"
	"context"
	_ "embed"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The status page (docs/relay-web.md, "Status"): a fixed set of panels from
// the relay host's Prometheus, refreshed in the background every
// cacheSeconds, so a page view never reaches Prometheus. Every window ends
// lagSeconds (at least an hour) before now, and steps are an hour or more.

// Panels, in the order the page lays them out.
var statusPanels = []string{"kinds", "connections", "decisions", "events", "served", "bulk"}

const statusWindow = 7 * 24 * time.Hour

//go:embed kinds.tsv
var kindsTSV string

// kindNames comes from nostr-protocol/registry-of-kinds (gen-kinds.py).
var kindNames = func() map[int]string {
	m := map[int]string{}
	sc := bufio.NewScanner(strings.NewReader(kindsTSV))
	for sc.Scan() {
		k, name, ok := strings.Cut(sc.Text(), "\t")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		if n, err := strconv.Atoi(k); err == nil {
			m[n] = name
		}
	}
	return m
}()

func kindName(kind int) string {
	if n, ok := kindNames[kind]; ok {
		return n
	}
	switch {
	case kind >= 20000 && kind < 30000:
		return "Ephemeral"
	case kind >= 10000 && kind < 20000:
		return "Replaceable"
	case kind >= 30000 && kind < 40000:
		return "Addressable"
	}
	return "Unnamed kind"
}

// policyInfo explains a write-policy reason (strfry-policy's `reason`
// label) to visitors: the info tooltips on the decisions panel.
type policyInfo struct {
	Title, Desc string
}

var policyReasons = map[string]policyInfo{
	"kind": {"Kind not accepted",
		"The event's kind isn't accepted from its author. Keys outside the web of trust can publish a shorter list of kinds than members, and a few kinds are refused from everyone."},
	"rate-author": {"Author over the rate",
		"One key sent events faster than its class allows. Keys in the web of trust get higher limits than strangers. The client is told when to retry."},
	"rate-ip": {"Address over the rate",
		"Too many events from one IP address (or IPv6 /64) by keys outside the web of trust, however many keys they used. Busy ephemeral kinds have a per-address limit of their own."},
	"bytes-author": {"Author over the data budget",
		"One key sent more data (the size of its events added up) than its class allows in a short time. Keys in the web of trust get bigger budgets. The client is told when to retry."},
	"bytes-ip": {"Address over the data budget",
		"Too much data from one IP address (or IPv6 /64) by keys outside the web of trust, or in ephemeral events, however many keys sent it."},
	"backdated": {"Backdated",
		"The event's created_at is further in the past than this relay accepts from its author's class."},
	"future": {"Dated in the future",
		"The event's created_at is too far ahead of the relay's clock."},
	"size": {"Too large",
		"The event is bigger than the size limit for its author's class."},
	"hellthread": {"Too many mentions",
		"A note that tags more people (p tags) than the limit: mass-mention spam, the \"hellthread\". Follow lists and other lists are exempt."},
	"fanout": {"Replies in too many threads",
		"A key outside the web of trust replied in more of this relay's members' threads, within a short window, than the limit. It catches reply spam spread across many conversations."},
	"link-unknown": {"Link from a new account",
		"A reply to a member, with a link, from a key outside the web of trust that hasn't published a relay list (NIP-65) or sent a zap. The relay looks the key up, and once it finds either, the next try goes through."},
	"duplicate": {"Repeated text",
		"Text of 20 characters or more that a key outside the web of trust already sent within a short window: copy-paste spam. The client is told OK, but the event isn't stored."},
	"not-addressed": {"Not addressed to the community",
		"From outside the web of trust, only events that mention or reply to this relay's members are accepted."},
	"script-uri": {"Script link",
		"The event carries a javascript: URI."},
	"malformed": {"Malformed",
		"Not a valid event: bad JSON or a bad pubkey."},
	"denied": {"Blocked key",
		"A key the operator blocked, or one whose private key is known to have leaked."},
}

// reasonKey folds strfry-policy's reasons into policyReasons' keys: the
// denied and leaked reasons are tiers.Reason strings ("pubkey is denied").
func reasonKey(reason string) string {
	if strings.HasPrefix(reason, "pubkey") {
		return "denied"
	}
	return reason
}

func reasonInfo(reason string) policyInfo {
	if p, ok := policyReasons[reasonKey(reason)]; ok {
		return p
	}
	return policyInfo{reason, "A write-policy rule without a description here yet."}
}

// classInfo names a read-gate class (anonymous, stranger, or a tier).
func classInfo(class string) (name, desc string) {
	switch class {
	case "anonymous":
		return "Anonymous", "Connections that haven't authenticated (NIP-42 AUTH)"
	case "stranger":
		return "Strangers", "Authenticated with a key outside the web of trust"
	}
	return class, "Authenticated with a key in the web of trust tier " + class
}

// StatusView is what the template renders. A nil panel is left out: its
// metrics aren't there (no read-gate, no write policy) or it's turned off.
type StatusView struct {
	Ready   bool // the first refresh has finished
	Failed  bool // the last refresh failed; the panels are from an earlier one
	Until   time.Time
	Updated time.Time

	Kinds       *KindsPanel
	Connections *LinePanel
	Decisions   *DecisionsPanel
	Events      *ColumnsPanel
	Served      *ColumnsPanel
	Bulk        *SegmentsPanel
}

type BarRow struct {
	Label, Sub, Desc string
	Value            float64
	Display, Share   string
	Width            int // 0-200, half-percent steps of the bar's track
}

type KindsPanel struct {
	Rows  []BarRow
	Other *BarRow
	Total string
}

type Segment struct {
	Key, Name, Desc string
	Slot            int // categorical colour 1-8; 0 = the panel's own colours
	Value           float64
	Display, Share  string
	Width           int
}

type DecisionsPanel struct {
	Total    string
	Segments []Segment // accepted, refused, dropped
	Refused  []ReasonRow
	Measured []ReasonRow // counted under a dry run, accepted
	DryRun   bool        // every refusal was a dry run: the policy only measures
}

type ReasonRow struct {
	Key, Title, Desc string
	Value            float64
	Display, Share   string
	Width            int
}

type Tick struct {
	Label string
	Pos   int // 0-200: the tick's distance from the top (y) or left (x)
}

type LineSeries struct {
	Class, Name, Desc string
	Slot              int
	Path              string // SVG path in a 1000×100 box
	Last              string
	LastTop           int // 0-200, for the end dot
}

type HitColumn struct {
	X, W  string // SVG units in the 1000-wide box
	Title string
}

type LinePanel struct {
	Series  []LineSeries
	YTicks  []Tick
	XTicks  []Tick
	Columns []HitColumn
}

type Column struct {
	Label, Display, Title string
	Height                int // 0-200
}

type ColumnsPanel struct {
	Cols   []Column
	YTicks []Tick
	Total  string
	Peak   string
}

type SegmentsPanel struct {
	Segments []Segment
	Total    string
	Share    string // the bulk share of everything sent
}

// statusSource refreshes the panels in the background.
type statusSource struct {
	cfg  *StatusConfig
	prom *promClient
	log  *slog.Logger
	now  func() time.Time

	mu   sync.RWMutex
	view StatusView
}

func newStatusSource(cfg *StatusConfig, log *slog.Logger) *statusSource {
	return &statusSource{
		cfg:  cfg,
		prom: &promClient{base: cfg.Prometheus, http: &http.Client{Timeout: 45 * time.Second}},
		log:  log,
		now:  time.Now,
	}
}

func (s *statusSource) View() StatusView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.view
}

func (s *statusSource) Run(ctx context.Context) {
	go func() {
		every := time.Duration(s.cfg.CacheSeconds) * time.Second
		// After a failed refresh, try again sooner (15s, doubling up to
		// cacheSeconds): on a deploy that restarts Prometheus too, the first
		// refresh can land before it listens.
		retry := 15 * time.Second
		for {
			wait := every
			if s.refresh(ctx) {
				wait = min(retry, every)
				retry *= 2
			} else {
				retry = 15 * time.Second
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}()
}

func (s *statusSource) enabled(panel string) bool {
	for _, p := range s.cfg.Panels {
		if p == panel {
			return true
		}
	}
	return false
}

// refresh runs every panel's queries. A panel whose queries fail keeps its
// previous render; one with no data is left out. It reports whether any
// panel failed.
func (s *statusSource) refresh(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	until := s.now().UTC().Add(-time.Duration(s.cfg.LagSeconds) * time.Second).Truncate(time.Minute)
	old := s.View()
	v := StatusView{Ready: true, Until: until, Updated: s.now().UTC()}
	// Panels are queried in parallel; each writes only its own field.
	var (
		wg     sync.WaitGroup
		fmu    sync.Mutex
		failed bool
	)
	run := func(name string, build func() error) {
		if !s.enabled(name) {
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := build(); err != nil {
				fmu.Lock()
				failed = true
				fmu.Unlock()
				s.log.Warn("status panel", "panel", name, "err", err)
			}
		}()
	}
	run("kinds", func() (err error) { v.Kinds, err = s.kinds(ctx, until); keepOld(&v.Kinds, old.Kinds, err); return })
	run("connections", func() (err error) {
		v.Connections, err = s.connections(ctx, until)
		keepOld(&v.Connections, old.Connections, err)
		return
	})
	run("decisions", func() (err error) {
		v.Decisions, err = s.decisions(ctx, until)
		keepOld(&v.Decisions, old.Decisions, err)
		return
	})
	run("events", func() (err error) {
		v.Events, err = s.daily(ctx, "sum(increase(nostr_events_total{"+s.cfg.Selectors.Strfry+"}[1d]))", until, compact)
		keepOld(&v.Events, old.Events, err)
		return
	})
	run("served", func() (err error) {
		v.Served, err = s.daily(ctx, "sum(increase(read_gate_sent_bytes_total{"+s.cfg.Selectors.ReadGate+"}[1d]))", until, gigabytes)
		keepOld(&v.Served, old.Served, err)
		return
	})
	run("bulk", func() (err error) { v.Bulk, err = s.bulk(ctx, until); keepOld(&v.Bulk, old.Bulk, err); return })
	wg.Wait()
	v.Failed = failed
	if failed && !old.Ready {
		// Nothing to show yet: keep the page saying so, and try again.
		v.Ready = v.Kinds != nil || v.Connections != nil || v.Decisions != nil || v.Events != nil || v.Served != nil || v.Bulk != nil
	}
	s.mu.Lock()
	s.view = v
	s.mu.Unlock()
	return failed
}

func keepOld[T any](p **T, old *T, err error) {
	if err != nil {
		*p = old
	}
}

func (s *statusSource) window() string {
	return fmt.Sprintf("%ds", int(statusWindow.Seconds()))
}

func (s *statusSource) kinds(ctx context.Context, until time.Time) (*KindsPanel, error) {
	sel := s.cfg.Selectors.Strfry
	top, err := s.prom.query(ctx, fmt.Sprintf("topk(10, sum by (kind) (increase(nostr_events_total{%s}[%s])))", sel, s.window()), until)
	if err != nil {
		return nil, err
	}
	tot, err := s.prom.query(ctx, fmt.Sprintf("sum(increase(nostr_events_total{%s}[%s]))", sel, s.window()), until)
	if err != nil {
		return nil, err
	}
	total := sumOf(tot)
	if len(top) == 0 || total <= 0 {
		return nil, nil
	}
	sort.Slice(top, func(i, j int) bool { return top[i].Value > top[j].Value })
	p := &KindsPanel{Total: compact(total)}
	max, rest := top[0].Value, total
	for _, smp := range top {
		if smp.Value <= 0 {
			continue
		}
		k, _ := strconv.Atoi(smp.Labels["kind"])
		rest -= smp.Value
		p.Rows = append(p.Rows, BarRow{
			Label: kindName(k), Sub: "kind " + smp.Labels["kind"],
			Value: smp.Value, Display: compact(smp.Value), Share: percent(smp.Value / total),
			Width: max1(half(smp.Value / max)),
		})
	}
	if rest >= 0.5 {
		p.Other = &BarRow{Label: "Every other kind", Value: rest, Display: compact(rest), Share: percent(rest / total), Width: half(math.Min(rest/max, 1))}
	}
	return p, nil
}

func (s *statusSource) decisions(ctx context.Context, until time.Time) (*DecisionsPanel, error) {
	smps, err := s.prom.query(ctx, fmt.Sprintf("sum by (action, reason, dry_run) (increase(strfry_policy_decisions_total{%s}[%s]))", s.cfg.Selectors.WritePolicy, s.window()), until)
	if err != nil {
		return nil, err
	}
	var accepted, refused, dropped float64
	refusedBy, measuredBy := map[string]float64{}, map[string]float64{}
	for _, smp := range smps {
		n := smp.Value
		if n < 0.5 {
			continue
		}
		dry := smp.Labels["dry_run"] == "1"
		switch action := smp.Labels["action"]; {
		case action == "accept":
			accepted += n
		case dry:
			// Under a dry run strfry accepted it; action is what the rule would have done.
			accepted += n
			measuredBy[reasonKey(smp.Labels["reason"])] += n
		case action == "shadowReject":
			dropped += n
			refusedBy[reasonKey(smp.Labels["reason"])] += n
		default:
			refused += n
			refusedBy[reasonKey(smp.Labels["reason"])] += n
		}
	}
	total := accepted + refused + dropped
	if total < 1 {
		return nil, nil
	}
	p := &DecisionsPanel{Total: compact(total), DryRun: refused+dropped == 0 && len(measuredBy) > 0}
	for _, seg := range []Segment{
		{Key: "accepted", Name: "Accepted", Value: accepted,
			Desc: "Stored, or passed on to subscribers for ephemeral kinds."},
		{Key: "refused", Name: "Refused", Value: refused,
			Desc: "Refused with a reason the client is told (OK false)."},
		{Key: "dropped", Name: "Dropped quietly", Value: dropped,
			Desc: "The client is told OK, but the event isn't stored: repeated text from outside the web of trust."},
	} {
		if seg.Value < 0.5 {
			continue
		}
		seg.Display, seg.Share, seg.Width = compact(seg.Value), percent(seg.Value/total), half(seg.Value/total)
		p.Segments = append(p.Segments, seg)
	}
	// Bars only for what's enforced: measured rules are listed with their
	// counts, so a trial limit's big number doesn't flatten the real ones.
	max := 0.0
	for _, n := range refusedBy {
		max = math.Max(max, n)
	}
	p.Refused = reasonRows(refusedBy, total, max)
	p.Measured = reasonRows(measuredBy, total, 0)
	return p, nil
}

// reasonRows ranks reasons by count; bar widths are relative to max (0: no
// bars).
func reasonRows(by map[string]float64, total, max float64) []ReasonRow {
	var rows []ReasonRow
	for key, n := range by {
		info := reasonInfo(key)
		row := ReasonRow{Key: key, Title: info.Title, Desc: info.Desc, Value: n,
			Display: compact(n), Share: percent(n / total)}
		if max > 0 {
			row.Width = max1(half(n / max))
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Value != rows[j].Value {
			return rows[i].Value > rows[j].Value
		}
		return rows[i].Key < rows[j].Key
	})
	return rows
}

// classSlot gives each read-gate class the same colour in every panel:
// its place in `classes`, then the rest by name.
func (s *statusSource) classSlot(class string, seen []string) int {
	order := append([]string{}, s.cfg.Classes...)
	extra := []string{}
	for _, c := range seen {
		if !contains(order, c) && !contains(extra, c) {
			extra = append(extra, c)
		}
	}
	sort.Strings(extra)
	order = append(order, extra...)
	for i, c := range order {
		if c == class {
			return i%8 + 1
		}
	}
	return 8
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func (s *statusSource) connections(ctx context.Context, until time.Time) (*LinePanel, error) {
	const step = time.Hour
	start := until.Add(-statusWindow)
	series, err := s.prom.queryRange(ctx, fmt.Sprintf(`sum by (class) (read_gate_connections{%s,class!="anonymous"})`, s.cfg.Selectors.ReadGate), start, until, step)
	if err != nil {
		return nil, err
	}
	if len(series) == 0 {
		return nil, nil
	}
	var classes []string
	for _, ser := range series {
		classes = append(classes, ser.Labels["class"])
	}
	// Every hour in the window, so the hit columns and table line up even
	// where a series has gaps.
	n := int(statusWindow/step) + 1
	times := make([]time.Time, n)
	for i := range times {
		times[i] = start.Add(time.Duration(i) * step)
	}
	vals := make([][]float64, len(series)) // NaN = no sample
	ymax := 0.0
	for i, ser := range series {
		vals[i] = make([]float64, n)
		for j := range vals[i] {
			vals[i][j] = math.NaN()
		}
		for _, pt := range ser.Points {
			j := int(math.Round(pt.T.Sub(start).Seconds() / step.Seconds()))
			if j >= 0 && j < n {
				vals[i][j] = pt.V
				ymax = math.Max(ymax, pt.V)
			}
		}
	}
	top := niceCeil(ymax)
	x := func(j int) float64 { return float64(j) / float64(n-1) * 1000 }
	y := func(v float64) float64 { return 100 - v/top*100 }

	p := &LinePanel{}
	order := make([]int, len(series))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool {
		return s.classSlot(classes[order[a]], classes) < s.classSlot(classes[order[b]], classes)
	})
	for _, i := range order {
		var d strings.Builder
		pen := false
		last := math.NaN()
		for j, v := range vals[i] {
			if math.IsNaN(v) {
				pen = false
				continue
			}
			if pen {
				fmt.Fprintf(&d, "L%.1f %.2f", x(j), y(v))
			} else {
				fmt.Fprintf(&d, "M%.1f %.2f", x(j), y(v))
				pen = true
			}
			last = v
		}
		name, desc := classInfo(classes[i])
		ls := LineSeries{Class: classes[i], Name: name, Desc: desc, Slot: s.classSlot(classes[i], classes), Path: d.String()}
		if !math.IsNaN(vals[i][n-1]) {
			ls.Last = compact(vals[i][n-1])
			ls.LastTop = half(1 - vals[i][n-1]/top)
		} else if !math.IsNaN(last) {
			ls.Last = compact(last)
		}
		p.Series = append(p.Series, ls)
	}
	p.YTicks = yTicks(top, compact)
	for d := 0; d <= 7; d++ {
		j := d * 24
		if j >= n {
			break
		}
		p.XTicks = append(p.XTicks, Tick{Label: times[j].Format("Jan 2"), Pos: half(float64(j) / float64(n-1))})
	}
	colW := 1000 / float64(n-1)
	for j := range times {
		var b strings.Builder
		b.WriteString(times[j].Format("Jan 2 15:04 UTC"))
		for _, i := range order {
			name, _ := classInfo(classes[i])
			v := "–"
			if !math.IsNaN(vals[i][j]) {
				v = strconv.FormatFloat(vals[i][j], 'f', 0, 64)
			}
			fmt.Fprintf(&b, "\n%s: %s", name, v)
		}
		left := math.Max(x(j)-colW/2, 0)
		right := math.Min(x(j)+colW/2, 1000)
		p.Columns = append(p.Columns, HitColumn{X: fmt.Sprintf("%.1f", left), W: fmt.Sprintf("%.1f", right-left), Title: b.String()})
	}
	return p, nil
}

// daily is a column per UTC day for the last 14 days that have ended
// before `until`: increase over the day, so each column is one whole day.
func (s *statusSource) daily(ctx context.Context, q string, until time.Time, format func(float64) string) (*ColumnsPanel, error) {
	const days = 14
	end := until.Truncate(24 * time.Hour) // the last midnight at least lag ago
	start := end.Add(-(days - 1) * 24 * time.Hour)
	series, err := s.prom.queryRange(ctx, q, start, end, 24*time.Hour)
	if err != nil {
		return nil, err
	}
	if len(series) == 0 || len(series[0].Points) == 0 {
		return nil, nil
	}
	byDay := map[int64]float64{}
	for _, pt := range series[0].Points {
		byDay[pt.T.Unix()] = pt.V
	}
	max, total := 0.0, 0.0
	for _, v := range byDay {
		max = math.Max(max, v)
		total += v
	}
	if max <= 0 {
		return nil, nil
	}
	top := niceCeil(max)
	p := &ColumnsPanel{YTicks: yTicks(top, format), Total: format(total), Peak: format(max)}
	for d := 0; d < days; d++ {
		t := start.Add(time.Duration(d) * 24 * time.Hour) // the end of the day it covers
		day := t.Add(-24 * time.Hour)
		c := Column{Label: day.Format("Jan 2")}
		if v, ok := byDay[t.Unix()]; ok {
			c.Display, c.Height = format(v), half(v/top)
			c.Title = day.Format("Mon Jan 2") + ": " + c.Display
		} else {
			c.Display, c.Title = "–", day.Format("Mon Jan 2")+": no data"
		}
		p.Cols = append(p.Cols, c)
	}
	return p, nil
}

func (s *statusSource) bulk(ctx context.Context, until time.Time) (*SegmentsPanel, error) {
	sel := s.cfg.Selectors.ReadGate
	byClass, err := s.prom.query(ctx, fmt.Sprintf("sum by (class) (increase(read_gate_bulk_bytes_total{%s}[%s]))", sel, s.window()), until)
	if err != nil {
		return nil, err
	}
	sent, err := s.prom.query(ctx, fmt.Sprintf("sum(increase(read_gate_sent_bytes_total{%s}[%s]))", sel, s.window()), until)
	if err != nil {
		return nil, err
	}
	total := sumOf(byClass)
	if total < 1 {
		return nil, nil
	}
	var classes []string
	for _, smp := range byClass {
		classes = append(classes, smp.Labels["class"])
	}
	p := &SegmentsPanel{Total: gigabytes(total)}
	if all := sumOf(sent); all > 0 {
		p.Share = percent(total / all)
	}
	for _, smp := range byClass {
		if smp.Value/total < 0.0005 {
			continue
		}
		c := smp.Labels["class"]
		name, desc := classInfo(c)
		p.Segments = append(p.Segments, Segment{Key: c, Name: name, Desc: desc, Slot: s.classSlot(c, classes),
			Value: smp.Value, Display: gigabytes(smp.Value), Share: percent(smp.Value / total), Width: half(smp.Value / total)})
	}
	sort.Slice(p.Segments, func(i, j int) bool { return p.Segments[i].Value > p.Segments[j].Value })
	return p, nil
}

func sumOf(smps []promSample) float64 {
	t := 0.0
	for _, s := range smps {
		t += s.Value
	}
	return t
}

// half is a fraction as 0-200 half-percent steps, for the chart.css classes.
func half(f float64) int {
	if math.IsNaN(f) || f <= 0 {
		return 0
	}
	if f >= 1 {
		return 200
	}
	return int(math.Round(f * 200))
}

// max1 keeps a bar for a non-zero value from vanishing.
func max1(w int) int {
	if w < 1 {
		return 1
	}
	return w
}

// niceCeil rounds up to 1, 2 or 5 times a power of ten.
func niceCeil(v float64) float64 {
	if v <= 0 {
		return 1
	}
	exp := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 5, 10} {
		if v <= m*exp {
			return m * exp
		}
	}
	return 10 * exp
}

func yTicks(top float64, format func(float64) string) []Tick {
	return []Tick{
		{Label: format(top), Pos: 0},
		{Label: format(top / 2), Pos: 100},
		{Label: "0", Pos: 200},
	}
}

// compact: 1,284 / 12.9K / 4.2M.
func compact(v float64) string {
	a := math.Abs(v)
	switch {
	case a >= 1e9:
		return trimZero(fmt.Sprintf("%.1f", v/1e9)) + "B"
	case a >= 1e6:
		return trimZero(fmt.Sprintf("%.1f", v/1e6)) + "M"
	case a >= 1e4:
		return trimZero(fmt.Sprintf("%.1f", v/1e3)) + "K"
	}
	s := strconv.FormatFloat(math.Round(v), 'f', 0, 64)
	if len(s) > 3 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s
}

func gigabytes(v float64) string {
	switch {
	case v >= 100e9:
		return fmt.Sprintf("%.0f GB", v/1e9)
	case v >= 1e9:
		return trimZero(fmt.Sprintf("%.1f", v/1e9)) + " GB"
	case v >= 1e6:
		return fmt.Sprintf("%.0f MB", v/1e6)
	}
	return fmt.Sprintf("%.0f KB", v/1e3)
}

func percent(f float64) string {
	switch p := f * 100; {
	case p > 0 && p < 0.1:
		return "<0.1%"
	case p < 10:
		return trimZero(fmt.Sprintf("%.1f", p)) + "%"
	default:
		return fmt.Sprintf("%.0f%%", p)
	}
}

func trimZero(s string) string {
	return strings.TrimSuffix(s, ".0")
}
