package main

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

type Report struct {
	A         *Assessor
	Labels    Labels
	Decisions []*Decisions
	Context   bool // author signals were looked up beyond the sample
	Top       int
}

func pct(a, b int) string {
	if b == 0 {
		return "    -"
	}
	return fmt.Sprintf("%5.1f%%", 100*float64(a)/float64(b))
}

func short(pk string) string {
	if len(pk) > 16 {
		return pk[:16] + "…"
	}
	return pk
}

func snippet(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// scored are the events labels and decisions are counted over: addressed,
// textual, from outside the web of trust.
func (r *Report) scored() []*Item {
	var out []*Item
	for _, it := range r.A.Addressed {
		if textual(it.Group) {
			out = append(out, it)
		}
	}
	return out
}

func (r *Report) label(it *Item) string {
	if r.Labels != nil {
		if l := r.Labels.of(it); l != "" {
			return l
		}
	}
	return ""
}

func (r *Report) Write(w io.Writer) {
	t := &r.A.Totals
	span := time.Duration(t.Last-t.First) * time.Second
	fmt.Fprintf(w, "sample: %d events, %d bytes, %s to %s (%.1f h)\n", t.Events, t.Bytes,
		time.Unix(t.First, 0).UTC().Format(time.RFC3339), time.Unix(t.Last, 0).UTC().Format(time.RFC3339), span.Hours())
	fmt.Fprintf(w, "web of trust: %d events; outside it: %d events, %d bytes\n", t.WoTEvents, t.OutsideEvents, t.OutsideBytes)
	sc := r.scored()
	fmt.Fprintf(w, "outside replies, mentions and comments: %d addressed to the web of trust, %d to no one in it\n",
		len(sc), t.UnaddressedOutsideTextual)
	fmt.Fprintln(w, "The sample holds only what the current policy stored: what it refused is not here.")

	fmt.Fprintf(w, "\n== Addressed to the web of trust, from outside it\n")
	fmt.Fprintf(w, "%-10s %8s %12s\n", "group", "events", "bytes")
	gs := make([]string, 0, len(t.ByGroup))
	for g := range t.ByGroup {
		gs = append(gs, g)
	}
	sort.Slice(gs, func(i, j int) bool { return t.ByGroup[gs[i]].Events > t.ByGroup[gs[j]].Events })
	for _, g := range gs {
		fmt.Fprintf(w, "%-10s %8d %12d\n", g, t.ByGroup[g].Events, t.ByGroup[g].Bytes)
	}

	r.writeTargets(w, sc)
	r.writeClusters(w)
	r.writeSignals(w, sc)
	r.writeScores(w, sc)
	r.writePayloads(w)
}

// writePayloads lists events with a script URI, from anyone: a web-of-trust
// author posting one most likely has a compromised key.
func (r *Report) writePayloads(w io.Writer) {
	fmt.Fprintf(w, "\n== Script URIs (client exploits, any author: %d events)\n", len(r.A.Payloads))
	if len(r.A.Payloads) == 0 {
		return
	}
	fmt.Fprintln(w, "From a web-of-trust key this most likely means the key is compromised: check it, mark it leaked.")
	fmt.Fprintf(w, "%-12s %-12s %6s  %s\n", "class", "author", "kind", "text")
	for i, p := range r.A.Payloads {
		if i >= r.Top {
			fmt.Fprintf(w, "… %d more\n", len(r.A.Payloads)-i)
			break
		}
		fmt.Fprintf(w, "%-12s %-12s %6d  %s\n", p.Class, short(p.Ev.Pubkey), p.Ev.Kind, snippet(p.Ev.Content, 100))
	}
}

func (r *Report) writeTargets(w io.Writer, sc []*Item) {
	spam := map[string]int{}
	for _, it := range sc {
		if r.label(it) == "spam" || (r.label(it) == "" && it.Proposed == "spam") {
			for _, tg := range it.Targets {
				spam[tg]++
			}
		}
	}
	type row struct {
		pk string
		tc *TargetCount
	}
	var rows []row
	for pk, tc := range r.A.Totals.ByTarget {
		rows = append(rows, row{pk, tc})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].tc.Events != rows[j].tc.Events {
			return rows[i].tc.Events > rows[j].tc.Events
		}
		return rows[i].pk < rows[j].pk
	})
	fmt.Fprintf(w, "\n== Who gets them: replies, mentions, comments (top %d of %d people)\n", r.Top, len(rows))
	fmt.Fprintf(w, "%-17s %-14s %7s %6s %6s\n", "target", "tier", "events", "keys", "spam")
	for i, x := range rows {
		if i == r.Top {
			break
		}
		ti, _ := r.A.tierOf(x.pk)
		fmt.Fprintf(w, "%-17s %-14s %7d %6d %6d\n", short(x.pk), r.A.tab.Name(ti), x.tc.Events, len(x.tc.Authors), spam[x.pk])
	}
	fmt.Fprintln(w, "spam: labelled spam, or proposed when unlabelled")
}

func (r *Report) writeClusters(w io.Writer) {
	fmt.Fprintf(w, "\n== Clusters of similar text or a shared link (top %d of %d)\n", r.Top, len(r.A.Clusters))
	fmt.Fprintf(w, "%4s %7s %9s %5s %7s %-9s %-24s %s\n", "#", "events", "addressed", "keys", "targets", "proposed", "top link", "example")
	shown := 0
	for _, c := range r.A.Clusters {
		if shown == r.Top {
			break
		}
		if c.Addressed == 0 {
			continue
		}
		shown++
		ex := c.Items[0]
		for _, it := range c.Items {
			if len(it.Targets) > 0 {
				ex = it
				break
			}
		}
		h := strings.TrimPrefix(hostNote(c), ", link ")
		fmt.Fprintf(w, "%4d %7d %9d %5d %7d %-9s %-24s %s\n", c.ID, len(c.Items), c.Addressed, len(c.Authors),
			len(c.Targets), c.Why, snippet(h, 24), snippet(ex.Ev.Content, 80))
	}
	fmt.Fprintf(w, "campaign: %d+ keys; repeat: one key, %d+ replies to %d+ people. Also proposed outside clusters: fan-out,\n"+
		"one key replying to %d+ people. Proposals never use author signals, so rules built on signals can be scored fairly.\n",
		r.A.opts.CampaignKeys, r.A.opts.RepeatEvents, r.A.opts.RepeatTargets, r.A.opts.FanoutTargets)
}

type sigRow struct{ keys, profile, relayList, zapped, followed, real int }

func (s *sigRow) add(g *Signals) {
	s.keys++
	if g == nil {
		return
	}
	if g.Profile {
		s.profile++
	}
	if g.RelayList {
		s.relayList++
	}
	if g.Zapped {
		s.zapped++
	}
	if g.Followed {
		s.followed++
	}
	if g.Real() {
		s.real++
	}
}

// authorLabel: spam if any of the author's scored events is spam, else ham
// if any is ham.
func (r *Report) authorLabels(sc []*Item, proposed bool) map[string]string {
	out := map[string]string{}
	for _, it := range sc {
		l := r.label(it)
		if proposed && l == "" {
			l = it.Proposed
		}
		pk := it.Ev.Pubkey
		if l == "spam" || (l == "ham" && out[pk] == "") {
			out[pk] = l
		}
	}
	return out
}

func (r *Report) writeSignals(w io.Writer, sc []*Item) {
	fmt.Fprintf(w, "\n== Author signals (outside authors of addressed replies, mentions, comments)\n")
	if !r.Context {
		fmt.Fprintln(w, "Only signals inside the sample were seen: run with -context (signals.sh) for real numbers.")
	}
	labelled := r.authorLabels(sc, false)
	withProposed := r.authorLabels(sc, true)
	rows := map[string]*sigRow{}
	order := []string{"all", "labelled spam", "labelled ham", "proposed spam", "unlabelled"}
	for _, k := range order {
		rows[k] = &sigRow{}
	}
	for _, pk := range r.A.Authors() {
		g := r.A.sig[pk]
		rows["all"].add(g)
		switch {
		case labelled[pk] == "spam":
			rows["labelled spam"].add(g)
		case labelled[pk] == "ham":
			rows["labelled ham"].add(g)
		case withProposed[pk] == "spam":
			rows["proposed spam"].add(g)
		default:
			rows["unlabelled"].add(g)
		}
	}
	fmt.Fprintf(w, "%-14s %6s %7s %7s %7s %9s %7s\n", "authors", "keys", "kind 0", "10002", "zapped", "followed", "real")
	for _, k := range order {
		s := rows[k]
		if s.keys == 0 && k != "all" {
			continue
		}
		fmt.Fprintf(w, "%-14s %6d %7d %7d %7d %9d %7d\n", k, s.keys, s.profile, s.relayList, s.zapped, s.followed, s.real)
	}
	fmt.Fprintln(w, "followed: in the snapshot beyond the tiers (hop 3). real: 10002, zapped or followed (the due-diligence test).")
}

type matrix struct{ spamRefused, spamPassed, hamRefused, hamPassed, unRefused, unPassed int }

func (m *matrix) add(label string, refused bool) {
	switch {
	case label == "spam" && refused:
		m.spamRefused++
	case label == "spam":
		m.spamPassed++
	case label == "ham" && refused:
		m.hamRefused++
	case label == "ham":
		m.hamPassed++
	case refused:
		m.unRefused++
	default:
		m.unPassed++
	}
}

func (m *matrix) row(w io.Writer, name string) {
	fmt.Fprintf(w, "%-22s %7d %7d %7d %7d %9d %9d\n", name, m.spamRefused, m.spamPassed, m.hamRefused, m.hamPassed, m.unRefused, m.unPassed)
}

func (r *Report) writeScores(w io.Writer, sc []*Item) {
	nSpam, nHam, nProp := 0, 0, 0
	for _, it := range sc {
		switch r.label(it) {
		case "spam":
			nSpam++
		case "ham":
			nHam++
		default:
			if it.Proposed == "spam" {
				nProp++
			}
		}
	}
	fmt.Fprintf(w, "\n== Labels and scores (addressed replies, mentions, comments from outside: %d)\n", len(sc))
	fmt.Fprintf(w, "labelled spam %d, ham %d, unlabelled %d (%d of them proposed spam: confirm them in labels.tsv)\n",
		nSpam, nHam, len(sc)-nSpam-nHam, nProp)
	fmt.Fprintf(w, "\n%-22s %7s %7s %7s %7s %9s %9s\n", "", "spam", "spam", "ham", "ham", "unlabeld", "unlabeld")
	fmt.Fprintf(w, "%-22s %7s %7s %7s %7s %9s %9s\n", "profile", "refused", "passed", "refused", "passed", "refused", "passed")

	for _, d := range r.Decisions {
		var m matrix
		hamWhy := map[string]int{}
		var spamPassed []*Item
		missing := 0
		for _, it := range sc {
			dec, ok := d.By[it.Ev.ID]
			if !ok {
				missing++
				continue
			}
			refused := dec[0] != "accept"
			l := r.label(it)
			m.add(l, refused)
			if l == "ham" && refused {
				hamWhy[dec[1]]++
			}
			if l == "spam" && !refused {
				spamPassed = append(spamPassed, it)
			}
		}
		m.row(w, d.Name)
		if missing > 0 {
			fmt.Fprintf(w, "  %d events missing from %s's decisions (another sample?)\n", missing, d.Name)
		}
		for why, n := range hamWhy {
			fmt.Fprintf(w, "  ham refused for %s: %d\n", why, n)
		}
		for i, it := range spamPassed {
			if i == 3 {
				fmt.Fprintf(w, "  … %d more spam passed\n", len(spamPassed)-3)
				break
			}
			fmt.Fprintf(w, "  spam passed: %s %s\n", short(it.Ev.ID), snippet(it.Ev.Content, 70))
		}
	}
	// The proposed rule, without a policy implementation: refuse when the
	// author shows no signal.
	var m matrix
	for _, it := range sc {
		m.add(r.label(it), !r.A.sig[it.Ev.Pubkey].Real())
	}
	m.row(w, "rule: due diligence")
	fmt.Fprintln(w, "rule: due diligence refuses addressed replies from authors who aren't \"real\" (see signals).")
	if !r.Context {
		fmt.Fprintln(w, "  (without -context it refuses nearly everyone: signals were not looked up)")
	}
}

// WriteEvents writes one TSV row per addressed outside event, for review.
func (r *Report) WriteEvents(w io.Writer) {
	fmt.Fprintln(w, "id\tcreated_at\tgroup\tkind\tpubkey\tclass\ttargets\ttarget\tcluster\thosts\tkind0\t10002\tzapped\tfollowed\tproposed\tlabel\tcontent")
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	for _, it := range r.A.Addressed {
		g := r.A.sig[it.Ev.Pubkey]
		if g == nil {
			g = &Signals{}
		}
		cl := ""
		if it.Cluster > 0 {
			cl = itoa(it.Cluster)
		}
		content := ""
		if textual(it.Group) {
			content = snippet(it.Ev.Content, 200)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Ev.ID, it.Ev.CreatedAt, it.Group, it.Ev.Kind, it.Ev.Pubkey, it.Class, len(it.Targets), it.Targets[0], cl,
			strings.Join(it.Hosts, ","), b(g.Profile), b(g.RelayList), b(g.Zapped), b(g.Followed), it.Proposed, r.label(it),
			strings.ReplaceAll(content, "\t", " "))
	}
}

// WriteProposed writes the proposed labels not yet decided, in labels.tsv's
// format, for a person to confirm and copy.
func (r *Report) WriteProposed(w io.Writer) {
	fmt.Fprintln(w, "# Proposed from clustering; check each, then copy the right lines to labels.tsv.")
	for _, it := range r.scored() {
		if it.Proposed != "" && r.label(it) == "" {
			fmt.Fprintf(w, "%s\t%s\t%s | %s\n", it.Ev.ID, it.Proposed, it.ProposedNote, snippet(it.Ev.Content, 80))
		}
	}
	for _, p := range r.A.Payloads {
		if r.Labels[p.Ev.ID] == "" {
			fmt.Fprintf(w, "%s\tspam\tscript-uri from %s (compromised key?) | %s\n", p.Ev.ID, p.Class, snippet(p.Ev.Content, 80))
		}
	}
}
