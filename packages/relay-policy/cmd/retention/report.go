package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"nix-relay/relay-policy/tiers"
)

func fmtAge(d time.Duration) string {
	switch {
	case d == forever:
		return "forever"
	case d == 0:
		return "-"
	case d%(24*time.Hour) == 0:
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// report prints what a run keeps and deletes, class by class.
func report(w io.Writer, p *Plan, dbSize int64, dry bool) {
	mode := "deleting"
	if dry {
		mode = "dry run"
	}
	fmt.Fprintf(w, "retention %s at %s\n", mode, p.now.UTC().Format(time.RFC3339))
	fmt.Fprintf(w, "scanned %d events, %s of JSON\n", p.ScannedEvents, tiers.Bytes(p.ScannedBytes))
	if p.Malformed > 0 {
		fmt.Fprintf(w, "%d malformed (a value of the wrong type, left empty)\n", p.Malformed)
	}
	if dbSize > 0 && p.ScannedBytes > 0 {
		fmt.Fprintf(w, "data.mdb %s: %.2f bytes per JSON byte now (free pages included)\n",
			tiers.Bytes(dbSize), float64(dbSize)/float64(p.ScannedBytes))
	}
	if p.BudgetJSON > 0 {
		fmt.Fprintf(w, "budget %s of data.mdb at ratio %.2f = %s of JSON\n", p.cfg.Budget, p.cfg.Ratio, tiers.Bytes(p.BudgetJSON))
		fmt.Fprintf(w, "projected: %s at the caps, %s after the budget\n", tiers.Bytes(p.capProj), tiers.Bytes(p.Projected))
	} else {
		fmt.Fprintf(w, "no budget: caps and rules only; projected %s\n", tiers.Bytes(p.Projected))
	}
	if p.FloorsOver {
		fmt.Fprintln(w, "FLOORS OVER BUDGET: every class is at its floor and the projection is still over")
	}
	fmt.Fprintln(w)

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "class\tprio\tfloor\tcap\tkeeps\tevents\tbytes\tdelete events\tdelete bytes\t")
	var te, tb, de, db int64
	for i := range p.numClasses() {
		var events, bytes int64
		for b := range p.histBytes[i] {
			events += p.histEvents[i][b]
			bytes += p.histBytes[i][b]
		}
		events += p.ruleEvents[i]
		bytes += p.ruleBytes[i]
		if events == 0 && i >= len(p.cfg.Classes) {
			continue
		}
		te, tb, de, db = te+events, tb+bytes, de+p.DeleteCount[i], db+p.DeleteBytes[i]
		prio, floor, cp, keeps := "", "", "", fmtAge(p.CutAge(i))
		if i < len(p.cfg.Classes) {
			c := p.cfg.Classes[i]
			prio = fmt.Sprint(c.Priority)
			if c.Rule != "" {
				floor, cp, keeps = "", "", "rule "+c.Rule
			} else {
				floor, cp = fmtAge(c.Floor.floor()), fmtAge(c.Cap.cap())
			}
		} else if i-len(p.cfg.Classes) == specialDeny {
			keeps = "nothing"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%d\t%s\t\n", p.ClassName(i), prio, floor, cp, keeps,
			events, tiers.Bytes(bytes), p.DeleteCount[i], tiers.Bytes(p.DeleteBytes[i]))
	}
	fmt.Fprintf(tw, "total\t\t\t\t\t%d\t%s\t%d\t%s\t\n", te, tiers.Bytes(tb), de, tiers.Bytes(db))
	tw.Flush()
}

// writeMetrics writes Prometheus text for node_exporter's textfile
// collector: temp file, then rename.
func writeMetrics(path string, p *Plan, dbSize int64, dry bool, res deleteResult, cd compactDecision, rec *compactRecord, scanTook, took time.Duration) error {
	var b strings.Builder
	gauge := func(name, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
	}
	b01 := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	gauge("retention_last_run_timestamp_seconds", "When the last run finished.")
	fmt.Fprintf(&b, "retention_last_run_timestamp_seconds %d\n", time.Now().Unix())
	gauge("retention_dry_run", "1 if the last run only reported.")
	fmt.Fprintf(&b, "retention_dry_run %d\n", b01(dry))
	gauge("retention_run_seconds", "How long the last run took, by phase.")
	fmt.Fprintf(&b, "retention_run_seconds{phase=\"scan\"} %.1f\n", scanTook.Seconds())
	fmt.Fprintf(&b, "retention_run_seconds{phase=\"total\"} %.1f\n", took.Seconds())
	gauge("retention_scanned_bytes", "Event JSON bytes in the database at the last scan.")
	fmt.Fprintf(&b, "retention_scanned_bytes %d\n", p.ScannedBytes)
	gauge("retention_projected_bytes", "Event JSON bytes kept after the last run's cutoffs.")
	fmt.Fprintf(&b, "retention_projected_bytes %d\n", p.Projected)
	if p.BudgetJSON > 0 {
		gauge("retention_budget_bytes", "The budget in event JSON bytes (data.mdb budget / ratio).")
		fmt.Fprintf(&b, "retention_budget_bytes %d\n", p.BudgetJSON)
	}
	gauge("retention_floors_over_budget", "1 if the floors alone exceed the budget.")
	fmt.Fprintf(&b, "retention_floors_over_budget %d\n", b01(p.FloorsOver))
	if dbSize > 0 && p.ScannedBytes > 0 {
		gauge("retention_db_ratio", "data.mdb size per event JSON byte, free pages included.")
		fmt.Fprintf(&b, "retention_db_ratio %.3f\n", float64(dbSize)/float64(p.ScannedBytes))
	}
	gauge("retention_class_bytes", "Event JSON bytes per class at the last scan.")
	for i := range p.numClasses() {
		var n int64
		for _, v := range p.histBytes[i] {
			n += v
		}
		fmt.Fprintf(&b, "retention_class_bytes{class=%q} %d\n", p.ClassName(i), n+p.ruleBytes[i])
	}
	gauge("retention_class_events", "Events per class at the last scan.")
	for i := range p.numClasses() {
		var n int64
		for _, v := range p.histEvents[i] {
			n += v
		}
		fmt.Fprintf(&b, "retention_class_events{class=%q} %d\n", p.ClassName(i), n+p.ruleEvents[i])
	}
	gauge("retention_class_cutoff_seconds", "Age each class keeps after the last run (-1: forever or by rule).")
	for i := range len(p.cfg.Classes) {
		v := int64(-1)
		if a := p.CutAge(i); a != forever && p.cfg.Classes[i].Rule == "" {
			v = int64(a.Seconds())
		}
		fmt.Fprintf(&b, "retention_class_cutoff_seconds{class=%q} %d\n", p.ClassName(i), v)
	}
	gauge("retention_class_deleted_events", "Events the last run deleted (or would have, in a dry run), per class.")
	for i := range p.numClasses() {
		fmt.Fprintf(&b, "retention_class_deleted_events{class=%q} %d\n", p.ClassName(i), p.DeleteCount[i])
	}
	gauge("retention_class_deleted_bytes", "Event JSON bytes the last run deleted (or would have), per class.")
	for i := range p.numClasses() {
		fmt.Fprintf(&b, "retention_class_deleted_bytes{class=%q} %d\n", p.ClassName(i), p.DeleteBytes[i])
	}
	gauge("retention_delete_batch_max_seconds", "Longest `strfry delete` batch in the last run: how long the relay's writes waited.")
	fmt.Fprintf(&b, "retention_delete_batch_max_seconds %.3f\n", res.maxBatch.Seconds())
	gauge("retention_delete_failed", "1 if the last run's deletes stopped on an error.")
	fmt.Fprintf(&b, "retention_delete_failed %d\n", b01(res.err != nil))

	if cd.Dense > 0 {
		gauge("retention_db_bloat", "data.mdb after the last run over the size its live events would take freshly compacted.")
		fmt.Fprintf(&b, "retention_db_bloat %.3f\n", cd.Bloat)
		gauge("retention_dense_ratio", "data.mdb bytes per live JSON byte right after a compact: learned from the last requested compact, else the config's.")
		src := "config"
		if cd.RatioLearned {
			src = "compact"
		}
		fmt.Fprintf(&b, "retention_dense_ratio{source=%q} %.3f\n", src, cd.Ratio)
	}
	gauge("retention_compact_requested", "1 if the last run asked for a compact.")
	fmt.Fprintf(&b, "retention_compact_requested %d\n", b01(cd.Want))
	if rec != nil {
		gauge("retention_last_compact_timestamp_seconds", "When the last compact finished (its record, as of the last run).")
		fmt.Fprintf(&b, "retention_last_compact_timestamp_seconds %d\n", rec.Time.Unix())
		gauge("retention_last_compact_bytes", "data.mdb before and after the last compact.")
		fmt.Fprintf(&b, "retention_last_compact_bytes{when=\"before\"} %d\n", rec.Before)
		fmt.Fprintf(&b, "retention_last_compact_bytes{when=\"after\"} %d\n", rec.After)
		gauge("retention_last_compact_down_seconds", "How long strfry was stopped in the last compact.")
		fmt.Fprintf(&b, "retention_last_compact_down_seconds %d\n", rec.Down)
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".retention-*.prom")
	if err != nil {
		return err
	}
	if _, err := tmp.WriteString(b.String()); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	tmp.Chmod(0o644)
	tmp.Close()
	return os.Rename(tmp.Name(), path)
}
