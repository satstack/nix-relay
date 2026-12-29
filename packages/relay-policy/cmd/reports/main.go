// reports ranks NIP-56 reports (kind 1984) collected from relays: who was
// reported, by whom (each reporter's place in the web of trust), for what,
// and whether the reported content is on our relays. It writes a review file
// with the reported text for a person (or Claude) to judge, the other half of
// the write policy's assessment (docs/write-policy.md, "Finding spam").
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func main() {
	var contexts, held multiFlag
	reportsPath := flag.String("reports", "", "kind 1984 events, JSON lines")
	snapPath := flag.String("snapshot", "", "WoT snapshot (frenometer wot.tsv): reporters' and targets' hops")
	flag.Var(&contexts, "context", "events to show for the targets: reported events, kind 0, recent notes (JSON lines); repeatable")
	flag.Var(&held, "held", "`name=file.jsonl`: what one of our relays returned for the same queries; marks targets held there; repeatable")
	labelsPath := flag.String("labels", "", "labels TSV (event id or pubkey, spam|ham, note), as assess reads; shown next to targets")
	need := flag.Bool("need", false, "only print what to fetch: \"id\\t<hex>\" for reported events, \"author\\t<hex>\" for reported keys")
	out := flag.String("out", "", "folder for targets.tsv and review.txt")
	top := flag.Int("top", 40, "rows per table and targets in the review")
	flag.Parse()
	if err := run(*reportsPath, *snapPath, contexts, held, *labelsPath, *need, *out, *top); err != nil {
		fmt.Fprintln(os.Stderr, "reports:", err)
		os.Exit(1)
	}
}

func run(reportsPath, snapPath string, contexts, held []string, labelsPath string, need bool, out string, top int) error {
	if reportsPath == "" {
		return fmt.Errorf("-reports is required")
	}
	c, err := NewCollection(snapPath)
	if err != nil {
		return err
	}
	if err := readEvents(reportsPath, c.AddReport); err != nil {
		return err
	}
	if need {
		w := bufio.NewWriter(os.Stdout)
		defer w.Flush()
		c.WriteNeed(w)
		return nil
	}
	for _, p := range contexts {
		if err := readEvents(p, c.AddContext); err != nil {
			return err
		}
	}
	for _, h := range held {
		name, path, ok := strings.Cut(h, "=")
		if !ok {
			path, name = h, strings.TrimSuffix(filepath.Base(h), ".jsonl")
		}
		if err := readEvents(path, func(e *Event) { c.AddHeld(name, e) }); err != nil {
			return err
		}
		c.HeldNames = append(c.HeldNames, name)
	}
	if labelsPath != "" {
		if c.Labels, err = readLabels(labelsPath); err != nil {
			return err
		}
	}
	c.Analyze()
	w := bufio.NewWriter(os.Stdout)
	c.WriteReport(w, top)
	if err := w.Flush(); err != nil {
		return err
	}
	if out == "" {
		return nil
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(out, "targets.tsv"), c.WriteTargets); err != nil {
		return err
	}
	return writeFile(filepath.Join(out, "review.txt"), func(w io.Writer) { c.WriteReview(w, top) })
}

func writeFile(path string, f func(w io.Writer)) error {
	fh, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(fh)
	f(w)
	if err := w.Flush(); err != nil {
		fh.Close()
		return err
	}
	return fh.Close()
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
