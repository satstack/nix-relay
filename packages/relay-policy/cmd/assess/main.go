// assess measures unsolicited content on a relay from a sample of its
// stored events (`strfry export`, as strfry-policy's measure.sh fetches it):
// what people outside the web of trust address to people in it, grouped into
// campaigns by similar text and shared links, with each author's "real user"
// signals, and scored against hand-made labels and strfry-policy replays.
// See docs/write-policy.md, "Finding spam".
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(s string) error { *m = append(*m, s); return nil }

func main() {
	var contexts, decisions multiFlag
	cfgPath := flag.String("config", "", "strfry-policy profile (JSON): tiers, allow, deny, snapshotFile; inbox tiers are the people to protect")
	snapPath := flag.String("snapshot", "", "WoT snapshot, overriding the profile's snapshotFile")
	sample := flag.String("sample", "", "sample of stored events, JSON lines (- for stdin)")
	flag.Var(&contexts, "context", "more events to learn author signals from (kind 0, 10002, 9735), e.g. signals.sh output; repeatable")
	flag.Var(&decisions, "decisions", "`name=file.tsv`: a strfry-policy -replay of the same sample, to score; repeatable")
	labelsPath := flag.String("labels", "", "labels TSV: event id or pubkey, spam|ham, note")
	authors := flag.Bool("authors", false, "only print the outside authors of addressed replies (input for signals.sh)")
	out := flag.String("out", "", "folder for events.tsv and labels.proposed.tsv")
	top := flag.Int("top", 20, "rows per table")
	flag.Parse()
	if err := run(*cfgPath, *snapPath, *sample, contexts, decisions, *labelsPath, *authors, *out, *top); err != nil {
		fmt.Fprintln(os.Stderr, "assess:", err)
		os.Exit(1)
	}
}

func run(cfgPath, snapPath, sample string, contexts, decisions []string, labelsPath string, authorsOnly bool, out string, top int) error {
	if cfgPath == "" || sample == "" {
		return fmt.Errorf("-config and -sample are required")
	}
	tab, inbox, err := loadConfig(cfgPath, snapPath)
	if err != nil {
		return err
	}
	if tab.Snapshot() == nil {
		fmt.Fprintln(os.Stderr, "assess: warning: no snapshot; only the allow list is the web of trust")
	}
	a := NewAssessor(tab, inbox, defaultOptions())
	if err := readEvents(sample, a.Add); err != nil {
		return err
	}
	if authorsOnly {
		w := bufio.NewWriter(os.Stdout)
		defer w.Flush()
		for _, pk := range a.Authors() {
			fmt.Fprintln(w, pk)
		}
		return nil
	}
	for _, c := range contexts {
		if err := readEvents(c, a.Learn); err != nil {
			return err
		}
	}
	a.Analyze()
	r := &Report{A: a, Context: len(contexts) > 0, Top: top}
	if labelsPath != "" {
		if r.Labels, err = readLabels(labelsPath); err != nil {
			return err
		}
	}
	for _, d := range decisions {
		name, path, ok := strings.Cut(d, "=")
		if !ok {
			path = d
			name = strings.TrimSuffix(filepath.Base(d), ".tsv")
		}
		dec, err := readDecisions(name, path)
		if err != nil {
			return err
		}
		r.Decisions = append(r.Decisions, dec)
	}
	w := bufio.NewWriter(os.Stdout)
	r.Write(w)
	if err := w.Flush(); err != nil {
		return err
	}
	if out == "" {
		return nil
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(out, "events.tsv"), r.WriteEvents); err != nil {
		return err
	}
	return writeFile(filepath.Join(out, "labels.proposed.tsv"), r.WriteProposed)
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
