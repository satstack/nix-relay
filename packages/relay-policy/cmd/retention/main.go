// retention deletes what a relay host can't afford to keep (docs/retention.md):
// it scans strfry's database, gives each event an owner (its author's tier,
// or for gift wraps and zap receipts their recipients') and a class, picks
// an age cutoff per class so the projected size fits the budget without
// going below any class's floor, and deletes the rest with `strfry delete`,
// in batches, while strfry runs. A daily timer runs it. When the file has
// grown well past its live data, it asks for a compact (compact.go), which
// gives the freed pages back.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"nix-relay/relay-policy/tiers"
)

func main() {
	cfgPath := flag.String("config", "", "JSON config file")
	check := flag.Bool("check", false, "validate the config (and the snapshot, if set), exit")
	dryRun := flag.Bool("dry-run", false, "report, delete nothing (also config dryRun)")
	input := flag.String("input", "", "read events from a JSON lines file (- for stdin) instead of `strfry scan`; implies -dry-run")
	idsFile := flag.String("ids", "", "write the IDs that would be or are deleted, with their class, to this TSV file")
	nowFlag := flag.Int64("now", 0, "judge ages at this unix time instead of now (with -input)")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if err := run(*cfgPath, *check, *dryRun, *input, *idsFile, *nowFlag); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func run(cfgPath string, check, dryRun bool, input, idsFile string, nowUnix int64) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	store := tiers.NewStore(&cfg.Config, cfg.SnapshotFile)
	store.Reload()
	table := store.Table()
	if cfg.SnapshotFile != "" && table.Snapshot() == nil {
		// Without the snapshot every member would look like a stranger.
		return errors.New("snapshot did not load; refusing to classify everyone as a stranger")
	}
	if check {
		return nil
	}
	dry := dryRun || cfg.DryRun || input != ""
	now := time.Now()
	if nowUnix != 0 {
		now = time.Unix(nowUnix, 0)
	}

	start := time.Now()
	plan := NewPlan(cfg, NewOwners(&cfg.Config, table), now)
	if err := scan(cfg, input, plan); err != nil {
		return err
	}
	scanTook := time.Since(start)
	plan.Decide()

	var dbSize int64
	if cfg.DBFile != "" {
		if fi, err := os.Stat(cfg.DBFile); err == nil {
			dbSize = fi.Size()
		}
	}
	report(os.Stdout, plan, dbSize, dry)

	var ids []string
	var idsOut *bufio.Writer
	if idsFile != "" {
		f, err := os.Create(idsFile)
		if err != nil {
			return err
		}
		defer f.Close()
		idsOut = bufio.NewWriter(f)
		defer idsOut.Flush()
	}
	plan.Deletions(func(id [32]byte, class int) {
		h := hex.EncodeToString(id[:])
		if idsOut != nil {
			fmt.Fprintf(idsOut, "%s\t%s\n", h, plan.ClassName(class))
		}
		if !dry {
			ids = append(ids, h)
		}
	})

	res := deleteResult{}
	if !dry {
		res = deleteBatches(cfg, ids)
	}

	cd, rec := compaction(cfg, plan, dry, res, now)
	if cfg.MetricsFile != "" {
		if err := writeMetrics(cfg.MetricsFile, plan, dbSize, dry, res, cd, rec, scanTook, time.Since(start)); err != nil {
			slog.Error("metrics", "err", err)
		}
	}
	slog.Info("done", "dryRun", dry, "scanned", plan.ScannedEvents, "malformed", plan.Malformed, "deleted", res.deleted,
		"batches", res.batches, "maxBatch", res.maxBatch.Round(time.Millisecond), "floorsOverBudget", plan.FloorsOver,
		"took", time.Since(start).Round(time.Second))
	if plan.FloorsOver {
		slog.Warn("the floors alone exceed the budget: the host is too small for what it promises")
	}
	return res.err
}

// compaction decides whether to ask for a compact after the pass, logs the
// decision, and writes the request when it wants one (never in a dry run,
// nor after a failed delete).
func compaction(cfg *Config, plan *Plan, dry bool, res deleteResult, now time.Time) (compactDecision, *compactRecord) {
	c := cfg.Compact
	if c.RequestFile != "" {
		os.Remove(c.RequestFile) // a request left by a run whose compact never ran
	}
	rec, err := readCompactRecord(c.RecordFile)
	if err != nil {
		slog.Warn("compact record", "err", err)
	}
	var dbSize int64
	if cfg.DBFile != "" {
		if fi, err := os.Stat(cfg.DBFile); err == nil {
			dbSize = fi.Size() // after the deletes, which don't shrink it
		}
	}
	kept := plan.ScannedBytes
	for _, b := range plan.DeleteBytes {
		kept -= b
	}
	free := int64(-1)
	if cfg.DBFile != "" {
		free = freeBytes(filepath.Dir(cfg.DBFile))
	}
	d := decideCompact(c, now, dbSize, kept, free, rec, cfg.Ratio)
	if d.Want && res.err != nil {
		d.Want, d.Reason = false, "deletes failed"
	}
	src := "config"
	if d.RatioLearned {
		src = "last compact"
	}
	verb := "skip"
	switch {
	case d.Want && dry:
		verb = "would compact (dry run)"
	case d.Want:
		verb = "requested"
		if err := writeCompactRequest(c.RequestFile, kept); err != nil {
			slog.Error("compact request", "err", err)
			d.Want, d.Reason, verb = false, "request not written: "+err.Error(), "skip"
		}
	}
	slog.Info("compaction", "decision", verb, "reason", d.Reason, "dataMdb", tiers.Bytes(dbSize),
		"live", tiers.Bytes(kept), "ratio", fmt.Sprintf("%.2f", d.Ratio), "ratioFrom", src,
		"bloat", fmt.Sprintf("%.2f", d.Bloat))
	if dry {
		d.Want = false // nothing was requested; the log line says what would have been
	}
	return d, rec
}

// scan feeds every stored event to the plan, from `strfry scan` or a file.
func scan(cfg *Config, input string, plan *Plan) error {
	var in io.Reader
	var cmd *exec.Cmd
	var stderr bytes.Buffer
	switch input {
	case "":
		args := append(append([]string{}, cfg.Strfry[1:]...), "scan", "{}")
		cmd = exec.Command(cfg.Strfry[0], args...)
		cmd.Stderr = &stderr
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		in = out
	case "-":
		in = os.Stdin
	default:
		f, err := os.Open(input)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	r := bufio.NewReaderSize(in, 1<<20)
	var e Event
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			e = Event{}
			if jerr := json.Unmarshal(line, &e); jerr != nil {
				// A value of the wrong type (strfry can store an event with
				// a number in a tag): Unmarshal still
				// fills in the rest, so classify it with that value empty
				// rather than give up on the whole run.
				var te *json.UnmarshalTypeError
				if !errors.As(jerr, &te) {
					if cmd != nil {
						cmd.Process.Kill()
						cmd.Wait()
					}
					return fmt.Errorf("event %d: %w", plan.ScannedEvents+1, jerr)
				}
				plan.Malformed++
				if plan.Malformed <= 5 {
					slog.Warn("malformed event", "id", e.ID, "kind", e.Kind, "err", jerr)
				}
			}
			plan.Add(&e, len(bytes.TrimRight(line, "\n")))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if cmd != nil {
		if err := cmd.Wait(); err != nil {
			return fmt.Errorf("strfry scan: %w: %s", err, lastLine(stderr.String()))
		}
	}
	return nil
}

type deleteResult struct {
	deleted  int64
	batches  int
	maxBatch time.Duration
	err      error
}

// deleteBatches runs `strfry delete --filter {"ids":[...]}` per batch. Each
// is one LMDB write transaction, during which the relay's writer waits.
func deleteBatches(cfg *Config, ids []string) deleteResult {
	var res deleteResult
	for i := 0; i < len(ids); i += cfg.BatchSize {
		batch := ids[i:min(i+cfg.BatchSize, len(ids))]
		filter, _ := json.Marshal(map[string]any{"ids": batch})
		args := append(append([]string{}, cfg.Strfry[1:]...), "delete", "--filter="+string(filter))
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		cmd := exec.CommandContext(ctx, cfg.Strfry[0], args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		t := time.Now()
		err := cmd.Run()
		took := time.Since(t)
		cancel()
		if err != nil {
			res.err = fmt.Errorf("strfry delete (batch %d): %w: %s", res.batches+1, err, lastLine(stderr.String()))
			return res
		}
		res.deleted += int64(len(batch))
		res.batches++
		res.maxBatch = max(res.maxBatch, took)
		if i+cfg.BatchSize < len(ids) && cfg.BatchPause > 0 {
			time.Sleep(time.Duration(cfg.BatchPause))
		}
	}
	return res
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		return s[i+1:]
	}
	return s
}
