// strfry-policy is strfry's write-policy plugin on the web-of-trust tiers:
// outbox for the WoT, inbox for strangers (docs/write-policy.md).
// strfry starts it and talks JSON lines on stdin/stdout; stderr goes to
// strfry's log.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"nix-relay/relay-policy/signals"
	"nix-relay/relay-policy/tiers"
)

func main() {
	cfgPath := flag.String("config", "", "JSON config file")
	check := flag.Bool("check", false, "validate the config and snapshot, exit")
	replay := flag.String("replay", "", "judge the events of a `strfry export` file (JSON lines in created_at order, - for stdin) on their own clock, print decisions as TSV and a summary on stderr")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if err := run(*cfgPath, *check, *replay); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func loadConfig(path string) (*Config, []Limits, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, nil, err
	}
	limits, err := tiers.DecodeLimits[Limits](data)
	if err != nil {
		return nil, nil, err
	}
	if err := cfg.Validate(limits); err != nil {
		return nil, nil, err
	}
	return &cfg, limits, nil
}

func run(cfgPath string, check bool, replay string) error {
	cfg, limits, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	store := tiers.NewStore(&cfg.Config, cfg.SnapshotFile)
	store.Reload()
	if check {
		if cfg.SnapshotFile != "" && store.Table().Snapshot() == nil {
			return errors.New("snapshot did not load")
		}
		return nil
	}
	p := NewPolicy(cfg, limits, store)
	m := newMetrics(cfg.DryRun)

	if replay != "" {
		return runReplay(p, m, replay)
	}

	poll, err := ParseDuration(cfg.PollInterval)
	if err != nil {
		return err
	}
	if poll == 0 {
		poll = 30 * time.Second
	}
	go store.Watch(poll, nil)
	if l := cfg.Strangers.Links; l != nil {
		every := time.Duration(l.PollInterval)
		if every == 0 {
			every = 5 * time.Second
		}
		go p.Signals.Watch(every, nil)
		m.sig = p.Signals
		if l.QueueSocket != "" {
			p.Queue = signals.NewQueue(l.QueueSocket)
			m.queue = p.Queue
		}
	}
	if cfg.MetricsFile != "" {
		go m.writeEvery(cfg.MetricsFile, 30*time.Second, store)
	}
	slog.Info("started", "dryRun", cfg.DryRun, "tiers", len(limits))
	return serve(p, m, os.Stdin, os.Stdout)
}

// serve answers strfry until stdin closes. Every request gets an answer:
// strfry rejects the event and restarts the plugin on a missing or
// mismatched one.
func serve(p *Policy, m *metrics, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			// No id to answer with; strfry times out and restarts us.
			slog.Error("unparseable request", "err", err)
			continue
		}
		d, ev := p.Decide(&req)
		m.count(d)
		resp := Response{Action: d.Action, Msg: d.Msg}
		if ev != nil {
			resp.ID = ev.ID
		} else {
			resp.ID = idOf(req.Event)
		}
		if d.Action != "accept" {
			logDecision(d, ev, &req, p.Cfg.DryRun || d.Dry)
			if p.Cfg.DryRun || d.Dry {
				resp = Response{ID: resp.ID, Action: "accept"}
			}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	return sc.Err()
}

func idOf(raw json.RawMessage) string {
	var v struct {
		ID string `json:"id"`
	}
	json.Unmarshal(raw, &v)
	return v.ID
}

// logDecision logs refusals, except the ones that come in floods (rate
// limits, duplicates): those are only counted.
func logDecision(d Decision, ev *Event, req *Request, dry bool) {
	if d.Reason == "rate-author" || d.Reason == "rate-ip" || d.Reason == "duplicate" || d.Reason == "fanout" {
		return
	}
	attrs := []any{"action", d.Action, "reason", d.Reason, "class", d.Class, "ip", req.SourceInfo}
	if ev != nil {
		attrs = append(attrs, "kind", ev.Kind, "pubkey", ev.Pubkey, "id", ev.ID)
	}
	if dry {
		attrs = append(attrs, "dryRun", true)
	}
	slog.Info("refused", attrs...)
}

// runReplay judges exported events as if each arrived over IPv4 at its
// created_at, from an unknown address (per-address limits are skipped).
// Rate buckets only refill as time moves forward, so the input should be in
// created_at order, as `strfry export` writes it.
func runReplay(p *Policy, m *metrics, path string) error {
	var in io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	fmt.Fprintln(w, "id\tkind\tpubkey\tclass\taction\treason\tbytes\tcreated_at")
	n := 0
	for sc.Scan() {
		raw := json.RawMessage(append([]byte(nil), sc.Bytes()...))
		var ts struct {
			CreatedAt int64 `json:"created_at"`
		}
		if err := json.Unmarshal(raw, &ts); err != nil {
			return fmt.Errorf("line %d: %w", n+1, err)
		}
		req := Request{Type: "new", Event: raw, ReceivedAt: ts.CreatedAt, SourceType: "IP4"}
		d, ev := p.Decide(&req)
		m.count(d)
		n++
		if ev != nil {
			fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%d\t%d\n", ev.ID, ev.Kind, ev.Pubkey, d.Class, d.Action, d.Reason, len(raw), ts.CreatedAt)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d events\n", n)
	m.summary(os.Stderr)
	return nil
}
