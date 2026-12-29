// relay-signals keeps the signals file strfry-policy reads for its links
// rule (docs/write-policy.md, "Links from strangers"): the keys that have a relay
// list (kind 10002) or have sent a zap (a kind 9735 naming them in P).
//
//   - At start and every -scan-every it scans the relay's own database
//     (`strfry scan`) for both, so what the relay holds is covered.
//   - It listens on a datagram socket for keys the plugin refused, and looks
//     them up in batches: in the relay's database again (a relay list may
//     have arrived since the scan), then on indexers and zap relays.
//
// The file only grows: a key once seen with a relay list or a zap stays.
// It holds keys, never events.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func main() {
	var o Options
	flag.StringVar(&o.File, "file", "", "signals file to keep (one hex pubkey per line)")
	flag.StringVar(&o.Socket, "socket", "", "datagram socket to listen on for keys to look up (\"\" = scans only)")
	strfry := flag.String("strfry", "", "strfry command with its config, e.g. \"strfry --config=/etc/strfry.conf\" (\"\" = no database scans)")
	flag.DurationVar(&o.ScanEvery, "scan-every", 24*time.Hour, "how often to rescan the relay's database")
	indexers := flag.String("indexers", "wss://purplepag.es,wss://relay.damus.io,wss://nos.lol", "comma-separated relays to ask for relay lists (kind 10002)")
	zapRelays := flag.String("zap-relays", "wss://relay.damus.io,wss://nos.lol,wss://relay.primal.net", "comma-separated relays to ask for zap receipts (kind 9735)")
	flag.DurationVar(&o.BatchWait, "batch-wait", 2*time.Second, "how long to gather keys before a lookup")
	flag.IntVar(&o.BatchMax, "batch-max", 100, "most keys in one lookup")
	flag.DurationVar(&o.RetryAfter, "retry-after", 10*time.Minute, "don't look a key up again sooner than this")
	flag.DurationVar(&o.Timeout, "timeout", 15*time.Second, "per relay and per scan")
	flag.StringVar(&o.MetricsFile, "metrics-file", "", "Prometheus text file to rewrite every 30 s (node_exporter textfile collector)")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if o.File == "" {
		fmt.Fprintln(os.Stderr, "relay-signals: -file is required")
		os.Exit(2)
	}
	o.Strfry = strings.Fields(*strfry)
	o.Indexers = splitList(*indexers)
	o.ZapRelays = splitList(*zapRelays)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	s, err := New(o)
	if err == nil {
		err = s.Run(ctx)
	}
	if err != nil && ctx.Err() == nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
