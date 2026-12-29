// read-gate is a websocket proxy in front of strfry for the read side: it
// sends a NIP-42 AUTH challenge on connect, classes connections by the AUTHed
// pubkey's web-of-trust tier, ends live subscriptions to every kind
// (firehoses) at EOSE for classes that may not keep them, holds unscoped
// bulk reads (crawlers) to a byte budget, and charges for the delivery of some
// kinds. Everything else passes through to strfry untouched. See
// docs/read-gate.md.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"nix-relay/relay-policy/tiers"
)

type Config struct {
	tiers.Config
	Listen        string `json:"listen"`        // where Caddy sends the relay's traffic
	MetricsListen string `json:"metricsListen"` // Prometheus text at /metrics; "" = off
	Upstream      string `json:"upstream"`      // strfry, e.g. ws://127.0.0.1:7777
	// Hosts are the relay's hostnames, for AUTH events' relay tag.
	Hosts []string `json:"hosts"`
	// MaxMessage is the largest client message read: strfry's
	// relay.maxWebsocketPayloadSize, so oversized messages are cut here, not
	// read and parsed only for strfry to refuse. 0: strfry's default, 128 KiB.
	MaxMessage int64 `json:"maxMessage"`
	// RealIPHeader carries the client's address from Caddy, and is passed on
	// to strfry (its relay.realIpHeader), lower-case.
	RealIPHeader string `json:"realIpHeader"`
	SnapshotFile string `json:"snapshotFile"` // "" = allow list only
	PollInterval string `json:"pollInterval"` // Go duration, default 30s
	// SliceTags are single-letter tag filters that name a category (a kind,
	// a label, a mime type) rather than a thing: like kinds, they narrow a
	// filter without scoping it. Every other single-letter tag scopes, as
	// ids and authors do. Default: #k, #K, #l, #L, #m, #M.
	SliceTags []string `json:"sliceTags"`
	// DryRun counts and logs the firehoses it would end, and ends none.
	DryRun bool `json:"dryRun"`
	// Bulk is the budget for unscoped reads; nil = off.
	Bulk *BulkConfig `json:"bulk"`
	// Tor is a second listener, for the relay's onion service; nil = none.
	Tor *TorConfig `json:"tor"`
	// Metered charges for the delivery of some kinds; nil = off.
	Metered *MeteredConfig `json:"metered"`
	// Shed drops live ephemeral events for clients that are behind; nil =
	// off, and strfry holds them instead.
	Shed *ShedConfig `json:"shed"`
	// Connections caps how many clients may be connected; nil = no cap.
	Connections *ConnectionsConfig `json:"connections"`
}

// ConnectionsConfig caps open client connections, on both listeners together
// (conns.go).
type ConnectionsConfig struct {
	// Max is the most there can be, whoever they are.
	Max int `json:"max"`
	// Reserve of them are kept for keys in a tier: connections without one
	// get at most Max less Reserve.
	Reserve int `json:"reserve"`
}

// ShedConfig is how far behind a client may fall on live ephemeral events
// (shed.go). It applies to every class: it protects the relay's memory, and
// only bites while events come in faster than the client gets them.
type ShedConfig struct {
	// QueueBytes of them may wait for one client; more are dropped.
	QueueBytes int64 `json:"queueBytes"`
}

// MeteredConfig is what reading events of some kinds costs, stored or live,
// prepaid with Cashu tokens over the websocket (metered.go, pay.go,
// docs/ecash.md). Keys in a tier read them free. Writing them is free.
type MeteredConfig struct {
	Kinds []int `json:"kinds"`
	// BytesPerSat is how many bytes of them, as sent, a sat buys.
	BytesPerSat int64 `json:"bytesPerSat"`
	// Mint is the URL of the one mint whose tokens are taken.
	Mint string `json:"mint"`
	// StateDir holds the balances and the money received.
	StateDir string `json:"stateDir"`
	// InfoURL is a page on how to pay, named to those refused; "" = none.
	InfoURL string `json:"infoUrl"`
	// DryRun counts what it would withhold, withholds nothing and takes no
	// payment.
	DryRun bool `json:"dryRun"`
}

// maxBytesPerSat keeps the largest token's credit within an int64.
const maxBytesPerSat = 1 << 32

// TorConfig is the listener the onion service maps to. Tor clients all
// arrive from the local tor daemon, so there is no address to meter or
// trust: they share one bulk budget, and reads there need AUTH.
type TorConfig struct {
	Listen string `json:"listen"`
	// Hosts are the onion hostnames, accepted in AUTH events' relay tag on
	// this listener (as well as Config.Hosts).
	Hosts []string `json:"hosts"`
	// RequireTier: only keys in a tier may read over Tor. Otherwise any
	// valid AUTH will do, so the gate needs no snapshot.
	RequireTier bool `json:"requireTier"`
	// DryRun counts and logs the reads it would refuse, and refuses none.
	DryRun bool `json:"dryRun"`
}

// BulkConfig limits how many bytes of stored events a client may take with
// unscoped REQs (scopes historic, kinds and all), before EOSE. That is what
// crawlers paging through the relay cost. Anonymous and stranger
// connections share a budget per IPv4 address or IPv6 /64 (a stranger's key
// is free to make); a tiered key without Limits.Bulk has its own.
type BulkConfig struct {
	BurstBytes     int64 `json:"burstBytes"`
	PerMinuteBytes int64 `json:"perMinuteBytes"`
	// RefuseAnonymousAll answers unauthenticated REQs of scope all (no ids,
	// authors, kinds or tags: every event of every kind) with CLOSED
	// auth-required at once, instead of metering them. AUTHed strangers
	// still draw on the budget.
	RefuseAnonymousAll bool `json:"refuseAnonymousAll"`
	// DryRun counts and logs what it would refuse, and refuses nothing.
	DryRun bool `json:"dryRun"`
}

// Limits are read-gate's per-tier fields in the shared tier table.
type Limits struct {
	Name string `json:"name"`
	// Firehose: the tier's AUTHed connections may keep live unscoped
	// subscriptions after EOSE.
	Firehose bool `json:"firehose"`
	// Bulk: the tier's AUTHed connections are exempt from the bulk budget.
	Bulk bool `json:"bulk"`
}

var defaultSliceTags = []string{"#k", "#K", "#l", "#L", "#m", "#M"}

func main() {
	cfgPath := flag.String("config", "", "JSON config file")
	check := flag.Bool("check", false, "validate the config and snapshot, exit")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if err := run(*cfgPath, *check); err != nil {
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
	if err := cfg.Config.Validate(); err != nil {
		return nil, nil, err
	}
	limits, err := tiers.DecodeLimits[Limits](data)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Listen == "" || cfg.Upstream == "" {
		return nil, nil, errors.New("listen and upstream are required")
	}
	if len(cfg.Hosts) == 0 {
		return nil, nil, errors.New("hosts: the relay's hostnames are required (AUTH relay tag)")
	}
	if err := hostnames(cfg.Hosts); err != nil {
		return nil, nil, fmt.Errorf("hosts: %w", err)
	}
	if t := cfg.Tor; t != nil {
		if t.Listen == "" {
			return nil, nil, errors.New("tor: listen is required")
		}
		if len(t.Hosts) == 0 {
			return nil, nil, errors.New("tor: hosts: the onion hostnames are required (AUTH relay tag)")
		}
		if err := hostnames(t.Hosts); err != nil {
			return nil, nil, fmt.Errorf("tor: hosts: %w", err)
		}
	}
	if cfg.RealIPHeader != strings.ToLower(cfg.RealIPHeader) {
		return nil, nil, errors.New("realIpHeader must be lower-case, as strfry wants it")
	}
	if cfg.MaxMessage < 0 {
		return nil, nil, errors.New("maxMessage must not be negative")
	}
	if cfg.SliceTags == nil {
		cfg.SliceTags = defaultSliceTags
	}
	if b := cfg.Bulk; b != nil && (b.BurstBytes <= 0 || b.PerMinuteBytes <= 0) {
		return nil, nil, errors.New("bulk: burstBytes and perMinuteBytes must be positive")
	}
	if l := cfg.Metered; l != nil {
		if len(l.Kinds) == 0 {
			return nil, nil, errors.New("metered: kinds must name at least one kind")
		}
		if l.BytesPerSat <= 0 || l.BytesPerSat > maxBytesPerSat {
			return nil, nil, errors.New("metered: bytesPerSat must be positive, and at most 4 GiB")
		}
		if u, err := url.Parse(l.Mint); err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
			return nil, nil, errors.New("metered: mint must be an http(s) URL")
		}
		if l.StateDir == "" && !l.DryRun {
			return nil, nil, errors.New("metered: stateDir is required")
		}
	}
	if s := cfg.Shed; s != nil && (s.QueueBytes <= 0 || s.QueueBytes > 64<<20) {
		return nil, nil, errors.New("shed: queueBytes must be positive, and at most 64 MiB")
	}
	if c := cfg.Connections; c != nil && (c.Max <= 0 || c.Reserve < 0 || c.Reserve >= c.Max) {
		return nil, nil, errors.New("connections: max must be positive, and reserve from 0 to below max")
	}
	return &cfg, limits, nil
}

// hostnames reduces Caddy site addresses, which may carry a scheme or port,
// to their hostnames, in place.
func hostnames(hosts []string) error {
	for i, h := range hosts {
		if !strings.Contains(h, "://") {
			h = "x://" + h
		}
		u, err := url.Parse(h)
		if err != nil || u.Hostname() == "" {
			return fmt.Errorf("%q is not a hostname", hosts[i])
		}
		hosts[i] = u.Hostname()
	}
	return nil
}

func run(cfgPath string, check bool) error {
	cfg, limits, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	poll := 30 * time.Second
	if cfg.PollInterval != "" {
		if poll, err = time.ParseDuration(cfg.PollInterval); err != nil {
			return fmt.Errorf("pollInterval: %w", err)
		}
	}
	store := tiers.NewStore(&cfg.Config, cfg.SnapshotFile)
	store.Reload()
	if check {
		if cfg.SnapshotFile != "" && store.Table().Snapshot() == nil {
			return errors.New("snapshot did not load")
		}
		return nil
	}
	if cfg.SnapshotFile != "" && store.Table().Snapshot() == nil {
		slog.Warn("starting without a snapshot: only allow keys have tiers until it loads", "path", cfg.SnapshotFile)
	}
	go store.Watch(poll, nil)

	g := NewGate(cfg, limits, store)
	if err := g.startLedger(); err != nil {
		return err
	}
	httpUp, err := upstreamHTTP(cfg.Upstream)
	if err != nil {
		return err
	}
	// NIP-11 and anything else that isn't a websocket goes straight to strfry.
	rp := httputil.NewSingleHostReverseProxy(httpUp)
	handler := func(tor bool) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				g.serve(w, r, tor)
				return
			}
			if tor && cfg.RealIPHeader != "" {
				// Nothing on the onion vouches for it.
				r.Header.Del(cfg.RealIPHeader)
			}
			rp.ServeHTTP(w, r)
		})
	}

	if cfg.MetricsListen != "" {
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", g.metrics.serve)
		go func() {
			err := (&http.Server{Addr: cfg.MetricsListen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}).ListenAndServe()
			slog.Error("metrics listener", "err", err)
		}()
	}
	if g.bulk != nil {
		go g.bulk.sweep(time.Minute, g.now)
	}
	if g.ledger != nil {
		go g.ledger.run()
	}
	if g.slots != nil {
		go g.slots.sweep(time.Minute, g.now)
	}
	errs := make(chan error, 2)
	if t := cfg.Tor; t != nil {
		slog.Info("listening for tor", "addr", t.Listen, "hosts", t.Hosts, "requireTier", t.RequireTier, "dryRun", t.DryRun)
		go func() {
			srv := &http.Server{Addr: t.Listen, Handler: handler(true), ReadHeaderTimeout: 10 * time.Second}
			errs <- fmt.Errorf("tor listener: %w", srv.ListenAndServe())
		}()
	}
	slog.Info("listening", "addr", cfg.Listen, "upstream", cfg.Upstream, "dryRun", cfg.DryRun, "tiers", len(limits), "bulk", cfg.Bulk, "metered", cfg.Metered, "shed", cfg.Shed, "connections", cfg.Connections)
	go func() {
		srv := &http.Server{Addr: cfg.Listen, Handler: handler(false), ReadHeaderTimeout: 10 * time.Second}
		errs <- srv.ListenAndServe()
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err = <-errs:
	case <-stop:
	}
	if g.ledger != nil {
		if e := g.ledger.close(); e != nil {
			slog.Error("credits.json", "err", e)
		}
	}
	return err
}

func upstreamHTTP(ws string) (*url.URL, error) {
	u, err := url.Parse(ws)
	if err != nil {
		return nil, fmt.Errorf("upstream: %w", err)
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return nil, errors.New("upstream must be a ws:// or wss:// URL")
	}
	return u, nil
}
