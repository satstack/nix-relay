// blossom-gate admits uploads to blossom-server by web-of-trust tier. Caddy
// asks it before every write (forward_auth); see docs/blossom.md.
package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"syscall"
	"time"

	_ "modernc.org/sqlite"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

type Config struct {
	tiers.Config
	Listen       string `json:"listen"`
	SnapshotFile string `json:"snapshotFile"` // "" = allow list only
	Database     string `json:"database"`     // blossom-server's sqlite.db
	StorageDir   string `json:"storageDir"`   // blossom-server's blob dir
	MaxBlobSize  int64  `json:"maxBlobSize"`
	StaleAfter   string `json:"staleAfter"` // Go duration, e.g. "336h"
	PollInterval string `json:"pollInterval"`
}

func main() {
	cfgPath := flag.String("config", "", "JSON config file")
	check := flag.Bool("check", false, "validate the config and snapshot, print tier counts, exit")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if err := run(*cfgPath, *check); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfgPath string, check bool) error {
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if err := cfg.Config.Validate(); err != nil {
		return err
	}
	limits, err := tiers.DecodeLimits[Limits](data)
	if err != nil {
		return err
	}
	if err := validateLimits(limits); err != nil {
		return err
	}
	staleAfter, err := parseDuration(cfg.StaleAfter, 14*24*time.Hour)
	if err != nil {
		return err
	}
	poll, err := parseDuration(cfg.PollInterval, 30*time.Second)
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

	db, err := sql.Open("sqlite", "file:"+cfg.Database+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(4)

	g := &Gate{
		Store:       store,
		Limits:      limits,
		Usage:       &sqliteUsage{db: db},
		Disk:        statfsDisk(cfg.StorageDir),
		MaxBlobSize: cfg.MaxBlobSize,
		StaleAfter:  staleAfter,
		Now:         time.Now,
	}
	go store.Watch(poll, nil)
	go warnStale(store, staleAfter)

	mux := http.NewServeMux()
	mux.Handle("/check", g)
	mux.HandleFunc("/metrics", g.Metrics)
	srv := &http.Server{Addr: cfg.Listen, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("listening", "addr", cfg.Listen)
	return srv.ListenAndServe()
}

func parseDuration(s string, def time.Duration) (time.Duration, error) {
	if s == "" {
		return def, nil
	}
	return time.ParseDuration(s)
}

// warnStale logs once an hour while the snapshot is older than staleAfter.
// A stale snapshot keeps being used: a failed crawl shouldn't lock people out.
func warnStale(store *tiers.Store, staleAfter time.Duration) {
	for range time.Tick(time.Hour) {
		if s := store.Table().Snapshot(); s != nil && time.Since(s.Generated) > staleAfter {
			slog.Warn("snapshot is stale", "generated", s.Generated.UTC().Format(time.RFC3339), "age", time.Since(s.Generated).Round(time.Hour).String())
		}
	}
}

type sqliteUsage struct{ db *sql.DB }

// Used sums the sizes of the blobs a pubkey owns (owners_pubkey index). Tied
// to blossom-server's schema (001_initial.sql): recheck on upgrades.
func (u *sqliteUsage) Used(pk snapshot.Pubkey) (int64, error) {
	var n int64
	err := u.db.QueryRow(`SELECT COALESCE(SUM(b.size), 0) FROM owners o JOIN blobs b ON b.sha256 = o.blob WHERE o.pubkey = ?`, pk.String()).Scan(&n)
	return n, err
}

type statfsDisk string

func (d statfsDisk) UsedPercent() (float64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(string(d), &st); err != nil {
		return 0, err
	}
	// As df computes Use%: blocks reserved for root count as unavailable.
	used := float64(st.Blocks - st.Bfree)
	avail := float64(st.Bavail)
	if used+avail == 0 {
		return 0, nil
	}
	return 100 * used / (used + avail), nil
}
