// relay-web serves the relay's own web pages in place of strfry's stock
// page: relay info with admin details, app tiles, operator pages and a status
// page from the host's Prometheus, and publications: one author's issues, podcast episodes and feeds
// (docs/relay-web.md). Caddy sends it every request that isn't a websocket
// or NIP-11; it reads NIP-11 and profiles from strfry on localhost.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	configPath := flag.String("config", "", "path to the JSON config")
	check := flag.Bool("check", false, "check the config and templates, then exit")
	dev := flag.String("dev", "", "development: serve templates/ and static/ from this folder (the package source), "+
		"read again on every request, and reload the browser when they change (see dev.sh)")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*configPath, *check, *dev, log); err != nil {
		fmt.Fprintln(os.Stderr, "relay-web:", err)
		os.Exit(1)
	}
}

func run(configPath string, check bool, devDir string, log *slog.Logger) error {
	if configPath == "" {
		return errors.New("-config is required")
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	src := newSource(cfg, log)
	srv, err := newServer(cfg, src, log, devDir)
	if err != nil {
		return err
	}
	if check {
		fmt.Println("config ok")
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	src.Run(ctx)
	for _, p := range srv.pubs {
		p.Run(ctx, src.wsURL())
	}
	if srv.status != nil {
		srv.status.Run(ctx)
	}
	if srv.wot != nil {
		srv.wot.Run(ctx)
	}

	hs := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    32 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("listening", "addr", cfg.Listen, "strfry", cfg.Strfry, "dev", devDir != "")
	if devDir != "" {
		fmt.Fprintf(os.Stderr, "\n  relay-web dev server: http://%s/\n\n", cfg.Listen)
	}

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return hs.Shutdown(shutdown)
}
