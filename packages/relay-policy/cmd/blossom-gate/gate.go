package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"nix-relay/relay-policy/nostrauth"
	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

// Headers Caddy sets from the original request: forward_auth sends a bodiless
// GET, so the PUT's own Content-Length/Content-Type don't reach the gate
// reliably. Caddy overwrites any value a client sends under these names.
const (
	hdrLength = "X-Gate-Content-Length"
	hdrType   = "X-Gate-Content-Type"
)

const notEndpoint = "not an upload endpoint"

type Usage interface {
	// Used returns the bytes stored for a pubkey (summed over owned blobs).
	Used(pk snapshot.Pubkey) (int64, error)
}

type Disk interface {
	// UsedPercent of the filesystem holding the blobs.
	UsedPercent() (float64, error)
}

type Gate struct {
	Store       *tiers.Store
	Limits      []Limits // per tier, in Config.Tiers order
	Usage       Usage
	Disk        Disk
	MaxBlobSize int64 // blossom-server's upload.maxSize, the bound on a mirror
	StaleAfter  time.Duration
	Now         func() time.Time

	decisions [600]atomic.Int64 // by status code
}

type endpoint struct {
	verb   string // BUD-11 t tag
	mirror bool
	head   bool // BUD-06 preflight: size and type from X-Content-* headers
	pass   bool // not a write: let blossom-server handle it
}

// classify names what Caddy is asking about. Caddy sends every PUT, so a path
// spelled in a way only blossom-server's router accepts can't skip the gate:
// anything unrecognised is refused.
func classify(method, uri string) (endpoint, bool) {
	u, err := url.ParseRequestURI(uri)
	if err != nil {
		return endpoint{}, false
	}
	switch path := strings.TrimSuffix(u.Path, "/"); {
	case path == "/upload" && (method == "PUT" || method == "HEAD"):
		return endpoint{verb: "upload", head: method == "HEAD"}, true
	case path == "/media" && (method == "PUT" || method == "HEAD"):
		return endpoint{verb: "media", head: method == "HEAD"}, true
	case path == "/mirror" && method == "PUT":
		return endpoint{verb: "upload", mirror: true}, true
	case path == "/report" && method == "PUT":
		// BUD-09 reports carry no blob; blossom-server checks them.
		return endpoint{pass: true}, true
	}
	return endpoint{}, false
}

func (g *Gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, reason, attrs := g.decide(r)
	g.decisions[status].Add(1)
	// forward_auth hands non-2xx answers to the client as they are, so they
	// need blossom-server's CORS headers (BUD-01) for browsers to read them.
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Expose-Headers", "X-Reason")
	if status == http.StatusOK {
		w.WriteHeader(status)
		return
	}
	told := reason
	switch status {
	case http.StatusForbidden, http.StatusUnsupportedMediaType, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		// These depend on the key's tier.
		if reason != notEndpoint {
			told += g.Store.Config().LookupHint()
		}
	}
	h.Set("X-Reason", told)
	h.Set("Content-Type", "text/plain; charset=utf-8")
	if status == http.StatusTooManyRequests || status == http.StatusInsufficientStorage || status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "3600")
	}
	w.WriteHeader(status)
	fmt.Fprintln(w, told)
	slog.Info("refused", append(attrs, "status", status, "reason", reason)...)
}

func (g *Gate) decide(r *http.Request) (int, string, []any) {
	method := r.Header.Get("X-Forwarded-Method")
	uri := r.Header.Get("X-Forwarded-Uri")
	attrs := []any{"method", method, "uri", uri}
	ep, ok := classify(method, uri)
	if !ok {
		return http.StatusForbidden, notEndpoint, attrs
	}
	if ep.pass {
		return http.StatusOK, "", attrs
	}

	// 1. Who is asking.
	ev, err := nostrauth.Check(r.Header.Get("Authorization"), ep.verb, g.Now())
	if err != nil {
		return http.StatusUnauthorized, err.Error(), attrs
	}
	pk, _ := snapshot.ParsePubkey(ev.Pubkey)
	attrs = append(attrs, "pubkey", ev.Pubkey)

	// 2. Tier.
	ti, why := g.Store.Table().Lookup(pk)
	if ti < 0 {
		if why == tiers.NoSnapshot {
			return http.StatusServiceUnavailable, why.String(), attrs
		}
		return http.StatusForbidden, why.String(), attrs
	}
	tier := &g.Limits[ti]
	attrs = append(attrs, "tier", tier.Name)

	// 3. Type and size of what is coming.
	var size int64 = -1
	if ep.mirror {
		// Type and size are unknown until blossom-server fetches the URL.
		if !tier.AllTypes() {
			return http.StatusForbidden, "mirror is not available for your tier", attrs
		}
		size = g.MaxBlobSize
	} else {
		lenHdr, typeHdr := hdrLength, hdrType
		if ep.head {
			lenHdr, typeHdr = "X-Content-Length", "X-Content-Type"
		}
		mime := r.Header.Get(typeHdr)
		if mime == "" {
			mime = "application/octet-stream"
		}
		if !tier.AllowsType(mime) {
			return http.StatusUnsupportedMediaType, fmt.Sprintf("type %s is not allowed for your tier (allowed: %s)", mime, strings.Join(tier.Types, ", ")), attrs
		}
		n, err := strconv.ParseInt(r.Header.Get(lenHdr), 10, 64)
		if err != nil || n < 0 {
			return http.StatusLengthRequired, "Content-Length header required", attrs
		}
		size = n
	}
	attrs = append(attrs, "size", size)
	if tier.MaxSize != nil && !ep.mirror && size > int64(*tier.MaxSize) {
		return http.StatusRequestEntityTooLarge, fmt.Sprintf("blob of %s is larger than your tier's limit of %s", tiers.Bytes(size), *tier.MaxSize), attrs
	}
	if tier.Quota != nil && !ep.mirror && size > int64(*tier.Quota) {
		return http.StatusRequestEntityTooLarge, fmt.Sprintf("blob of %s is larger than your tier's quota of %s", tiers.Bytes(size), *tier.Quota), attrs
	}

	// 4. Disk.
	pct, err := g.Disk.UsedPercent()
	if err != nil {
		slog.Error("statfs", "err", err)
		return http.StatusServiceUnavailable, "server storage check failed", attrs
	}
	if pct > tier.MaxDiskUsedPercent {
		return http.StatusInsufficientStorage, "server storage is full for your tier", attrs
	}

	// 5. Quota.
	if tier.Quota != nil {
		used, err := g.Usage.Used(pk)
		if err != nil {
			slog.Error("usage query", "err", err)
			return http.StatusServiceUnavailable, "server usage check failed", attrs
		}
		quota := int64(*tier.Quota)
		if used+size > quota {
			if ep.mirror {
				return http.StatusTooManyRequests, fmt.Sprintf("mirror needs %s free of your quota of %s (%s used)", tiers.Bytes(size), *tier.Quota, tiers.Bytes(used)), attrs
			}
			return http.StatusTooManyRequests, fmt.Sprintf("quota of %s reached (%s used)", *tier.Quota, tiers.Bytes(used)), attrs
		}
	}
	return http.StatusOK, "", attrs
}

// Metrics in Prometheus text format.
func (g *Gate) Metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	t := g.Store.Table()
	fmt.Fprintln(w, "# TYPE blossom_gate_decisions_total counter")
	for code := range g.decisions {
		if n := g.decisions[code].Load(); n > 0 {
			fmt.Fprintf(w, "blossom_gate_decisions_total{code=\"%d\"} %d\n", code, n)
		}
	}
	fmt.Fprintln(w, "# TYPE blossom_gate_snapshot_loaded gauge")
	snap := t.Snapshot()
	if snap == nil {
		fmt.Fprintln(w, "blossom_gate_snapshot_loaded 0")
	} else {
		fmt.Fprintln(w, "blossom_gate_snapshot_loaded 1")
		age := g.Now().Sub(snap.Generated).Seconds()
		fmt.Fprintln(w, "# TYPE blossom_gate_snapshot_age_seconds gauge")
		fmt.Fprintf(w, "blossom_gate_snapshot_age_seconds %.0f\n", age)
		fmt.Fprintln(w, "# TYPE blossom_gate_snapshot_stale gauge")
		stale := 0
		if g.StaleAfter > 0 && age > g.StaleAfter.Seconds() {
			stale = 1
		}
		fmt.Fprintf(w, "blossom_gate_snapshot_stale %d\n", stale)
		fmt.Fprintln(w, "# TYPE blossom_gate_snapshot_entries gauge")
		fmt.Fprintf(w, "blossom_gate_snapshot_entries %d\n", len(snap.Rows))
		fmt.Fprintln(w, "# TYPE blossom_gate_tier_members gauge")
		for i, n := range t.Counts {
			fmt.Fprintf(w, "blossom_gate_tier_members{tier=%q} %d\n", g.Store.Config().Tiers[i].Name, n)
		}
	}
	fmt.Fprintln(w, "# TYPE blossom_gate_snapshot_load_errors_total counter")
	fmt.Fprintf(w, "blossom_gate_snapshot_load_errors_total %d\n", g.Store.LoadErrors.Load())
	if pct, err := g.Disk.UsedPercent(); err == nil {
		fmt.Fprintln(w, "# TYPE blossom_gate_disk_used_percent gauge")
		fmt.Fprintf(w, "blossom_gate_disk_used_percent %.2f\n", pct)
	}
}
