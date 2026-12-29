// blossom-prune deletes blobs from blossom-server by size, web-of-trust tier
// and last access, and never deletes a web-of-trust key's profile picture
// (docs/blossom.md "Pruning"). A timer runs it; deletions go through
// blossom-server's admin API, so the server removes its own files and rows.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"nix-relay/relay-policy/snapshot"
	"nix-relay/relay-policy/tiers"
)

type Config struct {
	tiers.Config
	SnapshotFile string `json:"snapshotFile"`
	Database     string `json:"database"` // blossom-server's sqlite.db, read-only
	// blossom-server's admin API, e.g. http://127.0.0.1:3000/admin/api.
	// The password comes from $BLOSSOM_ADMIN_PASSWORD.
	AdminURL  string `json:"adminUrl"`
	AdminUser string `json:"adminUser"`
	// Relay to read kind 0 from; "" turns avatar protection off.
	RelayURL      string   `json:"relayUrl"`
	AvatarFields  []string `json:"avatarFields"` // default ["picture"]
	AuthorsPerReq int      `json:"authorsPerReq"`

	StrangerKeep tiers.Duration `json:"strangerKeep"`
	SmallSize    tiers.Bytes    `json:"smallSize"`
	SizeExponent float64        `json:"sizeExponent"`
	MinKeep      tiers.Duration `json:"minKeep"`
	// Blob bytes to keep at most; beyond it the most overdue go first. 0: no budget.
	Budget tiers.Bytes `json:"budget"`
	DryRun bool        `json:"dryRun"`
}

// TierKeep is blossom-prune's field of one tier in the config's "tiers" array.
type TierKeep struct {
	Name string          `json:"name"`
	Keep *tiers.Duration `json:"keep"` // null: forever
}

func main() {
	cfgPath := flag.String("config", "", "JSON config file")
	check := flag.Bool("check", false, "validate the config, exit")
	dryRun := flag.Bool("dry-run", false, "report, delete nothing (also config dryRun)")
	idsFile := flag.String("ids", "", "write the blobs that would be or are deleted to this TSV file")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{})))
	if err := run(*cfgPath, *check, *dryRun, *idsFile); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func loadConfig(path string) (*Config, *Policy, error) {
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
	keeps, err := tiers.DecodeLimits[TierKeep](data)
	if err != nil {
		return nil, nil, err
	}
	p := &Policy{
		StrangerKeep: time.Duration(cfg.StrangerKeep),
		SmallSize:    int64(cfg.SmallSize),
		SizeExponent: cfg.SizeExponent,
		MinKeep:      time.Duration(cfg.MinKeep),
	}
	for _, k := range keeps {
		if k.Keep == nil {
			p.Keep = append(p.Keep, nil)
			continue
		}
		d := time.Duration(*k.Keep)
		if d <= 0 {
			return nil, nil, fmt.Errorf("tier %q: keep must be > 0 or null", k.Name)
		}
		p.Keep = append(p.Keep, &d)
	}
	if p.StrangerKeep <= 0 {
		return nil, nil, errors.New("strangerKeep must be > 0")
	}
	if p.SizeExponent < 0 {
		return nil, nil, errors.New("sizeExponent must be ≥ 0")
	}
	if cfg.AuthorsPerReq <= 0 {
		cfg.AuthorsPerReq = 250
	}
	if len(cfg.AvatarFields) == 0 {
		cfg.AvatarFields = []string{"picture"}
	}
	if cfg.AdminURL == "" || cfg.Database == "" {
		return nil, nil, errors.New("adminUrl and database are required")
	}
	return &cfg, p, nil
}

func run(cfgPath string, check, dryRun bool, idsFile string) error {
	cfg, policy, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	dryRun = dryRun || cfg.DryRun

	// Without a snapshot every owner would look like a stranger: refuse.
	var snap *snapshot.Snapshot
	if cfg.SnapshotFile != "" {
		if snap, err = snapshot.ParseFile(cfg.SnapshotFile, cfg.Needs()...); err != nil {
			return fmt.Errorf("snapshot: %w", err)
		}
	}
	table := tiers.NewTable(&cfg.Config, snap)
	if check {
		return nil
	}
	password := os.Getenv("BLOSSOM_ADMIN_PASSWORD")
	if password == "" && !dryRun {
		return errors.New("BLOSSOM_ADMIN_PASSWORD is not set")
	}

	db, err := sql.Open("sqlite", "file:"+cfg.Database+"?mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)")
	if err != nil {
		return err
	}
	defer db.Close()
	blobs, thumbs, err := loadBlobs(db)
	if err != nil {
		return fmt.Errorf("reading blobs: %w", err)
	}

	avatars := map[string]bool{}
	if cfg.RelayURL != "" {
		authors := wotAuthors(cfg, table, snap)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		var profiles int
		avatars, profiles, err = fetchAvatars(ctx, cfg.RelayURL, authors, cfg.AvatarFields, cfg.AuthorsPerReq)
		cancel()
		if err != nil {
			return fmt.Errorf("kind 0 from %s (nothing deleted): %w", cfg.RelayURL, err)
		}
		slog.Info("avatars", "authors", len(authors), "profiles", profiles, "hashes", len(avatars))
	} else {
		slog.Warn("relayUrl not set: profile pictures are not protected")
	}

	var stored int64
	for _, b := range blobs {
		stored += b.Size
	}
	toFree := int64(0)
	if cfg.Budget > 0 {
		toFree = stored - int64(cfg.Budget)
	}
	verdicts := Plan(blobs, table, policy, avatars, time.Now(), toFree)

	var ids *os.File
	if idsFile != "" {
		if ids, err = os.Create(idsFile); err != nil {
			return err
		}
		defer ids.Close()
		fmt.Fprintln(ids, "sha256\tsize\ttype\ttier\treason\tkeep_days\tage_days")
	}

	admin := &adminClient{base: strings.TrimSuffix(cfg.AdminURL, "/"), user: cfg.AdminUser, pass: password, http: &http.Client{Timeout: 30 * time.Second}}
	type key struct{ tier, reason string }
	counts := map[key][2]int64{}
	var deleted, freed, failed int64
	var protected int
	for _, v := range verdicts {
		if v.Avatar {
			protected++
		}
		if v.Reason == "" {
			continue
		}
		tierName := table.Name(v.Tier)
		if tierName == "" {
			tierName = "none"
		}
		k := key{tierName, v.Reason}
		c := counts[k]
		c[0]++
		c[1] += v.Blob.Size
		counts[k] = c
		if ids != nil {
			fmt.Fprintf(ids, "%s\t%d\t%s\t%s\t%s\t%.1f\t%.1f\n", v.Blob.SHA256, v.Blob.Size, v.Blob.Type, tierName, v.Reason, v.Keep.Hours()/24, v.Age/86400)
		}
		if dryRun {
			continue
		}
		if err := admin.delete(v.Blob.SHA256); err != nil {
			slog.Warn("delete failed", "sha256", v.Blob.SHA256, "err", err)
			failed++
			continue
		}
		deleted++
		freed += v.Blob.Size
		// Its thumbnail, unless another parent still uses it.
		if th, ok := thumbs.byParent[v.Blob.SHA256]; ok {
			thumbs.users[th]--
			if thumbs.users[th] == 0 {
				if err := admin.delete(th); err != nil {
					slog.Warn("thumbnail delete failed", "sha256", th, "err", err)
				}
			}
		}
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b key) int { return strings.Compare(a.tier+a.reason, b.tier+b.reason) })
	for _, k := range keys {
		slog.Info("planned", "tier", k.tier, "reason", k.reason, "blobs", counts[k][0], "bytes", tiers.Bytes(counts[k][1]).String())
	}
	slog.Info("done", "dry_run", dryRun, "blobs", len(blobs), "stored", tiers.Bytes(stored).String(),
		"avatars_kept", protected, "deleted", deleted, "freed", tiers.Bytes(freed).String(), "failed", failed)
	if failed > 0 {
		return fmt.Errorf("%d deletions failed", failed)
	}
	return nil
}

// wotAuthors is every key with a tier: the snapshot's tiered rows and the
// allow list.
func wotAuthors(cfg *Config, t *tiers.Table, snap *snapshot.Snapshot) []string {
	seen := map[snapshot.Pubkey]bool{}
	var out []string
	add := func(pk snapshot.Pubkey) {
		if seen[pk] {
			return
		}
		seen[pk] = true
		if i, _ := t.Lookup(pk); i >= 0 {
			out = append(out, pk.String())
		}
	}
	for hexpk := range cfg.Allow {
		if pk, err := snapshot.ParsePubkey(hexpk); err == nil {
			add(pk)
		}
	}
	if snap != nil {
		for _, r := range snap.Rows {
			add(r.Pubkey)
		}
	}
	slices.Sort(out)
	return out
}

type thumbnails struct {
	byParent map[string]string
	users    map[string]int // thumbnail → parents using it
}

// loadBlobs reads blossom-server's tables (001_initial.sql,
// 005_media_thumbnails.sql). Tied to its schema: recheck on upgrades.
func loadBlobs(db *sql.DB) ([]Blob, thumbnails, error) {
	th := thumbnails{byParent: map[string]string{}, users: map[string]int{}}
	rows, err := db.Query(`SELECT parent_sha256, thumbnail_sha256 FROM media_thumbnails`)
	if err != nil {
		return nil, th, err
	}
	for rows.Next() {
		var p, t string
		if err := rows.Scan(&p, &t); err != nil {
			rows.Close()
			return nil, th, err
		}
		th.byParent[p] = t
		th.users[t]++
	}
	rows.Close()

	rows, err = db.Query(`
		SELECT b.sha256, b.size, COALESCE(b.type, ''), b.uploaded, COALESCE(a.timestamp, 0),
		       COALESCE((SELECT GROUP_CONCAT(o.pubkey, ',') FROM owners o WHERE o.blob = b.sha256), '')
		FROM blobs b LEFT JOIN accessed a ON a.blob = b.sha256`)
	if err != nil {
		return nil, th, err
	}
	defer rows.Close()
	var out []Blob
	for rows.Next() {
		var b Blob
		var owners string
		if err := rows.Scan(&b.SHA256, &b.Size, &b.Type, &b.Uploaded, &b.Accessed, &owners); err != nil {
			return nil, th, err
		}
		if owners != "" {
			b.Owners = strings.Split(owners, ",")
		}
		b.Thumbnail = th.users[b.SHA256] > 0
		out = append(out, b)
	}
	return out, th, rows.Err()
}

type adminClient struct {
	base, user, pass string
	http             *http.Client
}

func (a *adminClient) delete(sha string) error {
	req, err := http.NewRequest(http.MethodDelete, a.base+"/blobs/"+sha, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(a.user, a.pass)
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("admin API: %s", resp.Status)
	}
	return nil
}
