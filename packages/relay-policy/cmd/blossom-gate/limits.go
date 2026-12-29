package main

import (
	"fmt"
	"slices"
	"strings"

	"nix-relay/relay-policy/tiers"
)

// Limits are blossom-gate's fields of one tier in the config's "tiers" array.
type Limits struct {
	Name string `json:"name"`
	// Quota in bytes; nil is unlimited.
	Quota *tiers.Bytes `json:"quota"`
	// Largest blob the tier may upload; nil leaves it to blossom-server's
	// upload.maxSize. Mirrors aren't checked: their size isn't known yet.
	MaxSize *tiers.Bytes `json:"maxSize"`
	// MIME patterns: "image/*", "video/mp4", "*".
	Types []string `json:"types"`
	// Uploads are refused when the storage filesystem is fuller than this.
	MaxDiskUsedPercent float64 `json:"maxDiskUsedPercent"`
}

func validateLimits(ls []Limits) error {
	for _, l := range ls {
		if len(l.Types) == 0 {
			return fmt.Errorf("tier %q: no types", l.Name)
		}
		if l.MaxDiskUsedPercent <= 0 || l.MaxDiskUsedPercent > 100 {
			return fmt.Errorf("tier %q: maxDiskUsedPercent %v not in (0, 100]", l.Name, l.MaxDiskUsedPercent)
		}
	}
	return nil
}

// AllowsType reports whether a MIME type matches one of the tier's patterns.
func (l *Limits) AllowsType(mime string) bool {
	mime = strings.ToLower(strings.TrimSpace(strings.SplitN(mime, ";", 2)[0]))
	for _, p := range l.Types {
		p = strings.ToLower(p)
		switch {
		case p == "*" || p == "*/*":
			return true
		case strings.HasSuffix(p, "/*"):
			if strings.HasPrefix(mime, strings.TrimSuffix(p, "*")) {
				return true
			}
		case p == mime:
			return true
		}
	}
	return false
}

// AllTypes reports whether the tier may upload any type.
func (l *Limits) AllTypes() bool {
	return slices.ContainsFunc(l.Types, func(p string) bool { return p == "*" || p == "*/*" })
}
