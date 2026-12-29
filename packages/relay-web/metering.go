package main

// The /metering page: which kinds read-gate charges its readers for, and how
// to pay (docs/ecash.md). Built once from the config, like /policies; the
// protocol it describes is read-gate's (relay-policy's cmd/read-gate/pay.go).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// MeteringConfig is what read-gate charges for: its `metered` settings.
type MeteringConfig struct {
	Kinds       pKinds `json:"kinds"`
	BytesPerSat int64  `json:"bytesPerSat"`
	Mint        string `json:"mint"`
}

func (m *MeteringConfig) normalize(relayURLs []string) error {
	if len(m.Kinds) == 0 {
		return fmt.Errorf("metering.kinds: required")
	}
	if m.BytesPerSat <= 0 {
		return fmt.Errorf("metering.bytesPerSat: must be positive")
	}
	if !safeURL(m.Mint, "https", "http") {
		return fmt.Errorf("metering.mint: want an http(s) URL, got %q", m.Mint)
	}
	if len(relayURLs) == 0 {
		return fmt.Errorf("metering: needs a relay URL for its example")
	}
	return nil
}

type MeteringView struct {
	Kinds []KindChip
	// Amount is what a sat buys, e.g. "64 MiB".
	Amount, Mint string
	// WoT, Policies: those pages are there to link to.
	WoT, Policies bool
	// The frames on the page, with the configured terms.
	Closed, Terms, Pay, OK, Example string
}

func buildMetering(m *MeteringConfig, relayURL string) *MeteringView {
	line := func(v any) string {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		e.Encode(v)
		return strings.TrimSpace(b.String())
	}
	var kinds []int
	for _, r := range m.Kinds {
		for k := r[0]; k <= r[1] && len(kinds) < 100; k++ {
			kinds = append(kinds, k)
		}
	}
	mint := strings.TrimRight(m.Mint, "/")
	v := &MeteringView{Kinds: kindChips(m.Kinds), Amount: humanBytes(int(m.BytesPerSat)), Mint: mint}
	v.Closed = line([]any{"CLOSED", "a", "blocked: metered kind"})
	v.Terms = line([]any{"PAY-TERMS", struct {
		Kinds  []int     `json:"kinds"`
		Metric string    `json:"metric"`
		Step   int64     `json:"step_size"`
		Price  [4]string `json:"price_per_step"`
		Left   int64     `json:"left"`
	}{kinds, "bytes", m.BytesPerSat, [4]string{"cashu", "1", "sat", mint}, 0}})
	v.Pay = `["PAY","cashuB…"]`
	v.OK = line([]any{"PAY-OK", struct {
		Allotment int64 `json:"allotment"`
		Left      int64 `json:"left"`
	}{m.BytesPerSat, m.BytesPerSat}})
	req := line([]any{"REQ", "a", map[string]any{"kinds": kinds[:1]}})
	v.Example = "token=cashuB…\n" +
		`(echo "[\"PAY\",\"$token\"]"` + "\n echo '" + req + "'\n cat) | websocat " + relayURL
	return v
}

func (s *Server) handleMetering(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "metering", "Metering", s.metering)
}
