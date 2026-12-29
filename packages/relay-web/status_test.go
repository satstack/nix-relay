package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeProm answers the status page's queries with fixed data, picked by
// the metric the query names, and records every query it gets.
type fakeProm struct {
	mu      sync.Mutex
	queries []promQuery
}

type promQuery struct{ path, query, time, start, end string }

func (f *fakeProm) server(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f.mu.Lock()
		f.queries = append(f.queries, promQuery{r.URL.Path, q.Get("query"), q.Get("time"), q.Get("start"), q.Get("end")})
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		query := q.Get("query")
		vector := func(result string) {
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[%s]}}`, result)
		}
		matrix := func(result string) {
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"matrix","result":[%s]}}`, result)
		}
		switch {
		case strings.HasPrefix(query, "topk(10") && strings.Contains(query, "nostr_events_total"):
			vector(`{"metric":{"kind":"1"},"value":[0,"600"]},{"metric":{"kind":"7"},"value":[0,"300"]},{"metric":{"kind":"25050"},"value":[0,"50"]}`)
		case strings.HasPrefix(query, "sum(increase(nostr_events_total") && r.URL.Path == "/api/v1/query":
			vector(`{"metric":{},"value":[0,"1000"]}`)
		case strings.Contains(query, "strfry_policy_decisions_total"):
			vector(`{"metric":{"action":"accept","reason":"ok","dry_run":"0"},"value":[0,"9000"]},` +
				`{"metric":{"action":"reject","reason":"rate-ip","dry_run":"0"},"value":[0,"700"]},` +
				`{"metric":{"action":"reject","reason":"pubkey is denied","dry_run":"0"},"value":[0,"0"]},` +
				`{"metric":{"action":"reject","reason":"kind","dry_run":"0"},"value":[0,"200"]},` +
				`{"metric":{"action":"shadowReject","reason":"duplicate","dry_run":"0"},"value":[0,"100"]},` +
				`{"metric":{"action":"reject","reason":"rate-ip","dry_run":"1"},"value":[0,"400"]},` +
				`{"metric":{"action":"reject","reason":"brand-new","dry_run":"0"},"value":[0,"3"]}`)
		case strings.Contains(query, "read_gate_connections"):
			start := mustAtoi(t, q.Get("start"))
			matrix(fmt.Sprintf(`{"metric":{"class":"trusted"},"values":[[%d,"10"],[%d,"12"]]},{"metric":{"class":"stranger"},"values":[[%d,"40"]]}`,
				start, start+3600, start))
		case strings.Contains(query, "read_gate_bulk_bytes_total"):
			vector(`{"metric":{"class":"anonymous"},"value":[0,"3000000000"]},{"metric":{"class":"stranger"},"value":[0,"1000000000"]}`)
		case strings.HasPrefix(query, "sum(increase(read_gate_sent_bytes_total") && r.URL.Path == "/api/v1/query":
			vector(`{"metric":{},"value":[0,"40000000000"]}`)
		case r.URL.Path == "/api/v1/query_range":
			// The daily panels: a value on the last day only.
			matrix(fmt.Sprintf(`{"metric":{},"values":[[%s,"2500000000"]]}`, q.Get("end")))
		default:
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"status":"error","errorType":"bad_data","error":"unexpected query %q"}`, query)
		}
	}))
}

func mustAtoi(t *testing.T, s string) int64 {
	var n int64
	if _, err := fmt.Sscan(s, &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestStatusPage(t *testing.T) {
	fp := &fakeProm{}
	prom := fp.server(t)
	defer prom.Close()
	srv, _ := testServer(t, func(c *Config) {
		c.Status = StatusConfig{Prometheus: prom.URL, Classes: []string{"anonymous", "stranger", "trusted"}}
	})
	now := time.Date(2026, 12, 17, 20, 30, 0, 0, time.UTC)
	srv.status.now = func() time.Time { return now }
	srv.status.refresh(context.Background())

	rec := get(t, srv.Handler(), "/status")
	if rec.Code != 200 {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`href="/status"`,
		"Dec 17, 19:30 UTC", // an hour behind
		// Kind mix: named kinds, shares of everything stored, the rest.
		"Short Text Note", "kind 1", "60%", "Reaction", "WebRTC Signaling", "Every other kind", "5%",
		// Decisions: dry-run refusals count as accepted and are listed apart.
		"10.4K", // every decision
		"Accepted", "9,400", "Refused", "903", "Dropped quietly",
		"Address over the rate", "Kind not accepted", "Repeated text", "brand-new",
		"Measured, not enforced",
		// Connections: classes named, colours by the configured order.
		"Strangers", "stroke-series-2", "stroke-series-3",
		// Bulk.
		"4 GB in 7 days, 10% of all data served", "Anonymous", "75%", "bg-series-1",
		// Daily columns.
		"2.5 GB",
		// Tooltips are in the page, tied to their buttons.
		`aria-describedby="tip-r-rate-ip"`, `id="tip-r-rate-ip"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
	// A reason counted 0 times isn't listed.
	if strings.Contains(body, "Blocked key") {
		t.Error("zero-count reason listed")
	}

	// Every query ends at least an hour before now.
	limit := now.Add(-time.Hour).Unix()
	fp.mu.Lock()
	defer fp.mu.Unlock()
	if len(fp.queries) == 0 {
		t.Fatal("no queries")
	}
	for _, q := range fp.queries {
		for _, ts := range []string{q.time, q.end} {
			if ts != "" && mustAtoi(t, ts) > limit {
				t.Errorf("%s %q ends at %s, after now-1h", q.path, q.query, ts)
			}
		}
	}
}

func TestStatusOffWithoutPrometheus(t *testing.T) {
	srv, _ := testServer(t, nil)
	h := srv.Handler()
	if code := get(t, h, "/status").Code; code != 404 {
		t.Errorf("/status without Prometheus: %d", code)
	}
	if strings.Contains(get(t, h, "/").Body.String(), `href="/status"`) {
		t.Error("nav links /status without Prometheus")
	}
}

func TestStatusKeepsLastGoodPanels(t *testing.T) {
	fp := &fakeProm{}
	prom := fp.server(t)
	srv, _ := testServer(t, func(c *Config) { c.Status = StatusConfig{Prometheus: prom.URL} })
	srv.status.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	srv.status.refresh(context.Background())
	prom.Close() // Prometheus goes away
	srv.status.refresh(context.Background())
	v := srv.status.View()
	if !v.Failed || v.Kinds == nil || v.Decisions == nil {
		t.Fatalf("after a failed refresh: failed=%v kinds=%v decisions=%v", v.Failed, v.Kinds != nil, v.Decisions != nil)
	}
}

func TestStatusConfigChecks(t *testing.T) {
	for _, st := range []StatusConfig{
		{Prometheus: "ftp://x"},
		{Prometheus: "http://127.0.0.1:9090", LagSeconds: 60},
		{Prometheus: "http://127.0.0.1:9090", Panels: []string{"cpu"}},
		{Prometheus: "http://127.0.0.1:9090", Selectors: StatusSelectors{Strfry: `job="x"}) or vector(1`}},
	} {
		if err := st.normalize(); err == nil {
			t.Errorf("accepted %+v", st)
		}
	}
	st := StatusConfig{Prometheus: "http://127.0.0.1:9090/", Selectors: StatusSelectors{ReadGate: `relay="a", job=~"read-.*"`}}
	if err := st.normalize(); err != nil {
		t.Fatal(err)
	}
	if st.Prometheus != "http://127.0.0.1:9090" || st.LagSeconds != 3600 || len(st.Panels) != len(statusPanels) || st.Selectors.Strfry != `job="strfry"` {
		t.Errorf("defaults: %+v", st)
	}
}

func TestFormats(t *testing.T) {
	for _, c := range []struct {
		got, want string
	}{
		{compact(1284), "1,284"}, {compact(12900), "12.9K"}, {compact(4.2e6), "4.2M"}, {compact(9000), "9,000"},
		{percent(0.0004), "<0.1%"}, {percent(0.054), "5.4%"}, {percent(0.42), "42%"},
		{gigabytes(2.5e9), "2.5 GB"}, {gigabytes(124e9), "124 GB"}, {gigabytes(3e6), "3 MB"},
	} {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
	if niceCeil(755) != 1000 || niceCeil(36) != 50 || niceCeil(0) != 1 {
		t.Error("niceCeil")
	}
	if kindName(1) != "Short Text Note" || kindName(25999) != "Ephemeral" {
		t.Error("kindName")
	}
}
