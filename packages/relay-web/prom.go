package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// promClient runs instant and range queries against a Prometheus HTTP API.
// Only the queries in status.go are ever sent: nothing from the browser.
type promClient struct {
	base string // e.g. http://127.0.0.1:9090, no trailing slash
	http *http.Client
}

type promSample struct {
	Labels map[string]string
	Value  float64
}

type promSeries struct {
	Labels map[string]string
	Points []promPoint
}

type promPoint struct {
	T time.Time
	V float64
}

type promResponse struct {
	Status    string `json:"status"`
	ErrorType string `json:"errorType"`
	Error     string `json:"error"`
	Data      struct {
		ResultType string            `json:"resultType"`
		Result     []json.RawMessage `json:"result"`
	} `json:"data"`
}

func (p *promClient) get(ctx context.Context, path string, params url.Values) (*promResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+path+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	var r promResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("prometheus %s: HTTP %d, %w", path, resp.StatusCode, err)
	}
	if r.Status != "success" {
		return nil, fmt.Errorf("prometheus %s: %s: %s", path, r.ErrorType, r.Error)
	}
	return &r, nil
}

// query evaluates an instant vector at t.
func (p *promClient) query(ctx context.Context, q string, t time.Time) ([]promSample, error) {
	r, err := p.get(ctx, "/api/v1/query", url.Values{"query": {q}, "time": {unix(t)}})
	if err != nil {
		return nil, err
	}
	if r.Data.ResultType != "vector" {
		return nil, fmt.Errorf("prometheus: want a vector, got %s", r.Data.ResultType)
	}
	out := make([]promSample, 0, len(r.Data.Result))
	for _, raw := range r.Data.Result {
		var s struct {
			Metric map[string]string `json:"metric"`
			Value  [2]any            `json:"value"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		_, v, err := parsePoint(s.Value)
		if err != nil {
			return nil, err
		}
		out = append(out, promSample{Labels: s.Metric, Value: v})
	}
	return out, nil
}

// queryRange evaluates a range query from start to end every step.
func (p *promClient) queryRange(ctx context.Context, q string, start, end time.Time, step time.Duration) ([]promSeries, error) {
	r, err := p.get(ctx, "/api/v1/query_range", url.Values{
		"query": {q}, "start": {unix(start)}, "end": {unix(end)},
		"step": {strconv.FormatFloat(step.Seconds(), 'f', -1, 64)},
	})
	if err != nil {
		return nil, err
	}
	if r.Data.ResultType != "matrix" {
		return nil, fmt.Errorf("prometheus: want a matrix, got %s", r.Data.ResultType)
	}
	out := make([]promSeries, 0, len(r.Data.Result))
	for _, raw := range r.Data.Result {
		var s struct {
			Metric map[string]string `json:"metric"`
			Values [][2]any          `json:"values"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		ser := promSeries{Labels: s.Metric}
		for _, pv := range s.Values {
			t, v, err := parsePoint(pv)
			if err != nil {
				return nil, err
			}
			ser.Points = append(ser.Points, promPoint{T: t, V: v})
		}
		out = append(out, ser)
	}
	return out, nil
}

func parsePoint(pv [2]any) (time.Time, float64, error) {
	ts, ok := pv[0].(float64)
	if !ok {
		return time.Time{}, 0, fmt.Errorf("prometheus: bad timestamp %v", pv[0])
	}
	vs, ok := pv[1].(string)
	if !ok {
		return time.Time{}, 0, fmt.Errorf("prometheus: bad value %v", pv[1])
	}
	v, err := strconv.ParseFloat(vs, 64)
	if err != nil {
		return time.Time{}, 0, err
	}
	return time.Unix(0, int64(ts*1e9)).UTC(), v, nil
}

func unix(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
}
