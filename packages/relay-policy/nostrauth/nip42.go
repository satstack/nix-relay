package nostrauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// KindAuth is NIP-42's client authentication event.
const KindAuth = 22242

// CheckAuth validates a NIP-42 AUTH event (the second element of a client's
// ["AUTH", event] message) against the challenge the relay sent and the
// relay's hostnames, at time now. It returns the event, whose Pubkey is then
// trustworthy.
func CheckAuth(raw json.RawMessage, challenge string, hosts []string, now time.Time) (*Event, error) {
	var ev Event
	if err := decodeEvent(raw, &ev); err != nil {
		return nil, errors.New("invalid auth event")
	}
	if ev.Kind != KindAuth {
		return nil, fmt.Errorf("auth event must be kind %d", KindAuth)
	}
	created, err := strconv.ParseInt(ev.CreatedAt.String(), 10, 64)
	if err != nil {
		return nil, errors.New("auth event created_at must be an integer")
	}
	if d := created - now.Unix(); d > 600 || d < -600 {
		return nil, errors.New("auth event created_at is too far from now")
	}
	if c, _ := ev.Tag("challenge"); c != challenge {
		return nil, errors.New("auth event challenge does not match")
	}
	r, _ := ev.Tag("relay")
	if !hostMatches(r, hosts) {
		return nil, errors.New("auth event relay does not match this relay")
	}
	if err := ev.Verify(created); err != nil {
		return nil, err
	}
	return &ev, nil
}

func decodeEvent(raw json.RawMessage, ev *Event) error {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	return dec.Decode(ev)
}

// hostMatches compares the relay tag's hostname with the relay's, ignoring
// scheme, port, path and case: clients differ on trailing slashes and ws/wss.
func hostMatches(relay string, hosts []string) bool {
	u, err := url.Parse(strings.TrimSpace(relay))
	if err != nil || u.Hostname() == "" {
		return false
	}
	for _, h := range hosts {
		if strings.EqualFold(u.Hostname(), h) {
			return true
		}
	}
	return false
}
