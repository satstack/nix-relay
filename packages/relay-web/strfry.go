package main

// What relay-web reads from the local strfry: its NIP-11 document (polled)
// and the admins' kind 0 profiles (a live subscription). Both run in the
// background, so a page view never waits on strfry; until the first read
// pages fall back to the config.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// RelayInfo is the part of NIP-11 relay-web shows.
type RelayInfo struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	Pubkey         string `json:"pubkey"`
	Contact        string `json:"contact"`
	Icon           string `json:"icon"`
	Banner         string `json:"banner"`
	Software       string `json:"software"`
	Version        string `json:"version"`
	SupportedNIPs  []int  `json:"supported_nips"`
	PrivacyPolicy  string `json:"privacy_policy"`
	TermsOfService string `json:"terms_of_service"`
	Limitation     struct {
		MaxMessageLength int  `json:"max_message_length"`
		MaxSubscriptions int  `json:"max_subscriptions"`
		MaxLimit         int  `json:"max_limit"`
		AuthRequired     bool `json:"auth_required"`
		PaymentRequired  bool `json:"payment_required"`
	} `json:"limitation"`
}

// Profile is the part of a kind 0 relay-web shows.
type Profile struct {
	Name      string
	Picture   string
	NIP05     string
	About     string
	Lud16     string
	Website   string
	CreatedAt int64
}

type event struct {
	ID        string     `json:"id"`
	Pubkey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
}

// Source holds what has been read from strfry.
type Source struct {
	cfg    *Config
	client *http.Client
	log    *slog.Logger

	// infoReady closes when NIP-11 is first read.
	infoReady chan struct{}
	readyOnce sync.Once

	mu       sync.RWMutex
	info     *RelayInfo
	profiles map[string]Profile
}

func newSource(cfg *Config, log *slog.Logger) *Source {
	return &Source{
		cfg:       cfg,
		client:    &http.Client{Timeout: 5 * time.Second},
		log:       log,
		profiles:  map[string]Profile{},
		infoReady: make(chan struct{}),
	}
}

func (s *Source) Info() *RelayInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.info
}

func (s *Source) Profile(pubkey string) (Profile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[pubkey]
	return p, ok
}

// AdminKeys is the configured admins, or NIP-11's pubkey.
func (s *Source) AdminKeys() []string {
	if len(s.cfg.Admin.Admins) > 0 {
		return s.cfg.Admin.Admins
	}
	if info := s.Info(); info != nil {
		if hex, err := pubkeyHex(info.Pubkey); err == nil {
			return []string{hex}
		}
	}
	return nil
}

func (s *Source) Run(ctx context.Context) {
	go s.pollNIP11(ctx)
	go s.subscribeProfiles(ctx)
}

func (s *Source) pollNIP11(ctx context.Context) {
	refresh := time.Duration(s.cfg.RefreshSeconds) * time.Second
	for {
		wait := refresh
		info, err := s.fetchNIP11(ctx)
		if err != nil {
			s.log.Warn("nip11", "err", err)
			wait = min(wait, 10*time.Second)
		} else {
			s.mu.Lock()
			s.info = info
			s.mu.Unlock()
			s.readyOnce.Do(func() { close(s.infoReady) })
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Source) fetchNIP11(ctx context.Context) (*RelayInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.Strfry+"/", nil)
	if err != nil {
		return nil, err
	}
	// strfry compares the whole header, so nothing else may be in it.
	req.Header.Set("Accept", "application/nostr+json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	var info RelayInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func (s *Source) wsURL() string {
	if rest, ok := strings.CutPrefix(s.cfg.Strfry, "https://"); ok {
		return "wss://" + rest
	}
	return "ws://" + strings.TrimPrefix(s.cfg.Strfry, "http://")
}

// subscribeProfiles keeps one REQ open for the admins' kind 0s, so a new
// profile shows as soon as it reaches the relay. Reconnects with backoff.
func (s *Source) subscribeProfiles(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		keys := s.AdminKeys()
		if len(keys) == 0 {
			// Waiting for NIP-11's pubkey; if it has none, look again later.
			select {
			case <-ctx.Done():
			case <-s.infoReady:
				if len(s.AdminKeys()) == 0 {
					sleep(ctx, time.Duration(s.cfg.RefreshSeconds)*time.Second)
				}
			}
			continue
		}
		start := time.Now()
		err := s.profileSession(ctx, keys)
		if ctx.Err() != nil {
			return
		}
		if time.Since(start) > time.Minute {
			backoff = time.Second
		}
		s.log.Warn("profiles subscription", "err", err, "retry", backoff)
		sleep(ctx, backoff)
		backoff = min(backoff*2, time.Minute)
	}
}

func (s *Source) profileSession(ctx context.Context, keys []string) error {
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dialCtx, s.wsURL(), nil)
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)

	req, _ := json.Marshal([]any{"REQ", "profiles", map[string]any{"kinds": []int{0}, "authors": keys}})
	if err := conn.Write(ctx, websocket.MessageText, req); err != nil {
		return err
	}
	// Ask again when the admins change (NIP-11's pubkey).
	sessionCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		for sessionCtx.Err() == nil {
			sleep(sessionCtx, time.Duration(s.cfg.RefreshSeconds)*time.Second)
			if now := s.AdminKeys(); len(now) > 0 && !slices.Equal(now, keys) {
				stop()
			}
		}
	}()
	for {
		_, msg, err := conn.Read(sessionCtx)
		if err != nil {
			if ctx.Err() == nil && sessionCtx.Err() != nil {
				return fmt.Errorf("admins changed")
			}
			return err
		}
		var frame []json.RawMessage
		if json.Unmarshal(msg, &frame) != nil || len(frame) < 2 {
			continue
		}
		var typ string
		json.Unmarshal(frame[0], &typ)
		switch typ {
		case "EVENT":
			if len(frame) < 3 {
				continue
			}
			var ev event
			if json.Unmarshal(frame[2], &ev) == nil && ev.Kind == 0 && slices.Contains(keys, ev.Pubkey) {
				s.storeProfile(ev)
			}
		case "CLOSED":
			return fmt.Errorf("closed by relay: %s", msg)
		}
	}
}

func (s *Source) storeProfile(ev event) {
	var m map[string]any
	if json.Unmarshal([]byte(ev.Content), &m) != nil {
		return
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	p := Profile{
		Name:      str("display_name", "displayName", "name"),
		Picture:   str("picture"),
		NIP05:     str("nip05"),
		About:     str("about"),
		Lud16:     str("lud16"),
		Website:   str("website"),
		CreatedAt: ev.CreatedAt,
	}
	if !safeURL(p.Picture, "https", "http") {
		p.Picture = ""
	}
	if !safeURL(p.Website, "https", "http") {
		p.Website = ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.profiles[ev.Pubkey]; !ok || ev.CreatedAt >= old.CreatedAt {
		s.profiles[ev.Pubkey] = p
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
