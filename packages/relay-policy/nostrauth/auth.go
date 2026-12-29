// Package nostrauth checks Blossom (BUD-11) authorization events: kind 24242
// in an `Authorization: Nostr <base64>` header.
package nostrauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const Kind = 24242

type Event struct {
	ID        string      `json:"id"`
	Pubkey    string      `json:"pubkey"`
	CreatedAt json.Number `json:"created_at"`
	Kind      int         `json:"kind"`
	Tags      [][]string  `json:"tags"`
	Content   string      `json:"content"`
	Sig       string      `json:"sig"`
}

func (e *Event) Tag(name string) (string, bool) {
	for _, t := range e.Tags {
		if len(t) >= 2 && t[0] == name {
			return t[1], true
		}
	}
	return "", false
}

// Check parses an Authorization header value and validates it for verb (the
// `t` tag: "upload", "media", ...) at time now. It returns the event, whose
// Pubkey is then trustworthy.
func Check(header, verb string, now time.Time) (*Event, error) {
	raw, ok := strings.CutPrefix(header, "Nostr ")
	if !ok {
		if header == "" {
			return nil, errors.New("authorization required")
		}
		return nil, errors.New("authorization must be a Nostr event")
	}
	raw = strings.TrimSpace(raw)
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(raw, "="))
	if err != nil {
		data, err = base64.StdEncoding.DecodeString(raw)
	}
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(raw, "="))
	}
	if err != nil {
		return nil, errors.New("invalid authorization encoding")
	}
	var ev Event
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&ev); err != nil {
		return nil, errors.New("invalid authorization event")
	}
	if ev.Kind != Kind {
		return nil, fmt.Errorf("auth event must be kind %d", Kind)
	}
	created, err := strconv.ParseInt(ev.CreatedAt.String(), 10, 64)
	if err != nil {
		return nil, errors.New("auth event created_at must be an integer")
	}
	if created-now.Unix() > 60 {
		return nil, errors.New("auth event created_at is in the future")
	}
	exp, ok := ev.Tag("expiration")
	if !ok {
		return nil, errors.New("auth event missing expiration tag")
	}
	expAt, err := strconv.ParseInt(exp, 10, 64)
	if err != nil {
		return nil, errors.New("auth event expiration must be an integer")
	}
	if expAt < now.Unix() {
		return nil, errors.New("auth token expired")
	}
	if t, _ := ev.Tag("t"); t != verb {
		return nil, fmt.Errorf("auth token type %q does not match required %q", t, verb)
	}
	if err := ev.Verify(created); err != nil {
		return nil, err
	}
	return &ev, nil
}

// Verify checks the id against the NIP-01 serialization and the BIP-340
// signature against the pubkey.
func (ev *Event) Verify(created int64) error {
	pk, err := hex.DecodeString(ev.Pubkey)
	if err != nil || len(pk) != 32 || strings.ToLower(ev.Pubkey) != ev.Pubkey {
		return errors.New("auth event pubkey invalid")
	}
	id := ev.ComputeID(created)
	if hex.EncodeToString(id[:]) != ev.ID {
		return errors.New("auth event id does not match its content")
	}
	sigb, err := hex.DecodeString(ev.Sig)
	if err != nil {
		return errors.New("auth event signature invalid")
	}
	sig, err := schnorr.ParseSignature(sigb)
	if err != nil {
		return errors.New("auth event signature invalid")
	}
	key, err := schnorr.ParsePubKey(pk)
	if err != nil {
		return errors.New("auth event pubkey invalid")
	}
	if !sig.Verify(id[:], key) {
		return errors.New("auth event signature invalid")
	}
	return nil
}

// ComputeID hashes [0,pubkey,created_at,kind,tags,content], with strings
// escaped as JSON.stringify does (what nostr-tools, and so blossom-server,
// hash): only `"`, `\` and control characters.
func (ev *Event) ComputeID(created int64) [32]byte {
	var b strings.Builder
	b.WriteString(`[0,`)
	writeString(&b, ev.Pubkey)
	b.WriteString(`,` + strconv.FormatInt(created, 10) + `,` + strconv.Itoa(ev.Kind) + `,[`)
	for i, t := range ev.Tags {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('[')
		for j, s := range t {
			if j > 0 {
				b.WriteByte(',')
			}
			writeString(&b, s)
		}
		b.WriteByte(']')
	}
	b.WriteString(`],`)
	writeString(&b, ev.Content)
	b.WriteByte(']')
	return sha256.Sum256([]byte(b.String()))
}

func writeString(b *strings.Builder, s string) {
	const hexdig = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			if c < utf8.RuneSelf {
				b.WriteByte(c)
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			b.WriteRune(r)
			i += size
			continue
		}
		switch c {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			b.WriteString(`\u00`)
			b.WriteByte(hexdig[c>>4])
			b.WriteByte(hexdig[c&0xf])
		}
		i++
	}
	b.WriteByte('"')
}
