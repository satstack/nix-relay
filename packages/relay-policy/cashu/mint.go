package cashu

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

const (
	unit = "sat"
	// queueFor is how long a payment waits for the ones before it, and
	// answerIn how long the mint has to answer it.
	queueFor = 10 * time.Second
	answerIn = 10 * time.Second
	// keysFor is how long the mint's keysets are used before asking again.
	keysFor = time.Hour
	// openFor is how long a swap with an unknown outcome is remembered.
	openFor = time.Hour
)

// Mint receives tokens of one mint, in sats, one at a time: that is enough
// for prepaid credit, and mints limit how fast they're asked.
type Mint struct {
	URL    string
	client *http.Client
	turn   chan struct{} // held while the fields below are in use
	loaded time.Time
	// keysets are all of the mint's, by id; active is the one new proofs come from.
	keysets map[string]keyset
	active  keyset
	keys    map[uint64]*btcec.PublicKey // active's, by amount
	// open swaps got no clear answer, by Token.Key. Sending the same token
	// again finishes the same swap, whether or not the mint had done it.
	open map[string]*swap
	now  func() time.Time
}

type keyset struct {
	ID     string `json:"id"`
	Unit   string `json:"unit"`
	Active bool   `json:"active"`
	Fee    uint64 `json:"input_fee_ppk"` // per 1000 inputs
}

type output struct {
	Amount uint64 `json:"amount"`
	ID     string `json:"id"`
	B      string `json:"B_"`
}

type signature struct {
	Amount uint64 `json:"amount"`
	ID     string `json:"id"`
	C      string `json:"C_"`
}

// swap trades a token's proofs for new ones, whose secrets only we know.
type swap struct {
	body    []byte // the request, sent again unchanged
	outputs []output
	secrets []string
	blinds  []*btcec.PrivateKey
	keys    map[uint64]*btcec.PublicKey
	at      time.Time
}

func NewMint(url string) *Mint {
	return &Mint{URL: strings.TrimRight(url, "/"), client: &http.Client{}, turn: make(chan struct{}, 1), open: map[string]*swap{}, now: time.Now}
}

// Receive swaps t for a new token of ours, worth t less the mint's fee. An
// error is always an *Error. ctx's end doesn't stop it: the payer hanging up
// halfway would leave the outcome unknown.
func (m *Mint) Receive(ctx context.Context, t *Token) (*Token, error) {
	// Only m.URL is ever asked, whatever a token names.
	if !strings.EqualFold(t.Mint, m.URL) {
		return nil, &Error{Code: CodeWrongMint, Message: "only tokens of " + m.URL + " are accepted"}
	}
	if t.Unit != unit {
		return nil, invalid("only tokens in " + unit + " are accepted")
	}
	select {
	case m.turn <- struct{}{}:
		defer func() { <-m.turn }()
	case <-time.After(queueFor):
		return nil, &Error{Code: CodeRateLimited, Message: "too many payments at once; send the same token again"}
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), answerIn)
	defer cancel()

	maps.DeleteFunc(m.open, func(_ string, s *swap) bool { return m.now().Sub(s.at) > openFor })
	key := t.Key()
	s, again := m.open[key]
	if !again {
		var err error
		if s, err = m.prepare(ctx, t); err != nil {
			return nil, err
		}
	}
	sigs, err := m.send(ctx, s, again)
	if err != nil {
		var e *Error
		errors.As(err, &e)
		switch e.Code {
		case CodeUnknown:
			m.open[key] = s
		case CodeRateLimited: // not looked at, so nothing new is known
		default:
			delete(m.open, key)
		}
		return nil, err
	}
	delete(m.open, key)
	return m.finish(s, sigs)
}

// load reads the mint's keysets.
func (m *Mint) load(ctx context.Context) error {
	var list struct {
		Keysets []keyset `json:"keysets"`
	}
	if err := m.get(ctx, "/v1/keysets", &list); err != nil {
		return err
	}
	all := map[string]keyset{}
	var active *keyset
	newer := false
	for _, k := range list.Keysets {
		all[k.ID] = k
		if !k.Active || k.Unit != unit {
			continue
		}
		if !supported(k.ID) {
			newer = true
			continue
		}
		if active == nil || k.Fee < active.Fee {
			active = &k
		}
	}
	if active == nil {
		if newer {
			return &Error{Code: CodeFailed, Message: "the mint has moved to keys this relay can't use yet; the token was not spent"}
		}
		return &Error{Code: CodeFailed, Message: "the mint has no active keys in " + unit + "; the token was not spent"}
	}
	var res struct {
		Keysets []struct {
			ID   string            `json:"id"`
			Keys map[uint64]string `json:"keys"`
		} `json:"keysets"`
	}
	if err := m.get(ctx, "/v1/keys/"+active.ID, &res); err != nil {
		return err
	}
	keys := map[uint64]*btcec.PublicKey{}
	for _, ks := range res.Keysets {
		if ks.ID != active.ID {
			continue
		}
		for amount, k := range ks.Keys {
			if p, err := parsePoint(k); err == nil && amount > 0 {
				keys[amount] = p
			}
		}
	}
	if keys[1] == nil { // so that any amount can be split
		return unreachable(errors.New("incomplete keys"))
	}
	m.keysets, m.active, m.keys, m.loaded = all, *active, keys, m.now()
	return nil
}

// supported: a secp256k1 keyset. Version 02 is on another curve (BLS12-381).
func supported(id string) bool {
	_, err := hex.DecodeString(id)
	return err == nil && (len(id) == 16 && strings.HasPrefix(id, "00") || len(id) == 66 && strings.HasPrefix(id, "01"))
}

// resolve finds a proof's keyset by its id, which a token may cut to 8 bytes.
func (m *Mint) resolve(id string) (keyset, bool) {
	if k, ok := m.keysets[id]; ok {
		return k, true
	}
	var found []keyset
	if len(id) == 16 {
		for full, k := range m.keysets {
			if strings.HasPrefix(full, id) {
				found = append(found, k)
			}
		}
	}
	if len(found) != 1 {
		return keyset{}, false
	}
	return found[0], true
}

func (m *Mint) prepare(ctx context.Context, t *Token) (*swap, error) {
	if m.now().Sub(m.loaded) > keysFor {
		if err := m.load(ctx); err != nil {
			return nil, err
		}
	}
	inputs := slices.Clone(t.Proofs)
	fee, fresh := uint64(0), m.now().Sub(m.loaded) < time.Minute
	for i := range inputs {
		k, ok := m.resolve(inputs[i].ID)
		if !ok && !fresh {
			if err := m.load(ctx); err != nil {
				return nil, err
			}
			fresh = true
			k, ok = m.resolve(inputs[i].ID)
		}
		if !ok {
			return nil, invalid("the mint doesn't know its keyset")
		}
		if k.Unit != unit {
			return nil, invalid("only tokens in " + unit + " are accepted")
		}
		inputs[i].ID = k.ID
		fee += k.Fee
	}
	fee = (fee + 999) / 1000
	if t.Amount() <= fee {
		return nil, &Error{Code: CodeBelowFee, Message: fmt.Sprintf("the mint charges %d %s to receive this token, which is all it's worth", fee, unit)}
	}

	amounts := split(t.Amount()-fee, m.keys)
	if amounts == nil {
		return nil, invalid("the amount is too large")
	}
	s := &swap{keys: m.keys, at: m.now()}
	for _, amount := range amounts {
		b := make([]byte, 32)
		rand.Read(b)
		secret := hex.EncodeToString(b)
		r, err := btcec.NewPrivateKey()
		if err != nil {
			return nil, &Error{Code: CodeFailed, Message: "internal error; the token was not spent"}
		}
		p, err := blind([]byte(secret), r)
		if err != nil {
			return nil, &Error{Code: CodeFailed, Message: "internal error; the token was not spent"}
		}
		s.secrets, s.blinds = append(s.secrets, secret), append(s.blinds, r)
		s.outputs = append(s.outputs, output{Amount: amount, ID: m.active.ID, B: hex.EncodeToString(p.SerializeCompressed())})
	}
	s.body, _ = json.Marshal(map[string]any{"inputs": inputs, "outputs": s.outputs})
	return s, nil
}

// split makes n from the amounts the mint has keys for, smallest first; nil
// if that takes too many.
func split(n uint64, keys map[uint64]*btcec.PublicKey) []uint64 {
	amounts := slices.Sorted(maps.Keys(keys))
	var out []uint64
	for _, a := range slices.Backward(amounts) {
		if n/a > maxProofs {
			return nil
		}
		for ; n >= a; n -= a {
			out = append(out, a)
		}
	}
	slices.Reverse(out)
	return out
}

// The mint's error codes (NUTs, error_codes.md).
const (
	mintNotVerified    = 10001
	mintSpent          = 11001
	mintPending        = 11002
	mintSigned         = 11003
	mintOutputsPending = 11004
	mintKeysetUnknown  = 12001
	mintKeysetInactive = 12002
)

// send does the swap. again: it was sent before, without a clear answer, so
// "already spent" may well mean by us, and then the mint still has our
// signatures (NUT-09).
func (m *Mint) send(ctx context.Context, s *swap, again bool) ([]signature, error) {
	var res struct {
		Signatures []signature `json:"signatures"`
	}
	code, detail, err := m.post(ctx, "/v1/swap", s.body, &res)
	if err != nil {
		return nil, err
	}
	switch code {
	case 0:
		return res.Signatures, nil
	case mintSpent, mintSigned:
		if again {
			body, _ := json.Marshal(map[string]any{"outputs": s.outputs})
			code, _, err := m.post(ctx, "/v1/restore", body, &res)
			if err != nil {
				return nil, err
			}
			if code == 0 && len(res.Signatures) == len(s.outputs) {
				return res.Signatures, nil
			}
		}
		return nil, &Error{Code: CodeSpent, Message: "the token was already spent"}
	case mintPending, mintOutputsPending:
		return nil, unknown(errors.New("the token is pending"))
	case mintNotVerified:
		return nil, invalid("the mint says the token isn't valid")
	case mintKeysetUnknown, mintKeysetInactive:
		m.loaded = time.Time{}
		return nil, &Error{Code: CodeFailed, Message: "the mint changed its keys; the token was not spent, send it again"}
	}
	return nil, &Error{Code: CodeFailed, Message: fmt.Sprintf("the mint refused the token (error %d: %s)", code, clip(detail))}
}

func (m *Mint) finish(s *swap, sigs []signature) (*Token, error) {
	bad := &Error{Code: CodeFailed, Message: "the mint's answer was wrong"}
	if len(sigs) != len(s.outputs) {
		return nil, bad
	}
	t := &Token{Mint: m.URL, Unit: unit}
	for i, sig := range sigs {
		o := s.outputs[i]
		p, err := parsePoint(sig.C)
		if err != nil || sig.Amount != o.Amount || sig.ID != o.ID {
			return nil, bad
		}
		c := unblind(p, s.blinds[i], s.keys[o.Amount])
		t.Proofs = append(t.Proofs, Proof{Amount: o.Amount, ID: o.ID, Secret: s.secrets[i], C: hex.EncodeToString(c.SerializeCompressed())})
	}
	return t, nil
}

func (m *Mint) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.URL+path, nil)
	if err != nil {
		return unreachable(err)
	}
	status, body, err := m.do(req)
	if err != nil {
		return unreachable(err)
	}
	if status == http.StatusTooManyRequests {
		return rateLimited()
	}
	if status != http.StatusOK || json.Unmarshal(body, out) != nil {
		return unreachable(fmt.Errorf("status %d", status))
	}
	return nil
}

// post reports the mint's error code, 0 when it answered out.
func (m *Mint) post(ctx context.Context, path string, data []byte, out any) (code int, detail string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.URL+path, bytes.NewReader(data))
	if err != nil {
		return 0, "", unreachable(err)
	}
	req.Header.Set("Content-Type", "application/json")
	status, body, err := m.do(req)
	switch {
	case err != nil:
		return 0, "", unknown(err)
	case status == http.StatusTooManyRequests:
		return 0, "", rateLimited()
	case status == http.StatusOK:
		if err := json.Unmarshal(body, out); err != nil {
			return 0, "", unknown(err)
		}
		return 0, "", nil
	}
	var e struct {
		Code   int    `json:"code"`
		Detail string `json:"detail"`
	}
	if status >= 500 || status == http.StatusRequestTimeout {
		return 0, "", unknown(fmt.Errorf("status %d", status))
	}
	json.Unmarshal(body, &e)
	return cmp.Or(e.Code, status), e.Detail, nil
}

func (m *Mint) do(req *http.Request) (int, []byte, error) {
	res, err := m.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, body, err
}

func unreachable(err error) error {
	return &Error{Code: CodeUnreachable, Message: "the mint can't be reached; the token was not spent", Err: err}
}

func rateLimited() error {
	return &Error{Code: CodeRateLimited, Message: "the mint is limiting requests; send the same token again in a minute"}
}

func unknown(err error) error {
	return &Error{Code: CodeUnknown, Message: "no clear answer from the mint; send the same token again", Err: err}
}

func parsePoint(s string) (*btcec.PublicKey, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return btcec.ParsePubKey(b)
}

func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
