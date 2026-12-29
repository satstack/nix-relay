// Package cashutest is a small Cashu mint for tests: it issues tokens from
// nothing, and answers the four calls cashu.Mint makes.
package cashutest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	"nix-relay/relay-policy/cashu"
)

// Mint is the test mint. Its fields may be set between calls.
type Mint struct {
	*httptest.Server
	mu   sync.Mutex
	keys map[uint64]*btcec.PrivateKey

	ID    string // keyset id
	Fee   uint64 // input_fee_ppk
	Swaps int    // swap requests received
	// Drop makes the next swaps go through without an answer (a 502).
	Drop int
	// Status, if set, answers everything with it, and does nothing.
	Status int

	spent  map[string]bool
	signed map[string]sig // by B_
}

type sig struct {
	Amount uint64 `json:"amount"`
	ID     string `json:"id"`
	C      string `json:"C_"`
}

// New starts a mint with keys for 1 to 2^20 sat, and a version 01 keyset id.
func New(t *testing.T) *Mint {
	m := &Mint{ID: "01" + strings.Repeat("ab", 32), keys: map[uint64]*btcec.PrivateKey{}, spent: map[string]bool{}, signed: map[string]sig{}}
	for i := range 21 {
		k, err := btcec.NewPrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		m.keys[1<<i] = k
	}
	m.Server = httptest.NewServer(m)
	t.Cleanup(m.Close)
	return m
}

func (m *Mint) sign(k *btcec.PrivateKey, p *btcec.PublicKey) string {
	var jp, out btcec.JacobianPoint
	p.AsJacobian(&jp)
	btcec.ScalarMultNonConst(&k.Key, &jp, &out)
	out.ToAffine()
	return hex.EncodeToString(btcec.NewPublicKey(&out.X, &out.Y).SerializeCompressed())
}

// Token issues a token of these amounts, with the short keyset id wallets use.
func (m *Mint) Token(t *testing.T, amounts ...uint64) string {
	t.Helper()
	tok := &cashu.Token{Mint: m.URL, Unit: "sat"}
	for _, a := range amounts {
		b := make([]byte, 32)
		rand.Read(b)
		secret := hex.EncodeToString(b)
		y, err := cashu.HashToCurve([]byte(secret))
		if err != nil {
			t.Fatal(err)
		}
		tok.Proofs = append(tok.Proofs, cashu.Proof{Amount: a, ID: m.ID[:16], Secret: secret, C: m.sign(m.keys[a], y)})
	}
	s, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Spent reports whether every proof of a token has been spent.
func (m *Mint) Spent(t *testing.T, token string) bool {
	t.Helper()
	tok, err := cashu.Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range tok.Proofs {
		if !m.spent[p.Secret] {
			return false
		}
	}
	return true
}

// Set changes the mint's fields while it's in use.
func (m *Mint) Set(f func(*Mint)) { m.mu.Lock(); f(m); m.mu.Unlock() }

func fail(w http.ResponseWriter, code int, detail string) {
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]any{"code": code, "detail": detail})
}

func (m *Mint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Status != 0 {
		w.WriteHeader(m.Status)
		return
	}
	set := map[string]any{"id": m.ID, "unit": "sat", "active": true, "input_fee_ppk": m.Fee}
	switch r.URL.Path {
	case "/v1/keysets":
	case "/v1/keys/" + m.ID:
		keys := map[string]string{}
		for a, k := range m.keys {
			keys[strconv.FormatUint(a, 10)] = hex.EncodeToString(k.PubKey().SerializeCompressed())
		}
		set["keys"] = keys
	case "/v1/swap":
		m.swap(w, r)
		return
	case "/v1/restore":
		var req struct {
			Outputs []struct {
				B string `json:"B_"`
			} `json:"outputs"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		sigs := []sig{}
		for _, o := range req.Outputs {
			if s, ok := m.signed[o.B]; ok {
				sigs = append(sigs, s)
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"signatures": sigs})
		return
	default:
		http.NotFound(w, r)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"keysets": []any{set}})
}

func (m *Mint) swap(w http.ResponseWriter, r *http.Request) {
	m.Swaps++
	var req struct {
		Inputs  []cashu.Proof `json:"inputs"`
		Outputs []struct {
			Amount uint64 `json:"amount"`
			ID     string `json:"id"`
			B      string `json:"B_"`
		} `json:"outputs"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		fail(w, 10000, "bad request")
		return
	}
	var in, out uint64
	for _, p := range req.Inputs {
		y, err := cashu.HashToCurve([]byte(p.Secret))
		if err != nil || m.keys[p.Amount] == nil || p.ID != m.ID || m.sign(m.keys[p.Amount], y) != p.C {
			fail(w, 10001, "proof not verified")
			return
		}
		if m.spent[p.Secret] {
			fail(w, 11001, "already spent")
			return
		}
		in += p.Amount
	}
	for _, o := range req.Outputs {
		out += o.Amount
	}
	if in-(uint64(len(req.Inputs))*m.Fee+999)/1000 != out {
		fail(w, 11005, "not balanced")
		return
	}
	sigs := []sig{}
	for _, o := range req.Outputs {
		b, _ := hex.DecodeString(o.B)
		p, err := btcec.ParsePubKey(b)
		if err != nil || m.keys[o.Amount] == nil || o.ID != m.ID {
			fail(w, 10002, "bad output")
			return
		}
		s := sig{Amount: o.Amount, ID: o.ID, C: m.sign(m.keys[o.Amount], p)}
		m.signed[o.B] = s
		sigs = append(sigs, s)
	}
	for _, p := range req.Inputs {
		m.spent[p.Secret] = true
	}
	if m.Drop > 0 {
		m.Drop--
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"signatures": sigs})
}
