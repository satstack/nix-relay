package cashu_test

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"nix-relay/relay-policy/cashu"
	"nix-relay/relay-policy/cashu/cashutest"
)

// From the NUTs' legacy/tests/00-tests.md.
const (
	oneKeyset  = "cashuBpGF0gaJhaUgArSaMTR9YJmFwgaNhYQFhc3hAOWE2ZGJiODQ3YmQyMzJiYTc2ZGIwZGYxOTcyMTZiMjlkM2I4Y2MxNDU1M2NkMjc4MjdmYzFjYzk0MmZlZGI0ZWFjWCEDhhhUP_trhpXfStS6vN6So0qWvc2X3O4NfM-Y1HISZ5JhZGlUaGFuayB5b3VhbXVodHRwOi8vbG9jYWxob3N0OjMzMzhhdWNzYXQ="
	twoKeysets = "cashuBo2F0gqJhaUgA_9SLj17PgGFwgaNhYQFhc3hAYWNjMTI0MzVlN2I4NDg0YzNjZjE4NTAxNDkyMThhZjkwZjcxNmE1MmJmNGE1ZWQzNDdlNDhlY2MxM2Y3NzM4OGFjWCECRFODGd5IXVW-07KaZCvuWHk3WrnnpiDhHki6SCQh88-iYWlIAK0mjE0fWCZhcIKjYWECYXN4QDEzMjNkM2Q0NzA3YTU4YWQyZTIzYWRhNGU5ZjFmNDlmNWE1YjRhYzdiNzA4ZWIwZDYxZjczOGY0ODMwN2U4ZWVhY1ghAjRWqhENhLSsdHrr2Cw7AFrKUL9Ffr1XN6RBT6w659lNo2FhAWFzeEA1NmJjYmNiYjdjYzY0MDZiM2ZhNWQ1N2QyMTc0ZjRlZmY4YjQ0MDJiMTc2OTI2ZDNhNTdkM2MzZGNiYjU5ZDU3YWNYIQJzEpxXGeWZN5qXSmJjY8MzxWyvwObQGr5G1YCCgHicY2FtdWh0dHA6Ly9sb2NhbGhvc3Q6MzMzOGF1Y3NhdA"
)

func TestHashToCurve(t *testing.T) {
	for msg, want := range map[string]string{
		"0000000000000000000000000000000000000000000000000000000000000000": "024cce997d3b518f739663b757deaec95bcd9473c30a14ac2fd04023a739d1a725",
		"0000000000000000000000000000000000000000000000000000000000000001": "022e7158e11c9506f1aa4248bf531298daa7febd6194f003edcd9b93ade6253acf",
		"0000000000000000000000000000000000000000000000000000000000000002": "026cdbe15362df59cd1dd3c9c11de8aedac2106eca69236ecd9fbe117af897be4f",
	} {
		b, _ := hex.DecodeString(msg)
		p, err := cashu.HashToCurve(b)
		if err != nil || hex.EncodeToString(p.SerializeCompressed()) != want {
			t.Errorf("HashToCurve(%s) = %x, %v; want %s", msg, p.SerializeCompressed(), err, want)
		}
	}
}

func TestDecode(t *testing.T) {
	tok, err := cashu.Decode("cashu:" + oneKeyset)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Mint != "http://localhost:3338" || tok.Unit != "sat" || tok.Amount() != 1 || tok.Proofs[0].ID != "00ad268c4d1f5826" ||
		tok.Proofs[0].Secret != "9a6dbb847bd232ba76db0df197216b29d3b8cc14553cd27827fc1cc942fedb4e" ||
		tok.Proofs[0].C != "038618543ffb6b8695df4ad4babcde92a34a96bdcd97dcee0d7ccf98d472126792" {
		t.Errorf("one keyset: %+v", tok)
	}
	tok, err = cashu.Decode(twoKeysets)
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Proofs) != 3 || tok.Amount() != 4 || tok.Proofs[0].ID != "00ffd48b8f5ecf80" || tok.Proofs[2].ID != "00ad268c4d1f5826" {
		t.Errorf("two keysets: %+v", tok)
	}

	// The same coins, in another order and encoding, have the same key.
	key := tok.Key()
	tok.Proofs[0], tok.Proofs[2] = tok.Proofs[2], tok.Proofs[0]
	enc, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := cashu.Decode(enc)
	if err != nil || back.Key() != key || back.Amount() != 4 {
		t.Errorf("round trip: %+v, %v", back, err)
	}
	if other, _ := cashu.Decode(oneKeyset); other.Key() == key {
		t.Error("two tokens with one key")
	}

	for _, bad := range []string{"", "cashuA" + oneKeyset[6:], "cashuB", "cashuB!!", "cashuBo2F0", oneKeyset[:60], "lnbc1"} {
		if _, err := cashu.Decode(bad); code(err) != cashu.CodeInvalid {
			t.Errorf("Decode(%q): %v", bad, err)
		}
	}
	huge := &cashu.Token{Mint: "x", Unit: "sat", Proofs: []cashu.Proof{{Amount: 1 << 63, ID: "00ad268c4d1f5826", Secret: "s", C: strings.Repeat("02", 33)}}}
	enc, _ = huge.Encode()
	if _, err := cashu.Decode(enc); code(err) != cashu.CodeInvalid {
		t.Errorf("an amount of 2^63: %v", err)
	}
}

func code(err error) string {
	var e *cashu.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func receive(t *testing.T, m *cashu.Mint, token string) (*cashu.Token, error) {
	t.Helper()
	tok, err := cashu.Decode(token)
	if err != nil {
		t.Fatal(err)
	}
	return m.Receive(context.Background(), tok)
}

func TestReceive(t *testing.T) {
	fake := cashutest.New(t)
	m := cashu.NewMint(fake.URL + "/")

	paid := fake.Token(t, 1, 4, 16)
	got, err := receive(t, m, paid)
	if err != nil {
		t.Fatal(err)
	}
	if got.Amount() != 21 || got.Mint != fake.URL {
		t.Fatalf("received %+v", got)
	}
	// What we hold is real money: the mint takes it, which also checks
	// blinding and unblinding against its own keys.
	ours, _ := got.Encode()
	if again, err := receive(t, m, ours); err != nil || again.Amount() != 21 {
		t.Fatalf("spending what was received: %v", err)
	}
	if _, err := receive(t, m, paid); code(err) != cashu.CodeSpent {
		t.Errorf("paying twice: %v", err)
	}

	// Forged: the right shape, never signed.
	tok, _ := cashu.Decode(fake.Token(t, 1))
	tok.Proofs[0].Amount = 64
	if _, err := m.Receive(context.Background(), tok); code(err) != cashu.CodeInvalid {
		t.Errorf("forged amount: %v", err)
	}
	tok.Unit = "usd"
	if _, err := m.Receive(context.Background(), tok); code(err) != cashu.CodeInvalid {
		t.Errorf("other unit: %v", err)
	}
	tok.Unit, tok.Proofs[0].ID = "sat", "00ad268c4d1f5826"
	if _, err := m.Receive(context.Background(), tok); code(err) != cashu.CodeInvalid {
		t.Errorf("unknown keyset: %v", err)
	}

	// Another mint is never asked, whatever the token says.
	other := cashutest.New(t)
	if _, err := receive(t, m, other.Token(t, 1)); code(err) != cashu.CodeWrongMint || other.Swaps != 0 {
		t.Errorf("another mint's token: %v, %d swaps there", err, other.Swaps)
	}
}

func TestReceiveFee(t *testing.T) {
	fake := cashutest.New(t)
	fake.Fee = 100
	m := cashu.NewMint(fake.URL)
	if got, err := receive(t, m, fake.Token(t, 1, 2, 8)); err != nil || got.Amount() != 10 {
		t.Errorf("11 sat at 100 ppk: %+v, %v", got, err)
	}
	if _, err := receive(t, m, fake.Token(t, 1)); code(err) != cashu.CodeBelowFee {
		t.Errorf("1 sat at 100 ppk: %v", err)
	}
}

func TestLostAnswer(t *testing.T) {
	fake := cashutest.New(t)
	m := cashu.NewMint(fake.URL)
	paid := fake.Token(t, 8)
	fake.Drop = 1
	if _, err := receive(t, m, paid); code(err) != cashu.CodeUnknown || !fake.Spent(t, paid) {
		t.Fatalf("an answer lost: %v", err)
	}
	// Being told to slow down says nothing about the token.
	fake.Set(func(f *cashutest.Mint) { f.Status = 429 })
	if _, err := receive(t, m, paid); code(err) != cashu.CodeRateLimited {
		t.Errorf("rate limited: %v", err)
	}
	fake.Set(func(f *cashutest.Mint) { f.Status = 0 })
	// The mint did take it. Sending it again gets what was bought.
	got, err := receive(t, m, paid)
	if err != nil || got.Amount() != 8 {
		t.Fatalf("sent again: %v", err)
	}
	ours, _ := got.Encode()
	if _, err := receive(t, m, ours); err != nil {
		t.Errorf("what was restored isn't valid: %v", err)
	}

	// Down before the swap: nothing was spent, and it works later.
	paid = fake.Token(t, 2)
	fake.Set(func(f *cashutest.Mint) { f.Status = 502 })
	if _, err := receive(t, m, paid); code(err) != cashu.CodeUnknown {
		t.Errorf("mint down: %v", err)
	}
	if _, err := receive(t, cashu.NewMint(fake.URL), paid); code(err) != cashu.CodeUnreachable {
		t.Errorf("mint down, keys not read yet: %v", err)
	}
	fake.Set(func(f *cashutest.Mint) { f.Status = 0 })
	if _, err := receive(t, m, paid); err != nil {
		t.Errorf("mint back: %v", err)
	}
	// Someone else spent it meanwhile: not ours.
	paid = fake.Token(t, 2)
	fake.Set(func(f *cashutest.Mint) { f.Status = 502 })
	receive(t, m, paid)
	fake.Set(func(f *cashutest.Mint) { f.Status = 0 })
	receive(t, cashu.NewMint(fake.URL), paid)
	if _, err := receive(t, m, paid); code(err) != cashu.CodeSpent {
		t.Errorf("spent elsewhere: %v", err)
	}
}

func TestNewerKeyset(t *testing.T) {
	fake := cashutest.New(t)
	fake.ID = "02" + fake.ID[2:]
	paid := fake.Token(t, 1)
	if _, err := receive(t, cashu.NewMint(fake.URL), paid); code(err) != cashu.CodeFailed || fake.Spent(t, paid) {
		t.Errorf("a version 02 keyset: %v", err)
	}
}
