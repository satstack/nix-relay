package cashu

import (
	"encoding/hex"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// From the NUTs' legacy/tests/00-tests.md.
func TestBlind(t *testing.T) {
	for _, c := range [][3]string{
		{"d341ee4871f1f889041e63cf0d3823c713eea6aff01e80f1719f08f9e5be98f6", "99fce58439fc37412ab3468b73db0569322588f62fb3a49182d67e23d877824a", "033b1a9737a40cc3fd9b6af4b723632b76a67a36782596304612a6c2bfb5197e6d"},
		{"f1aaf16c2239746f369572c0784d9dd3d032d952c2d992175873fb58fae31a60", "f78476ea7cc9ade20f9e05e58a804cf19533f03ea805ece5fee88c8e2874ba50", "029bdf2d716ee366eddf599ba252786c1033f47e230248a4612a5670ab931f1763"},
	} {
		x, _ := hex.DecodeString(c[0])
		rb, _ := hex.DecodeString(c[1])
		r, _ := btcec.PrivKeyFromBytes(rb)
		b, err := blind(x, r)
		if err != nil || hex.EncodeToString(b.SerializeCompressed()) != c[2] {
			t.Errorf("blind(%s) = %x, %v; want %s", c[0], b.SerializeCompressed(), err, c[2])
		}
	}
}
