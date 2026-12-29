package nostrauth

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Sign fills in the pubkey, id and sig of ev with the secret key, for tests
// and tools.
func Sign(ev *Event, secret []byte) error {
	priv, pub := btcec.PrivKeyFromBytes(secret)
	ev.Pubkey = hex.EncodeToString(schnorr.SerializePubKey(pub))
	created, err := strconv.ParseInt(ev.CreatedAt.String(), 10, 64)
	if err != nil {
		return err
	}
	id := ev.ComputeID(created)
	sig, err := schnorr.Sign(priv, id[:])
	if err != nil {
		return err
	}
	ev.ID = hex.EncodeToString(id[:])
	ev.Sig = hex.EncodeToString(sig.Serialize())
	return nil
}

// Header encodes ev as an Authorization header value.
func Header(ev *Event) string {
	data, _ := json.Marshal(ev)
	return "Nostr " + base64.RawURLEncoding.EncodeToString(data)
}
