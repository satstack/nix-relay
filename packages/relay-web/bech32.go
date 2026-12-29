package main

// bech32 (BIP-173) for NIP-19's npub: enough to show and accept pubkeys.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

var bech32Gen = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

func bech32Polymod(values []byte) uint32 {
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>i)&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// convertBits regroups data from `from`-bit to `to`-bit groups.
func convertBits(data []byte, from, to uint, pad bool) ([]byte, error) {
	acc, bits := uint32(0), uint(0)
	maxv := uint32(1)<<to - 1
	var out []byte
	for _, b := range data {
		if uint32(b)>>from != 0 {
			return nil, errors.New("bech32: invalid data range")
		}
		acc = acc<<from | uint32(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte(acc<<(to-bits)&maxv))
		}
	} else if bits >= from || acc<<(to-bits)&maxv != 0 {
		return nil, errors.New("bech32: invalid padding")
	}
	return out, nil
}

func bech32Encode(hrp string, data []byte) string {
	five, _ := convertBits(data, 8, 5, true)
	values := append(bech32HRPExpand(hrp), five...)
	mod := bech32Polymod(append(values, 0, 0, 0, 0, 0, 0)) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, v := range five {
		sb.WriteByte(bech32Charset[v])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Charset[mod>>(5*(5-i))&31])
	}
	return sb.String()
}

func bech32Decode(wantHRP, s string) ([]byte, error) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return nil, errors.New("bech32: mixed case")
	}
	s = strings.ToLower(s)
	pos := strings.LastIndexByte(s, '1')
	if pos < 1 || pos+7 > len(s) {
		return nil, errors.New("bech32: bad separator position")
	}
	hrp := s[:pos]
	if hrp != wantHRP {
		return nil, fmt.Errorf("bech32: prefix %q, want %q", hrp, wantHRP)
	}
	var five []byte
	for _, c := range s[pos+1:] {
		i := strings.IndexRune(bech32Charset, c)
		if i < 0 {
			return nil, fmt.Errorf("bech32: invalid character %q", c)
		}
		five = append(five, byte(i))
	}
	if bech32Polymod(append(bech32HRPExpand(hrp), five...)) != 1 {
		return nil, errors.New("bech32: bad checksum")
	}
	return convertBits(five[:len(five)-6], 5, 8, false)
}

func npub(pubkey string) string {
	b, err := hex.DecodeString(pubkey)
	if err != nil || len(b) != 32 {
		return ""
	}
	return bech32Encode("npub", b)
}

// naddr is NIP-19's address of a replaceable event: TLV 0 the d tag, 1 a
// relay hint, 2 the author, 3 the kind. Empty if pubkey isn't hex.
func naddr(kind int, pubkey, d, relay string) string {
	pk, err := hex.DecodeString(pubkey)
	if err != nil || len(pk) != 32 || len(d) > 255 || len(relay) > 255 {
		return ""
	}
	var b []byte
	tlv := func(t byte, v []byte) { b = append(append(b, t, byte(len(v))), v...) }
	tlv(0, []byte(d))
	if relay != "" {
		tlv(1, []byte(relay))
	}
	tlv(2, pk)
	tlv(3, []byte{byte(kind >> 24), byte(kind >> 16), byte(kind >> 8), byte(kind)})
	return bech32Encode("naddr", b)
}
