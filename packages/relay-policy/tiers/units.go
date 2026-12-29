package tiers

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Kinds is a set of event kinds, given in JSON as a list of numbers and
// "lo-hi" ranges, or "*" for all.
type Kinds struct {
	ranges [][2]int
}

func (k *Kinds) UnmarshalJSON(data []byte) error {
	var items []json.RawMessage
	if err := json.Unmarshal(data, &items); err != nil {
		return fmt.Errorf("kinds: want a list")
	}
	k.ranges = nil
	for _, it := range items {
		var n int
		if err := json.Unmarshal(it, &n); err == nil {
			k.ranges = append(k.ranges, [2]int{n, n})
			continue
		}
		var s string
		if err := json.Unmarshal(it, &s); err != nil {
			return fmt.Errorf("kinds: %s is neither a number nor a string", it)
		}
		if s == "*" {
			k.ranges = append(k.ranges, [2]int{0, 1<<31 - 1})
			continue
		}
		lo, hi, ok := strings.Cut(s, "-")
		a, err1 := strconv.Atoi(strings.TrimSpace(lo))
		b, err2 := a, error(nil)
		if ok {
			b, err2 = strconv.Atoi(strings.TrimSpace(hi))
		}
		if err1 != nil || err2 != nil || a < 0 || b < a {
			return fmt.Errorf("kinds: bad range %q", s)
		}
		k.ranges = append(k.ranges, [2]int{a, b})
	}
	return nil
}

// Empty reports whether the set has no kinds.
func (k Kinds) Empty() bool { return len(k.ranges) == 0 }

// Ranges returns the set's inclusive [lo, hi] ranges, as given.
func (k Kinds) Ranges() [][2]int { return k.ranges }

func (k Kinds) Has(kind int) bool {
	for _, r := range k.ranges {
		if kind >= r[0] && kind <= r[1] {
			return true
		}
	}
	return false
}

// Duration is a Go duration string, plus a "d" suffix for days ("3d").
type Duration time.Duration

func (d *Duration) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("duration: want a string like \"72h\" or \"3d\"")
	}
	v, err := ParseDuration(s)
	*d = Duration(v)
	return err
}

func ParseDuration(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseFloat(days, 64)
		if err != nil {
			return 0, fmt.Errorf("duration %q", s)
		}
		return time.Duration(n * 24 * float64(time.Hour)), nil
	}
	return time.ParseDuration(s)
}

func (d Duration) Seconds() int64 { return int64(time.Duration(d) / time.Second) }
