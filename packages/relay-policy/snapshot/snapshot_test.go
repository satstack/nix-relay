package snapshot

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const head = Magic + "\n# root ab\n# generated 2026-12-14T00:11:22Z\n# entries 1\npubkey\thop\tstatus\tfollowers\thop1_followers\tppr\trank\n"

func TestParse(t *testing.T) {
	row := strings.Repeat("ab", 32) + "\t2\tinactive\t3\t1\t1.5e-06\t0.0021\n"
	s, err := Parse(strings.NewReader(head + row))
	if err != nil {
		t.Fatal(err)
	}
	if s.Root != "ab" || !s.Generated.Equal(time.Date(2026, 12, 14, 0, 11, 22, 0, time.UTC)) || len(s.Rows) != 1 {
		t.Errorf("%+v", s)
	}
	r := s.Rows[0]
	if r.Hop != 2 || r.Status != "inactive" || r.Followers != 3 || r.Hop1Followers != 1 || r.PPR != 1.5e-6 {
		t.Errorf("%+v", r)
	}
	if r.Pubkey.String() != strings.Repeat("ab", 32) {
		t.Error(r.Pubkey)
	}
}

func TestParseErrors(t *testing.T) {
	pk := strings.Repeat("ab", 32)
	for name, in := range map[string]string{
		"empty":     "",
		"magic":     "# frenometer wot v2\n",
		"no header": Magic + "\n# root x\n",
		"columns":   Magic + "\npubkey\thop\n",
		"twice":     Magic + "\npubkey\thop\tstatus\thop\n",
		"short row": head + pk + "\t1\tactive\n",
		"long row":  head + pk + "\t1\tactive\t0\t0\t0\t0\t0\n",
		"no status": head + pk + "\t1\t\t0\t0\t0\t0\n",
		// Read as a new status, these would no longer be refused.
		"leaked, capital": head + pk + "\t1\tLeaked\t0\t0\t0\t0\n",
		"leaked, space":   head + pk + "\t1\tleaked \t0\t0\t0\t0\n",
		"leaked, list":    head + pk + "\t1\tleaked,paid\t0\t0\t0\t0\n",
		"pubkey":          head + "abc\t1\tactive\t0\t0\t0\t0\n",
		"hop":             head + pk + "\tx\tactive\t0\t0\t0\t0\n",
		"generated":       Magic + "\n# generated yesterday\n",
		"ppr":             head + pk + "\t1\tactive\t0\t0\tx\t0\n",
		"non-hex":         head + strings.Repeat("zz", 32) + "\t1\tactive\t0\t0\t0\t0\n",
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// A producer may add columns, reorder them and drop the ones a reader doesn't
// need, without the readers already deployed refusing the file.
func TestParseOtherColumns(t *testing.T) {
	pk := strings.Repeat("ab", 32)
	in := Magic + "\n# reasons 2\nzaps\tstatus\tpubkey\treason\thop\tfollowers\n" +
		"12\tregistered\t" + pk + "\tpaid, 2027-01-01\t3\t7\n" +
		"\tleaked\t" + strings.Repeat("cd", 32) + "\t\t-1\t0\n"
	s, err := Parse(strings.NewReader(in), "followers")
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Rows) != 2 {
		t.Fatalf("%d rows", len(s.Rows))
	}
	if r := s.Rows[0]; r.Pubkey.String() != pk || r.Hop != 3 || r.Status != "registered" || r.Followers != 7 || r.PPR != 0 {
		t.Errorf("%+v", r)
	}
	if r := s.Rows[1]; r.Status != Leaked || r.Hop != -1 {
		t.Errorf("%+v", r)
	}
	if !s.Has("followers") || !s.Has("zaps") || s.Has("ppr") {
		t.Error("Has")
	}
	// The same file fails a reader that ranks by ppr.
	if _, err := Parse(strings.NewReader(in), "ppr"); err == nil || !strings.Contains(err.Error(), `no "ppr"`) {
		t.Errorf("missing ppr: %v", err)
	}
}

func TestIndex(t *testing.T) {
	var b strings.Builder
	b.WriteString(head)
	for _, h := range []string{"cc", "aa", "ee", "aa"} {
		fmt.Fprintf(&b, "%s\t%d\tactive\t0\t0\t0\t0\n", strings.Repeat(h, 32), b.Len())
	}
	s, err := Parse(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	x := s.Index()
	for h, want := range map[string]*Row{"cc": &s.Rows[0], "aa": &s.Rows[1], "ee": &s.Rows[2], "bb": nil, "ff": nil} {
		pk, _ := ParsePubkey(strings.Repeat(h, 32))
		if got := x.Find(pk); got != want {
			t.Errorf("%s: %+v, want %+v", h, got, want)
		}
	}
	if (&Snapshot{}).Index().Find(Pubkey{}) != nil {
		t.Error("found a key in an empty snapshot")
	}
}
