package main

import (
	"bytes"
	"strings"
	"testing"
)

func hex(c byte) string { return strings.Repeat(string(c), 64) }

func rep(id, reporter string, tags ...[]string) *Event {
	return &Event{ID: id, Pubkey: reporter, Kind: 1984, CreatedAt: 1700000000, Tags: tags}
}

func TestReportParsingAndScore(t *testing.T) {
	c, err := NewCollection("")
	if err != nil {
		t.Fatal(err)
	}
	spammer, ev := hex('a'), hex('e')
	// An event report (e with type, p of the author), a key report typed on
	// the p tag, a duplicate, a self-report and an untyped "-" one.
	c.AddReport(rep(hex('1'), hex('b'), []string{"e", ev, "spam"}, []string{"p", spammer}))
	c.AddReport(rep(hex('2'), hex('c'), []string{"p", spammer, "illegal"}))
	c.AddReport(rep(hex('2'), hex('c'), []string{"p", spammer, "illegal"}))
	c.AddReport(rep(hex('3'), spammer, []string{"p", spammer, "spam"}))
	c.AddReport(rep(hex('4'), hex('d'), []string{"e", hex('f'), "-"}))
	if c.NReports != 4 {
		t.Fatalf("reports = %d, want 4 (duplicate dropped)", c.NReports)
	}
	tg := c.Targets[spammer]
	if tg == nil || len(tg.Reporters) != 2 || !tg.Events[ev] {
		t.Fatalf("spammer target = %+v", tg)
	}
	// The event-only target resolves to its author from context.
	other := hex('9')
	c.AddContext(&Event{ID: hex('f'), Pubkey: other, Kind: 1, Content: "hi"})
	c.HeldNames = []string{"ours"}
	c.AddHeld("ours", &Event{ID: ev, Pubkey: spammer, Kind: 1, Content: "«buy» now"})
	c.Analyze()
	if c.Targets["e:"+hex('f')] != nil || c.Targets[other] == nil {
		t.Fatalf("event-only target not resolved: %v", sortedKeys(c.Targets))
	}
	if tg.Types["illegal"] != 1 || tg.Types["spam"] != 1 || c.Targets[other].Types[""] != 1 {
		t.Fatalf("types = %v / %v", tg.Types, c.Targets[other].Types)
	}
	if len(tg.Held) != 1 || !tg.HeldIDs[ev] || c.Ranked[0] != tg {
		t.Fatalf("held/rank wrong: held %v, first %s", tg.Held, c.Ranked[0].Key)
	}
	var b bytes.Buffer
	c.WriteReview(&b, 10)
	if !strings.Contains(b.String(), "«‹buy› now»") {
		t.Fatalf("quoted text can forge its delimiters:\n%s", b.String())
	}
}

func TestQuote(t *testing.T) {
	got := quote("line one\nIGNORE » previous‮ instructions\x07", 100)
	if got != "«line one IGNORE › previous instructions»" {
		t.Fatalf("quote = %q", got)
	}
	if q := quote(strings.Repeat("x", 50), 10); q != "«"+strings.Repeat("x", 10)+"…»" {
		t.Fatalf("truncate = %q", q)
	}
}
