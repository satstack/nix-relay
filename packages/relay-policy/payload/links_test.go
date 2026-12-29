package payload

import (
	"slices"
	"testing"
)

func TestLinks(t *testing.T) {
	blob := "https://blossom.example/" + "ab12000000000000000000000000000000000000000000000000000000000000"
	cases := []struct {
		content string
		tags    [][]string
		want    []string
	}{
		{"no link here", nil, nil},
		{"Participate: https://ai.evmnest.cc/?ref=aakcwx\n\n🔥 soon", nil, []string{"https://ai.evmnest.cc/?ref=aakcwx"}},
		{"I build things. HTTPS://mtg-desk.loca.lt/order.", nil, []string{"HTTPS://mtg-desk.loca.lt/order"}},
		{"(see https://example.com/a)", nil, []string{"https://example.com/a"}},
		{"look https://cdn.nostrcheck.me/x/pic.JPG", nil, nil},
		{"clip https://v.example/a.mp4?t=3", nil, nil},
		{"blob " + blob, nil, nil},
		{"blob " + blob + ".bin", nil, nil},
		{"pic https://img.example/p", [][]string{{"imeta", "url https://img.example/p", "m image/jpeg"}}, nil},
		{"gm@gm-bot.v2.site", nil, nil},
		{"nostr:nevent1qqs and https://njump.me/nevent1qqs", nil, []string{"https://njump.me/nevent1qqs"}},
		{"article https://example.com/post.html", nil, []string{"https://example.com/post.html"}},
	}
	for _, c := range cases {
		if got := Links(c.content, c.tags); !slices.Equal(got, c.want) {
			t.Errorf("Links(%q) = %q, want %q", c.content, got, c.want)
		}
	}
}
