package main

import (
	"encoding/hex"
	"slices"
	"sort"
	"time"
)

// Special classes after the configured ones.
const (
	specialDeny      = iota // author on the deny list: deleted
	specialEphemeral        // 20000-29999: strfry drops them itself
	numSpecial
)

// ruleDelete marks an event its class's rule deletes (bin is unused then).
const ruleDelete = 0xffff

type record struct {
	id    [32]byte
	class uint8
	bin   uint16 // age bin, or ruleDelete
}

// Plan accumulates a scan and then picks a cutoff per class.
type Plan struct {
	cfg    *Config
	owners *Owners
	now    time.Time
	bounds []time.Duration

	// classOf caches the class of each (owner rank, kind).
	classOf map[[2]int]int

	recs []record
	// hist[class][bin]: bytes and events kept in each age bin. Rule
	// deletions and deny are counted in ruleBytes/ruleEvents instead.
	histBytes  [][]int64
	histEvents [][]int64
	ruleBytes  []int64
	ruleEvents []int64

	ScannedEvents, ScannedBytes int64
	// Malformed: events with a value of the wrong type (a number in a tag),
	// classified with that value left empty.
	Malformed int64

	// Results of Decide.
	cut         []int // per configured class: keep bins 0..cut
	capProj     int64 // projected JSON bytes with every class at its cap
	Projected   int64 // after the budget search
	BudgetJSON  int64 // 0 = no budget
	FloorsOver  bool  // the floors alone exceed the budget
	DeleteBytes []int64
	DeleteCount []int64
}

func NewPlan(cfg *Config, owners *Owners, now time.Time) *Plan {
	n := len(cfg.Classes) + numSpecial
	p := &Plan{cfg: cfg, owners: owners, now: now, bounds: cfg.boundaries(), classOf: map[[2]int]int{}}
	p.histBytes = make([][]int64, n)
	p.histEvents = make([][]int64, n)
	for i := range n {
		p.histBytes[i] = make([]int64, len(p.bounds)+1)
		p.histEvents[i] = make([]int64, len(p.bounds)+1)
	}
	p.ruleBytes = make([]int64, n)
	p.ruleEvents = make([]int64, n)
	return p
}

func (p *Plan) numClasses() int { return len(p.cfg.Classes) + numSpecial }

// ClassName of index i, configured or special.
func (p *Plan) ClassName(i int) string {
	if i < len(p.cfg.Classes) {
		return p.cfg.Classes[i].Name
	}
	return [...]string{"deny", "ephemeral"}[i-len(p.cfg.Classes)]
}

func (p *Plan) bin(createdAt int64) int {
	age := p.now.Sub(time.Unix(createdAt, 0))
	// First boundary above the age: bin i covers [bounds[i-1], bounds[i]).
	return sort.Search(len(p.bounds), func(i int) bool { return p.bounds[i] > age })
}

func (p *Plan) match(rank, kind int) int {
	key := [2]int{rank, kind}
	if c, ok := p.classOf[key]; ok {
		return c
	}
	owner := p.owners.names[rank]
	c := len(p.cfg.Classes) - 1
	for i := range p.cfg.Classes {
		if p.cfg.Classes[i].matches(owner, kind) {
			c = i
			break
		}
	}
	p.classOf[key] = c
	return c
}

// Add classifies one event of size bytes of JSON.
func (p *Plan) Add(e *Event, size int) {
	p.ScannedEvents++
	p.ScannedBytes += int64(size)
	var r record
	if _, err := hex.Decode(r.id[:], []byte(e.ID)); err != nil || len(e.ID) != 64 {
		return // strfry verified it; never seen
	}
	class, del := 0, false
	if e.Kind >= 20000 && e.Kind < 30000 {
		class = len(p.cfg.Classes) + specialEphemeral
	} else if rank, denied := p.owners.Owner(e); denied {
		class, del = len(p.cfg.Classes)+specialDeny, true
	} else {
		class = p.match(rank, e.Kind)
		if p.cfg.Classes[class].Rule == "nip69" && isNIP69Order(e) && !keepNIP69Order(e, p.now) {
			del = true
		}
	}
	r.class = uint8(class)
	if del {
		r.bin = ruleDelete
		p.ruleBytes[class] += int64(size)
		p.ruleEvents[class]++
	} else {
		b := p.bin(e.CreatedAt)
		r.bin = uint16(b)
		p.histBytes[class][b] += int64(size)
		p.histEvents[class][b]++
	}
	p.recs = append(p.recs, r)
}

// keep returns the cutoff index for a duration: bins 0..k hold ages below
// d. forever keeps every bin.
func (p *Plan) keepIndex(d time.Duration) int {
	if d == forever {
		return len(p.bounds)
	}
	k := slices.Index(p.bounds, d)
	if k < 0 {
		panic("age not among the boundaries")
	}
	return k
}

func (p *Plan) kept(class, cut int) int64 {
	var n int64
	for b := 0; b <= cut && b < len(p.histBytes[class]); b++ {
		n += p.histBytes[class][b]
	}
	return n
}

// cutOf returns the cutoff of any class: configured, or keep-all for the
// special ones (deny's events are all rule deletions).
func (p *Plan) cutOf(i int) int {
	if i < len(p.cut) {
		return p.cut[i]
	}
	return len(p.bounds)
}

// Decide picks each class's cutoff. Every class starts at its cap. While the
// projection is over the budget, the lowest-priority class still above its
// floor moves one bin down (ties: the earlier class in the list).
func (p *Plan) Decide() {
	cls := p.cfg.Classes
	p.cut = make([]int, len(cls))
	floor := make([]int, len(cls))
	for i, c := range cls {
		if c.Rule != "" {
			p.cut[i], floor[i] = len(p.bounds), len(p.bounds)
			continue
		}
		p.cut[i] = p.keepIndex(c.Cap.cap())
		// A floor of 0 still keeps the youngest bin: deleting what was
		// written today only invites it back.
		floor[i] = 0
		if f := c.Floor.floor(); f > 0 {
			floor[i] = p.keepIndex(f)
		}
	}
	proj := func() int64 {
		var n int64
		for i := range p.numClasses() {
			n += p.kept(i, p.cutOf(i))
		}
		return n
	}
	p.capProj = proj()
	p.Projected = p.capProj
	if p.cfg.Budget > 0 {
		p.BudgetJSON = int64(float64(p.cfg.Budget) / p.cfg.Ratio)
		order := make([]int, len(cls))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(a, b int) bool { return cls[order[a]].Priority < cls[order[b]].Priority })
		for p.Projected > p.BudgetJSON {
			moved := false
			for _, i := range order {
				if p.cut[i] > floor[i] {
					p.Projected -= p.histBytes[i][p.cut[i]]
					p.cut[i]--
					moved = true
					break
				}
			}
			if !moved {
				p.FloorsOver = true
				break
			}
		}
	}
	p.DeleteBytes = make([]int64, p.numClasses())
	p.DeleteCount = make([]int64, p.numClasses())
	for i := range p.numClasses() {
		cut := p.cutOf(i)
		for b := cut + 1; b < len(p.histBytes[i]); b++ {
			p.DeleteBytes[i] += p.histBytes[i][b]
			p.DeleteCount[i] += p.histEvents[i][b]
		}
		p.DeleteBytes[i] += p.ruleBytes[i]
		p.DeleteCount[i] += p.ruleEvents[i]
	}
}

// Deletions returns the IDs to delete, per class.
func (p *Plan) Deletions(fn func(id [32]byte, class int)) {
	for _, r := range p.recs {
		if r.bin == ruleDelete || int(r.bin) > p.cutOf(int(r.class)) {
			fn(r.id, int(r.class))
		}
	}
}

// CutAge is the age a class keeps (forever for keep-all).
func (p *Plan) CutAge(i int) time.Duration {
	c := p.cutOf(i)
	if c >= len(p.bounds) {
		return forever
	}
	return p.bounds[c]
}
