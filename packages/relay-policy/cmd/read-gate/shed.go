package main

import (
	"bytes"
	"log/slog"
	"strconv"
	"sync"

	"github.com/coder/websocket"
)

// Every frame for a client goes through its outbox, which one goroutine
// (writeLoop) empties. That lets upstreamLoop go on reading from strfry while
// a write to the client is slow, and so choose what to do about it. Without
// the queue, upstreamLoop stopped reading, and strfry held whatever the client
// couldn't take: in bursts of ephemeral events that came to 4 GB, and
// the kernel killed it (docs/read-gate.md, "Shedding").
//
// With ShedConfig, live ephemeral events (kinds 20000-29999) are dropped for a
// client that already has QueueBytes of them waiting. Nothing else is ever
// dropped: when the queue is full, upstreamLoop waits, as it did before.

// outboxBytes is how much may wait in a client's outbox, besides the
// ephemeral events ShedConfig allows for, before its producers wait.
const outboxBytes = 64 << 10

type frame struct {
	typ  websocket.MessageType
	data []byte
	eph  bool // a live ephemeral event
	// credit is what the frame is charged to once written; nil for nothing.
	credit *credit
}

// outbox is a client's queue of frames.
type outbox struct {
	mu     sync.Mutex
	cond   *sync.Cond // any change of frames, finished or stopped
	limit  int
	frames []frame
	bytes  int // of frames
	eph    int // of the live ephemeral events in frames
	// finished: no more frames will come, those queued still go out.
	// stopped: the connection is over, the rest is thrown away.
	finished, stopped bool
}

func newOutbox(limit int) *outbox {
	o := &outbox{limit: limit}
	o.cond = sync.NewCond(&o.mu)
	return o
}

// put queues a frame, waiting while the queue is over its limit (so it holds
// at most one frame more); false when the connection is over.
func (o *outbox) put(f frame) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for o.bytes >= o.limit && !o.finished && !o.stopped {
		o.cond.Wait()
	}
	if o.finished || o.stopped {
		return false
	}
	o.frames = append(o.frames, f)
	o.bytes += len(f.data)
	if f.eph {
		o.eph += len(f.data)
	}
	o.cond.Broadcast()
	return true
}

// take returns the next frame, waiting for one; false when there will be none.
func (o *outbox) take() (frame, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	for len(o.frames) == 0 && !o.finished && !o.stopped {
		o.cond.Wait()
	}
	if o.stopped || len(o.frames) == 0 {
		return frame{}, false
	}
	f := o.frames[0]
	o.frames[0] = frame{}
	if o.frames = o.frames[1:]; len(o.frames) == 0 {
		o.frames = nil // idle connections hold no buffer
	}
	o.bytes -= len(f.data)
	if f.eph {
		o.eph -= len(f.data)
	}
	o.cond.Broadcast()
	return f, true
}

// ephemeral is how many bytes of live ephemeral events are waiting.
func (o *outbox) ephemeral() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.eph
}

func (o *outbox) finish() { o.mu.Lock(); o.finished = true; o.cond.Broadcast(); o.mu.Unlock() }

func (o *outbox) stop() {
	o.mu.Lock()
	for _, f := range o.frames {
		f.credit.settle(len(f.data), false)
	}
	o.stopped, o.frames, o.bytes, o.eph = true, nil, 0, 0
	o.cond.Broadcast()
	o.mu.Unlock()
}

func isEphemeral(kind int) bool { return kind >= 20000 && kind < 30000 }

// shed reports whether to drop an event of this kind on sub, because the
// client is behind on ephemeral events. Only live ones: stored events are a
// bounded answer to a REQ, and arrive faster than any client reads them.
func (c *conn) shed(sub string, kind, n int) bool {
	s := c.g.cfg.Shed
	if s == nil || c.out.ephemeral() < int(s.QueueBytes) {
		return false
	}
	class := *c.class.Load()
	label := "other" // clients choose kinds: no label for each
	if c.g.meterKinds[kind] {
		label = strconv.Itoa(kind)
	}
	c.g.metrics.shedEvent(class, label, n)
	if !c.shedLogged { // once per connection; the metric counts them all
		c.shedLogged = true
		slog.Info("shed", "ip", c.ip, "class", class, "kind", kind, "sub", sub)
	}
	return true
}

var eventPrefix = []byte(`["EVENT","`)

// eventSub reads the subscription id of an ["EVENT","sub",{...}] frame as
// strfry writes it; false for any other frame, or an id with escapes.
func eventSub(data []byte) (string, bool) {
	rest, ok := bytes.CutPrefix(data, eventPrefix)
	if !ok {
		return "", false
	}
	i := bytes.IndexByte(rest, '"')
	if i < 0 || bytes.IndexByte(rest[:i], '\\') >= 0 {
		return "", false
	}
	return string(rest[:i]), true
}
