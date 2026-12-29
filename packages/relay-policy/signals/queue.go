package signals

import (
	"log/slog"
	"net"
	"sync/atomic"
	"time"
)

// Queue sends keys to relay-signals' datagram socket, one hex pubkey per
// datagram, from its own goroutine. Ask never blocks: strfry asks the plugin
// from its single writer thread, so a full queue or a missing listener drops
// the key (the author's next try asks again).
type Queue struct {
	path    string
	ch      chan string
	Sent    atomic.Int64
	Dropped atomic.Int64
}

func NewQueue(path string) *Queue {
	q := &Queue{path: path, ch: make(chan string, 1024)}
	go q.run()
	return q
}

func (q *Queue) Ask(hexpk string) {
	select {
	case q.ch <- hexpk:
	default:
		q.Dropped.Add(1)
	}
}

func (q *Queue) run() {
	var conn net.Conn
	var lastErr string
	for k := range q.ch {
		if conn == nil {
			c, err := net.Dial("unixgram", q.path)
			if err != nil {
				q.Dropped.Add(1)
				if err.Error() != lastErr {
					slog.Warn("lookup queue unavailable, dropping", "socket", q.path, "err", err)
					lastErr = err.Error()
				}
				continue
			}
			conn, lastErr = c, ""
		}
		conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err := conn.Write([]byte(k)); err != nil {
			q.Dropped.Add(1)
			conn.Close()
			conn = nil
			continue
		}
		q.Sent.Add(1)
	}
}
