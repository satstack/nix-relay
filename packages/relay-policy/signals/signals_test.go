package signals

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func key(b byte) [32]byte {
	var k [32]byte
	k[0], k[31] = b, b
	return k
}

func TestFileAndStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signals.txt")
	s := NewStore(path)
	if s.Reload() || s.Set().Has(key(1)) {
		t.Fatal("missing file should leave an empty set")
	}
	if err := WriteFile(path, [][32]byte{key(2), key(1), key(2)}, "test"); err != nil {
		t.Fatal(err)
	}
	if !s.Reload() || !s.Set().Has(key(1)) || !s.Set().Has(key(2)) || s.Set().Has(key(3)) || s.Set().Len() != 2 {
		t.Fatalf("after write: len %d", s.Set().Len())
	}
	data, _ := os.ReadFile(path)
	if strings.Count(string(data), "\n") != 3 {
		t.Errorf("file:\n%s", data)
	}
	// A bad file keeps the last good set.
	os.WriteFile(path, []byte("not a key\n"), 0o644)
	if s.Reload() || !s.Set().Has(key(1)) {
		t.Error("bad file replaced the set")
	}
}

func TestQueue(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "q.sock")
	q := NewQueue(sock)
	q.Ask("dropped: nobody listens yet")
	deadline := time.Now().Add(2 * time.Second)
	for q.Dropped.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if q.Dropped.Load() != 1 {
		t.Fatalf("dropped %d", q.Dropped.Load())
	}
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	q.Ask("abc")
	l.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := l.Read(buf)
	if err != nil || string(buf[:n]) != "abc" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
}
