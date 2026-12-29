package main

// Browser auto-reload for -dev (dev.sh). The page polls /dev/version, which
// changes when a template or static file changes (Tailwind --watch rewrites
// static/app.css) or the process restarts (watchexec, after a Go or config
// change). Only routed with -dev.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/http"
)

const devReloadJS = `// relay-web -dev: reload when the server's files or process change.
(() => {
  let seen = null;
  const poll = async () => {
    try {
      const v = await (await fetch("/dev/version", { cache: "no-store" })).text();
      if (seen !== null && v !== seen) location.reload();
      seen = v;
    } catch {
      // Restarting: keep polling; the new process has a new version.
    }
    setTimeout(poll, 400);
  };
  poll();
})();
`

func (s *Server) handleDevVersion(w http.ResponseWriter, r *http.Request) {
	h := sha256.New()
	fmt.Fprintln(h, s.started)
	for _, dir := range []string{"templates", "static"} {
		fs.WalkDir(s.files, dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if info, err := d.Info(); err == nil {
				fmt.Fprintln(h, p, info.ModTime().UnixNano(), info.Size())
			}
			return nil
		})
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, hex.EncodeToString(h.Sum(nil)[:8]))
}

func (s *Server) handleDevScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, devReloadJS)
}
