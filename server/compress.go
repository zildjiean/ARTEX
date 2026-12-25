package server

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
)

// gzipJSONMinBytes is the smallest answer worth compressing: below it the
// answer fits into one network packet anyway.
const gzipJSONMinBytes = 1024

var gzipJSONWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// compressJSON gzips JSON answers of the API for clients that accept it.
//
// Only application/json is touched. Event streams, downloads, archives and
// anything that already has a Content-Encoding or supports ranges pass through
// unchanged, and nothing is buffered: the first Write decides, and Flush
// reaches the client. Stream and upgrade requests are not even wrapped.
//
// BREACH needs a foreign page that makes the browser send authenticated
// requests. The API takes its session from the Authorization header only, never
// from a cookie (extractToken), so a foreign page cannot do that. Keep it so,
// or stop compressing answers that hold secrets. The /api/auth/ answers, which
// carry the session token itself, are never compressed.
func compressJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead || r.Header.Get("Upgrade") != "" ||
			strings.Contains(r.Header.Get("Accept"), "text/event-stream") ||
			strings.HasPrefix(r.URL.Path, "/api/auth/") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipJSONWriter{ResponseWriter: w, accepted: gzipAccepted(r)}
		next.ServeHTTP(gw, r)
		// Not deferred: after a panic the answer must stay visibly incomplete.
		gw.finish()
	})
}

// gzipJSONWriter holds the status of a JSON answer until the first Write (or
// Flush, or the end) shows whether the body gets compressed.
type gzipJSONWriter struct {
	http.ResponseWriter
	accepted bool
	status   int  // held status, 0 = none
	started  bool // header sent or body started
	zw       *gzip.Writer
}

// compressible reports whether the headers describe a complete, uncompressed
// JSON answer.
func (g *gzipJSONWriter) compressible(status int) bool {
	h := g.Header()
	if status < 200 || status == http.StatusNoContent || status == http.StatusPartialContent ||
		status == http.StatusNotModified || h.Get("Content-Encoding") != "" || h.Get("Accept-Ranges") != "" {
		return false
	}
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	return err == nil && media == "application/json"
}

func (g *gzipJSONWriter) WriteHeader(status int) {
	if g.started || g.status != 0 {
		return
	}
	if status >= 100 && status < 200 && status != http.StatusSwitchingProtocols {
		g.ResponseWriter.WriteHeader(status) // informational; the real one follows
		return
	}
	if g.compressible(status) {
		g.status = status
		return
	}
	g.started = true
	g.ResponseWriter.WriteHeader(status)
}

// start sends the held header. first is the size of the first body write.
func (g *gzipJSONWriter) start(first int) {
	if g.started {
		return
	}
	g.started = true
	status := g.status
	if status == 0 {
		status = http.StatusOK
	}
	if g.compressible(status) {
		h := g.Header()
		h.Add("Vary", "Accept-Encoding")
		if g.accepted && first >= gzipJSONMinBytes {
			h.Set("Content-Encoding", "gzip")
			h.Del("Content-Length")
			g.zw = gzipJSONWriters.Get().(*gzip.Writer)
			g.zw.Reset(g.ResponseWriter)
		}
	}
	if g.status != 0 {
		g.ResponseWriter.WriteHeader(g.status)
	}
}

func (g *gzipJSONWriter) Write(p []byte) (int, error) {
	g.start(len(p))
	if g.zw != nil {
		return g.zw.Write(p)
	}
	return g.ResponseWriter.Write(p)
}

func (g *gzipJSONWriter) Flush() {
	g.start(0)
	if g.zw != nil {
		_ = g.zw.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap gives http.ResponseController the deadlines and Hijack below.
func (g *gzipJSONWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

func (g *gzipJSONWriter) finish() {
	if g.status != 0 {
		g.start(0)
	}
	if g.zw != nil {
		_ = g.zw.Close()
		gzipJSONWriters.Put(g.zw)
		g.zw = nil
	}
}
