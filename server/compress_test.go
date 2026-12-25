package server

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/server/perm"
)

// rawResponse sends a request through the production handler chain and returns
// the response as it is on the wire: the client neither asks for gzip nor
// unpacks it by itself.
func rawResponse(t *testing.T, method, path, encoding string, h http.HandlerFunc) *http.Response {
	t.Helper()
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	mux := newAPIMux()
	s.handle(mux, method+" "+path, perm.Authenticated, h)
	ts := httptest.NewServer(s.handlerFor(mux))
	t.Cleanup(ts.Close)
	req, err := http.NewRequest(method, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if encoding != "" {
		req.Header.Set("Accept-Encoding", encoding)
	}
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}, Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestCompressJSONAnswers(t *testing.T) {
	long := map[string]string{"goal": strings.Repeat("Check the login of https://shop.example.com. ", 300)}
	answer := func(code int, v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, code, v) }
	}
	file := func(ctype string, set map[string]string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", ctype)
			for k, v := range set {
				w.Header().Set(k, v)
			}
			_, _ = w.Write(bytes.Repeat([]byte("0123456789"), 500))
		}
	}
	for _, tc := range []struct {
		name, method, path, encoding string
		h                            http.HandlerFunc
		status                       int
		gzipped                      bool
	}{
		{"json", "GET", "/api/x", "gzip, deflate, br", answer(200, long), 200, true},
		{"json answer to a post", "POST", "/api/x", "gzip", answer(201, long), 201, true},
		{"json error", "GET", "/api/x", "gzip", answer(500, long), 500, true},
		{"client without gzip", "GET", "/api/x", "", answer(200, long), 200, false},
		{"client refuses gzip", "GET", "/api/x", "gzip;q=0", answer(200, long), 200, false},
		{"small json", "GET", "/api/x", "gzip", answer(200, map[string]bool{"ok": true}), 200, false},
		{"session token answers", "GET", "/api/auth/x", "gzip", answer(200, long), 200, false},
		{"zip", "GET", "/api/x", "gzip", file("application/zip", nil), 200, false},
		{"binary", "GET", "/api/x", "gzip", file("application/octet-stream", nil), 200, false},
		{"already encoded json", "GET", "/api/x", "gzip", file("application/json", map[string]string{"Content-Encoding": "br"}), 200, false},
		{"json file with ranges", "GET", "/api/x", "gzip", file("application/json", map[string]string{"Accept-Ranges": "bytes"}), 200, false},
		{"no content", "GET", "/api/x", "gzip", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(204)
		}, 204, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := rawResponse(t, tc.method, tc.path, tc.encoding, tc.h)
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != tc.status {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tc.status)
			}
			if got := resp.Header.Get("Content-Encoding") == "gzip"; got != tc.gzipped {
				t.Fatalf("Content-Encoding=%q, want gzip=%v", resp.Header.Get("Content-Encoding"), tc.gzipped)
			}
			want := httptest.NewRecorder()
			tc.h(want, httptest.NewRequest(tc.method, tc.path, nil))
			if tc.gzipped {
				if !strings.Contains(strings.Join(resp.Header.Values("Vary"), ","), "Accept-Encoding") {
					t.Error("no Vary: Accept-Encoding")
				}
				if len(body)*2 > want.Body.Len() {
					t.Errorf("compressed %d bytes to %d", want.Body.Len(), len(body))
				}
				zr, err := gzip.NewReader(bytes.NewReader(body))
				if err != nil {
					t.Fatal(err)
				}
				if body, err = io.ReadAll(zr); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(body, want.Body.Bytes()) {
				t.Errorf("body differs: %d bytes, want %d", len(body), want.Body.Len())
			}
		})
	}
}

// An event must reach the client while the handler still runs, uncompressed,
// also when the client offers gzip and does not name the event stream type.
func TestCompressJSONLeavesStreamsAlone(t *testing.T) {
	for _, ctype := range []string{"text/event-stream", "application/json"} {
		t.Run(ctype, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			resp := rawResponse(t, "GET", "/api/x", "gzip", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", ctype)
				w.WriteHeader(200)
				flusher, ok := w.(http.Flusher)
				if !ok {
					t.Error("the writer cannot flush")
					return
				}
				if err := http.NewResponseController(w).SetWriteDeadline(time.Time{}); err != nil {
					t.Errorf("write deadline: %v", err)
				}
				flusher.Flush()
				_, _ = io.WriteString(w, "data: "+strings.Repeat("x", 2000)+"\n\n")
				flusher.Flush()
				select {
				case <-release:
				case <-r.Context().Done():
				}
			})
			if enc := resp.Header.Get("Content-Encoding"); enc != "" {
				t.Fatalf("stream is encoded: %q", enc)
			}
			got := make([]byte, 2008)
			if _, err := io.ReadFull(resp.Body, got); err != nil {
				t.Fatalf("event held back: %v", err)
			}
			if !strings.HasPrefix(string(got), "data: x") {
				t.Fatalf("got %q", got[:20])
			}
		})
	}
}
