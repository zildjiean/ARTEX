package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// The badge count follows the pending list through none, many, a new one and
// decided ones, needs a session, and carries none of the contents. The polled
// lists answer 304 only while nothing changed.
func TestInterceptPendingCountAndUnchangedLists(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const task = "pending-count-http"
	clean := func() { _, _ = d.Exec("DELETE FROM intercept_pending WHERE task_id=$1", task) }
	clean()
	t.Cleanup(clean)
	s := &Server{m: &Manager{pg: d, interceptor: intercept.New(d)}, jwtKey: []byte("pending-count-signing-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body, held string, auth bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if held != "" {
			r.Header.Set("If-None-Match", held)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec
	}
	// count checks the count against the list the menu used to load.
	count := func() int {
		t.Helper()
		rec := do("GET", "/api/intercept/pending/count", "", "", true)
		var got struct {
			Count *int `json:"count"`
		}
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Count == nil || rec.Body.Len() > 40 {
			t.Fatalf("count: %d %s", rec.Code, rec.Body)
		}
		var list struct {
			Pending []json.RawMessage `json:"pending"`
		}
		if err := json.Unmarshal(do("GET", "/api/intercept/pending", "", "", true).Body.Bytes(), &list); err != nil {
			t.Fatal(err)
		}
		if *got.Count != len(list.Pending) {
			t.Fatalf("count=%d, the list has %d", *got.Count, len(list.Pending))
		}
		return *got.Count
	}
	add := func(status string) int64 {
		t.Helper()
		input := `{"command":"` + strings.Repeat("echo example; ", 3000) + `"}`
		id, err := d.CreateDecidedIntercept(0, 0, task, "worker", "Bash", []byte(input), status, "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	for _, auth := range []string{"/api/intercept/pending/count", "/api/intercept/pending"} {
		if rec := do("GET", auth, "", "", false); rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a session: %d", auth, rec.Code)
		}
	}
	base := count() // other packages' rows may exist
	add("allowed")
	add("denied")
	if got := count(); got != base {
		t.Fatalf("decided requests are counted: %d, want %d", got, base)
	}
	ids := make([]int64, 20)
	for i := range ids {
		ids[i] = add("pending")
	}
	if got := count(); got != base+20 {
		t.Fatalf("count=%d, want %d", got, base+20)
	}

	lists := []string{"/api/intercept/pending", "/api/intercept/history?page=1&size=20", "/api/intercept/task/" + task + "?page=1&size=20"}
	etags := map[string]string{}
	unchanged := func(want bool, after string) {
		t.Helper()
		for _, path := range lists {
			rec := do("GET", path, "", etags[path], true)
			if (rec.Code == http.StatusNotModified) != want || (want && rec.Body.Len() != 0) {
				t.Fatalf("%s after %s: status %d, %d bytes", path, after, rec.Code, rec.Body.Len())
			}
			etags[path] = rec.Header().Get("ETag")
		}
	}
	unchanged(false, "the first request")
	unchanged(true, "no change")
	newest := add("pending")
	unchanged(false, "a new request")
	unchanged(true, "no change")

	if rec := do("POST", "/api/intercept/pending/"+i64s(newest)+"/decide", `{"decision":"denied"}`, "", true); rec.Code != 200 {
		t.Fatalf("decide: %d %s", rec.Code, rec.Body)
	}
	unchanged(false, "a decision")
	if got := count(); got != base+20 {
		t.Fatalf("count after a decision=%d, want %d", got, base+20)
	}
	clean()
	if got := count(); got != base {
		t.Fatalf("count at the end=%d, want %d", got, base)
	}
}
