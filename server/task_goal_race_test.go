package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A retarget can change only text that the excerpt lacks. The list then has to
// say so, also to a client that holds the ETag, and the list, the search and the
// detail must read the goal safely during a retarget (run with -race).
func TestTaskListGoalHashAndConcurrentRetarget(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, m, "", m.dir, m.dir)
	t.Cleanup(func() { stopTestServer(t, s, cancel) })
	const oldHost, newHost = "old.example.com", "new.example.com"
	goal := strings.Repeat("Check the shop. ", 100) + "Then https://" + oldHost + "/admin"
	task, err := m.CreateTaskWithOptions("tail retarget", goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	get := func(h http.HandlerFunc, path, held string, v any) (int, string) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.SetPathValue("id", task.ID)
		r.Header.Set("If-None-Match", held)
		rec := httptest.NewRecorder()
		h(rec, r)
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), v); err != nil {
				t.Errorf("%s: %v", path, err)
			}
		} else if rec.Code != 304 {
			t.Errorf("%s: %d", path, rec.Code)
		}
		return rec.Code, rec.Header().Get("ETag")
	}
	type row struct {
		ID   string `json:"id"`
		Goal string `json:"goal"`
		Hash string `json:"goal_hash"`
	}
	list := func(query, held string) (row, int, string) {
		var resp struct {
			Tasks []row `json:"tasks"`
		}
		code, etag := get(s.listTasks, "/api/tasks"+query, held, &resp)
		i := slices.IndexFunc(resp.Tasks, func(r row) bool { return r.ID == task.ID })
		if i < 0 {
			return row{}, code, etag
		}
		return resp.Tasks[i], code, etag
	}
	found := func(q string) bool {
		var resp struct {
			IDs []string `json:"ids"`
		}
		get(s.searchTaskGoals, "/api/tasks/search?q="+q, "", &resp)
		return slices.Contains(resp.IDs, task.ID)
	}
	retarget := func(from, to string) {
		if _, _, err := s.RetargetTask(ctx, task.ID, from, "https://"+to); err != nil {
			t.Errorf("retarget: %v", err)
		}
	}

	before, _, etag := list("", "")
	if again, _, _ := list("", ""); before.Hash == "" || again.Hash != before.Hash {
		t.Fatalf("goal_hash %q is missing or not stable", before.Hash)
	}
	if full, _, _ := list("?goal=full", ""); full.Hash != "" || full.Goal != goal {
		t.Fatal("the full list is not as before")
	}
	retarget(oldHost, newHost)
	after, code, _ := list("", etag)
	if code != 200 || after.Goal != before.Goal || after.Hash == before.Hash {
		t.Fatalf("after a change of the tail: status %d, same excerpt=%v, same hash=%v", code, after.Goal == before.Goal, after.Hash == before.Hash)
	}
	if found(oldHost) || !found(newHost) {
		t.Fatal("the search does not follow the retarget")
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for _, read := range []func(){
		func() { list("", "") },
		func() { found(newHost) },
		func() { get(s.getTask, "/api/tasks/"+task.ID, "", &row{}) },
	} {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					read()
				}
			}
		})
	}
	for range 5 {
		retarget(newHost, oldHost)
		retarget(oldHost, newHost)
	}
	close(stop)
	wg.Wait()
}
