package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestExcerptGoal(t *testing.T) {
	short := strings.Repeat("ก", goalExcerptRunes)
	dto := TaskDTO{Goal: short}
	excerptGoal(&dto)
	if dto.Goal != short || dto.GoalTruncated {
		t.Fatalf("a goal of %d characters was cut", goalExcerptRunes)
	}
	dto = TaskDTO{Goal: short + "ข"}
	excerptGoal(&dto)
	if dto.Goal != short+"…" || !dto.GoalTruncated || !utf8.ValidString(dto.Goal) {
		t.Fatalf("goal=%q truncated=%v", dto.Goal, dto.GoalTruncated)
	}
}

// The list has an excerpt that says so; the detail, ?goal=full and the search
// still see the whole goal, and an unchanged list is an empty 304.
func TestTaskListGoalExcerptSearchAndETag(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	goal := strings.Repeat("Check https://shop.example.com. ", 400) + "ΛΟΓΟΣ İstanbul. Last word: ZebraFinch, 100% & more"
	task, err := m.CreateTaskWithOptions("list excerpt", goal, db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}

	list := func(query, held string) (*httptest.ResponseRecorder, TaskDTO) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/api/tasks"+query, nil)
		if held != "" {
			r.Header.Set("If-None-Match", held)
		}
		rec := httptest.NewRecorder()
		s.listTasks(rec, r)
		var resp struct {
			Tasks []TaskDTO `json:"tasks"`
		}
		if rec.Code == 200 {
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
		}
		for _, dto := range resp.Tasks {
			if dto.ID == task.ID {
				return rec, dto
			}
		}
		return rec, TaskDTO{}
	}

	first, dto := list("", "")
	if !dto.GoalTruncated || !strings.HasSuffix(dto.Goal, "…") || utf8.RuneCountInString(dto.Goal) != goalExcerptRunes+1 {
		t.Fatalf("list goal: %d characters, truncated=%v", utf8.RuneCountInString(dto.Goal), dto.GoalTruncated)
	}
	if _, dto = list("?goal=full", ""); dto.Goal != goal || dto.GoalTruncated {
		t.Fatalf("goal=full: %d bytes, truncated=%v", len(dto.Goal), dto.GoalTruncated)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID, nil)
	r.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.getTask(rec, r)
	dto = TaskDTO{}
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil || dto.Goal != goal || dto.GoalTruncated {
		t.Fatalf("detail: %d bytes, truncated=%v, err=%v", len(dto.Goal), dto.GoalTruncated, err)
	}

	etag := first.Header().Get("ETag")
	if etag == "" || first.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("headers: %v", first.Header())
	}
	for _, held := range []string{etag, strings.TrimPrefix(etag, "W/"), `"other", ` + etag} {
		if rec, _ = list("", held); rec.Code != 304 || rec.Body.Len() != 0 {
			t.Fatalf("If-None-Match %s: status=%d, %d bytes", held, rec.Code, rec.Body.Len())
		}
	}
	name := "renamed"
	if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	if rec, dto = list("", etag); rec.Code != 200 || dto.Name != name || rec.Header().Get("ETag") == etag {
		t.Fatalf("after a change: status=%d name=%q", rec.Code, dto.Name)
	}

	for q, want := range map[string]bool{
		"zebrafinch":            true, // only at the end of the goal
		"  LAST word: ZEBRA ":   true,
		"100% & more":           true,
		"λογος":                 true, // final sigma
		"λογοσ":                 true,
		"i\u0307stanbul":        true, // as a browser lowers it
		"istanbul":              true,
		"%":                     true, // plain text, not a pattern
		"zebra_inch":            false,
		"shop.example.com. che": true,
		"…":                     false, // the excerpt's mark is not part of the goal
		"":                      false,
	} {
		rec := httptest.NewRecorder()
		s.searchTaskGoals(rec, httptest.NewRequest(http.MethodGet, "/api/tasks/search?q="+url.QueryEscape(q), nil))
		var resp struct {
			IDs []string `json:"ids"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.IDs == nil {
			t.Fatalf("search %q: %s, %v", q, rec.Body, err)
		}
		if got := slices.Contains(resp.IDs, task.ID); got != want {
			t.Errorf("search %q: found=%v, want %v", q, got, want)
		}
	}
}
