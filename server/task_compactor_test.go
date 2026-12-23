package server

import "testing"

// Saving settings rebuilds the task's agents. The compactor stays the same one,
// so a run in progress is never joined by a second one for the same task.
func TestTaskCompactorSurvivesAgentRebuild(t *testing.T) {
	s, _ := legacyAffinityServer(t, "auto")
	task := &Task{ID: "1"}
	first := s.agentsForTask(task)
	compactor := s.taskCompactors[task.ID]
	s.invalidateTaskAgents()
	if s.agentsForTask(task) == first {
		t.Fatal("the agents were not rebuilt")
	}
	if compactor == nil || s.taskCompactors[task.ID] != compactor {
		t.Fatal("the rebuild replaced the task's compactor")
	}
}
