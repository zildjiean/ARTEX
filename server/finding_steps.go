package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
	actool "github.com/Autumn-27/norma/tool"
)

// Structured reproduction steps of a finding (fork patch AB). They have a
// version of their own and never touch findings.evidence_version.

func (s *Server) registerFindingSteps(mux *apiMux) {
	path := "/api/exploration/findings/{id}/steps"
	s.handle(mux, "GET "+path, perm.Authenticated, s.getFindingSteps)
	s.handle(mux, "PUT "+path, perm.Authenticated, s.putFindingSteps)
	s.registerFindingPictures(mux)
}

// findingStepEvidence is the linked traffic a step's traffic_id really points to.
type findingStepEvidence struct {
	ID   int64  `json:"id,string"`
	Role string `json:"role"`
}

type findingStepDTO struct {
	db.FindingStep
	Evidence *findingStepEvidence `json:"evidence,omitempty"`
	// Warnings are codes, as those of a picture.
	Warnings []string `json:"warnings,omitempty"`
}

type findingStepsDTO struct {
	db.FindingSteps
	Steps    []findingStepDTO    `json:"steps"`
	Pictures []findingPictureDTO `json:"pictures"`
	// NoPictureReason is set when Pictures is empty.
	NoPictureReason string `json:"no_picture_reason,omitempty"`
	// SeverityLimit is set while an XSS that no browser showed running keeps the severity down.
	SeverityLimit *severityLimitDTO `json:"severity_limit,omitempty"`
}

func (s *Server) findingStepsDTO(ctx context.Context, id int64) (*findingStepsDTO, error) {
	stored, err := s.m.pg.GetFindingSteps(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &findingStepsDTO{FindingSteps: *stored, Steps: []findingStepDTO{}, Pictures: []findingPictureDTO{}}
	linked := map[string]*findingStepEvidence{}
	list, err := s.m.pg.GetFindingTraffic(ctx, id)
	if err != nil {
		return nil, err
	}
	for _, b := range list.Bindings {
		if source := b.Snapshot.SourceTrafficID; source != "" && linked[source] == nil {
			linked[source] = &findingStepEvidence{ID: b.ID, Role: b.Role}
		}
	}
	if err := s.addPictures(ctx, out, list.Bindings, linked); err != nil {
		return nil, err
	}
	for _, step := range stored.Steps {
		dto := findingStepDTO{FindingStep: step, Evidence: linked[step.TrafficID]}
		if dto.Evidence == nil && s.requestGone(ctx, step.TrafficID) {
			dto.Warnings = append(dto.Warnings, pictureRequestGone)
		}
		out.Steps = append(out.Steps, dto)
	}
	return out, nil
}

func (s *Server) getFindingSteps(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, false)
	if !ok {
		return
	}
	out, err := s.findingStepsDTO(r.Context(), id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, out)
}

// putFindingSteps saves a person's edit: the whole list, for the version that
// was read.
func (s *Server) putFindingSteps(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Version *int64           `json:"version"`
		Steps   []db.FindingStep `json:"steps"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil || body.Version == nil || body.Steps == nil {
		writeErr(w, 400, "version, steps and a valid request body are required")
		return
	}
	steps, err := db.CheckFindingSteps(body.Steps)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	err = s.m.pg.SaveOperatorFindingSteps(r.Context(), id, *body.Version, steps)
	if errors.Is(err, db.ErrFindingStepsConflict) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		evidenceError(w, err)
		return
	}
	if f, err := s.m.pg.GetFinding(id); err == nil && f != nil && f.TaskID != nil {
		agent.RaiseProven(r.Context(), s.m.pg, *f.TaskID) // a step can name a picture that proves it
	}
	s.getFindingSteps(w, r)
}

// findingTrafficWithSteps is the list answer of get_finding_traffic: the report
// writer reads the saved steps there, before it writes the report.
func (s *Server) findingTrafficWithSteps(ctx context.Context, list *db.FindingTraffic) (actool.Result, error) {
	stored, err := s.m.pg.GetFindingSteps(ctx, list.FindingID)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return jsonResult(struct {
		*db.FindingTraffic
		Steps []db.FindingStep `json:"steps,omitempty"`
	}{list, stored.Steps})
}

// seedFindingStepsSchema adds the optional steps property to both tools of
// existing databases (SeedTool only inserts). It is idempotent and keeps what a
// user changed.
func (s *Server) seedFindingStepsSchema() {
	schemas := map[string]any{"update_finding_report": s.toolUpdateFindingReport().InputSchema()}
	for _, seed := range agent.BuiltinToolSeeds() {
		if seed.Key == "report_finding" {
			schemas[seed.Key] = seed.Schema
		}
	}
	for key, schema := range schemas {
		raw, err := json.Marshal(schema)
		if err != nil {
			log.Printf("[steps] %s schema: %v", key, err)
			continue
		}
		var parsed struct {
			Properties map[string]json.RawMessage `json:"properties"`
		}
		if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed.Properties["steps"]) == 0 {
			log.Printf("[steps] %s schema has no steps", key)
			continue
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,steps}',$2::jsonb,true),updated_at=now()
WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? 'steps')`, key, string(parsed.Properties["steps"])); err != nil {
			log.Printf("[steps] upgrade %s: %v", key, err)
		}
	}
	s.seedPictureSchema()
}
