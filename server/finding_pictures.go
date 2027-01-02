package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/server/perm"
)

// maxPictureUpload is larger than the limit of a stored picture: a file is written
// anew before it is measured.
const maxPictureUpload = 10 << 20

func (s *Server) registerFindingPictures(mux *apiMux) {
	path := "/api/exploration/findings/{id}/pictures"
	s.handle(mux, "POST "+path, perm.Authenticated, s.addFindingPicture)
	s.handle(mux, "GET "+path+"/{picture_id}", perm.Authenticated, s.getFindingPicture)
	s.handle(mux, "DELETE "+path+"/{picture_id}", perm.Authenticated, s.deleteFindingPicture)
	s.registerPictureCheck(mux)
}

type findingPictureDTO struct {
	db.FindingPicture
	Evidence *findingStepEvidence `json:"evidence,omitempty"`
	// State is open, checked or unusable. ReviewedBy and ReviewedAt say who decided
	// or changed something last.
	State      string     `json:"state"`
	ReviewedBy string     `json:"reviewed_by"`
	ReviewedAt *time.Time `json:"reviewed_at"`
	// CopySHA256 is set when there is a copy for masked reports.
	CopySHA256 string `json:"copy_sha256"`
	CopyMime   string `json:"copy_mime"`
}

// Why a finding has no picture.
const (
	noPictureChangesData = "changes_data"
	noPictureBrowserOff  = "browser_off"
	noPictureNotTaken    = "not_taken"
	noPictureMissing     = "missing" // the effect shows on a page, and nobody said why there is none
	noPictureGiven       = "given"   // a step has the reason
)

// addPictures puts the pictures into the answer for the steps card, or the reason
// why there are none.
func (s *Server) addPictures(ctx context.Context, out *findingStepsDTO, bindings []db.FindingTrafficBinding, linked map[string]*findingStepEvidence) error {
	pictures, err := s.m.pg.ListFindingPictures(ctx, out.FindingID)
	if err != nil {
		return err
	}
	f, err := s.m.pg.GetFindingContext(ctx, out.FindingID)
	if err != nil || f == nil {
		return errors.Join(err, db.ErrFindingNotFound)
	}
	browserOff := false
	if f.TaskID != nil {
		task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10))
		browserOff = ok && !task.useBrowser.Load()
	}
	out.SeverityLimit = severityLimit(f, pictures, browserOff)
	if len(pictures) == 0 {
		out.NoPictureReason = s.noPictureReason(ctx, f, out.FindingSteps.Steps, bindings)
		return nil
	}
	hosts, err := s.findingHosts(f, bindings)
	if err != nil {
		return err
	}
	checks, err := s.m.pg.ListPictureChecks(ctx, out.FindingID)
	if err != nil {
		return err
	}
	for _, p := range pictures {
		// Without the original the address may have lost its host.
		if u, err := url.Parse(p.URL); err == nil && p.URL != "" && p.OriginalDeletedAt == nil && len(hosts) > 0 && !slices.Contains(hosts, strings.ToLower(u.Hostname())) {
			p.Warnings = append(p.Warnings, pictureOtherHost)
		}
		if linked[p.TrafficID] == nil && s.requestGone(ctx, p.TrafficID) {
			p.Warnings = append(p.Warnings, pictureRequestGone)
		}
		dto := findingPictureDTO{FindingPicture: p, Evidence: linked[p.TrafficID], State: db.PictureOpen}
		if c, ok := checks[p.ID]; ok {
			dto.State, dto.ReviewedBy, dto.ReviewedAt, dto.CopySHA256, dto.CopyMime = c.State, c.UpdatedBy, c.UpdatedAt, c.CopySHA256, c.CopyMime
		}
		out.Pictures = append(out.Pictures, dto)
	}
	return nil
}

func (s *Server) noPictureReason(ctx context.Context, f *db.DBFinding, steps []db.FindingStep, bindings []db.FindingTrafficBinding) string {
	browserOff := false
	if f.TaskID != nil {
		if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
			browserOff = !task.useBrowser.Load()
			if slices.ContainsFunc(steps, func(step db.FindingStep) bool { return agent.PictureReason(step.NoPicture) }) {
				return noPictureGiven
			}
			if !browserOff && agent.ShowsOnPage(ctx, s.m.pg, f, steps) {
				return noPictureMissing
			}
		}
	}
	for _, b := range bindings {
		if m := strings.ToUpper(b.Snapshot.Method); b.Role == "proof" && m != "GET" && m != "HEAD" {
			return noPictureChangesData
		}
	}
	if browserOff {
		return noPictureBrowserOff
	}
	return noPictureNotTaken
}

// findingHosts are the hosts a picture of the finding is expected to show.
func (s *Server) findingHosts(f *db.DBFinding, bindings []db.FindingTrafficBinding) ([]string, error) {
	var hosts []string
	add := func(host string) {
		if host = strings.ToLower(host); host != "" {
			hosts = append(hosts, host)
		}
	}
	for _, b := range bindings {
		if u, err := url.Parse(b.Snapshot.URL); err == nil {
			add(u.Hostname())
		}
	}
	assets, err := s.m.pg.Assets().GetByIDs(f.AssetIDs)
	for _, a := range assets {
		add(a.Domain)
		add(a.IP)
		if u, err := url.Parse(a.URL); err == nil {
			add(u.Hostname())
		}
	}
	return hosts, err
}

func pictureError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrPictureNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrPictureLimit), errors.Is(err, evidence.ErrDiskLow), errors.Is(err, db.ErrPictureOriginalGone), errors.Is(err, db.ErrPictureChanged):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, evidence.ErrPictureBusy):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	default:
		evidenceError(w, err)
	}
}

// addFindingPicture stores a picture a person adds (form field "file"). It is
// marked as such: the server did not see the page.
func (s *Server) addFindingPicture(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPictureUpload+64<<10)
	file, _, err := r.FormFile("file")
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll() //nolint:errcheck
	}
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			writeErr(w, http.StatusRequestEntityTooLarge, "the file is larger than 10 MB")
			return
		}
		writeErr(w, 400, "a file is required")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxPictureUpload+1))
	if err != nil || len(data) > maxPictureUpload {
		writeErr(w, http.StatusRequestEntityTooLarge, "the file is larger than 10 MB")
		return
	}
	if data, err = evidence.CleanUpload(r.Context(), data); errors.Is(err, evidence.ErrPictureBusy) {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	} else if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if _, err := s.evidenceStore().SavePicture(r.Context(), db.FindingPicture{FindingID: &id, Source: db.PictureByOperator}, data); err != nil {
		pictureError(w, err)
		return
	}
	s.getFindingSteps(w, r)
}

func (s *Server) findingPicture(w http.ResponseWriter, r *http.Request, write bool) (int64, int64, bool) {
	id, ok := s.findingTrafficAccess(w, r, write)
	if !ok {
		return 0, 0, false
	}
	pid, err := strconv.ParseInt(r.PathValue("picture_id"), 10, 64)
	if err != nil || pid <= 0 {
		writeErr(w, 400, "invalid picture id")
		return 0, 0, false
	}
	return id, pid, true
}

func (s *Server) getFindingPicture(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, false)
	if !ok {
		return
	}
	p, err := s.m.pg.GetFindingPicture(r.Context(), id, pid)
	if err != nil {
		pictureError(w, err)
		return
	}
	f, err := s.evidenceStore().OpenPicture(p)
	if err != nil {
		s.pictureOpenError(w, r, pid, err)
		return
	}
	defer f.Close()
	pictureHeaders(w, p.Mime, p.Size)
	_, _ = io.Copy(w, f)
}

func (s *Server) deleteFindingPicture(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, true)
	if !ok {
		return
	}
	if err := s.evidenceStore().DeletePicture(r.Context(), id, pid); err != nil {
		pictureError(w, err)
		return
	}
	s.getFindingSteps(w, r)
}
