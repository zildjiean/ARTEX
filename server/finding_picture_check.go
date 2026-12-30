package server

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/server/perm"
)

// The picture window: a signed-in person hides data in a picture, marks what
// matters and says that the picture is checked. No tool calls any of this.

func (s *Server) registerPictureCheck(mux *apiMux) {
	path := "/api/exploration/findings/{id}/pictures/{picture_id}"
	s.handle(mux, "GET "+path+"/check", perm.Authenticated, s.getPictureCheck)
	s.handle(mux, "PUT "+path+"/check", perm.Authenticated, s.putPictureCheck)
	s.handle(mux, "GET "+path+"/copy", perm.Authenticated, s.getPictureCopy)
}

type pictureCheckDTO struct {
	db.PictureCheck
	Suggestions []evidence.PictureSuggestion `json:"suggestions"`
	// PageKnown is false when there is no text of the page, so no suggestion can be
	// made: a picture added by hand, or one from before the picture window.
	PageKnown         bool       `json:"page_known"`
	CheckedAt         *time.Time `json:"checked_at"`
	OriginalUntil     *time.Time `json:"original_until"`
	OriginalDeletedAt *time.Time `json:"original_deleted_at"`
	// StepsShowing are the numbers of the steps whose text still shows a value that
	// is hidden in the picture.
	StepsShowing []int `json:"steps_showing"`
	// TextsShowing are the kinds of the other texts of the finding that do.
	TextsShowing []string `json:"texts_showing"`
	// BoxesUnsure: the text under a hide box is not fully known.
	BoxesUnsure bool `json:"boxes_unsure"`
	// FieldsLeft are the texts of this picture that still have a hidden value inside a
	// longer word, FieldsCut those out of which a very short one was taken.
	FieldsLeft []string `json:"fields_left"`
	FieldsCut  []string `json:"fields_cut"`
}

func (s *Server) pictureCheckDTO(r *http.Request, findingID, id int64) (*pictureCheckDTO, error) {
	ctx := r.Context()
	p, err := s.m.pg.GetFindingPicture(ctx, findingID, id)
	if err != nil {
		return nil, err
	}
	check, words, err := s.m.pg.GetPictureCheck(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &pictureCheckDTO{PictureCheck: *check, Suggestions: []evidence.PictureSuggestion{}, StepsShowing: []int{}, TextsShowing: []string{}, FieldsLeft: []string{}, FieldsCut: []string{}, PageKnown: words != nil,
		CheckedAt: p.CheckedAt, OriginalUntil: p.OriginalUntil, OriginalDeletedAt: p.OriginalDeletedAt}
	if check.Version == 0 {
		var none evidence.HiddenValues
		out.URL, out.Title, out.Role = evidence.SafeAddress(p.URL), none.Hide(p.Title), none.Hide(p.Role)
	}
	if words == nil {
		return out, nil
	}
	out.Suggestions = evidence.SuggestPictureBoxes(words, p.Width, p.Height)
	hidden := evidence.ValuesUnder(words, check.Edits)
	out.BoxesUnsure = hidden.Unsure
	for _, f := range []struct{ name, text, recorded string }{{"url", out.URL, p.URL}, {"title", out.Title, p.Title}, {"role", out.Role, p.Role}} {
		if hidden.LeftIn(f.text) {
			out.FieldsLeft = append(out.FieldsLeft, f.name)
		}
		if strings.Contains(f.text, "***") && hidden.CutFrom(f.recorded) {
			out.FieldsCut = append(out.FieldsCut, f.name)
		}
	}
	shown := hidden.ShownIn()
	texts, err := s.m.pg.FindingTexts(ctx, findingID)
	if err != nil {
		return nil, err
	}
	for _, text := range texts {
		switch {
		case text.Kind == db.PictureOriginalText || !shown(text.Text):
		case text.Step > 0:
			if !slices.Contains(out.StepsShowing, text.Step) {
				out.StepsShowing = append(out.StepsShowing, text.Step)
			}
		case !slices.Contains(out.TextsShowing, text.Kind):
			out.TextsShowing = append(out.TextsShowing, text.Kind)
		}
	}
	return out, nil
}

func (s *Server) getPictureCheck(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, false)
	if !ok {
		return
	}
	out, err := s.pictureCheckDTO(r, id, pid)
	if err != nil {
		pictureError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, out)
}

// putPictureCheck saves the boxes, marks and texts and the decision. The answer has
// the new check and the steps card.
func (s *Server) putPictureCheck(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, true)
	if !ok {
		return
	}
	who, ok := requestPrincipal(r)
	if !ok || who.UserID <= 0 || who.Username == "" {
		writeErr(w, http.StatusForbidden, "only a signed-in person can check a picture")
		return
	}
	var body struct {
		Version *int64           `json:"version"`
		State   string           `json:"state"`
		Edits   []db.PictureEdit `json:"edits"`
		URL     string           `json:"url"`
		Title   string           `json:"title"`
		Role    string           `json:"role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil || body.Version == nil || body.Edits == nil {
		writeErr(w, 400, "version, state, edits and a valid request body are required")
		return
	}
	ctx := r.Context()
	err := s.evidenceStore().ReviewPicture(ctx, id, pid, db.PictureReviewer{ID: who.UserID, Name: who.Username}, db.PictureReview{
		Version: *body.Version, State: body.State, Edits: body.Edits, URL: body.URL, Title: body.Title, Role: body.Role})
	var conflict *db.PictureConflictError
	if errors.As(err, &conflict) {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "current": map[string]any{
			"version": conflict.Current.Version, "state": conflict.Current.State, "updated_by": conflict.Current.UpdatedBy, "updated_at": conflict.Current.UpdatedAt}})
		return
	}
	if err != nil {
		s.pictureOpenError(w, r, pid, err)
		return
	}
	check, err := s.pictureCheckDTO(r, id, pid)
	if err != nil {
		pictureError(w, err)
		return
	}
	steps, err := s.findingStepsDTO(ctx, id)
	if err != nil {
		evidenceError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"check": check, "steps": steps})
}

func (s *Server) getPictureCopy(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, false)
	if !ok {
		return
	}
	c, err := s.m.pg.GetPictureCopy(r.Context(), id, pid)
	if err != nil {
		pictureError(w, err)
		return
	}
	pictureHeaders(w, c.Mime, int64(len(c.Data)))
	_, _ = w.Write(c.Data)
}

func pictureHeaders(w http.ResponseWriter, mime string, size int64) {
	h := w.Header()
	h.Set("Content-Type", mime)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "private, no-store")
}

// pictureOpenError reopens a picture whose file is no longer the one that was
// taken: nobody has checked what is there now.
func (s *Server) pictureOpenError(w http.ResponseWriter, r *http.Request, id int64, err error) {
	if errors.Is(err, db.ErrPictureChanged) {
		if err := s.evidenceStore().ReopenChangedPicture(r.Context(), id); err != nil {
			log.Printf("[pictures] reopen picture %d: %v", id, err)
		}
	}
	pictureError(w, err)
}
