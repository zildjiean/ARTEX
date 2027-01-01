package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	s.handle(mux, "POST "+path+"/texts", perm.Authenticated, s.postPictureTexts)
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
	// StepsLeft and TextsLeft are the steps and the other texts of the finding with a
	// hidden value inside a longer word: a masked report leaves it there.
	StepsLeft []int    `json:"steps_left"`
	TextsLeft []string `json:"texts_left"`
	// WordsJoined: a box covers several words that are written together, and ARTEX hides
	// them together only. WordsLeft are those that can still be read, and where.
	WordsJoined bool       `json:"words_joined"`
	WordsLeft   []wordLeft `json:"words_left"`
	// WordsLeftMore is the number of those that are not in the list.
	WordsLeftMore int `json:"words_left_more"`
	more          map[string]bool
	// WordsMany is the number of hidden words that a masked report loses, 0 when they
	// are few.
	WordsMany int `json:"words_many"`
}

type wordLeft struct {
	evidence.LeftWord
	Fields []string `json:"fields"`
	Steps  []int    `json:"steps"`
	Texts  []string `json:"texts"`
}

const maxWordsLeft = 50

// addPlace notes that the word is in a field, a step or a text of the kind.
func (c *pictureCheckDTO) addPlace(w evidence.LeftWord, field string, step int, kind string) {
	i := slices.IndexFunc(c.WordsLeft, func(o wordLeft) bool { return o.Text == w.Text })
	if i < 0 {
		if len(c.WordsLeft) >= maxWordsLeft {
			if c.more == nil {
				c.more = map[string]bool{}
			}
			c.more[w.Text] = true
			c.WordsLeftMore = len(c.more)
			return
		}
		i = len(c.WordsLeft)
		c.WordsLeft = append(c.WordsLeft, wordLeft{LeftWord: w, Fields: []string{}, Steps: []int{}, Texts: []string{}})
	}
	to := &c.WordsLeft[i]
	switch {
	case field != "":
		addOnce(&to.Fields, field)
	case step > 0:
		addOnce(&to.Steps, step)
	default:
		addOnce(&to.Texts, kind)
	}
}

func addOnce[T comparable](list *[]T, v T) {
	if !slices.Contains(*list, v) {
		*list = append(*list, v)
	}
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
	out := &pictureCheckDTO{PictureCheck: *check, Suggestions: []evidence.PictureSuggestion{}, StepsShowing: []int{}, TextsShowing: []string{}, FieldsLeft: []string{}, FieldsCut: []string{}, StepsLeft: []int{}, TextsLeft: []string{}, WordsLeft: []wordLeft{}, PageKnown: words != nil,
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
	out.BoxesUnsure, out.WordsJoined = hidden.Unsure, hidden.Joined
	review := hidden.Reviewer()
	for _, f := range []struct{ name, text, recorded string }{{"url", out.URL, p.URL}, {"title", out.Title, p.Title}, {"role", out.Role, p.Role}} {
		if hidden.LeftIn(f.text) {
			out.FieldsLeft = append(out.FieldsLeft, f.name)
		}
		if strings.Contains(f.text, "***") && hidden.CutFrom(f.recorded) {
			out.FieldsCut = append(out.FieldsCut, f.name)
		}
		for _, w := range review(f.text).Parts {
			out.addPlace(w, f.name, 0, "")
		}
	}
	texts, err := s.m.pg.FindingTexts(ctx, findingID)
	if err != nil {
		return nil, err
	}
	var printed []string
	for _, text := range db.TextsBeside(id, texts) { // its own are above, as fields
		printed = append(printed, text.Text)
		found := review(text.Text)
		for _, w := range found.Parts {
			out.addPlace(w, "", text.Step, text.Kind)
		}
		if text.Step > 0 {
			if found.Shown {
				addOnce(&out.StepsShowing, text.Step)
			}
			if found.Left {
				addOnce(&out.StepsLeft, text.Step)
			}
			continue
		}
		if found.Shown {
			addOnce(&out.TextsShowing, text.Kind)
		}
		if found.Left {
			addOnce(&out.TextsLeft, text.Kind)
		}
	}
	if n := hidden.WordsIn(printed); n >= evidence.ManyWords {
		out.WordsMany = n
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
		// TextsDigest is the one of the list of texts that the person has confirmed.
		TextsDigest string `json:"texts_digest"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil || body.Version == nil || body.Edits == nil {
		writeErr(w, 400, "version, state, edits and a valid request body are required")
		return
	}
	ctx := r.Context()
	review := db.PictureReview{Version: *body.Version, State: body.State, Edits: body.Edits, URL: body.URL, Title: body.Title, Role: body.Role}
	var err error
	if body.State == db.PictureChecked {
		review.ReadTexts, err = s.confirmedTexts(ctx, who.UserID, id, pid, review, body.TextsDigest)
	}
	if err == nil {
		err = s.evidenceStore().ReviewPicture(ctx, id, pid, db.PictureReviewer{ID: who.UserID, Name: who.Username}, review)
	}
	for code, refusal := range map[string]error{"texts_not_confirmed": errTextsNotConfirmed, "texts_changed": db.ErrPictureTextsChanged} {
		if errors.Is(err, refusal) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "code": code})
			return
		}
	}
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

// maskedText is a text of a report as it looks with the hidden values replaced. Kind is
// url, title or role for the texts of this picture, else a kind of db.FindingText.
type maskedText struct {
	Kind string `json:"kind"`
	Step int    `json:"step"`
	Text string `json:"text"`
}

// postPictureTexts returns the texts that a person has to read before the check, as a
// masked report has them with the boxes of the request. It saves nothing.
func (s *Server) postPictureTexts(w http.ResponseWriter, r *http.Request) {
	id, pid, ok := s.findingPicture(w, r, false)
	if !ok {
		return
	}
	var body struct {
		Edits []db.PictureEdit `json:"edits"`
		URL   string           `json:"url"`
		Title string           `json:"title"`
		Role  string           `json:"role"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil || body.Edits == nil {
		writeErr(w, 400, "edits and a valid request body are required")
		return
	}
	who, _ := requestPrincipal(r)
	list, err := s.textsToRead(r.Context(), who.UserID, id, pid, body.Edits, [3]string{body.URL, body.Title, body.Role})
	if errors.Is(err, errPictureEdits) {
		writeErr(w, 400, err.Error())
		return
	}
	if err != nil {
		pictureError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	writeJSON(w, 200, map[string]any{"texts": list.texts, "digest": list.digest})
}

var (
	errPictureEdits      = errors.New("the boxes do not fit")
	errTextsNotConfirmed = errors.New("texts_digest is required: the digest of the texts that a person has read")
)

// textsToRead is the list for one state of the boxes and texts. The digest is of
// exactly this list, the hide boxes, the picture and the signed-in user who asked: a
// list that somebody else has read confirms nothing.
type textsToRead struct {
	texts  []maskedText
	check  *db.PictureCheck
	beside []db.FindingText // what the list was made from
	digest string
}

// confirmedTexts compares the digest that a person sent with the list as it is now. It
// returns the texts of the finding, which must still be the same when the check is saved.
func (s *Server) confirmedTexts(ctx context.Context, userID, findingID, id int64, in db.PictureReview, digest string) ([]db.FindingText, error) {
	list, err := s.textsToRead(ctx, userID, findingID, id, in.Edits, [3]string{in.URL, in.Title, in.Role})
	if err != nil {
		return nil, err
	}
	switch {
	case list.check.Version != in.Version: // the list can be another one because of that
		return nil, &db.PictureConflictError{Current: *list.check}
	case digest == "":
		return nil, errTextsNotConfirmed
	case digest != list.digest:
		return nil, db.ErrPictureTextsChanged
	}
	return list.beside, nil
}

func (s *Server) textsToRead(ctx context.Context, userID, findingID, id int64, edits []db.PictureEdit, own [3]string) (*textsToRead, error) {
	p, err := s.m.pg.GetFindingPicture(ctx, findingID, id)
	if err != nil {
		return nil, err
	}
	check, words, err := s.m.pg.GetPictureCheck(ctx, id)
	if err != nil {
		return nil, err
	}
	var hidden evidence.HiddenValues
	if p.OriginalDeletedAt != nil {
		// The boxes stay as they are, and only the stored values are left.
		edits, own = check.Edits, [3]string{check.URL, check.Title, check.Role}
		if hidden.Phrases, err = s.m.pg.PictureHidden(ctx, id); err != nil {
			return nil, err
		}
	} else {
		if err := db.CheckPictureEdits(edits, p.Width, p.Height); err != nil {
			return nil, fmt.Errorf("%w: %w", errPictureEdits, err)
		}
		hidden = evidence.ValuesUnder(words, edits)
		for i := range own {
			own[i] = hidden.Hide(own[i])
		}
	}
	texts, err := s.m.pg.FindingTexts(ctx, findingID)
	if err != nil {
		return nil, err
	}
	out := &textsToRead{texts: []maskedText{}, check: check, beside: db.TextsBeside(id, texts)}
	add := func(kind string, step int, text string) {
		if strings.TrimSpace(text) != "" {
			out.texts = append(out.texts, maskedText{kind, step, text})
		}
	}
	for i, kind := range []string{"url", "title", "role"} {
		add(kind, 0, own[i])
	}
	mask := hidden.Replacer()
	for _, t := range out.beside {
		add(t.Kind, t.Step, mask(t.Text))
	}
	boxes := slices.DeleteFunc(slices.Clone(edits), func(e db.PictureEdit) bool { return e.Kind != db.EditHide })
	raw, err := json.Marshal([]any{userID, id, boxes, out.texts})
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	out.digest = hex.EncodeToString(sum[:])
	return out, nil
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
