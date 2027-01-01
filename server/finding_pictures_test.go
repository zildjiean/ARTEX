package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"mime/multipart"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func smallPNG(t *testing.T, w int) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, image.NewGray(image.Rect(0, 0, w, 8))); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestFindingPicturesAPI(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/exploration/findings/%d", f.FindingID)
	upload := func(data []byte, code int) findingStepsDTO {
		t.Helper()
		var body bytes.Buffer
		form := multipart.NewWriter(&body)
		part, _ := form.CreateFormFile("file", "../../shot.png")
		_, _ = part.Write(data)
		form.Close()
		r := httptest.NewRequest("POST", base+"/pictures", &body)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", form.FormDataContentType())
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != code {
			t.Fatalf("upload: %d %s", w.Code, w.Body)
		}
		var out findingStepsDTO
		if code == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	get := func() (out findingStepsDTO) {
		t.Helper()
		w := req("GET", base+"/steps", "")
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		return out
	}

	// Without a picture there is a reason.
	if got := get(); got.Pictures == nil || len(got.Pictures) != 0 || got.NoPictureReason != noPictureBrowserOff {
		t.Fatalf("got %+v", got)
	}
	taskID := findingTaskID(t, s, f.FindingID)
	task, _ := s.m.Task(strconv.FormatInt(taskID, 10))
	task.useBrowser.Store(true)
	if got := get(); got.NoPictureReason != noPictureNotTaken {
		t.Fatal(got.NoPictureReason)
	}
	seedServerEvidenceFlow(t, s, taskID, "pic-1", []byte("order")) // a POST request
	if w := req("POST", base+"/traffic", `{"traffic_refs":[{"traffic_id":"pic-1","role":"proof"}]}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if got := get(); got.NoPictureReason != noPictureChangesData {
		t.Fatal(got.NoPictureReason)
	}
	before, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil {
		t.Fatal(err)
	}

	upload([]byte("<html><script>alert(1)</script>"), 400)
	upload(append(smallPNG(t, 8), make([]byte, maxPictureUpload)...), 413)
	got := upload(append(smallPNG(t, 8), "camera data"...), 200)
	if len(got.Pictures) != 1 || got.NoPictureReason != "" {
		t.Fatalf("got %+v", got)
	}
	p := got.Pictures[0]
	if p.Source != db.PictureByOperator || p.CheckedAt != nil || p.URL != "" || p.Title != "" || len(p.Warnings) != 0 {
		t.Fatalf("a picture added by hand: %+v", p)
	}
	path := fmt.Sprintf("%s/pictures/%d", base, p.ID)
	w := req("GET", path, "")
	sum := sha256.Sum256(w.Body.Bytes())
	if w.Code != 200 || hex.EncodeToString(sum[:]) != p.SHA256 || strings.Contains(w.Body.String(), "camera data") {
		t.Fatal(w.Code, w.Body)
	}
	for k, v := range map[string]string{"Content-Type": "image/png", "X-Content-Type-Options": "nosniff", "Cache-Control": "private, no-store"} {
		if w.Header().Get(k) != v {
			t.Fatalf("%s: %q", k, w.Header().Get(k))
		}
	}
	// A picture is reached through its own finding only.
	other, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{TaskID: taskID, ExplorationID: task.ExpID, Worker: "test", VulnClass: "OTHER", Summary: "other", Name: "Other", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for method, want := range map[string]int{"GET": 404, "DELETE": 404} {
		if w := req(method, fmt.Sprintf("/api/exploration/findings/%d/pictures/%d", other.FindingID, p.ID), ""); w.Code != want {
			t.Fatal(method, w.Code)
		}
	}
	for _, bad := range []string{"0", "x", "-1"} {
		if w := req("GET", base+"/pictures/"+bad, ""); w.Code != 400 {
			t.Fatal(bad, w.Code)
		}
	}
	r := httptest.NewRequest("GET", path, nil)
	anon := httptest.NewRecorder()
	s.Handler().ServeHTTP(anon, r)
	if anon.Code != 401 {
		t.Fatal("read without signing in", anon.Code)
	}

	for i := range db.MaxFindingPictures - 1 {
		upload(smallPNG(t, 10+i), 200)
	}
	upload(smallPNG(t, 50), 409)
	after, err := s.m.pg.GetFindingTraffic(t.Context(), f.FindingID)
	if err != nil || after.Version != before.Version {
		t.Fatalf("pictures raised the evidence version from %d to %d (%v)", before.Version, after.Version, err)
	}
	if w := req("DELETE", path, ""); w.Code != 200 || strings.Contains(w.Body.String(), p.SHA256) {
		t.Fatal(w.Code, w.Body)
	}
	if w := req("GET", path, ""); w.Code != 404 {
		t.Fatal(w.Code)
	}
}

func TestPictureOnAnotherHostIsMarked(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	taskID := findingTaskID(t, s, f.FindingID)
	base := fmt.Sprintf("/api/exploration/findings/%d", f.FindingID)
	seedServerEvidenceFlow(t, s, taskID, "host-1", []byte("x")) // http://evidence.local/
	if w := req("POST", base+"/traffic", `{"traffic_refs":[{"traffic_id":"host-1","role":"proof"}]}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	for i, u := range []string{"http://evidence.local/a", "https://login.example.com/"} {
		if _, err := s.evidenceStore().SavePicture(t.Context(), db.FindingPicture{FindingID: &f.FindingID, Source: db.PictureByServer, URL: u, TrafficID: "host-1"}, smallPNG(t, 20+i)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.findingStepsDTO(t.Context(), f.FindingID)
	if err != nil || len(got.Pictures) != 2 {
		t.Fatal(got, err)
	}
	if slices.Contains(got.Pictures[0].Warnings, pictureOtherHost) || !slices.Contains(got.Pictures[1].Warnings, pictureOtherHost) {
		t.Fatalf("warnings: %v and %v", got.Pictures[0].Warnings, got.Pictures[1].Warnings)
	}
	if got.Pictures[0].Evidence == nil || got.Pictures[0].Evidence.Role != "proof" {
		t.Fatal("the linked traffic is not resolved")
	}
}

func TestPictureTrafficIsNeverGuessed(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	taskID := findingTaskID(t, s, f.FindingID)
	now := time.Now()
	add := func(id, task, method, u string, status, incomplete int, ts int64) {
		t.Helper()
		if _, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id,incomplete) VALUES(?,?,'shop.example.com',?,'/',?,?,'text/html',0,1,'',?,?)`, id, ts, method, u, status, task, incomplete); err != nil {
			t.Fatal(err)
		}
	}
	me, base := strconv.FormatInt(taskID, 10), "https://shop.example.com"
	add("good", me, "GET", base+"/orders/2", 200, 0, now.Unix())
	add("old", me, "GET", base+"/old", 200, 0, now.Unix()-600)
	add("foreign", "999999", "GET", base+"/foreign", 200, 0, now.Unix())
	add("status", me, "GET", base+"/status", 403, 0, now.Unix())
	add("cut", me, "GET", base+"/cut", 200, 1, now.Unix())
	add("two-get", me, "GET", base+"/two", 200, 0, now.Unix())
	add("two-post", me, "POST", base+"/two", 200, 0, now.Unix())
	for u, want := range map[string]string{"/orders/2#top": "good", "/orders/2?x=1": "", "/orders": "", "/old": "", "/foreign": "", "/status": "", "/cut": "", "/two": ""} {
		got, err := s.findPictureTraffic(t.Context(), taskID, &capturedPage{URL: base + u, Status: 200, Started: now})
		if err != nil || got != want {
			t.Errorf("%s: got %q %v, want %q", u, got, err, want)
		}
	}
}

func TestStepsSchemaGetsPictureID(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	old, err := pg.GetTool("report_finding")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`UPDATE tools SET schema=$1::jsonb WHERE key='report_finding'`, string(old.Schema))
	})
	if _, err := pg.Exec(`UPDATE tools SET schema=jsonb_set(schema #- '{properties,steps,items,properties,picture_id}' #- '{properties,steps,items,properties,no_picture}','{properties,evidence,description}','"user text"') WHERE key='report_finding'`); err != nil {
		t.Fatal(err)
	}
	s.seedPictureSchema()
	got, err := pg.GetTool("report_finding")
	if err != nil || !strings.Contains(string(got.Schema), `"picture_id"`) || !strings.Contains(string(got.Schema), `"no_picture"`) || !strings.Contains(string(got.Schema), "user text") {
		t.Fatalf("%s %v", got.Schema, err)
	}
}
