package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Fork: the retention of upstream deletes by age alone, past every hold of the aging. No
// request switches it on, and a number that is already stored deletes nothing.
func TestTrafficRetentionCannotBeSwitchedOn(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	t.Cleanup(func() { pg.Exec(`DELETE FROM settings WHERE key='traffic_retention_days'`) })
	seedServerEvidenceFlow(t, s, 0, "retention-old", []byte("old")) // recorded in 1970

	check := func(when string) {
		t.Helper()
		if w := request("GET", "/api/settings", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"traffic_retention_days":0`) {
			t.Fatalf("%s: GET /api/settings: HTTP %d %s", when, w.Code, w.Body.String())
		}
		if w := request("POST", "/api/traffic/retention/run", ""); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: POST retention/run: HTTP %d %s, want 400", when, w.Code, w.Body.String())
		}
		s.sweepTrafficRetention(time.Now())
		var n int
		if err := s.m.traffic.DB().QueryRow(`SELECT COUNT(*) FROM exchanges WHERE id='retention-old'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%s: the exchange was deleted (%d left, %v)", when, n, err)
		}
	}
	check("by default")
	for _, days := range []int{-1, 1, 30, 36500} {
		if w := request("PUT", "/api/settings", fmt.Sprintf(`{"traffic_retention_days":%d}`, days)); w.Code != http.StatusBadRequest {
			t.Fatalf("PUT traffic_retention_days=%d: HTTP %d %s, want 400", days, w.Code, w.Body.String())
		}
	}
	if w := request("PUT", "/api/settings", `{"traffic_retention_days":0}`); w.Code != http.StatusOK {
		t.Fatalf("PUT traffic_retention_days=0: HTTP %d %s", w.Code, w.Body.String())
	}
	if err := pg.SetSetting(settingTrafficRetentionDays, "30"); err != nil {
		t.Fatal(err)
	}
	check("with a stored number")
}
