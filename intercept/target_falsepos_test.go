package intercept

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A URL that is the value of an Origin or Referer header names no destination:
// a CORS test sends a made-up origin on purpose and must not open a request
// for it. The URL the command connects to is still read, and so is any URL
// that is not such a header value.
func TestExtractTargetsSkipsOriginAndRefererValues(t *testing.T) {
	genai := Target{TargetDomain, "genai-api.example.com", 443}
	cases := []struct {
		cmd  string
		want []Target
	}{
		{`curl -sS -i -H "Origin: https://evil.example.net" "https://genai-api.example.com/"`, []Target{genai}},
		{`curl -H 'origin:https://evil.example.net' -H "Referer: http://ref.example.org/page" https://genai-api.example.com/`, []Target{genai}},
		{`echo "=== OPTIONS preflight, Origin: https://sawasdee.example.com.evil-not-used (SKIPPED) ==="`, nil},
		// Not a header value: still targets.
		{`curl -H "X-Forwarded-Host: x" https://genai-api.example.com/ https://other.example.org/`, []Target{genai, {TargetDomain, "other.example.org", 443}}},
		{`curl "https://genai-api.example.com/?next=Origin:" https://b.example.org/`, []Target{genai, {TargetDomain, "b.example.org", 443}}},
		{`curl https://myorigin:x@genai-api.example.com/`, []Target{genai}},
	}
	for _, c := range cases {
		wantTargets(t, c.cmd, targetsOf("Bash", map[string]string{"command": c.cmd}), c.want...)
	}
}

// A Turbo acceptance of a name that does not resolve can never pin, so the
// request is closed as denied by the system with the resolve failure instead
// of staying open for an operator whose Approve would fail the same way.
func TestTurboUnresolvableNameIsClosedBySystem(t *testing.T) {
	d := targetTestDB(t)
	ic, res := pgGate(t, d)
	scope, _, _ := turboScope(t, d, ic, time.Minute, true)
	ctx := WithTargetScope(context.Background(), scope)
	res.mu.Lock()
	res.errs["gone.example.com"] = errors.New("no such host")
	res.mu.Unlock()
	input := fetchInput("https://gone.example.com/")
	reqs, out := ic.CheckTargets(ctx, scope, "WebFetch", input)
	if out.Code != "" || len(reqs) != 1 {
		t.Fatalf("check: %+v %+v, want one request by name", reqs, out)
	}
	ch := make(chan TargetResult, 1)
	go func() { ch <- ic.RequestTargets(ctx, scope, "WebFetch", input, reqs, nil) }()
	got := promptResult(t, ch)
	if got.Code != TargetResolveFailed {
		t.Fatalf("turbo call: %+v, want %s", got, TargetResolveFailed)
	}
	row := detailOf(t, d, onlyTargetRow(t, d, scope))
	if row.Status != "denied" || row.DecidedBy != "system" {
		t.Fatalf("row = %+v; want closed as denied by the system", row.InterceptPending)
	}
	if p := pins(t, d, scope); len(p) != 0 {
		t.Fatalf("pins = %+v, want none", p)
	}
	if err := ic.Decide(row.ID, true, "op", "127.0.0.1"); err == nil {
		t.Fatal("a closed request must not accept a later decision")
	}
}
