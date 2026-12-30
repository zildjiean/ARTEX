package intercept

import (
	"context"
	"net"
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
	res.errs["gone.example.com"] = &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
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

// One call naming two hosts opens two requests. When Turbo closes the first as
// denied (no address to pin), it still decides the second instead of leaving
// it open with no call waiting on it: an unresolvable second name is closed
// the same way, a resolvable one is accepted and pinned.
func TestTurboDecidesEveryRequestOfACallAfterOneIsClosed(t *testing.T) {
	cases := []struct {
		name       string
		second     string
		secondAddr string // empty: the second name does not resolve either
		wantStatus string
		wantPins   int
	}{
		{name: "both unresolvable", second: "gone2.example.com", wantStatus: "denied", wantPins: 0},
		{name: "second resolves", second: "ok.example.com", secondAddr: "203.0.113.7", wantStatus: "allowed", wantPins: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := targetTestDB(t)
			ic, res := pgGate(t, d)
			scope, _, _ := turboScope(t, d, ic, time.Minute, true)
			ctx := WithTargetScope(context.Background(), scope)
			res.mu.Lock()
			res.errs["gone1.example.com"] = &net.DNSError{Err: "no such host", Name: "gone1.example.com", IsNotFound: true}
			if tc.secondAddr == "" {
				res.errs[tc.second] = &net.DNSError{Err: "no such host", Name: tc.second, IsNotFound: true}
			} else {
				res.answers[tc.second] = []string{tc.secondAddr}
			}
			res.mu.Unlock()
			input := bashInput("curl -s https://gone1.example.com/ ; curl -s https://" + tc.second + "/")
			reqs, out := ic.CheckTargets(ctx, scope, "Bash", input)
			if out.Code != "" || len(reqs) != 2 {
				t.Fatalf("check: %+v %+v, want two requests by name", reqs, out)
			}
			ch := make(chan TargetResult, 1)
			go func() { ch <- ic.RequestTargets(ctx, scope, "Bash", input, reqs, nil) }()
			got := promptResult(t, ch)
			if got.Code != TargetResolveFailed || got.Host != "gone1.example.com" {
				t.Fatalf("turbo call: %+v, want %s for gone1.example.com", got, TargetResolveFailed)
			}
			if open := openRows(t, d, scope); len(open) != 0 {
				t.Fatalf("open requests after the call: %v, want none", open)
			}
			if n := allRows(t, d, scope); n != 2 {
				t.Fatalf("%d target request rows, want two", n)
			}
			var status, by string
			if err := d.QueryRow(`SELECT status, COALESCE(decided_by,'') FROM intercept_pending
WHERE task_id=$1 AND target_key LIKE $2`, scope.TaskID, tc.second+":%").Scan(&status, &by); err != nil {
				t.Fatal(err)
			}
			if status != tc.wantStatus {
				t.Fatalf("second request = %s by %q, want %s", status, by, tc.wantStatus)
			}
			if p := pins(t, d, scope); len(p) != tc.wantPins {
				t.Fatalf("pins = %+v, want %d", p, tc.wantPins)
			}
		})
	}
}
