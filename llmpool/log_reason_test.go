package llmpool

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"syscall"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

type sqlErr struct{}

func (sqlErr) Error() string    { return "duplicate key: s3cret" }
func (sqlErr) SQLState() string { return "23505" }

func TestLogReason(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{errors.New("openai: status 400: invalid_request_error: s3cret"), "status 400 Bad Request"},
		{errors.New("openai: status 401: s3cret"), "status 401 Unauthorized"},
		{errors.New("openai: status 429: insufficient_quota: s3cret"), "status 429 Too Many Requests (insufficient_quota)"},
		{errors.New("openai: status 599: s3cret"), "status 599"},
		{errors.New("openai: status 400: content_policy_violation: s3cret"), "content refused by the provider"},
		{fmt.Errorf("%w: %v", ErrExhausted, errors.New("openai: status 503: s3cret")), "status 503 Service Unavailable"},
		{errors.New("anthropic: overloaded: s3cret"), "error type *errors.errorString (overloaded)"},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "system error: connection refused"},
		{&net.DNSError{Name: "s3cret", Err: "no such host"}, "network error"},
		{&net.DNSError{Name: "s3cret", IsTimeout: true}, "network timeout"},
		{fmt.Errorf("s3cret: %w", sqlErr{}), "database error 23505"},
		{fmt.Errorf("s3cret: %w", io.ErrUnexpectedEOF), "unexpected EOF"},
		{fmt.Errorf("s3cret: %w", sql.ErrConnDone), "sql: connection is already closed"},
		{fmt.Errorf("s3cret: %w", context.Canceled), "canceled"},
		{fmt.Errorf("s3cret: %w", context.DeadlineExceeded), "timeout"},
	} {
		if got := LogReason(c.err); got != c.want {
			t.Errorf("LogReason(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// The log of the pool names the error by status and kind, the UI shows its text.
func TestPoolLogHasNoProviderText(t *testing.T) {
	var logged bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(prev)

	bad := errors.New("openai: status 401: bad key for s3cret")
	reg := NewRegistry(nil, nil)
	p := New([]*Member{member(1, "a", 10, &fakeProv{errs: []error{bad}}), member(2, "b", 5, &fakeProv{errs: []error{bad}})}, reg)
	_, err := drain(p.Stream(context.Background(), llm.CompletionRequest{}))
	if err == nil || !strings.Contains(err.Error(), "s3cret") || !strings.Contains(reg.Get(1).LastError, "s3cret") {
		t.Errorf("the caller or the UI lost the text: err=%v state=%+v", err, reg.Get(1))
	}
	for _, want := range []string{"breaker tripped", "LLM failover", "chain exhausted", "status 401 Unauthorized"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("no %q in the log:\n%s", want, logged.String())
		}
	}
	if strings.Contains(logged.String(), "s3cret") {
		t.Errorf("the log holds the provider's text:\n%s", logged.String())
	}
}
