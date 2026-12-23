package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// A model call whose context ends during the host lookup is a deadline, not a
// DNS failure: callers such as the compaction log tell the two apart.
func TestModelTransportLookupReportsEndedContext(t *testing.T) {
	s := &Server{modelLookupIP: func(ctx context.Context, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	cfg := s.guardModelConfig(agent.Config{BaseURL: "https://llm.example.com/v1"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.BaseURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cfg.HTTPTransport.RoundTrip(req)
	var refusal *modelURLRefusalError
	if !errors.As(err, &refusal) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a refusal that is also context.DeadlineExceeded", err)
	}

	s.modelLookupIP = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	_, err = cfg.HTTPTransport.RoundTrip(req.WithContext(t.Context()))
	if !errors.As(err, &refusal) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want a plain refusal", err)
	}
}
