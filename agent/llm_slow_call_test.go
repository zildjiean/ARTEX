package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// The longest calls of the fork that ended well took 1,880 seconds. It is not known
// whether that time went by before the headers, silent in the body or with output, so
// neither default may be shorter than the whole call.
const longestGoodLLMCall = 1880 * time.Second

func TestDefaultLLMTimeoutsKeepLongCalls(t *testing.T) {
	for _, key := range []string{"ARTEX_LLM_REQUEST_TIMEOUT", "ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", "ARTEX_LLM_STREAM_IDLE_TIMEOUT"} {
		t.Setenv(key, "")
	}
	header, idle := Config{}.ResponseTimeouts()
	if header <= longestGoodLLMCall || idle <= longestGoodLLMCall {
		t.Fatalf("default limits %s and %s, want both above %s", header, idle, longestGoodLLMCall)
	}
}

// A slow stand-in for a model, with the clock 1,000 times faster: the limits have the
// default ratio to a call of 1,880 seconds. A call ends well however its time is
// spent, and output for longer than a limit does not end it; only silence does.
func TestSlowLLMCallsEndWell(t *testing.T) {
	const speed = 1000
	call := longestGoodLLMCall / speed
	t.Setenv("ARTEX_LLM_REQUEST_TIMEOUT", "")
	t.Setenv("ARTEX_LLM_RESPONSE_HEADER_TIMEOUT", (DefaultLLMResponseHeaderTimeout / speed).String())
	t.Setenv("ARTEX_LLM_STREAM_IDLE_TIMEOUT", (DefaultLLMStreamIdleTimeout / speed).String())

	const text = `data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"done"}}]}` + "\n\n"
	const end = `data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\ndata: [DONE]\n\n"
	for _, tc := range []struct {
		name  string
		serve func(send func(string), wait func(time.Duration))
		fails bool
	}{
		{name: "silent before the headers", serve: func(send func(string), wait func(time.Duration)) {
			wait(call)
			send(text + end)
		}},
		{name: "silent after the headers", serve: func(send func(string), wait func(time.Duration)) {
			send("")
			wait(call)
			send(text + end)
		}},
		{name: "silent in the middle", serve: func(send func(string), wait func(time.Duration)) {
			send(text)
			wait(call)
			send(end)
		}},
		{name: "keep-alive lines for longer than a limit", serve: func(send func(string), wait func(time.Duration)) {
			for range 8 {
				send(": keep-alive\n\n")
				wait(call / 4)
			}
			send(text + end)
		}},
		{name: "a dead connection still ends", fails: true, serve: func(send func(string), wait func(time.Duration)) {
			send("")
			wait(20 * call)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tc.serve(func(s string) {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = w.Write([]byte(s))
					w.(http.Flusher).Flush()
				}, func(d time.Duration) {
					select {
					case <-time.After(d):
					case <-r.Context().Done():
					}
				})
			}))
			t.Cleanup(srv.Close)
			cfg := ConfigFrom("openai", "slow", srv.URL, "test-key", "")
			cfg.Retry.ConnectAttempts, cfg.Retry.EmptyAttempts = -1, -1
			provider, err := cfg.NewProvider()
			if err != nil {
				t.Fatal(err)
			}
			var got string
			for ev, streamErr := range provider.Stream(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}) {
				if streamErr != nil {
					err = streamErr
					break
				}
				if ev.Type == llm.SETextDelta {
					got += ev.Text
				}
			}
			if tc.fails != (err != nil) || (!tc.fails && got != "done") {
				t.Fatalf("got %q, %v; want failure %v", got, err, tc.fails)
			}
		})
	}
}
