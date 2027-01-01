package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// An element and a text are no addresses; an address stays one.
func TestBrowserInputAddresses(t *testing.T) {
	const evil = "https://evil.example.org/x"
	for _, tc := range []struct {
		tool, in string
		want     []string
	}{
		{"browser_click", `{"target":"e12","element":"Sign in"}`, nil},
		{"mcp__browser__browser_click", `{"target":"e12"}`, nil},
		{"browser_click", `{"target":"a:hover"}`, nil},
		{"browser_click", `{"target":"//button[1]"}`, nil},
		{"browser_click", `{"target":"a[href='` + evil + `']","element":"` + evil + `"}`, nil},
		{"browser_hover", `{"target":"#menu"}`, nil},
		{"browser_drag", `{"startTarget":"e1","endTarget":"e2","startElement":"a","endElement":"b"}`, nil},
		{"browser_type", `{"target":"e3","text":"` + evil + `","submit":true}`, nil},
		{"browser_type", `{"target":"e3","text":"javascript:alert(1)"}`, nil},
		{"browser_select_option", `{"target":"e4","values":["` + evil + `"]}`, nil},
		{"browser_fill_form", `{"fields":[{"target":"e5","name":"Page","type":"textbox","value":"` + evil + `"}]}`, nil},
		{"browser_take_screenshot", `{"target":"e6","scale":"css"}`, nil},
		{"browser_snapshot", `{"target":"e6"}`, nil},
		{"browser_network_requests", `{"static":false,"filter":"` + evil + `"}`, nil},
		{"browser_click", `{"ref":"e12"}`, nil},

		{"browser_click", `{"target":"` + evil + `"}`, []string{evil}},
		{"browser_click", `{"target":" HTTPS://evil.example.org/x "}`, []string{"HTTPS://evil.example.org/x"}},
		{"browser_click", `{"target":"javascript:alert(1)"}`, []string{"javascript:alert(1)"}},
		{"browser_click", `{"target":"view-source://x"}`, []string{"view-source://x"}},
		{"browser_drag", `{"startTarget":"e1","endTarget":"file:///etc/passwd"}`, []string{"file:///etc/passwd"}},
		{"browser_fill_form", `{"fields":[{"target":"` + evil + `","value":"x"}]}`, []string{evil}},
		{"browser_click", `{"target":"e1","url":"evil.example.org"}`, []string{"evil.example.org"}},
		{"browser_navigate", `{"url":"` + evil + `"}`, []string{evil}},
		{"browser_navigate", `{"url":"evil.example.org"}`, []string{"evil.example.org"}},
		{"browser_tabs", `{"action":"new","url":"` + evil + `"}`, []string{evil}},
		{"browser_goto", `{"target":"evil.example.org"}`, []string{"evil.example.org"}},
		{"browser_open", `{"target":"evil.example.org"}`, []string{"evil.example.org"}},
		{"browser_of_tomorrow", `{"target":"evil.example.org","text":"` + evil + `"}`, []string{"evil.example.org", evil}},
	} {
		got := extractBrowserInputURLs(tc.tool, json.RawMessage(tc.in))
		slices.Sort(got)
		slices.Sort(tc.want)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s %s: addresses %q, want %q", tc.tool, tc.in, got, tc.want)
		}
	}
}

// The model sees no argument that is always refused, and may leave out one that has a
// default; the MCP server still gets the default.
func TestSharedBrowserSchema(t *testing.T) {
	raw := `{"type":"object","properties":{
		"scale":{"type":"string","default":"css","enum":["css","device"]},
		"filename":{"type":"string"},"target":{"type":"string"}},"required":["scale","target"]}`
	var schema map[string]any
	if err := json.Unmarshal([]byte(raw), &schema); err != nil {
		t.Fatal(err)
	}
	inner := &schemaTool{CoreTool: actool.Build(actool.Spec{Name: "mcp__browser__browser_take_screenshot", Schema: schema})}
	tool := agent.DecorateTool(&sharedBrowserTool{CoreTool: inner}, "", nil)

	props := tool.InputSchema()["properties"].(map[string]any)
	if props["filename"] != nil || props["scale"] == nil || props["target"] == nil {
		t.Errorf("properties: %v", props)
	}
	if err := actool.ValidateInput(tool.InputSchema(), json.RawMessage(`{"target":"e1"}`)); err != nil {
		t.Errorf("a call without scale: %v", err)
	}
	if err := actool.ValidateInput(tool.InputSchema(), json.RawMessage(`{"scale":"css"}`)); err == nil {
		t.Error("an argument without a default is no longer required")
	}
	if res, err := tool.Call(t.Context(), json.RawMessage(`{"target":"e1"}`), nil); err != nil || res.IsError || !strings.Contains(inner.got, `"scale":"css"`) {
		t.Errorf("the server got %s (%v, %v)", inner.got, res, err)
	}
	if res, _ := tool.Call(t.Context(), json.RawMessage(`{"target":"e1","filename":"/tmp/x.png"}`), nil); !res.IsError {
		t.Error("a file name was accepted")
	}
	if schema["properties"].(map[string]any)["filename"] == nil || len(schema["required"].([]any)) != 2 {
		t.Error("the schema of the server was changed")
	}

	cookie := map[string]any{"properties": map[string]any{"path": map[string]any{"type": "string"}}}
	if sharedBrowserSchema("browser_cookie_set", cookie)["properties"].(map[string]any)["path"] == nil {
		t.Error("the path of a cookie is no file")
	}
	load := map[string]any{"properties": map[string]any{"filename": map[string]any{}}, "required": []any{"filename"}}
	if sharedBrowserSchema("browser_set_storage_state", load)["properties"].(map[string]any)["filename"] == nil {
		t.Error("a required argument is missing in the schema")
	}
}

type schemaTool struct {
	actool.CoreTool
	got string
}

func (s *schemaTool) Call(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	s.got = string(in)
	return actool.Result{}, nil
}

// Nothing of a page may go around the recording proxy.
func TestSharedBrowserArgsKeepTrafficInProxy(t *testing.T) {
	args := sharedBrowserArgs("/p", "http://127.0.0.1:1", "", "linux", false)
	for _, want := range []string{"--proxy-bypass-list=<-loopback>", "--webrtc-ip-handling-policy=disable_non_proxied_udp"} {
		if !slices.Contains(args, want) {
			t.Errorf("no %s in %q", want, args)
		}
	}
}
