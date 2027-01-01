package server

import (
	"maps"
	"slices"
	"strings"
)

// What the arguments of Playwright MCP mean (checked against 0.0.86). It names an
// element of the page with "target", which is a reference of the snapshot ("e12") or a
// selector, and text fields take any text. Neither opens an address. Where a click, a
// form or a script of the page leads to is decided by the recording proxy of the task.

// browserPageTools act on the open page or read it. None of them opens an address that
// it was given. A tool that is not in the list is judged strictly: see
// extractBrowserInputURLs.
var browserPageTools = map[string]bool{
	"browser_click": true, "browser_hover": true, "browser_drag": true, "browser_type": true,
	"browser_fill_form": true, "browser_select_option": true, "browser_press_key": true,
	"browser_handle_dialog": true, "browser_wait_for": true, "browser_find": true,
	"browser_snapshot": true, "browser_take_screenshot": true, "browser_network_requests": true,
	"browser_highlight": true, "browser_hide_highlight": true, "browser_generate_locator": true,
	"browser_verify_element_visible": true, "browser_verify_text_visible": true,
	"browser_verify_list_visible": true, "browser_verify_value": true,
	"browser_cookie_set": true, "browser_localstorage_set": true, "browser_sessionstorage_set": true,
}

// browserPageAddress reports whether an argument of a page tool is an address all the
// same: one with the name of an address, or an element that is written as one.
func browserPageAddress(key, value string) bool {
	switch key {
	case "url", "href", "uri", "target_url":
		return true
	case "target", "starttarget", "endtarget", "ref", "startref", "endref", "selector":
		return startsWithScheme(value)
	}
	return false // text for the page, or a description of the element
}

// startsWithScheme is true for "https://…" and "javascript:…", not for the selectors
// "a:hover", "//button" and "a[href='https://…']".
func startsWithScheme(s string) bool {
	s = strings.ToLower(s)
	if strings.HasPrefix(s, "javascript:") {
		return true
	}
	scheme, _, ok := strings.Cut(s, "://")
	return ok && scheme != "" && strings.Trim(scheme, "abcdefghijklmnopqrstuvwxyz0123456789+.-") == ""
}

// InputSchema is the schema of the MCP server without what fails here for a reason that
// the model cannot know: paths of files, which are refused, and arguments that are
// required although they have a default.
func (t *sharedBrowserTool) InputSchema() map[string]any {
	return sharedBrowserSchema(t.Name(), t.CoreTool.InputSchema())
}

func sharedBrowserSchema(tool string, schema map[string]any) map[string]any {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return schema
	}
	required, _ := schema["required"].([]any)
	props, required = maps.Clone(props), slices.Clone(required)
	cookie := strings.Contains(strings.ToLower(tool), "cookie")
	maps.DeleteFunc(props, func(key string, _ any) bool {
		return isSharedBrowserFilesystemKey(key, cookie) && !slices.Contains(required, any(key))
	})
	required = slices.DeleteFunc(required, func(key any) bool {
		name, _ := key.(string)
		p, _ := props[name].(map[string]any)
		return p["default"] != nil // agent.DecorateTool fills it in
	})
	out := maps.Clone(schema)
	out["properties"] = props
	delete(out, "required")
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

// Files cannot be uploaded in the shared browser: they would come from the disk of the
// panel. Chromium cancels the file chooser of a page by itself, because Playwright
// intercepts it, and only reports it. Playwright MCP would then wait for
// browser_file_upload, which is off, and refuse every other tool until the run ends. So
// the CDP proxy keeps the report back, and the answer of the call says it instead.
const browserNoUploadText = "The page opened a file chooser. It was cancelled: files cannot be uploaded in this browser, so go on without the upload."

func (b *sharedBrowser) cancelledChooser(holder string) {
	b.mu.Lock()
	b.chooser = holder
	b.mu.Unlock()
}

// askedForFile reports once that a page of the run opened a file chooser.
func (b *sharedBrowser) askedForFile(holder string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.chooser == "" || b.chooser != holder {
		return false
	}
	b.chooser = ""
	return true
}
