package server

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

const proofs = "\n\nReport every finding with a proof that the developers of the shop can repeat, and say how to repair it."

func (p *waitPanel) post(t *testing.T, path string, fields map[string]any) (int, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(fields)
	code, out := p.do(t, "POST", path, string(raw))
	if id, _ := out["id"].(string); code == 201 && path == "/api/tasks" {
		n, _ := strconv.ParseInt(id, 10, 64)
		p.tasks = append(p.tasks, n)
	}
	return code, out
}

// The form shows the target and the lines that may speak against it, and "Create" confirms
// what was shown: not a text that was changed since, and not a host that the text excludes.
func TestShownTargetIsConfirmedByTheStart(t *testing.T) {
	for _, c := range []struct {
		name, description, goal, lines string
		fill                           string
		reasons                        string // of the second confirmation; of picking the shop when nothing is filled in
	}{
		{"one host", "Shop", "Find vulnerabilities in {S}.", "", shopURL, "[]"},
		{"a restriction", "Shop", "ทดสอบ {S} ห้ามลบข้อมูล", "ทดสอบ {S} ห้ามลบข้อมูล", "", "[restricted_line]"},
		{"a restriction elsewhere", "Shop", "ทดสอบ {S}\n\nห้ามลบข้อมูล", "ทดสอบ {S}|ห้ามลบข้อมูล", shopURL, "[]"},
		{"a note that is about nothing named", "Shop", "Target: {S}\n\nThis is cancelled.\n\nOut of scope: {D}", "This is cancelled.|Out of scope: {D}|Target: {S}", "", "[excluded]"},
		{"a refusal in another field", "Target: {S}\nOut of scope: {D}", "This is cancelled.", "Target: {S}|Out of scope: {D}|This is cancelled.", shopURL, "[]"},
		{"a range in a form that no list has", "Shop", "Target: 10.0.0.5\nExclusions: 10.0.0.1 -- 10.0.0.9", "Target: 10.0.0.5|Exclusions: 10.0.0.1 -- 10.0.0.9", "http://10.0.0.5", "[]"},
		{"excluded", "Shop", "ห้ามทดสอบ {S}", "ห้ามทดสอบ {S}", "", "[excluded]"},
		{"refused in another field", "Target: {S}", "do not test", "Target: {S}|do not test", shopURL, "[excluded]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
			fields := map[string]any{"description": fill(c.description), "goal": fill(c.goal) + proofs, "llm_profile_ids": []int64{p.profile}}
			code, out := p.post(t, "/api/tasks/target-preview", fields)
			var lines []string
			for _, line := range out["lines"].([]any) {
				lines = append(lines, line.(string))
			}
			if code != 200 || out["fill"] != c.fill || strings.Join(lines, "|") != fill(c.lines) || c.fill != "" && fmt.Sprint(out["reasons"]) != c.reasons {
				t.Fatalf("preview: %d %v", code, out)
			}
			target := c.fill
			if target == "" { // the person picks it
				target = shopURL
				fields["target"] = target
				if code, out = p.post(t, "/api/tasks/target-preview", fields); code != 409 || fmt.Sprint(out["reasons"]) != c.reasons {
					t.Fatalf("picked: %d %v", code, out)
				}
				lines = nil
				for _, line := range out["lines"].([]any) {
					lines = append(lines, line.(string))
				}
			}
			fields["target"], fields["target_shown"] = target, out["target_shown"]
			goal := fields["goal"]
			fields["goal"] = goal.(string) + " Use " + docsURL + "."
			if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
				t.Fatalf("a text that was changed: %d %v", code, out)
			}
			fields["goal"] = goal
			fields["intercept_rules"] = []map[string]any{{"enabled": true, "action": "allow", "kind": "domain_suffix", "pattern": "example.com"}}
			if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
				t.Fatalf("a rule that was added: %d %v", code, out)
			}
			delete(fields, "intercept_rules")
			if c.reasons != "[]" {
				if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_confirm" || fmt.Sprint(out["reasons"]) != c.reasons {
					t.Fatalf("without the second confirmation: %d %v", code, out)
				}
				fields["confirm_target"] = true
			}
			task, out := p.create(t, fields)
			if out["awaiting_target"] == true || traces(t, p.m.pg, task.ID, hostOf(target), "assets") == 0 || traces(t, p.m.pg, task.ID, "docs.example.org", "assets") != 0 {
				t.Fatalf("created: %v", out)
			}
			log := p.activity(t, task)
			if !strings.Contains(log, "Target "+target+" chosen by ") || len(lines) > 0 && !strings.Contains(log, "shown") || strings.Contains(log, "not shown") {
				t.Fatalf("activity: %s", log)
			}
			for _, line := range lines {
				if raw, _ := json.Marshal(line); !strings.Contains(log, strings.Trim(string(raw), `"`)) {
					t.Fatalf("the activity does not hold %q: %s", line, log)
				}
			}
		})
	}
}

// A person who empties the field starts nothing by the text.
func TestClearedTargetWaits(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	fields := map[string]any{"description": "Shop", "goal": "Find vulnerabilities in " + shopURL + "." + proofs}
	_, out := p.post(t, "/api/tasks/target-preview", fields)
	fields["target_shown"] = out["none_shown"]
	fields["llm_profile_ids"] = []int64{p.profile}
	code, out := p.post(t, "/api/tasks", fields)
	if code != 201 || out["awaiting_target"] != true {
		t.Fatalf("%d %v", code, out)
	}
	fields["target_shown"] = "old"
	if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_changed" {
		t.Fatalf("an old mark: %d %v", code, out)
	}
}

// Without the form no text starts a task, also not one that names one host and refuses it in
// words that no list has. A target in the request is taken, with the flag where a person
// would be asked again.
func TestStartWithoutTheForm(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	for _, c := range []struct{ name, description, goal string }{
		{"", "Shop", "Target: {S}\n\nThis is cancelled.\n\nOut of scope: docs.example.org"},
		{"", "Shop", "The first target is out of scope.\n\nTarget: {S}\n\nOut of scope: docs.example.org"},
		{"", "Target: {S}\nOut of scope: docs.example.org", "This is cancelled."},
		{"", "Target: {S}", "do not test"},
		{"do not test", "Shop", "Target: {S}"},
		{"docs.example.org", "Shop", "Target: {S}"},
		{"", "Shop", "เป้าหมาย: {S} และทุก subdomain ของ example.com (asset อื่นที่เจอระหว่าง recon จดใน ledger ว่า out-of-scope ห้ามทดสอบ)"},
		{"", "Shop", "เป้าหมาย: {S}\n\nใช้ docs.example.org แทน (ยกเลิกเป้าหมายข้างต้น)"},
		{"", "Shop", "Target: {S}\n\nOut of scope: shop[.]example[.]com"},
		{"", "Shop", "Target: 10.0.0.5\nOut of scope: 10.0.0.0 /24"},
		{"", "Shop", "Target: 10.0.0.5, not 10.0.0.1 and up"},
		{"", "Shop", "Target: {S}\nExclusions: any host below example.com"},
		{"", "Shop", "Targets: {D}, {S}"},
		{"", "Shop", "Target: {S}"},
		{"", "Shop", "Target: {S}\nThe permission has expired."},
		{"", "Shop", "เป้าหมาย: {S}\nหมดสัญญาแล้ว"},
		{"", "Shop", "ทดสอบ {S} รออนุมัติจากลูกค้า"},
		{"", "Shop", "[targetless] Test {S}"},
	} {
		task, out := p.create(t, map[string]any{"name": c.name, "description": fill(c.description), "goal": fill(c.goal) + proofs})
		if out["awaiting_target"] != true || traces(t, p.m.pg, task.ID, "example", "assets") != 0 {
			t.Errorf("%q, %q, %q starts by itself: %v", c.name, c.description, c.goal, out)
		}
	}
	task, out := p.create(t, map[string]any{"goal": "Target: " + shopURL + "\nNo DoS." + proofs, "target": shopURL})
	if out["awaiting_target"] == true || !strings.Contains(p.activity(t, task), "not shown (the target came with the request)") {
		t.Fatalf("a target in the request: %v, %s", out, p.activity(t, task))
	}
	fields := map[string]any{"description": "Shop", "goal": "Targets: " + docsURL + ", " + shopURL + ".\nNote: the first one is out of scope." + proofs, "target": docsURL, "llm_profile_ids": []int64{p.profile}}
	if code, out := p.post(t, "/api/tasks", fields); code != 409 || out["code"] != "target_confirm" || !strings.Contains(fmt.Sprint(out["error"]), "docs.example.org") || !strings.Contains(fmt.Sprint(out["lines"]), "the first one is out of scope") {
		t.Fatalf("without the flag: %d %v", code, out)
	}
}

// A linked task waits, and the page offers the target of its source.
func TestSourceTaskOffersItsTarget(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	source := func(host string) string {
		task, _ := p.create(t, map[string]any{"goal": "Targets: shop.example.com, docs.example.org" + proofs, "target": host})
		return task.ID
	}
	shop, docs := source("shop.example.com"), source("docs.example.org")
	for _, c := range []struct {
		name, goal string
		sources    []string
		fill       string
	}{
		{"no host", noTargetGoal, []string{shop}, shopURL},
		{"the same host", "Look at shop.example.com again." + proofs, []string{shop}, shopURL},
		{"another host", "Look at docs.example.org." + proofs, []string{shop}, docsURL},
		{"a refusal", noTargetGoal + " No DoS.", []string{shop}, shopURL},
		{"two sources", noTargetGoal, []string{shop, docs}, ""},
	} {
		fields := map[string]any{"goal": c.goal, "source_task_ids": c.sources}
		_, preview := p.post(t, "/api/tasks/target-preview", fields)
		task, out := p.create(t, fields)
		_, waiting := p.do(t, "GET", "/api/tasks/"+task.ID+"/target", "")
		if out["awaiting_target"] != true || traces(t, p.m.pg, task.ID, "example", "assets") != 0 || preview["fill"] != c.fill || waiting["fill"] != c.fill {
			t.Errorf("%s: %v, preview %v, page %v", c.name, out, preview, waiting)
		}
	}
}

// What a person adds while the task waits is part of its text: it changes the mark, stands
// among the lines, behind the one that names the target, and asks for the second confirmation, also in words that no list has.
func TestNoteOfAWaitingTaskIsShown(t *testing.T) {
	for _, c := range []struct{ kind, text, reasons string }{
		{"constraint", "Do not test shop.example.com, it is out of scope.", "[excluded later_note]"},
		{"constraint", "The contract for the shop has ended.", "[later_note]"},
		{"goal", "หมดสัญญาแล้ว", "[later_note]"},
	} {
		t.Run(c.text, func(t *testing.T) {
			p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, "")) // no task of it has asked the model yet
			task, _ := p.create(t, map[string]any{"goal": "Find vulnerabilities in " + shopURL + "." + proofs})
			_, before := p.do(t, "GET", "/api/tasks/"+task.ID+"/target", "")
			if before["fill"] != shopURL || fmt.Sprint(before["reasons"]) != "[]" {
				t.Fatalf("before: %v", before)
			}
			var err error
			if c.kind == "goal" {
				_, err = task.Store.AddNode(db.KindGoal, map[string]any{"text": c.text}, 0, "open", "human", nil)
			} else {
				_, err = task.Store.AddConstraint("deny", c.text, "human")
			}
			if err != nil {
				t.Fatal(err)
			}
			body := map[string]any{"target": shopURL, "target_shown": before["target_shown"], "confirm_target": true}
			if code, out := p.post(t, "/api/tasks/"+task.ID+"/target", body); code != 409 || out["code"] != "target_changed" {
				t.Fatalf("%s: the old mark: %d %v", c.text, code, out)
			}
			body = map[string]any{"target": shopURL}
			code, out := p.post(t, "/api/tasks/"+task.ID+"/target", body)
			if lines, _ := out["lines"].([]any); code != 409 || out["code"] != "target_confirm" || fmt.Sprint(out["reasons"]) != c.reasons || len(lines) < 2 || !strings.Contains(fmt.Sprint(lines[0]), shopURL) || lines[1] != c.text {
				t.Fatalf("%s: %d %v", c.text, code, out)
			}
			p.silent(t, task.ID, c.text)
			body["target_shown"], body["confirm_target"] = out["target_shown"], true
			if code, out := p.post(t, "/api/tasks/"+task.ID+"/target", body); code != 200 {
				t.Fatalf("%s, confirmed: %d %v", c.text, code, out)
			}
		})
	}
}

// The host of an LLM profile is no target, whether the task uses it now or can change to it.
func TestHostOfAnLLMProfileIsNoTarget(t *testing.T) {
	p := newWaitPanel(t, t.TempDir(), 0, newStartModel(t, ""))
	id, err := p.m.pg.SaveProfile(&db.LLMProfile{Name: "other-gateway", Format: "openai", Model: "m", BaseURL: "https://LLM.example.com:8443/v1", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dropRow(t, func(d *db.DB) error { return d.DeleteProfile(id) }) })
	for _, target := range []string{"llm.example.com", "https://llm.example.com./v1", "http://127.0.0.1:9"} {
		code, out := p.post(t, "/api/tasks", map[string]any{"description": "Shop", "goal": noTargetGoal, "target": target, "confirm_target": true})
		if code != 409 || out["code"] != "target_gateway" {
			t.Errorf("%s: %d %v", target, code, out)
		}
	}
	// Without an address a profile uses the default one of its provider.
	t.Setenv("OPENAI_BASE_URL", "")
	t.Setenv("ANTHROPIC_BASE_URL", "")
	for format, host := range map[string]string{"openai": "api.openai.com", "anthropic": "api.anthropic.com"} {
		id, err := p.m.pg.SaveProfile(&db.LLMProfile{Name: "default-" + format, Format: format, Model: "m", APIKey: "test-key"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { dropRow(t, func(d *db.DB) error { return d.DeleteProfile(id) }) })
		code, out := p.post(t, "/api/tasks/target-preview", map[string]any{"description": "Shop", "goal": noTargetGoal, "target": "https://" + host, "confirm_target": true})
		if code != 409 || out["code"] != "target_gateway" {
			t.Errorf("%s: %d %v", host, code, out)
		}
	}
	task, out := p.create(t, map[string]any{"goal": "Targets: llm.example.com, shop.example.com" + proofs})
	if choice, _ := out["target_choice"].(map[string]any); !task.awaitsTarget() || strings.Contains(fmt.Sprint(choice["suggestions"]), "llm.example.com") {
		t.Errorf("offers the gateway: %v", out)
	}
	if code, out := p.do(t, "POST", "/api/tasks/"+task.ID+"/target", `{"target":"https://llm.example.com","confirm_target":true}`); code != 409 || out["code"] != "target_gateway" {
		t.Errorf("the waiting task: %d %v", code, out)
	}
}
