package server

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/Autumn-27/norma/skill"
)

// arsenalSkills are the skills rewritten from JoasASantos/artex-arsenal-kit
// (patch S in docs/XFINIT-PATCHES.md).
var arsenalSkills = []string{"web-exploitation", "cve-research-fingerprint", "pentest-web-methodology"}

var skillRefPattern = regexp.MustCompile(`references/[A-Za-z0-9_.-]+\.md`)

// The three skills load with the real parser under their directory name, and
// SKILL.md and references/ agree in both directions: a named file that does not
// exist sends the agent on a search, an unnamed one is never read.
func TestArsenalSkillsLoadAndReferencesResolve(t *testing.T) {
	reg, err := skill.LoadDir(filepath.Join("..", "skills"))
	if err != nil || reg == nil {
		t.Fatalf("LoadDir: reg=%v err=%v", reg, err)
	}
	byName := map[string]skill.Skill{}
	for _, sk := range reg.List() {
		byName[sk.Name] = sk
	}
	for _, name := range arsenalSkills {
		t.Run(name, func(t *testing.T) {
			sk, ok := byName[name]
			if !ok {
				t.Fatal("not loaded")
			}
			// Visibility is stored by directory name.
			if got := filepath.Base(sk.Dir); got != name {
				t.Errorf("directory %q does not match the name", got)
			}
			// The skill listing clips a description at 500 characters.
			if n := len([]rune(sk.Description)); n == 0 || n > 500 {
				t.Errorf("description has %d characters, want 1-500", n)
			}
			dir := filepath.Join("..", "skills", name)
			body := readSkillFile(t, filepath.Join(dir, "SKILL.md"))
			named := map[string]bool{}
			for _, ref := range skillRefPattern.FindAllString(body, -1) {
				named[ref] = true
				if _, err := os.Stat(filepath.Join(dir, ref)); err != nil {
					t.Errorf("SKILL.md names %s: %v", ref, err)
				}
			}
			files, err := os.ReadDir(filepath.Join(dir, "references"))
			if err != nil {
				t.Fatal(err)
			}
			onDisk := map[string]bool{}
			for _, f := range files {
				onDisk[f.Name()] = true
				if !named["references/"+f.Name()] {
					t.Errorf("references/%s is not named in SKILL.md", f.Name())
				}
			}
			// References point at their siblings by bare file name.
			sibling := regexp.MustCompile("`([a-z-]+\\.md)`")
			for f := range onDisk {
				for _, m := range sibling.FindAllStringSubmatch(readSkillFile(t, filepath.Join(dir, "references", f)), -1) {
					if !onDisk[m[1]] {
						t.Errorf("references/%s points at missing %s", f, m[1])
					}
				}
			}
			for _, want := range []string{
				"JoasASantos/artex-arsenal-kit", "413aab2", // source
				"target gate", "third-party-code-review", "finding-evidence", // what wins over it
				"`Read` tool cannot open", "${SKILL_DIR}/references/",
			} {
				if !strings.Contains(body, want) {
					t.Errorf("SKILL.md lacks %q", want)
				}
			}
			if lic := readSkillFile(t, filepath.Join(dir, "LICENSE")); !strings.Contains(lic, "Copyright (c) 2026 Joas A Santos") ||
				!strings.Contains(lic, "Permission is hereby granted") {
				t.Error("LICENSE lacks the MIT notice")
			}
		})
	}
}

// Nothing of the source kit that ARTEX lacks or forbids comes back with a later
// sync: its tools and skills, unfilled prompt placeholders, invisible characters,
// real domains used as an attacker or victim, and proxy settings that skip capture.
func TestArsenalSkillsCarryNoKitLeftovers(t *testing.T) {
	banned := regexp.MustCompile(`(?i)\{target\}|\{recon_json\}|NEUROSPLOIT|tech_fingerprint|httpx?_probe|cve_lookup|tls_inspect|nuclei_scan` +
		`|web-payloads-advanced|bugbounty-hunter|evil\.com|attacker\.com|target\.com|nip\.io|interactsh|oast\.|rbndr` +
		`|127\.0\.0\.1:8080|reverse shell|/proc/self/environ`)
	for _, name := range arsenalSkills {
		err := filepath.WalkDir(filepath.Join("..", "skills", name), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				t.Errorf("%s is not a regular file", path)
				return nil
			}
			text := readSkillFile(t, path)
			if m := banned.FindString(text); m != "" {
				t.Errorf("%s contains %q", path, m)
			}
			for _, r := range text {
				if unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != '\n' && r != '\t' && r != '\r') {
					t.Errorf("%s contains invisible character %U", path, r)
				}
			}
			return nil
		})
		if err != nil {
			t.Error(err)
		}
	}
}

// Bash runs in the worker container when the sandbox is on, so the reference
// files have to be in that image at the path the panel hands out.
func TestWorkerImageCarriesSkills(t *testing.T) {
	text := readSkillFile(t, filepath.Join("..", "Dockerfile.worker"))
	copyAt, userAt := strings.Index(text, "\nCOPY skills/ /app/skills/"), strings.LastIndex(text, "\nUSER ")
	if copyAt < 0 || copyAt > userAt {
		t.Error("Dockerfile.worker must copy skills/ to /app/skills/ before it drops to USER")
	}
}

func readSkillFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
