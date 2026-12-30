package server

import (
	"log"
	"maps"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// firstRequestRule is part of the sentence that has the first worker record what
// the start fingerprint used to.
const firstRequestRule = "what its first request shows"

// defaultPrompts are the built-in prompts of this build by agent key.
func defaultPrompts() map[string]string {
	defaults := agent.BuiltinPromptSeeds()
	defaults["reporter"] = agent.ReporterDefaultPrompt
	defaults["retester"] = agent.RetesterDefaultPrompt
	return defaults
}

// refreshPrompts gives every built-in agent the current default prompt, as a new
// version, unless a person saved the stored one: the UI saves as "ui", and only the
// product itself writes as "system". An edited prompt stays on every upgrade, also when
// it is the text of an old default, and the log lists those that differ from the default.
//
// It stands in for the reseed*Prompt functions of upstream, which replace any text once
// per flag and do not look at who wrote it. It needs no flag: after the refresh there is
// nothing left to do.
func (s *Server) refreshPrompts() {
	defaults := defaultPrompts()
	var edited []string
	for _, key := range slices.Sorted(maps.Keys(defaults)) {
		if s.refreshPrompt(key, defaults[key]) {
			edited = append(edited, key)
		}
	}
	if len(edited) > 0 {
		log.Printf("[prompts] edited prompts that differ from the built-in default of this version and are kept: %s; compare them with the default in the agent editor to take over what is new", strings.Join(edited, ", "))
	}
}

// refreshPrompt reports whether the agent keeps an edited prompt that is not the default.
func (s *Server) refreshPrompt(key, latest string) bool {
	rows, err := s.m.pg.Query(`SELECT a.id, p.version, p.template_text, COALESCE(p.updated_by,'')
FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1`, key)
	if err != nil {
		log.Printf("[prompts] could not read the %s prompt: %v", key, err)
		return false
	}
	var id int64
	var version int
	var current, by string
	stored := rows.Next() // else the built-in default is used
	if stored {
		err = rows.Scan(&id, &version, &current, &by)
	}
	rows.Close()
	if err == nil {
		err = rows.Err()
	}
	if err != nil {
		log.Printf("[prompts] could not read the %s prompt: %v", key, err)
		return false
	}
	if !stored || current == latest {
		return false
	}
	if by == "system" {
		next, err := s.m.pg.SavePrompt(id, latest, "new built-in default", "system")
		if err != nil {
			log.Printf("[prompts] could not refresh the %s prompt: %v", key, err)
			return false
		}
		log.Printf("[prompts] %s prompt: nobody had edited version %d, the current default is now version %d", key, version, next)
		return false
	}
	if key == "planner" && !strings.Contains(current, firstRequestRule) {
		log.Printf("[prompts] the edited planner prompt lacks the sentence that has the first worker record %s (status, title, Server header, other host names)", firstRequestRule)
	}
	return true
}
