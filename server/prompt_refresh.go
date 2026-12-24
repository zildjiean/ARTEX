package server

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// shippedPlannerPrompts are the SHA-256 sums of the default planner prompts of
// earlier builds. Add the sum of the old text whenever the default changes.
var shippedPlannerPrompts = map[string]bool{
	"ef192f577b8a4720e86a98969642db5b8d14c1b4a4e49fcdb417fcc7fd6c918e": true, // 0.4.0 to 0.6.0
	"a6b0d2024dd367d21f63804aecc0260d1adf73e635b33cb543ff90e9ddeaca97": true, // 0.7.0
	"1bd1f553c7bc3a139aa608f13c52422e5201857326e0e7988d55cd521cf8f917": true, // 0.7.1
	"a860ff76ae985cd3047d3c24c719ade8a161defb083ab281ebd5adefe681c8bf": true, // 0.7.2
	"bc15f14ff9cc7fbba5dc8924ca1712bed5cfbf53ccee8afe27e21111d58d2722": true, // fork images up to 20bc2b7
}

// firstRequestRule is part of the sentence that has the first worker record what
// the start fingerprint used to.
const firstRequestRule = "what its first request shows"

// refreshPlannerPrompt gives a database the current default planner prompt, as a
// new version, when the stored one is exactly an earlier default that the system
// wrote. A prompt saved in the UI stays, also when somebody went back to an old
// default there. It needs no flag: after the refresh the condition is false, and
// after a downgrade and a reset by the old build it is true again.
func (s *Server) refreshPlannerPrompt() {
	var id int64
	var current, by string
	err := s.m.pg.QueryRow(`SELECT a.id, p.template_text, COALESCE(p.updated_by,'')
FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key='planner'`).Scan(&id, &current, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return // nothing stored: the built-in default is used
	}
	if err != nil {
		log.Printf("[prompts] could not read the planner prompt: %v", err)
		return
	}
	sum := sha256.Sum256([]byte(current))
	if by == "system" && shippedPlannerPrompts[hex.EncodeToString(sum[:])] {
		version, err := s.m.pg.SavePrompt(id, agent.BuiltinPromptSeeds()["planner"], "new built-in default", "system")
		if err != nil {
			log.Printf("[prompts] could not refresh the planner prompt: %v", err)
			return
		}
		log.Printf("[prompts] planner prompt: replaced the unchanged earlier default with the current one (version %d)", version)
		return
	}
	if !strings.Contains(current, firstRequestRule) {
		log.Printf("[prompts] planner prompt was edited and is kept: it lacks the sentence that has the first worker record %s (status, title, Server header, other host names); add it, or restore the default, in the agent editor", firstRequestRule)
	}
}
