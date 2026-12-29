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

// shippedPrompts are, by agent key, the SHA-256 sums of the default prompts of earlier
// builds that a database may still hold. Add the sum of the old text whenever a default
// changes; TestDefaultPromptSums fails until that is done.
var shippedPrompts = map[string]map[string]bool{
	"planner": {
		"ef192f577b8a4720e86a98969642db5b8d14c1b4a4e49fcdb417fcc7fd6c918e": true, // 0.4.0 to 0.6.0
		"a6b0d2024dd367d21f63804aecc0260d1adf73e635b33cb543ff90e9ddeaca97": true, // 0.7.0
		"1bd1f553c7bc3a139aa608f13c52422e5201857326e0e7988d55cd521cf8f917": true, // 0.7.1
		"a860ff76ae985cd3047d3c24c719ade8a161defb083ab281ebd5adefe681c8bf": true, // 0.7.2
		"bc15f14ff9cc7fbba5dc8924ca1712bed5cfbf53ccee8afe27e21111d58d2722": true, // fork images up to 20bc2b7
		"ac63d3440f85302c5ae2ee57a4392dfcefaf8964ae9b532b0174cf9b59417cb3": true, // fork images df8ca72 to c2318b3
	},
	"worker": {
		"d6d692303a8e80a96e272244eb84caa54621d43c0b5b9ddd8c1d78af3565d59f": true, // fork images up to c2318b3
	},
	"reporter": {
		"02c7f98440e1815fdaa959c74046eafc6cbfe4421d6d556f9642e5468c79ed02": true, // fork images up to c2318b3
	},
	"retester": {
		"12a8ea8c72ebf4d205f520c5b712df72629d439bfc0e94f1eb9ca679db222efd": true, // databases made by 0.7.1 or earlier
		"79d131348c6f4a34e2236a704d9dc000361102e59349d4593224c5af1de0297c": true, // databases made by fork images up to c2318b3
	},
}

// firstRequestRule is part of the sentence that has the first worker record what
// the start fingerprint used to.
const firstRequestRule = "what its first request shows"

// refreshPrompts gives a database the current default prompts of the agents above, as
// new versions, when the stored one is exactly an earlier default that the system
// wrote. A prompt saved in the UI stays, also when somebody went back to an old
// default there. It needs no flag: after the refresh the condition is false, and
// after a downgrade and a reset by the old build it is true again.
func (s *Server) refreshPrompts() {
	builtin := agent.BuiltinPromptSeeds()
	s.refreshPrompt("planner", builtin["planner"])
	s.refreshPrompt("worker", builtin["worker"])
	s.refreshPrompt("reporter", agent.ReporterDefaultPrompt)
	s.refreshPrompt("retester", agent.RetesterDefaultPrompt)
}

func (s *Server) refreshPrompt(key, latest string) {
	var id int64
	var current, by string
	err := s.m.pg.QueryRow(`SELECT a.id, p.template_text, COALESCE(p.updated_by,'')
FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.key=$1`, key).Scan(&id, &current, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return // nothing stored: the built-in default is used
	}
	if err != nil {
		log.Printf("[prompts] could not read the %s prompt: %v", key, err)
		return
	}
	if current == latest {
		return
	}
	sum := sha256.Sum256([]byte(current))
	if by == "system" && shippedPrompts[key][hex.EncodeToString(sum[:])] {
		version, err := s.m.pg.SavePrompt(id, latest, "new built-in default", "system")
		if err != nil {
			log.Printf("[prompts] could not refresh the %s prompt: %v", key, err)
			return
		}
		log.Printf("[prompts] %s prompt: replaced the unchanged earlier default with the current one (version %d)", key, version)
		return
	}
	if key == "planner" && !strings.Contains(current, firstRequestRule) {
		log.Printf("[prompts] planner prompt was edited and is kept: it lacks the sentence that has the first worker record %s (status, title, Server header, other host names); add it, or restore the default, in the agent editor", firstRequestRule)
		return
	}
	log.Printf("[prompts] %s prompt was edited and is kept: the built-in default is newer or different; compare them in the agent editor", key)
}
