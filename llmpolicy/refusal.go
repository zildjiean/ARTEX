package llmpolicy

import "strings"

// IsContentPolicyRefusal reports whether a 400 is a provider content/safety
// refusal rather than a malformed request. The request is not sent to another
// profile then, in any role: the refusal ends the call.
//
// It matches the specific error codes providers return when they decline a
// prompt on content/safety grounds, not loose words. In particular it does NOT
// match request-shape 400s that merely contain the word "safety" — OpenAI's
// safety_identifier parameter or Gemini's safety_settings — which fail
// identically everywhere and must not trigger failover.
func IsContentPolicyRefusal(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, code := range []string{
		"cyber_policy",             // OpenAI offensive-security refusal
		"content_policy_violation", // OpenAI moderation refusal
		"invalid_prompt",           // OpenAI flagged-prompt refusal
		"content_filter",           // Azure OpenAI content filter (ResponsibleAIPolicyViolation)
	} {
		if strings.Contains(s, code) {
			return true
		}
	}
	return false
}
