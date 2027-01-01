package server

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxNotes   = 40
	maxNoteLen = 600 // runes
)

// textNotes returns the lines of a text that a person has to compare the target with: every
// line that refuses something, the lists below such a heading, and every line that names
// another host. more is how many are left out. It says nothing about what they mean, and
// an empty answer does not say that the target is fine.
//
// Of a long line only its sentences count. The lines that seem to be about hosts come first.
func textNotes(text, target string) (lines []string, more int) {
	lines, _ = readNotes(text, target)
	return cutNotes(lines)
}

// cutNotes shortens the lines, and leaves out those behind the first ones.
func cutNotes(all []string) (lines []string, more int) {
	lines = []string{}
	for i, line := range all {
		if i == maxNotes {
			return lines, len(all) - i
		}
		lines = append(lines, shortNote(line))
	}
	return lines, 0
}

// readNotes returns all lines of textNotes, and the line that names the target itself: the
// one with a target label, else the first one.
func readNotes(text, target string) (lines []string, names string) {
	labelled := false
	type note struct {
		text string
		rank int
	}
	var notes []note
	listed, blank := false, false // below a heading that refuses, and behind an empty line there
	for line := range strings.SplitSeq(newlines.Replace(text), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, goalMark, " "))
		if line == "" {
			blank = true
			continue
		}
		listed = listed && !(blank && !reItem.MatchString(line))
		blank = false
		parts := [][2]int{{0, len(line)}}
		if utf8.RuneCountInString(line) > 200 {
			parts = sentences(line)
		}
		for i, at := range parts {
			part := strings.TrimSpace(line[at[0]:at[1]])
			if !strings.ContainsFunc(part, meansSomething) {
				continue
			}
			spaced := spacedOut(part)
			mentions := slices.DeleteFunc(hostMentions(spaced, []string{target}), func(m hostMention) bool { return namesNoHost(spaced, m) })
			raw := maskHosts(spaced, mentions)
			refuses, words := restricts(raw), blankHarmless(raw)
			other := reUnread.MatchString(raw) || unreadRange(raw, mentions) || slices.ContainsFunc(mentions, func(m hostMention) bool {
				return m.last.IsValid() || slices.ContainsFunc(m.names, func(name string) bool { return name != target && !reCallback.MatchString(name) })
			})
			for _, m := range mentions {
				if !slices.Contains(m.names, target) || labelled || m.last.IsValid() {
					continue
				}
				labelled = reLabel.MatchString(strings.ToValidUTF8(spaced[max(0, m.start-300):m.start], " "))
				if names == "" || labelled {
					names = part
				}
			}
			end := strings.TrimRight(part, " \t*_])")
			if i == len(parts)-1 && (strings.HasSuffix(end, ":") || strings.HasSuffix(end, "：") || strings.HasPrefix(part, "#") || strings.HasPrefix(part, "[")) {
				listed = refuses
			}
			switch {
			case listed, refuses && (other || restricts(words) && aboutHosts(words) || reNoTest.MatchString(words)):
				notes = append(notes, note{part, 0})
			case other:
				notes = append(notes, note{part, 1})
			case refuses:
				notes = append(notes, note{part, 2})
			}
		}
	}
	slices.SortStableFunc(notes, func(a, b note) int { return a.rank - b.rank })
	for _, n := range notes {
		lines = append(lines, n.text)
	}
	return lines, names
}

func shortNote(text string) string {
	if r := []rune(text); len(r) > maxNoteLen {
		text = string(r[:maxNoteLen]) + "…"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text)
}
