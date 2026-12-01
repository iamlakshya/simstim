package engine

import (
	"sort"
	"strings"
)

// NamedSuggestion is one candidate that a typed word may mean: its canonical
// Name and every alias in Answers that it matches against
// (docs/contributing/cli-spec.md 4.3).
type NamedSuggestion struct {
	Name    string
	Answers []string
}

// SuggestNamed returns at most three entries from things that typed may mean
// (docs/contributing/cli-spec.md 4.3). Case does not count. A word of one or
// two runes matches only a thing with an answer that starts with it, and when
// more than three things match, it returns none. A longer word matches a thing
// with an answer at most one edit away (for up to four runes) or two edits
// away; when prefix is true it also matches any answer starting with typed.
// Each thing counts once by its Name, ordered by nearest real edit distance,
// then alphabetically.
func SuggestNamed(typed string, things []NamedSuggestion, prefix bool) []string {
	low := strings.ToLower(typed)
	if low == "" || len(things) == 0 {
		return nil
	}
	runes := len([]rune(low))
	short := runes <= 2
	most := 2
	if runes <= 4 {
		most = 1
	}
	type candidate struct {
		name string
		dist int
	}
	var list []candidate
	for _, t := range things {
		best, near := -1, false
		for _, a := range t.Answers {
			la := strings.ToLower(a)
			d := editDistance(low, la)
			if best < 0 || d < best {
				best = d
			}
			starts := strings.HasPrefix(la, low)
			near = near || starts && (short || prefix) || !short && d <= most
		}
		if near {
			list = append(list, candidate{name: t.Name, dist: best})
		}
	}
	if short && len(list) > 3 {
		return nil
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].dist != list[j].dist {
			return list[i].dist < list[j].dist
		}
		return list[i].name < list[j].name
	})
	out := make([]string, 0, min(len(list), 3))
	for i := 0; i < len(list) && i < 3; i++ {
		out = append(out, list[i].name)
	}
	return out
}

// SuggestStrings returns at most three entries from known that typed may mean
// (docs/contributing/cli-spec.md 4.3) without aliases or long-word prefix
// matching.
func SuggestStrings(typed string, known []string) []string {
	if len(known) == 0 {
		return nil
	}
	things := make([]NamedSuggestion, len(known))
	for i, k := range known {
		things[i] = NamedSuggestion{Name: k, Answers: []string{k}}
	}
	return SuggestNamed(typed, things, false)
}

func suggestStrings(typed string, known []string) []string {
	return SuggestStrings(typed, known)
}

// editDistance is the Levenshtein distance between a and b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}
