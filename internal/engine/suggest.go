package engine

import (
	"sort"
	"strings"
)

// suggestStrings returns at most three entries from known that typed may mean
// (docs/contributing/cli-spec.md 4.3). Case does not count. A word of one or
// two runes matches only a prefix, and returns none when more than three match.
// A longer word matches anything within one edit (up to four runes) or two
// edits. Nearest matches come first, then alphabetical order.
func suggestStrings(typed string, known []string) []string {
	if len(known) == 0 {
		return nil
	}
	low := strings.ToLower(typed)
	if low == "" {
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
	for _, k := range known {
		lk := strings.ToLower(k)
		d := editDistance(low, lk)
		starts := strings.HasPrefix(lk, low)
		if starts && short || !short && d <= most {
			list = append(list, candidate{name: k, dist: d})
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
	var out []string
	for i := 0; i < len(list) && i < 3; i++ {
		out = append(out, list[i].name)
	}
	return out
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
