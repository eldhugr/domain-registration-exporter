package prober

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NormalizeStatus converts registry status values to EPP-style camel case.
// RDAP servers return the RFC 8056 forms ("client transfer prohibited"),
// WHOIS servers return either EPP codes ("clientTransferProhibited"), often
// with a trailing ICANN URL, or registry-specific single words ("ok",
// "active"). Multi-word values are camel-cased; single words keep their
// casing when they already contain an upper-case letter.
func NormalizeStatus(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t"); i > 0 && strings.Contains(s[i:], "://") {
		s = s[:i]
	}
	words := strings.Fields(s)
	if len(words) == 0 {
		return "unknown"
	}
	if len(words) == 1 {
		w := words[0]
		if first, _ := utf8.DecodeRuneInString(w); unicode.IsLower(first) && strings.ToLower(w) != w {
			return w
		}
		return strings.ToLower(w)
	}
	var b strings.Builder
	b.WriteString(strings.ToLower(words[0]))
	for _, w := range words[1:] {
		// Split on the rune, not the byte: a status word may start with a
		// multi-byte rune, and w[:1]/w[1:] would cut it in half.
		first, size := utf8.DecodeRuneInString(w)
		b.WriteString(strings.ToUpper(string(first)))
		b.WriteString(strings.ToLower(w[size:]))
	}
	return b.String()
}

func dedupeSorted(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}
