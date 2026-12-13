package taint

import (
	"regexp"
	"sort"
	"strings"
)

// Link is one link in a text: its byte span, the URL as normalised for
// matching, and its host without a leading "www.". SchemeRelative marks a
// link written as //host/path, which a browser fetches over the page's own
// scheme.
type Link struct {
	Start, End     int
	URL            string
	Host           string
	SchemeRelative bool
}

// schemeRelRe matches a scheme-relative link, //host/path, at the start of the
// text or after a character that can open a link in Markdown or HTML. A
// browser reads \\host the same way. The "//" in "https://" follows a colon,
// so it is not matched again here.
var schemeRelRe = regexp.MustCompile(`(?i)(?:^|[\s("'<\[=])([/\\]{2}[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?::[0-9]+)?(?:/[^\s"'<>()\[\]{}` + "`" + `]*)?)`)

// Links returns the links in text, in order, with their byte spans, so a
// caller can rewrite the exact text of each one. It finds the same links
// Extract does (with a scheme, or starting with "www."), whatever Markdown or
// HTML surrounds them, plus scheme-relative links. Punctuation a sentence
// leaves after a link is not part of its span.
func Links(text string) []Link {
	var links []Link
	overlaps := func(start, end int) bool {
		for _, l := range links {
			if start < l.End && l.Start < end {
				return true
			}
		}
		return false
	}
	add := func(start, end int, raw, prefix string, rel bool) {
		trimmed := strings.TrimRight(raw, ".,;:!?")
		end -= len(raw) - len(trimmed)
		if end <= start || overlaps(start, end) {
			return
		}
		u, host := normaliseURL(prefix + trimmed)
		if host == "" {
			return
		}
		links = append(links, Link{Start: start, End: end, URL: u, Host: host, SchemeRelative: rel})
	}
	for _, m := range urlRe.FindAllStringIndex(text, -1) {
		add(m[0], m[1], text[m[0]:m[1]], "", false)
	}
	for _, m := range wwwRe.FindAllStringIndex(text, -1) {
		add(m[0], m[1], text[m[0]:m[1]], "http://", false)
	}
	for _, m := range schemeRelRe.FindAllStringSubmatchIndex(text, -1) {
		add(m[2], m[3], text[m[2]:m[3]], "https:", true)
	}
	sort.Slice(links, func(i, j int) bool { return links[i].Start < links[j].Start })
	return links
}

// RedactLinks replaces every link in text whose host is in hosts with
// replacement, and returns the result.
func RedactLinks(text string, hosts map[string]bool, replacement string) string {
	var b strings.Builder
	last := 0
	for _, l := range Links(text) {
		if !hosts[l.Host] {
			continue
		}
		b.WriteString(text[last:l.Start])
		b.WriteString(replacement)
		last = l.End
	}
	if last == 0 {
		return text
	}
	b.WriteString(text[last:])
	return b.String()
}
