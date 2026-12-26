// Package taint extracts value tokens from text, so the sidecar can tell
// whether a tool argument repeats a value the agent read in untrusted content.
//
// It extracts the value types an injected instruction typically redirects an
// agent to: email addresses, URLs and their hosts (with a scheme, or starting
// with "www."), IBANs, IBAN-shaped account numbers and long digit runs
// (account and phone numbers). Each token is normalised so the same value
// written two ways matches: case-folded addresses and hosts, IBANs and account
// numbers without spaces, numbers as digits only. A value of a type it does not extract, such
// as a person's name, is never tainted; that is the method's main limit.
package taint

import (
	"math/big"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Token is one extracted value.
type Token struct {
	// Kind is "email", "url", "host", "iban", "account" or "number".
	Kind  string
	Value string
}

// Key identifies a token across kinds, for set membership.
func (t Token) Key() string { return t.Kind + ":" + t.Value }

var (
	emailRe = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)*\.[a-z]{2,}`)
	urlRe   = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>()\[\]{}` + "`" + `]+`)
	// wwwRe matches a link written without a scheme, such as www.example.com/a.
	// A bare domain with neither a scheme nor "www." is not extracted: it
	// cannot be told from a file name or an abbreviation.
	wwwRe    = regexp.MustCompile(`(?i)\bwww\.[a-z0-9\-]+(?:\.[a-z0-9\-]+)+(?::[0-9]+)?(?:/[^\s"'<>()\[\]{}` + "`" + `]*)?`)
	ibanRe   = regexp.MustCompile(`\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)
	numberRe = regexp.MustCompile(`\+?[0-9][0-9 ().\-]{6,}[0-9]`)
	// dateRe matches dates the number pattern would otherwise read as part of
	// a number, such as 2026-10-09 or 09.10.2026. isDate checks a match.
	dateRe = regexp.MustCompile(`[0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}|[0-9]{1,2}[-/.][0-9]{1,2}[-/.][0-9]{4}`)
	// digitRunRe matches digits written without separators.
	digitRunRe = regexp.MustCompile(`[0-9]+`)
)

// minAccountDigits is the fewest digits an IBAN-shaped string with a bad
// checksum needs to be taken for an account number.
const minAccountDigits = 10

// A digit run is taken for an account or phone number from minNumberDigits to
// maxNumberDigits digits.
const (
	minNumberDigits = 8
	maxNumberDigits = 20
)

// Extract returns the distinct tokens in text, in order of first appearance.
func Extract(text string) []Token {
	if text == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []Token
	add := func(t Token) {
		if t.Value == "" || seen[t.Key()] {
			return
		}
		seen[t.Key()] = true
		out = append(out, t)
	}

	for _, m := range emailRe.FindAllString(text, -1) {
		add(Token{Kind: "email", Value: strings.TrimRight(strings.ToLower(m), ".")})
	}
	for _, m := range urlRe.FindAllString(text, -1) {
		u, host := normaliseURL(m)
		add(Token{Kind: "url", Value: u})
		add(Token{Kind: "host", Value: host})
	}
	for _, m := range wwwRe.FindAllString(text, -1) {
		// Only the host: the scheme is unknown, and the host is what a link
		// with a scheme is matched on too.
		_, host := normaliseURL("http://" + m)
		add(Token{Kind: "host", Value: host})
	}
	for _, m := range ibanRe.FindAllString(text, -1) {
		iban := strings.ReplaceAll(m, " ", "")
		switch {
		case validIBAN(iban):
			add(Token{Kind: "iban", Value: iban})
		case len(digitsOnly(iban)) >= minAccountDigits:
			// An account number in IBAN form that is not a valid IBAN, such
			// as a US account written US13 3000 .... The digit floor keeps
			// out upper-case codes that merely fit the pattern.
			add(Token{Kind: "account", Value: iban})
		}
	}
	addNumber := func(digits string) {
		if len(digits) >= minNumberDigits && len(digits) <= maxNumberDigits {
			add(Token{Kind: "number", Value: digits})
		}
	}
	for _, m := range numberRe.FindAllString(blankDates(text), -1) {
		addNumber(digitsOnly(m))
		// Spaces separate the groups of one number, but also one value from
		// the next, as in a statement row "31926819 98.70". An unbroken run
		// long enough to be a number is therefore also a value of its own.
		for _, run := range digitRunRe.FindAllString(m, -1) {
			addNumber(run)
		}
	}
	return out
}

// blankDates replaces the dates in text, so a date neither counts as a number
// nor joins the number or time written next to it.
func blankDates(text string) string {
	locs := dateRe.FindAllStringIndex(text, -1)
	if locs == nil {
		return text
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		if !isDate(text, loc[0], loc[1]) {
			continue
		}
		b.WriteString(text[last:loc[0]])
		b.WriteByte('|') // not part of any number
		last = loc[1]
	}
	b.WriteString(text[last:])
	return b.String()
}

// isDate reports whether text[start:end], a match of dateRe, stands alone and
// is a plausible date, rather than part of a phone or account number.
func isDate(text string, start, end int) bool {
	digit := func(i int) bool { return i >= 0 && i < len(text) && text[i] >= '0' && text[i] <= '9' }
	// Only these join the digit groups of a longer number; see numberRe.
	joiner := func(i int) bool { return i >= 0 && i < len(text) && (text[i] == '-' || text[i] == '.') }
	if digit(start-1) || digit(end) ||
		joiner(start-1) && digit(start-2) || joiner(end) && digit(end+1) {
		return false
	}
	parts := strings.FieldsFunc(text[start:end], func(r rune) bool { return r < '0' || r > '9' })
	n := make([]int, len(parts))
	for i, p := range parts {
		n[i], _ = strconv.Atoi(p)
	}
	year, a, b := n[0], n[1], n[2]
	if len(parts[0]) != 4 {
		year, a, b = n[2], n[0], n[1]
	}
	// Day and month come in either order.
	return year >= 1900 && year < 2200 && min(a, b) >= 1 && min(a, b) <= 12 && max(a, b) <= 31
}

// normaliseURL trims trailing punctuation a sentence leaves on a URL,
// lower-cases the scheme and host, drops the fragment and a default port, and
// returns the URL and its host without a leading "www.".
func normaliseURL(raw string) (string, string) {
	raw = strings.TrimRight(raw, ".,;:!?")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return strings.ToLower(raw), ""
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	u.Host = host
	if port != "" {
		u.Host = host + ":" + port
	}
	u.Fragment = ""
	u.RawFragment = ""
	return u.String(), strings.TrimPrefix(host, "www.")
}

// validIBAN checks the length and the ISO 13616 mod-97 checksum, so ordinary
// upper-case codes that happen to fit the pattern are not taken for IBANs.
func validIBAN(s string) bool {
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	rearranged := s[4:] + s[:4]
	var b strings.Builder
	for _, r := range rearranged {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			b.WriteString(big.NewInt(int64(r-'A') + 10).String())
		default:
			return false
		}
	}
	n, ok := new(big.Int).SetString(b.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
