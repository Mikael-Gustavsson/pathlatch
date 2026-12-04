// Package glob implements the path patterns used in Pathlatch rules.
//
// A pattern is an absolute, slash-separated path. Within a pattern:
//
//   - "*" matches any sequence of characters inside one path segment,
//   - "?" matches exactly one byte inside one path segment,
//   - "**" as a whole segment matches zero or more segments.
//
// There are no other special characters: brackets, braces and backslashes
// are matched literally. Matching is case-sensitive and byte-exact.
package glob

import (
	"errors"
	"fmt"
	"strings"
)

// Pattern is a compiled rule path.
type Pattern struct {
	raw  string
	segs []string
}

// Compile validates and compiles a pattern.
func Compile(p string) (*Pattern, error) {
	if p == "" {
		return nil, errors.New("empty path")
	}
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("path %q must be absolute (start with /)", p)
	}
	if p == "/" {
		return nil, errors.New("the root directory itself cannot be a rule; use /** to mean everything")
	}
	if strings.HasSuffix(p, "/") {
		return nil, fmt.Errorf("path %q must not end with /", p)
	}
	if strings.ContainsRune(p, 0) {
		return nil, fmt.Errorf("path %q contains a NUL byte", p)
	}
	segs := strings.Split(p[1:], "/")
	for _, s := range segs {
		switch {
		case s == "":
			return nil, fmt.Errorf("path %q contains an empty segment (double slash)", p)
		case s == "." || s == "..":
			return nil, fmt.Errorf("path %q contains a %q segment", p, s)
		case s != "**" && strings.Contains(s, "**"):
			return nil, fmt.Errorf("path %q: ** must be a whole path segment", p)
		}
	}
	return &Pattern{raw: p, segs: segs}, nil
}

// String returns the pattern as written.
func (p *Pattern) String() string { return p.raw }

// StaticPrefix returns the longest leading directory of the pattern that
// contains no wildcards, for example "/srv/data" for "/srv/data/*.md".
// For a pattern without wildcards it returns the pattern itself.
func (p *Pattern) StaticPrefix() string {
	var out []string
	for _, s := range p.segs {
		if hasWildcard(s) {
			break
		}
		out = append(out, s)
	}
	return "/" + strings.Join(out, "/")
}

// HasWildcard reports whether the pattern contains any wildcard.
func (p *Pattern) HasWildcard() bool {
	for _, s := range p.segs {
		if hasWildcard(s) {
			return true
		}
	}
	return false
}

// Match reports whether the clean absolute path name matches the pattern.
func (p *Pattern) Match(name string) bool {
	segs, ok := split(name)
	if !ok {
		return false
	}
	return matchSegs(p.segs, segs)
}

// CouldMatchBelow reports whether some path strictly below the directory dir
// could match the pattern. It is used to decide which directories are shown
// so that a user can navigate to the files their rules allow.
func (p *Pattern) CouldMatchBelow(dir string) bool {
	var segs []string
	if dir != "/" {
		var ok bool
		segs, ok = split(dir)
		if !ok {
			return false
		}
	}
	return prefixMatch(p.segs, segs)
}

func split(name string) ([]string, bool) {
	if !strings.HasPrefix(name, "/") || name == "/" {
		return nil, false
	}
	segs := strings.Split(name[1:], "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return nil, false
		}
	}
	return segs, true
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

func matchSegs(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			// Try every possible number of segments for **.
			for i := 0; i <= len(name); i++ {
				if matchSegs(pat[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 || !MatchSegment(pat[0], name[0]) {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

// prefixMatch reports whether dir (as segments) can be extended by at least
// one more segment into a path matching pat.
func prefixMatch(pat, dir []string) bool {
	if len(pat) == 0 {
		return false
	}
	if pat[0] == "**" {
		if len(pat) == 1 {
			return true // ** matches anything below
		}
		if prefixMatch(pat[1:], dir) {
			return true
		}
		if len(dir) > 0 {
			return prefixMatch(pat, dir[1:])
		}
		return false
	}
	if len(dir) == 0 {
		return true
	}
	if !MatchSegment(pat[0], dir[0]) {
		return false
	}
	return prefixMatch(pat[1:], dir[1:])
}

// MatchSegment matches one path segment against a segment pattern that may
// contain * and ?. It runs in O(len(pat)*len(s)) time with no recursion.
func MatchSegment(pat, s string) bool {
	px, sx := 0, 0
	starPx, starSx := -1, -1
	for sx < len(s) {
		if px < len(pat) {
			switch pat[px] {
			case '*':
				starPx, starSx = px, sx
				px++
				continue
			case '?':
				px++
				sx++
				continue
			default:
				if pat[px] == s[sx] {
					px++
					sx++
					continue
				}
			}
		}
		if starPx >= 0 {
			starSx++
			px, sx = starPx+1, starSx
			continue
		}
		return false
	}
	for px < len(pat) && pat[px] == '*' {
		px++
	}
	return px == len(pat)
}
