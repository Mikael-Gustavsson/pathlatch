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

// WildcardDir reports whether a directory part of the pattern (any
// segment but the last) has a wildcard, as in /data/*/public/** or
// /a/**/x.md. Such a rule makes the names of every directory it could lead
// through visible, also where nothing below matches.
func (p *Pattern) WildcardDir() bool {
	for _, s := range p.segs[:len(p.segs)-1] {
		if hasWildcard(s) {
			return true
		}
	}
	return false
}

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

// Covers reports whether name, or a directory above it, matches the
// pattern. A deny rule uses it, so that denying a directory denies
// everything in it.
func (p *Pattern) Covers(name string) bool {
	segs, ok := split(name)
	if !ok {
		return false
	}
	states := make([]bool, len(p.segs)+1)
	states[0] = true
	closeOver(p.segs, states)
	next := make([]bool, len(p.segs)+1)
	for _, s := range segs {
		clear(next)
		alive := false
		for i, on := range states[:len(p.segs)] {
			if !on {
				continue
			}
			if p.segs[i] == "**" {
				next[i] = true
				alive = true
			} else if MatchSegment(p.segs[i], s) {
				next[i+1] = true
				alive = true
			}
		}
		if !alive {
			return false
		}
		closeOver(p.segs, next)
		if next[len(p.segs)] {
			return true
		}
		states, next = next, states
	}
	return false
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

// run feeds the segments of name through the pattern and returns the set of
// pattern positions reachable afterwards: state i means "pat[:i] has
// matched all of name". It simulates the pattern as a state machine instead
// of backtracking, so it takes O(len(pat)*len(name)) segment comparisons
// however many "**" the pattern has.
func run(pat, name []string) []bool {
	cur := make([]bool, len(pat)+1)
	next := make([]bool, len(pat)+1)
	cur[0] = true
	closeOver(pat, cur)
	for _, s := range name {
		clear(next)
		alive := false
		for i, on := range cur[:len(pat)] {
			if !on {
				continue
			}
			if pat[i] == "**" {
				next[i] = true // ** consumes this segment and may take more
				alive = true
			} else if MatchSegment(pat[i], s) {
				next[i+1] = true
				alive = true
			}
		}
		if !alive {
			clear(next)
			return next
		}
		closeOver(pat, next)
		cur, next = next, cur
	}
	return cur
}

// closeOver adds the states reachable without consuming a segment: "**"
// may match zero segments.
func closeOver(pat []string, states []bool) {
	for i := range pat {
		if states[i] && pat[i] == "**" {
			states[i+1] = true
		}
	}
}

func matchSegs(pat, name []string) bool {
	return run(pat, name)[len(pat)]
}

// prefixMatch reports whether dir (as segments) can be extended by at least
// one more segment into a path matching pat: some state other than the
// final one is reachable, and every remaining pattern segment can match
// some name.
func prefixMatch(pat, dir []string) bool {
	states := run(pat, dir)
	for _, on := range states[:len(pat)] {
		if on {
			return true
		}
	}
	return false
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
