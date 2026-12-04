package config

import (
	"bufio"
	"bytes"
	"strings"

	"github.com/Mikael-Gustavsson/pathlatch/internal/glob"
)

// Perm is the permission a rule grants or, for Deny, takes away.
type Perm int

// Permissions, ordered from weakest to strongest grant. Deny is separate:
// it always wins over every grant.
const (
	PermNone Perm = iota
	PermRead
	PermAppend
	PermWrite
	PermDeny
)

func (p Perm) String() string {
	switch p {
	case PermRead:
		return "read"
	case PermAppend:
		return "append"
	case PermWrite:
		return "write"
	case PermDeny:
		return "deny"
	default:
		return "none"
	}
}

// ParsePerm parses a permission word as written in the rules file.
func ParsePerm(s string) (Perm, bool) {
	switch s {
	case "read":
		return PermRead, true
	case "append":
		return PermAppend, true
	case "write":
		return PermWrite, true
	case "deny":
		return PermDeny, true
	}
	return PermNone, false
}

// Rule is one line of the rules file.
type Rule struct {
	Perm    Perm
	Pattern *glob.Pattern
	Line    int
}

// Rules holds every rule, grouped by identity.
type Rules struct {
	File       string
	ByIdentity map[string][]Rule
	// SectionLine records the line of each identity's section header.
	SectionLine map[string]int
	// SecurityKeyLine records, for each identity whose section says
	// "require security-key", the line that says so.
	SecurityKeyLine map[string]int
}

// RequiresSecurityKey reports whether identity id may log in with FIDO2
// security keys (sk-...) only.
func (r *Rules) RequiresSecurityKey(id string) bool {
	if r == nil {
		return false
	}
	_, ok := r.SecurityKeyLine[id]
	return ok
}

// ParseRules parses a rules file. name is used in error messages.
//
// Format:
//
//	# comment
//	[identity]
//	read    /srv/data/public/**
//	write   /srv/data/projects/*.md
//	append  /srv/data/logs/*.log
//	deny    /srv/data/projects/internal-*.md
//	require security-key
//
// "require security-key" lets the identity log in with FIDO2 security
// keys only. The path is everything after the permission word, with surrounding
// whitespace removed, so paths may contain spaces.
func ParseRules(name string, data []byte) (*Rules, error) {
	r := &Rules{File: name, ByIdentity: map[string][]Rule{}, SectionLine: map[string]int{}, SecurityKeyLine: map[string]int{}}
	el := &errList{file: name}
	current := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				el.add(lineNo, "section header must look like [identity]")
				current = ""
				continue
			}
			id := strings.TrimSpace(line[1 : len(line)-1])
			if !ValidIdentity(id) {
				el.add(lineNo, "invalid identity name %q (use lowercase letters, digits, '.', '_' and '-')", id)
				current = ""
				continue
			}
			if first, dup := r.SectionLine[id]; dup {
				el.add(lineNo, "section [%s] appears twice (first on line %d)", id, first)
				current = ""
				continue
			}
			r.SectionLine[id] = lineNo
			r.ByIdentity[id] = nil
			current = id
			continue
		}
		word, rest := line, ""
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			word, rest = line[:i], line[i+1:]
		}
		if word == "require" {
			switch {
			case strings.TrimSpace(rest) != "security-key":
				el.add(lineNo, "unknown requirement %q (use: require security-key)", strings.TrimSpace(rest))
			case current == "":
				el.add(lineNo, "require outside any [identity] section")
			default:
				r.SecurityKeyLine[current] = lineNo
			}
			continue
		}
		perm, ok := ParsePerm(word)
		if !ok {
			el.add(lineNo, "unknown permission %q (use read, write, append or deny)", word)
			continue
		}
		path := strings.TrimSpace(rest)
		if path == "" {
			el.add(lineNo, "%s rule is missing a path", word)
			continue
		}
		pat, err := glob.Compile(path)
		if err != nil {
			el.add(lineNo, "%v", err)
			continue
		}
		if current == "" {
			el.add(lineNo, "rule outside any [identity] section")
			continue
		}
		r.ByIdentity[current] = append(r.ByIdentity[current], Rule{Perm: perm, Pattern: pat, Line: lineNo})
	}
	if err := sc.Err(); err != nil {
		el.add(lineNo+1, "read error: %v", err)
	}
	if err := el.err(); err != nil {
		return nil, err
	}
	return r, nil
}
