// Package policy is Pathlatch's rules engine. It answers one question —
// may this identity perform this operation on this path? — and explains its
// answer. It never touches the filesystem: callers must pass the fully
// resolved, clean absolute path of the file in question.
package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
)

// Op is a file operation that needs a permission.
type Op int

// Operations, each requiring the permission of the same name (or stronger).
const (
	OpRead Op = iota + 1
	OpAppend
	OpWrite
)

func (o Op) String() string {
	switch o {
	case OpRead:
		return "read"
	case OpAppend:
		return "append"
	case OpWrite:
		return "write"
	}
	return "unknown"
}

func (o Op) required() config.Perm {
	switch o {
	case OpRead:
		return config.PermRead
	case OpAppend:
		return config.PermAppend
	case OpWrite:
		return config.PermWrite
	}
	return config.PermDeny // unknown operations can never be satisfied
}

// Decision is the engine's answer, with enough detail to explain it.
type Decision struct {
	Allowed bool
	// Granted is the effective permission on the path: PermNone when no
	// rule matches, PermDeny when a deny rule matches.
	Granted config.Perm
	// Rule is the rule that decided the outcome, or nil when no rule matched.
	Rule   *config.Rule
	Reason string
}

// Engine evaluates rules. It is safe for concurrent use and immutable;
// reloading the configuration means building a new Engine.
type Engine struct {
	rules         *config.Rules
	protected     map[string]bool
	protectedDirs []string
}

// New builds an engine over parsed rules.
func New(r *config.Rules) *Engine { return &Engine{rules: r} }

// RequiresSecurityKey reports whether identity may log in with FIDO2
// security keys only.
func (e *Engine) RequiresSecurityKey(identity string) bool {
	return e.rules.RequiresSecurityKey(identity)
}

// protectedRule is the decision for a protected path. Line 0 marks it as
// built in.
var protectedRule = &config.Rule{Perm: config.PermDeny}

// Protect returns an engine that denies every identity every access to the
// given clean absolute paths, ahead of all rules. It is used for
// Pathlatch's own files (config.ProtectedPaths).
func (e *Engine) Protect(paths ...string) *Engine {
	n := e.clone()
	for _, p := range paths {
		n.protected[p] = true
	}
	return n
}

// ProtectDirs returns an engine that also denies everything in the given
// clean absolute directories, the directories themselves included, and
// never shows them. It is used for the directories holding Pathlatch's
// configuration and host key (config.ProtectedDirs).
func (e *Engine) ProtectDirs(dirs ...string) *Engine {
	n := e.clone()
	n.protectedDirs = append(n.protectedDirs, dirs...)
	return n
}

func (e *Engine) clone() *Engine {
	n := &Engine{rules: e.rules, protected: map[string]bool{}, protectedDirs: append([]string(nil), e.protectedDirs...)}
	for p := range e.protected {
		n.protected[p] = true
	}
	return n
}

// isProtected reports whether path is a protected file or lies in a
// protected directory.
func (e *Engine) isProtected(path string) bool {
	if e.protected[path] {
		return true
	}
	for _, d := range e.protectedDirs {
		if path == d || d == "/" || strings.HasPrefix(path, d+"/") {
			return true
		}
	}
	return false
}

// Effective returns the permission the identity has on path, and the rule
// that grants or denies it. Semantics:
//
//  1. anything that matches no rule is denied;
//  2. a matching deny rule always wins; a deny rule also matches
//     everything inside a directory it matches;
//  3. otherwise the strongest matching grant applies (write > append > read).
func (e *Engine) Effective(identity, path string) (config.Perm, *config.Rule) {
	if e == nil || e.rules == nil {
		return config.PermNone, nil
	}
	if e.isProtected(path) {
		return config.PermDeny, protectedRule
	}
	best := config.PermNone
	var bestRule *config.Rule
	rules := e.rules.ByIdentity[identity]
	for i := range rules {
		r := &rules[i]
		if r.Perm == config.PermDeny {
			if r.Pattern.Covers(path) {
				return config.PermDeny, r
			}
			continue
		}
		if !r.Pattern.Match(path) {
			continue
		}
		if r.Perm > best {
			best, bestRule = r.Perm, r
		}
	}
	return best, bestRule
}

// Check decides whether identity may perform op on path.
func (e *Engine) Check(identity, path string, op Op) Decision {
	granted, rule := e.Effective(identity, path)
	d := Decision{Granted: granted, Rule: rule}
	switch {
	case rule == protectedRule:
		d.Reason = "Pathlatch's own configuration, host key or log file: never served"
	case granted == config.PermDeny:
		d.Reason = fmt.Sprintf("denied by deny rule on line %d (%s)", rule.Line, rule.Pattern)
	case granted == config.PermNone:
		d.Reason = "no rule matches"
	case granted >= op.required():
		d.Allowed = true
		d.Reason = fmt.Sprintf("allowed by %s rule on line %d (%s)", granted, rule.Line, rule.Pattern)
	default:
		d.Reason = fmt.Sprintf("%s rule on line %d (%s) does not allow %s", granted, rule.Line, rule.Pattern, op)
	}
	return d
}

// DirVisible reports whether directory dir should be shown to identity:
// true when some grant could match a path below it and no deny rule
// matches the directory or a directory above it.
func (e *Engine) DirVisible(identity, dir string) bool {
	if e == nil || e.rules == nil || e.isProtected(dir) {
		return false
	}
	rules := e.rules.ByIdentity[identity]
	for i := range rules {
		r := &rules[i]
		if r.Perm == config.PermDeny && r.Pattern.Covers(dir) {
			return false
		}
	}
	for i := range rules {
		r := &rules[i]
		if r.Perm != config.PermDeny && r.Pattern.CouldMatchBelow(dir) {
			return true
		}
	}
	return false
}

// Roots returns the distinct static prefixes of identity's grant rules,
// sorted, with any prefix that lies inside another removed. Walking these
// directories visits every file a grant could match.
func (e *Engine) Roots(identity string) []string {
	if e == nil || e.rules == nil {
		return nil
	}
	var prefixes []string
	for _, r := range e.rules.ByIdentity[identity] {
		if r.Perm != config.PermDeny {
			prefixes = append(prefixes, r.Pattern.StaticPrefix())
		}
	}
	sort.Strings(prefixes)
	var out []string
	for _, p := range prefixes {
		if len(out) > 0 {
			last := out[len(out)-1]
			if p == last || last == "/" || strings.HasPrefix(p, last+"/") {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// AllRoots returns the static prefixes of every identity's grant rules,
// as Roots does for one.
func (e *Engine) AllRoots() []string {
	if e == nil || e.rules == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for id := range e.rules.ByIdentity {
		for _, r := range e.Roots(id) {
			if !seen[r] {
				seen[r] = true
				out = append(out, r)
			}
		}
	}
	sort.Strings(out)
	return out
}

// StartDir returns the directory an SFTP session starts in: the deepest
// directory shared by all of identity's grant rules, or "/".
func (e *Engine) StartDir(identity string) string {
	roots := e.Roots(identity)
	if len(roots) == 0 {
		return "/"
	}
	common := strings.Split(strings.TrimPrefix(dirOf(roots[0], e, identity), "/"), "/")
	for _, r := range roots[1:] {
		segs := strings.Split(strings.TrimPrefix(dirOf(r, e, identity), "/"), "/")
		n := 0
		for n < len(common) && n < len(segs) && common[n] == segs[n] {
			n++
		}
		common = common[:n]
	}
	if len(common) == 0 || (len(common) == 1 && common[0] == "") {
		return "/"
	}
	return "/" + strings.Join(common, "/")
}

// dirOf returns root itself if it is the static prefix of a wildcard rule
// (a directory), or its parent if root is a literal file rule.
func dirOf(root string, e *Engine, identity string) string {
	for _, r := range e.rules.ByIdentity[identity] {
		if r.Perm != config.PermDeny && !r.Pattern.HasWildcard() && r.Pattern.String() == root {
			i := strings.LastIndex(root, "/")
			if i <= 0 {
				return "/"
			}
			return root[:i]
		}
	}
	return root
}
