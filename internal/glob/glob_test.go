package glob

import (
	"strings"
	"testing"
)

func TestCompileRejectsInvalid(t *testing.T) {
	bad := []string{
		"",
		"relative/path",
		"/",
		"/srv/data/",
		"/srv//data",
		"/srv/./data",
		"/srv/../etc/passwd",
		"/srv/a**b",
		"/srv/**x",
		"/srv/da\x00ta",
	}
	for _, p := range bad {
		if _, err := Compile(p); err == nil {
			t.Errorf("Compile(%q) succeeded, want error", p)
		}
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pat, name string
		want      bool
	}{
		// literal
		{"/srv/a.txt", "/srv/a.txt", true},
		{"/srv/a.txt", "/srv/a.txtx", false},
		{"/srv/a.txt", "/srv/A.txt", false}, // case-sensitive
		// * stays within one segment
		{"/srv/*.md", "/srv/notes.md", true},
		{"/srv/*.md", "/srv/.md", true},
		{"/srv/*.md", "/srv/sub/notes.md", false},
		{"/srv/*", "/srv/x", true},
		{"/srv/*", "/srv", false},
		// ?
		{"/srv/?.md", "/srv/a.md", true},
		{"/srv/?.md", "/srv/ab.md", false},
		{"/srv/?.md", "/srv/.md", false},
		// ** spans zero or more segments
		{"/srv/**", "/srv/a", true},
		{"/srv/**", "/srv/a/b/c", true},
		{"/srv/**", "/srv", true}, // zero segments
		{"/srv/**/*.log", "/srv/x.log", true},
		{"/srv/**/*.log", "/srv/a/b/x.log", true},
		{"/srv/**/*.log", "/srv/a/b/x.txt", false},
		{"/**", "/etc/passwd", true},
		// special characters other than * and ? are literal
		{"/srv/[ab].md", "/srv/[ab].md", true},
		{"/srv/[ab].md", "/srv/a.md", false},
		{"/srv/{a,b}", "/srv/a", false},
		// names that are not clean absolute paths never match
		{"/srv/**", "/srv/../etc/passwd", false},
		{"/srv/**", "srv/a", false},
		{"/srv/**", "/srv//a", false},
		// Unicode is byte-exact: no normalisation
		{"/srv/café", "/srv/café", false},
	}
	for _, c := range cases {
		p, err := Compile(c.pat)
		if err != nil {
			t.Fatalf("Compile(%q): %v", c.pat, err)
		}
		if got := p.Match(c.name); got != c.want {
			t.Errorf("%q.Match(%q) = %v, want %v", c.pat, c.name, got, c.want)
		}
	}
}

func TestCouldMatchBelow(t *testing.T) {
	cases := []struct {
		pat, dir string
		want     bool
	}{
		{"/srv/data/*.md", "/", true},
		{"/srv/data/*.md", "/srv", true},
		{"/srv/data/*.md", "/srv/data", true},
		{"/srv/data/*.md", "/srv/other", false},
		{"/srv/data/*.md", "/srv/data/sub", false},
		{"/srv/data/*.md", "/etc", false},
		{"/srv/*/notes.md", "/srv/projA", true},
		{"/srv/**", "/srv/a/b/c", true},
		{"/srv/**/x.log", "/srv/a/b", true},
		{"/srv/a.txt", "/srv/a.txt", false}, // the file itself, nothing below
	}
	for _, c := range cases {
		p, _ := Compile(c.pat)
		if got := p.CouldMatchBelow(c.dir); got != c.want {
			t.Errorf("%q.CouldMatchBelow(%q) = %v, want %v", c.pat, c.dir, got, c.want)
		}
	}
}

func TestStaticPrefix(t *testing.T) {
	cases := map[string]string{
		"/srv/data/*.md":   "/srv/data",
		"/srv/data/x.md":   "/srv/data/x.md",
		"/srv/**/a":        "/srv",
		"/*/x":             "/",
		"/srv/a?/b":        "/srv",
		"/srv/data/sub/**": "/srv/data/sub",
	}
	for pat, want := range cases {
		p, _ := Compile(pat)
		if got := p.StaticPrefix(); got != want {
			t.Errorf("%q.StaticPrefix() = %q, want %q", pat, got, want)
		}
	}
}

func TestMatchSegment(t *testing.T) {
	cases := []struct {
		pat, s string
		want   bool
	}{
		{"", "", true},
		{"", "a", false},
		{"*", "", true},
		{"*", "anything", true},
		{"a*b*c", "aXXbYYc", true},
		{"a*b*c", "aXXbYY", false},
		{"*.tar.gz", "x.tar.gz", true},
		{"*.tar.gz", "x.tar.gzz", false},
		{"??", "ab", true},
		{"??", "a", false},
		{"**", "x", true}, // within a segment ** behaves like *
	}
	for _, c := range cases {
		if got := MatchSegment(c.pat, c.s); got != c.want {
			t.Errorf("MatchSegment(%q, %q) = %v, want %v", c.pat, c.s, got, c.want)
		}
	}
}

// A literal pattern (no wildcards) must match exactly one path: itself.
func FuzzLiteralMatchesOnlyItself(f *testing.F) {
	f.Add("/srv/a.txt", "/srv/a.txt")
	f.Add("/srv/a.txt", "/srv/b.txt")
	f.Fuzz(func(t *testing.T, pat, name string) {
		if strings.ContainsAny(pat, "*?") {
			return
		}
		p, err := Compile(pat)
		if err != nil {
			return
		}
		if p.Match(name) != (pat == name) {
			t.Fatalf("literal %q vs %q: Match=%v", pat, name, p.Match(name))
		}
	})
}

// Matching must never panic, and a path containing ".." or "." segments
// must never match anything.
func FuzzMatchNoPanicNoDotDot(f *testing.F) {
	f.Add("/srv/**", "/srv/a/../b")
	f.Add("/srv/*/x", "/srv/./x")
	f.Add("/a/**/b/**/c", "/a/b/c")
	f.Fuzz(func(t *testing.T, pat, name string) {
		if len(pat) > 64 || len(name) > 128 {
			return
		}
		p, err := Compile(pat)
		if err != nil {
			return
		}
		got := p.Match(name)
		if got && (strings.Contains(name, "/../") || strings.HasSuffix(name, "/..") ||
			strings.Contains(name, "/./") || strings.HasSuffix(name, "/.") || strings.Contains(name, "//")) {
			t.Fatalf("%q matched unclean path %q", pat, name)
		}
		_ = p.CouldMatchBelow(name)
		// Covers is Match on name or on one of its parent directories,
		// and like Match never accepts an unclean path.
		_, clean := split(name)
		want := false
		for n := name; clean; n = n[:strings.LastIndex(n, "/")] {
			if p.Match(n) {
				want = true
				break
			}
			if strings.LastIndex(n, "/") <= 0 {
				break
			}
		}
		if got := p.Covers(name); got != want {
			t.Fatalf("Covers(%q, %q) = %v, want %v", pat, name, got, want)
		}
	})
}

// F-08 (review 2026-12-04): a wildcard in a directory part makes directory
// names visible that may lead to nothing allowed.
func TestWildcardDir(t *testing.T) {
	for p, want := range map[string]bool{
		"/data/*/public/**":   true,
		"/a/**/x.md":          true,
		"/a/p?/x.md":          true,
		"/srv/data/public/**": false,
		"/a/*.md":             false,
		"/a/b/c.md":           false,
	} {
		if got := MustCompile(t, p).WildcardDir(); got != want {
			t.Errorf("%s: WildcardDir = %v, want %v", p, got, want)
		}
	}
}

func MustCompile(t *testing.T, p string) *Pattern {
	t.Helper()
	pat, err := Compile(p)
	if err != nil {
		t.Fatal(err)
	}
	return pat
}

// F-01 (review 2026-12-04_2): a deny rule naming a directory covers what is
// in it.
func TestCovers(t *testing.T) {
	cases := []struct {
		pat, name string
		want      bool
	}{
		{"/srv/data/hr", "/srv/data/hr", true},
		{"/srv/data/hr", "/srv/data/hr/a.csv", true},
		{"/srv/data/hr", "/srv/data/hr/x/y/z", true},
		{"/srv/data/hr", "/srv/data/hrx/a.csv", false},
		{"/srv/data/hr", "/srv/data/hr.csv", false},
		{"/srv/data/hr", "/srv/data", false},
		{"/srv/data/hr", "/srv/other/hr/a", false},
		{"/srv/*/private", "/srv/team/private/a/b", true},
		{"/srv/*/private", "/srv/team/public/a", false},
		{"/srv/**/tmp", "/srv/a/b/tmp/c", true},
		{"/srv/**", "/srv", true},
		{"/srv/*.md", "/srv/x.md/inner.txt", true},
		{"/srv/*.md", "/srv/x.txt", false},
		{"/srv/a", "/srv/a/../b", false},
	}
	for _, c := range cases {
		p, err := Compile(c.pat)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Covers(c.name); got != c.want {
			t.Errorf("Covers(%q, %q) = %v, want %v", c.pat, c.name, got, c.want)
		}
	}
}
