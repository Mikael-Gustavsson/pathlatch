package policy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
)

const rulesSrc = `
[anna]
read    /srv/data/public/**
write   /srv/data/projects/*.md
append  /srv/data/logs/*.log
read    /srv/data/logs/*.log
deny    /srv/data/projects/internal-*.md
deny    /srv/data/public/secret/**
read    /srv/data/projects/*.md

[bertil]
read    /srv/data/projects/*.md
`

func engine(t *testing.T) *Engine {
	t.Helper()
	r, err := config.ParseRules("rules", []byte(rulesSrc))
	if err != nil {
		t.Fatal(err)
	}
	return New(r)
}

func TestCheck(t *testing.T) {
	e := engine(t)
	cases := []struct {
		id, path string
		op       Op
		allowed  bool
		line     int // 0: no rule
	}{
		// default deny
		{"anna", "/etc/passwd", OpRead, false, 0},
		{"anna", "/srv/data/other.txt", OpRead, false, 0},
		{"nobody", "/srv/data/public/a.txt", OpRead, false, 0},
		// read
		{"anna", "/srv/data/public/a.txt", OpRead, true, 3},
		{"anna", "/srv/data/public/deep/b.txt", OpRead, true, 3},
		{"anna", "/srv/data/public/a.txt", OpAppend, false, 3},
		{"anna", "/srv/data/public/a.txt", OpWrite, false, 3},
		// write implies read and append; strongest grant wins over a later read
		{"anna", "/srv/data/projects/plan.md", OpRead, true, 4},
		{"anna", "/srv/data/projects/plan.md", OpAppend, true, 4},
		{"anna", "/srv/data/projects/plan.md", OpWrite, true, 4},
		// append implies read but not write, even with an extra read rule
		{"anna", "/srv/data/logs/x.log", OpRead, true, 5},
		{"anna", "/srv/data/logs/x.log", OpAppend, true, 5},
		{"anna", "/srv/data/logs/x.log", OpWrite, false, 5},
		// deny wins over every grant, whatever the order in the file
		{"anna", "/srv/data/projects/internal-plan.md", OpRead, false, 7},
		{"anna", "/srv/data/public/secret/key.txt", OpRead, false, 8},
		// rules are per identity
		{"bertil", "/srv/data/projects/plan.md", OpRead, true, 12},
		{"bertil", "/srv/data/projects/plan.md", OpWrite, false, 12},
		{"bertil", "/srv/data/public/a.txt", OpRead, false, 0},
	}
	for _, c := range cases {
		d := e.Check(c.id, c.path, c.op)
		if d.Allowed != c.allowed {
			t.Errorf("%s %s %s: allowed=%v want %v (%s)", c.id, c.op, c.path, d.Allowed, c.allowed, d.Reason)
		}
		line := 0
		if d.Rule != nil {
			line = d.Rule.Line
		}
		if line != c.line {
			t.Errorf("%s %s %s: decided by line %d, want %d", c.id, c.op, c.path, line, c.line)
		}
		if d.Reason == "" {
			t.Errorf("%s %s %s: empty reason", c.id, c.op, c.path)
		}
	}
}

func TestReasons(t *testing.T) {
	e := engine(t)
	if r := e.Check("anna", "/x", OpRead).Reason; r != "no rule matches" {
		t.Errorf("reason = %q", r)
	}
	if r := e.Check("anna", "/srv/data/projects/internal-a.md", OpRead).Reason; !strings.Contains(r, "deny rule on line 7") {
		t.Errorf("reason = %q", r)
	}
	if r := e.Check("anna", "/srv/data/logs/a.log", OpWrite).Reason; !strings.Contains(r, "does not allow write") {
		t.Errorf("reason = %q", r)
	}
}

func TestDirVisible(t *testing.T) {
	e := engine(t)
	cases := map[string]bool{
		"/":                       true,
		"/srv":                    true,
		"/srv/data":               true,
		"/srv/data/projects":      true,
		"/srv/data/public/deep":   true,
		"/srv/data/public/secret": false, // fully denied
		"/srv/data/projects/sub":  false, // *.md does not reach below
		"/etc":                    false,
		"/srv/other":              false,
	}
	for dir, want := range cases {
		if got := e.DirVisible("anna", dir); got != want {
			t.Errorf("DirVisible(anna, %q) = %v, want %v", dir, got, want)
		}
	}
	if e.DirVisible("nobody", "/srv") {
		t.Error("identity without rules sees directories")
	}
}

func TestRootsAndStartDir(t *testing.T) {
	e := engine(t)
	got := e.Roots("anna")
	want := []string{"/srv/data/logs", "/srv/data/projects", "/srv/data/public"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Roots = %v, want %v", got, want)
	}
	if s := e.StartDir("anna"); s != "/srv/data" {
		t.Errorf("StartDir(anna) = %q", s)
	}
	if s := e.StartDir("bertil"); s != "/srv/data/projects" {
		t.Errorf("StartDir(bertil) = %q", s)
	}
	if s := e.StartDir("nobody"); s != "/" {
		t.Errorf("StartDir(nobody) = %q", s)
	}
	r, _ := config.ParseRules("r", []byte("[x]\nread /srv/one/file.txt\n"))
	if s := New(r).StartDir("x"); s != "/srv/one" {
		t.Errorf("StartDir for literal file = %q", s)
	}
	r, _ = config.ParseRules("r", []byte("[x]\nread /**\nread /srv/a/*\n"))
	if got := New(r).Roots("x"); !reflect.DeepEqual(got, []string{"/"}) {
		t.Errorf("Roots with /** = %v", got)
	}
}

func TestNilEngineDeniesEverything(t *testing.T) {
	var e *Engine
	if e.Check("anna", "/srv/a", OpRead).Allowed || e.DirVisible("anna", "/") {
		t.Error("nil engine allowed access")
	}
}

// PL-07: Pathlatch's own files are never served, whatever the rules say.
func TestProtectedPathsAlwaysDenied(t *testing.T) {
	r, err := config.ParseRules("rules", []byte("[admin]\nwrite /**\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := New(r).Protect("/etc/pathlatch/keys", "/var/lib/pathlatch/host_ed25519_key")
	for _, p := range []string{"/etc/pathlatch/keys", "/var/lib/pathlatch/host_ed25519_key"} {
		for _, op := range []Op{OpRead, OpAppend, OpWrite} {
			if d := e.Check("admin", p, op); d.Allowed || !strings.Contains(d.Reason, "never served") {
				t.Errorf("%s %s: %+v", op, p, d)
			}
		}
	}
	if d := e.Check("admin", "/etc/pathlatch/other", OpWrite); !d.Allowed {
		t.Errorf("unprotected file refused: %+v", d)
	}
	if d := New(r).Check("admin", "/etc/pathlatch/keys", OpRead); !d.Allowed {
		t.Errorf("Protect changed the original engine: %+v", d)
	}
}

// PL-07: a protected directory is denied as a whole, including files
// created in it later, and is not shown.
func TestProtectedDirsAlwaysDenied(t *testing.T) {
	r, err := config.ParseRules("rules", []byte("[admin]\nwrite /**\n"))
	if err != nil {
		t.Fatal(err)
	}
	e := New(r).ProtectDirs("/etc/pathlatch")
	for _, p := range []string{"/etc/pathlatch/keys", "/etc/pathlatch/new/file", "/etc/pathlatch"} {
		if d := e.Check("admin", p, OpRead); d.Allowed || !strings.Contains(d.Reason, "never served") {
			t.Errorf("read %s: %+v", p, d)
		}
	}
	if e.DirVisible("admin", "/etc/pathlatch") || e.DirVisible("admin", "/etc/pathlatch/sub") {
		t.Error("protected directory shown")
	}
	if d := e.Check("admin", "/etc/pathlatch2/x", OpRead); !d.Allowed {
		t.Errorf("sibling directory refused: %+v", d)
	}
	if !e.DirVisible("admin", "/etc") {
		t.Error("parent of a protected directory hidden")
	}
}

// TestDenyDirectoryCoversContents is review finding F-01 (2026-12-04_2): a
// deny rule naming a directory, without "/**", must also deny everything in
// it, and hide the directory, even when a broader grant matches the files.
func TestDenyDirectoryCoversContents(t *testing.T) {
	r, err := config.ParseRules("rules", []byte(`
[anna]
read    /srv/data/**
write   /srv/data/shared/**
deny    /srv/data/hr
deny    /srv/data/shared/*/private
`))
	if err != nil {
		t.Fatal(err)
	}
	e := New(r)
	cases := []struct {
		path    string
		op      Op
		allowed bool
	}{
		{"/srv/data/hr", OpRead, false},
		{"/srv/data/hr/patient.csv", OpRead, false},
		{"/srv/data/hr/2026/salaries.csv", OpRead, false},
		{"/srv/data/shared/team/private/notes.md", OpWrite, false},
		{"/srv/data/shared/team/private/sub/notes.md", OpRead, false},
		// only the named directory: siblings and look-alike names stay allowed
		{"/srv/data/hr.txt", OpRead, true},
		{"/srv/data/hrx/a.csv", OpRead, true},
		{"/srv/data/other/hr/a.csv", OpRead, true},
		{"/srv/data/shared/team/public/notes.md", OpWrite, true},
	}
	for _, c := range cases {
		d := e.Check("anna", c.path, c.op)
		if d.Allowed != c.allowed {
			t.Errorf("%s %s: allowed=%v want %v (%s)", c.op, c.path, d.Allowed, c.allowed, d.Reason)
		}
		if !c.allowed && (d.Rule == nil || d.Rule.Perm != config.PermDeny) {
			t.Errorf("%s %s: not decided by a deny rule (%s)", c.op, c.path, d.Reason)
		}
	}
	for dir, want := range map[string]bool{
		"/srv/data":                     true,
		"/srv/data/hr":                  false,
		"/srv/data/hr/2026":             false,
		"/srv/data/shared/team/private": false,
		"/srv/data/shared/team/public":  true,
		"/srv/data/other/hr":            true,
	} {
		if got := e.DirVisible("anna", dir); got != want {
			t.Errorf("DirVisible(anna, %q) = %v, want %v", dir, got, want)
		}
	}
}
