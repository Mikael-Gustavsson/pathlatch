// Package archtest checks architectural rules that keep Pathlatch
// reviewable. The main one: only internal/fsguard touches served files, and
// only internal/fsguard and internal/config touch the filesystem at all.
package archtest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Packages allowed to call filesystem functions.
var allowed = map[string]bool{
	"internal/fsguard": true, // the served files
	"internal/config":  true, // configuration files, host key, log file
}

// Filesystem functions, by package. "*" means every function.
var banned = map[string]map[string]bool{
	"os": set("Open", "OpenFile", "Create", "ReadFile", "WriteFile", "Remove", "RemoveAll",
		"Rename", "Mkdir", "MkdirAll", "MkdirTemp", "CreateTemp", "Symlink", "Link", "Readlink",
		"Lstat", "Stat", "ReadDir", "Truncate", "Chmod", "Chown", "Lchown", "Chtimes", "DirFS", "Chdir"),
	"ioutil":   {"*": true},
	"filepath": set("Walk", "WalkDir", "EvalSymlinks", "Glob", "Abs"),
	"unix":     {"*": true},
	"syscall":  set("Open", "Openat", "Creat", "Unlink", "Rename", "Mkdir", "Symlink", "Link", "Stat", "Lstat", "Truncate"),
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// violations returns "file:line: pkg.Func" for every banned call in src.
func violations(filename string, src any) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, err
	}
	// Map local import names to package paths' last element.
	local := map[string]string{}
	for _, imp := range f.Imports {
		p := strings.Trim(imp.Path.Value, `"`)
		name := p[strings.LastIndex(p, "/")+1:]
		if imp.Name != nil {
			local[imp.Name.Name] = name
		} else {
			local[name] = name
		}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkg, ok := local[id.Name]
		if !ok {
			return true
		}
		if fns, ok := banned[pkg]; ok && (fns["*"] || fns[sel.Sel.Name]) {
			out = append(out, fset.Position(sel.Pos()).String()+": "+pkg+"."+sel.Sel.Name)
		}
		return true
	})
	return out, nil
}

func repoRoot(t *testing.T) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func TestOnlyFsguardTouchesTheFilesystem(t *testing.T) {
	root := repoRoot(t)
	checked := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); name == ".git" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if allowed[filepath.ToSlash(filepath.Dir(rel))] {
			return nil
		}
		checked++
		v, err := violations(p, nil)
		if err != nil {
			return err
		}
		for _, x := range v {
			t.Errorf("filesystem call outside fsguard/config: %s", x)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 5 {
		t.Fatalf("only %d files checked; is the repository layout right?", checked)
	}
}

func TestDetectorFindsViolations(t *testing.T) {
	src := `package x
import (
	"os"
	fp "path/filepath"
	"golang.org/x/sys/unix"
)
func f() {
	os.Open("/etc/passwd")
	fp.WalkDir("/", nil)
	unix.Openat2(0, "", nil)
	os.Getenv("HOME") // allowed
}`
	v, err := violations("x.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(v) != 3 {
		t.Errorf("found %d violations, want 3: %v", len(v), v)
	}
}
