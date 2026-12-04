package fsguard

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// tree builds this layout under a fresh temp dir and returns its real path:
//
//	public/a.txt, public/deep/b.txt
//	public/link-to-plan   -> ../projects/plan.md   (allowed target)
//	public/link-to-secret -> ../secret/personal.csv (forbidden target)
//	public/dirlink        -> ../secret              (forbidden directory)
//	projects/plan.md, projects/internal-x.md, projects/sub/c.md
//	logs/app.log
//	secret/personal.csv
func tree(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"public/a.txt":           "public a",
		"public/deep/b.txt":      "public b",
		"projects/plan.md":       "plan",
		"projects/internal-x.md": "internal",
		"projects/sub/c.md":      "c",
		"logs/app.log":           "line1\n",
		"secret/personal.csv":    "name,ssn\n",
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"public/link-to-plan":   "../projects/plan.md",
		"public/link-to-secret": "../secret/personal.csv",
		"public/dirlink":        "../secret",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func guardFor(t *testing.T, root string) *Guard {
	t.Helper()
	src := strings.ReplaceAll(`
[anna]
read   ROOT/public/**
write  ROOT/projects/*.md
deny   ROOT/projects/internal-*.md
append ROOT/logs/*.log
`, "ROOT", root)
	r, err := config.ParseRules("rules", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return New(policy.New(r))
}

// bothModes runs f with openat2 and with the /proc fallback.
func bothModes(t *testing.T, f func(t *testing.T)) {
	t.Run("openat2", func(t *testing.T) { f(t) })
	t.Run("fallback", func(t *testing.T) {
		forceFallback.Store(true)
		defer forceFallback.Store(false)
		f(t)
	})
}

func readAll(t *testing.T, g *Guard, p string) (string, error) {
	t.Helper()
	f, _, err := g.OpenRead("anna", p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

func TestOpenRead(t *testing.T) {
	bothModes(t, func(t *testing.T) {
		root := tree(t)
		g := guardFor(t, root)
		if got, err := readAll(t, g, root+"/public/a.txt"); err != nil || got != "public a" {
			t.Fatalf("allowed read: %q, %v", got, err)
		}
		if got, err := readAll(t, g, root+"/projects/plan.md"); err != nil || got != "plan" {
			t.Fatalf("write implies read: %q, %v", got, err)
		}
		denied := []string{
			root + "/secret/personal.csv",                   // no rule
			root + "/public/../secret/personal.csv",         // .. traversal
			root + "/public/deep/../../secret/personal.csv", // deeper traversal
			root + "/public/link-to-secret",                 // symlink escape
			root + "/public/dirlink/personal.csv",           // directory symlink escape
			root + "/projects/internal-x.md",                // deny rule
			"/etc/passwd",
		}
		for _, p := range denied {
			if _, err := readAll(t, g, p); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("read %s: err = %v, want permission denied", p, err)
			}
		}
		// A symlink whose target is allowed is followed.
		if got, err := readAll(t, g, root+"/public/link-to-plan"); err != nil || got != "plan" {
			t.Errorf("symlink to allowed file: %q, %v", got, err)
		}
		// Reading a directory as a file fails.
		if _, err := readAll(t, g, root+"/public/deep"); err == nil {
			t.Error("opened a directory for reading")
		}
	})
}

func TestNoExistenceOracle(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	// Outside the rules, a missing file and an existing one look the same.
	_, errMissing := readAll(t, g, root+"/secret/does-not-exist")
	_, errExisting := readAll(t, g, root+"/secret/personal.csv")
	if !errors.Is(errMissing, fs.ErrPermission) || !errors.Is(errExisting, fs.ErrPermission) {
		t.Errorf("missing=%v existing=%v, want both permission denied", errMissing, errExisting)
	}
	// Inside the rules, a missing file is reported as missing.
	if _, err := readAll(t, g, root+"/public/nope.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing allowed file: %v, want not exist", err)
	}
}

func TestOpenNoFollowRejectsSymlinkComponents(t *testing.T) {
	bothModes(t, func(t *testing.T) {
		root := tree(t)
		// A path that was resolved earlier but now goes through a symlink
		// (as after a swap) must not be opened.
		for _, p := range []string{root + "/public/link-to-plan", root + "/public/dirlink/personal.csv"} {
			if f, err := openNoFollow(p, unix.O_RDONLY, 0); err == nil {
				f.Close()
				t.Errorf("openNoFollow(%s) followed a symlink", p)
			}
		}
		f, err := openNoFollow(root+"/public/a.txt", unix.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("plain file: %v", err)
		}
		f.Close()
	})
}

func TestSymlinkSwapAfterCheck(t *testing.T) {
	// Simulate the race: a directory that was checked is replaced by a
	// symlink to the secret directory before the file is opened.
	bothModes(t, func(t *testing.T) {
		root := tree(t)
		checked := root + "/public/deep/b.txt"
		if err := os.Rename(root+"/public/deep", root+"/public/deep-old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../secret", root+"/public/deep"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("personal.csv", root+"/secret/b.txt"); err != nil {
			t.Fatal(err)
		}
		if f, err := openNoFollow(checked, unix.O_RDONLY, 0); err == nil {
			f.Close()
			t.Fatal("opened a file through a swapped-in symlink")
		}
		// Same, with a regular file at the end of the path: only the
		// middle component is a symlink.
		if err := os.WriteFile(root+"/secret/c.txt", []byte("secret"), 0o644); err != nil {
			t.Fatal(err)
		}
		if f, err := openNoFollow(root+"/public/deep/c.txt", unix.O_RDONLY, 0); err == nil {
			f.Close()
			t.Fatal("opened a file through a swapped-in directory symlink")
		}
	})
}

func TestOpenWrite(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)

	// Create a new file where write is granted.
	w, _, err := g.OpenWrite("anna", root+"/projects/new.md", WriteFlags{Create: true, Trunc: true})
	if err != nil {
		t.Fatalf("create allowed: %v", err)
	}
	if w.AppendOnly() {
		t.Error("write permission gave an append-only writer")
	}
	w.WriteAt([]byte("hello"), 0)
	w.Close()
	if b, _ := os.ReadFile(root + "/projects/new.md"); string(b) != "hello" {
		t.Errorf("new.md = %q", b)
	}

	// Overwrite an existing file with truncation.
	w, _, err = g.OpenWrite("anna", root+"/projects/plan.md", WriteFlags{Trunc: true})
	if err != nil {
		t.Fatalf("truncate allowed: %v", err)
	}
	w.WriteAt([]byte("new plan"), 0)
	w.Close()
	if b, _ := os.ReadFile(root + "/projects/plan.md"); string(b) != "new plan" {
		t.Errorf("plan.md = %q", b)
	}

	// Exclusive create of an existing file fails.
	if _, _, err := g.OpenWrite("anna", root+"/projects/plan.md", WriteFlags{Create: true, Excl: true}); !errors.Is(err, fs.ErrExist) {
		t.Errorf("excl on existing: %v", err)
	}

	denied := []struct {
		path string
		wf   WriteFlags
	}{
		{root + "/public/a.txt", WriteFlags{Trunc: true}},                    // read only
		{root + "/public/a.txt", WriteFlags{}},                               // read only, even without trunc
		{root + "/public/new.txt", WriteFlags{Create: true}},                 // read only dir
		{root + "/projects/internal-x.md", WriteFlags{Trunc: true}},          // deny
		{root + "/projects/internal-new.md", WriteFlags{Create: true}},       // deny on create
		{root + "/projects/sub/c.md", WriteFlags{Trunc: true}},               // * does not reach sub
		{root + "/logs/app.log", WriteFlags{Trunc: true}},                    // append cannot truncate
		{root + "/logs/new.log", WriteFlags{Create: true}},                   // append cannot create
		{root + "/secret/personal.csv", WriteFlags{}},                        // no rule
		{root + "/public/link-to-secret", WriteFlags{}},                      // symlink escape
		{root + "/public/../projects/../secret/x", WriteFlags{Create: true}}, // traversal
	}
	for _, c := range denied {
		if w, _, err := g.OpenWrite("anna", c.path, c.wf); !errors.Is(err, fs.ErrPermission) {
			if err == nil {
				w.Close()
			}
			t.Errorf("write %s %+v: err = %v, want permission denied", c.path, c.wf, err)
		}
	}
	if _, err := os.Stat(root + "/logs/new.log"); err == nil {
		t.Error("append rule created a file")
	}
}

func TestAppendOnly(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	w, _, err := g.OpenWrite("anna", root+"/logs/app.log", WriteFlags{})
	if err != nil {
		t.Fatalf("open append: %v", err)
	}
	defer w.Close()
	if !w.AppendOnly() {
		t.Fatal("append permission gave a plain writer")
	}
	// Writing in the middle or at the start is refused.
	for _, off := range []int64{0, 3, 100} {
		if _, err := w.WriteAt([]byte("X"), off); !errors.Is(err, ErrNotAtEnd) || !errors.Is(err, fs.ErrPermission) {
			t.Errorf("WriteAt(off=%d): %v, want ErrNotAtEnd", off, err)
		}
	}
	// Writing at the end works, twice in a row.
	if _, err := w.WriteAt([]byte("line2\n"), 6); err != nil {
		t.Fatalf("append at end: %v", err)
	}
	if _, err := w.WriteAt([]byte("line3\n"), 12); err != nil {
		t.Fatalf("second append: %v", err)
	}
	if b, _ := os.ReadFile(root + "/logs/app.log"); string(b) != "line1\nline2\nline3\n" {
		t.Errorf("app.log = %q", b)
	}
	// Truncation and time changes need write permission.
	if _, err := g.Truncate("anna", root+"/logs/app.log", 0); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("truncate append file: %v", err)
	}
	if _, err := g.SetTimes("anna", root+"/logs/app.log", 0, 0); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("set times on append file: %v", err)
	}
}

func TestTruncateAndTimes(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	if _, err := g.Truncate("anna", root+"/projects/plan.md", 2); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(root + "/projects/plan.md"); string(b) != "pl" {
		t.Errorf("after truncate: %q", b)
	}
	if _, err := g.SetTimes("anna", root+"/projects/plan.md", 1000, 2000); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(root + "/projects/plan.md")
	if fi.ModTime().Unix() != 2000 {
		t.Errorf("mtime = %d", fi.ModTime().Unix())
	}
	if _, err := g.Truncate("anna", root+"/public/a.txt", 0); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("truncate read-only file: %v", err)
	}
}

func names(infos []fs.FileInfo) []string {
	var out []string
	for _, fi := range infos {
		n := fi.Name()
		if fi.IsDir() {
			n += "/"
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func TestListFiltersEntries(t *testing.T) {
	bothModes(t, func(t *testing.T) {
		root := tree(t)
		g := guardFor(t, root)
		cases := map[string]string{
			root:               "logs/ projects/ public/",
			root + "/public":   "a.txt deep/ link-to-plan",
			root + "/projects": "plan.md",
			root + "/logs":     "app.log",
		}
		for dir, want := range cases {
			infos, _, err := g.List("anna", dir)
			if err != nil {
				t.Fatalf("List(%s): %v", dir, err)
			}
			if got := strings.Join(names(infos), " "); got != want {
				t.Errorf("List(%s) = %q, want %q", dir, got, want)
			}
		}
		for _, dir := range []string{root + "/secret", root + "/projects/sub", root + "/public/dirlink", "/etc"} {
			if _, _, err := g.List("anna", dir); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("List(%s): %v, want permission denied", dir, err)
			}
		}
	})
}

func TestStat(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	if fi, _, err := g.Stat("anna", root+"/public/a.txt"); err != nil || fi.Size() != 8 || fi.Name() != "a.txt" {
		t.Errorf("stat allowed file: %v %v", fi, err)
	}
	if fi, _, err := g.Stat("anna", root+"/public/link-to-plan"); err != nil || fi.Name() != "link-to-plan" || !fi.Mode().IsRegular() {
		t.Errorf("stat symlink to allowed file: %v %v", fi, err)
	}
	if _, _, err := g.Stat("anna", root+"/projects"); err != nil {
		t.Errorf("stat visible dir: %v", err)
	}
	for _, p := range []string{root + "/secret", root + "/secret/personal.csv", root + "/projects/internal-x.md"} {
		if _, _, err := g.Stat("anna", p); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("stat %s: %v", p, err)
		}
	}
}

func TestSpecialFilesRefused(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	if err := unix.Mkfifo(root+"/public/fifo", 0o644); err != nil {
		t.Skip("mkfifo not available:", err)
	}
	if _, err := readAll(t, g, root+"/public/fifo"); err == nil {
		t.Error("opened a FIFO")
	}
	infos, _, _ := g.List("anna", root+"/public")
	for _, n := range names(infos) {
		if n == "fifo" {
			t.Error("FIFO listed")
		}
	}
}

func TestWalk(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	var got []string
	if err := g.Walk("anna", func(a Access) {
		rel, _ := filepath.Rel(root, a.Path)
		got = append(got, rel+":"+a.Decision.Granted.String())
	}); err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	want := "logs/app.log:append projects/plan.md:write public/a.txt:read public/deep/b.txt:read public/link-to-plan:write"
	if s := strings.Join(got, " "); s != want {
		t.Errorf("Walk = %q\nwant   %q", s, want)
	}
}

func TestPolicySwap(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	empty, _ := config.ParseRules("rules", nil)
	g.SetPolicy(policy.New(empty))
	if _, err := readAll(t, g, root+"/public/a.txt"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("after swapping to empty rules: %v", err)
	}
}

func TestClean(t *testing.T) {
	cases := map[string]string{
		"":                 "/",
		".":                "/",
		"a/b":              "/a/b",
		"/a/../../etc":     "/etc",
		"../../etc/passwd": "/etc/passwd",
		"/a//b/./c/":       "/a/b/c",
	}
	for in, want := range cases {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}
