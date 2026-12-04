package fsguard

// Regression tests for findings in docs/Säkerhetsgranskning – Pathlatch.md.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// PL-01: a symlink inside an allowed directory that points outside the
// rules must not reveal which names exist at its target.
func TestNoExistenceOracleThroughSymlink(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	paths := []string{
		root + "/public/dirlink/does-not-exist.csv", // target dir exists, file does not
		root + "/public/dirlink/personal.csv",       // exists, forbidden
		root + "/public/dirlink/nodir/x.csv",        // missing directory below the link
	}
	for _, p := range paths {
		if _, err := readAll(t, g, p); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("read %s: %v, want permission denied", p, err)
		}
		if _, _, err := g.Stat("anna", p); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("stat %s: %v, want permission denied", p, err)
		}
	}
	// A dangling symlink must not reveal whether its target exists either.
	if err := os.Symlink("../secret/missing", filepath.Join(root, "public/dangling")); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(t, g, root+"/public/dangling/x"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("read through dangling link: %v, want permission denied", err)
	}
	// Missing files inside the rules, with no symlink on the way, are
	// still reported as missing.
	if _, err := readAll(t, g, root+"/public/missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing allowed file: %v, want not exist", err)
	}
	if _, err := readAll(t, g, root+"/public/nodir/missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing allowed file in missing dir: %v, want not exist", err)
	}
	// A symlink that stays inside the rules keeps "not found".
	if err := os.Symlink("deep", filepath.Join(root, "public/deeplink")); err != nil {
		t.Fatal(err)
	}
	if _, err := readAll(t, g, root+"/public/deeplink/missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing file behind an allowed symlink: %v, want not exist", err)
	}
}

// PL-02: two handles appending to the same file must never overwrite each
// other's data.
func TestAppendRaceAcrossHandles(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	p := root + "/logs/app.log"
	before, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		w, _, err := g.OpenWrite("anna", p, WriteFlags{})
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		if !w.AppendOnly() {
			t.Fatal("append rule gave a writer that is not append-only")
		}
		wg.Add(1)
		go func(w Writer) {
			defer wg.Done()
			buf := []byte("0123456789\n")
			for j := 0; j < 2000; j++ {
				size, _ := w.Size()
				if n, err := w.WriteAt(buf, size); err == nil {
					accepted.Add(int64(n))
				}
			}
		}(w)
	}
	wg.Wait()
	after, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if grew := after.Size() - before.Size(); grew != accepted.Load() {
		t.Errorf("accepted %d bytes but the file grew by %d: appended data was overwritten", accepted.Load(), grew)
	}
	body, _ := os.ReadFile(p)
	if !strings.HasPrefix(string(body), "line1\n") {
		t.Errorf("original content overwritten: %q", body[:20])
	}
}

// PL-02: the append-only check itself still holds with O_APPEND.
func TestAppendOnlyStillRefusesOtherOffsets(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	w, _, err := g.OpenWrite("anna", root+"/logs/app.log", WriteFlags{Read: true})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := w.WriteAt([]byte("X"), 0); !errors.Is(err, ErrNotAtEnd) {
		t.Errorf("write at 0: %v, want ErrNotAtEnd", err)
	}
	if _, err := w.WriteAt([]byte("more\n"), 6); err != nil {
		t.Errorf("write at end: %v", err)
	}
	buf := make([]byte, 11)
	if n, err := w.ReadAt(buf, 0); n != 11 || string(buf) != "line1\nmore\n" {
		t.Errorf("read back: %q, %v", buf[:n], err)
	}
}

// PL-04: client paths longer than PATH_MAX are refused before any policy
// or filesystem work.
func TestOverlongPathsRefused(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	long := root + "/public" + strings.Repeat("/a", 3000)
	if _, err := readAll(t, g, long); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("overlong read: %v, want a refusal", err)
	}
	if _, _, err := g.Stat("anna", long); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("overlong stat: %v, want a refusal", err)
	}
	if _, _, err := g.List("anna", long); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("overlong list: %v, want a refusal", err)
	}
	if _, _, err := g.OpenWrite("anna", root+"/projects"+strings.Repeat("/b", 3000)+".md", WriteFlags{Create: true}); err == nil {
		t.Error("overlong write accepted")
	}
}

// PL-11: files created through SFTP are not readable by other local users.
func TestNewFilesNotWorldReadable(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	p := root + "/projects/new.md"
	w, _, err := g.OpenWrite("anna", p, WriteFlags{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o007 != 0 {
		t.Errorf("new file mode %v: readable or writable by others", fi.Mode().Perm())
	}
}

// PL-09: without openat2 (kernels before 5.6) Pathlatch refuses to work
// instead of falling back to a weaker check.
func TestNoOpenat2Refused(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	saved := openat2
	openat2 = func(int, string, *unix.OpenHow) (int, error) { return -1, unix.ENOSYS }
	defer func() { openat2 = saved }()
	if err := CheckKernel(); err == nil {
		t.Error("CheckKernel passed without openat2")
	}
	if _, err := readAll(t, g, root+"/public/a.txt"); err == nil {
		t.Error("file opened without openat2")
	}
}

// PL-14: a hard link inside the rules to a file outside them gives no
// access, because every file with more than one link is refused.
func TestHardLinksRefused(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	if err := os.Link(root+"/secret/personal.csv", root+"/public/hard.csv"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(root+"/secret/personal.csv", root+"/projects/hard.md"); err != nil {
		t.Fatal(err)
	}
	if body, err := readAll(t, g, root+"/public/hard.csv"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("read through hard link: %q, %v; want permission denied", body, err)
	}
	if _, _, err := g.Stat("anna", root+"/public/hard.csv"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("stat hard link: %v, want permission denied", err)
	}
	infos, _, err := g.List("anna", root+"/public")
	if err != nil {
		t.Fatal(err)
	}
	for _, fi := range infos {
		if fi.Name() == "hard.csv" {
			t.Error("hard link shown in listing")
		}
	}
	if _, _, err := g.OpenWrite("anna", root+"/projects/hard.md", WriteFlags{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("write through hard link: %v, want permission denied", err)
	}
	if _, err := g.Truncate("anna", root+"/projects/hard.md", 0, nil); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("truncate through hard link: %v, want permission denied", err)
	}
	// F-01 (review 2026-12-04): opening with truncation must be refused
	// before the file is emptied, not after.
	for _, wf := range []WriteFlags{{Trunc: true}, {Trunc: true, Create: true}, {Trunc: true, Read: true}} {
		if w, _, err := g.OpenWrite("anna", root+"/projects/hard.md", wf); !errors.Is(err, fs.ErrPermission) {
			if w != nil {
				w.Close()
			}
			t.Errorf("open %+v through hard link: %v, want permission denied", wf, err)
		}
	}
	if b, _ := os.ReadFile(root + "/secret/personal.csv"); string(b) != "name,ssn\n" {
		t.Errorf("file behind the hard link changed to %q", b)
	}
	g.Walk("anna", func(a Access) {
		if strings.Contains(a.Path, "hard.") {
			t.Errorf("check lists hard link %s", a.Path)
		}
	})
	// Ordinary files are still served.
	if _, err := readAll(t, g, root+"/public/a.txt"); err != nil {
		t.Errorf("ordinary file: %v", err)
	}
}

// fakeFS makes the filesystem checks report the given type and flags for
// the directories named, as if they were mounted from vfat, 9p or a
// casefolded ext4 directory. Tests cannot mount those without root.
func fakeFS(t *testing.T, magic map[string]int64, flags map[string]uint32) {
	t.Helper()
	ino := func(fd int) uint64 {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	inoOf := func(p string) uint64 {
		var st unix.Stat_t
		if err := unix.Stat(p, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ino
	}
	byIno := map[uint64]string{}
	for p := range magic {
		byIno[inoOf(p)] = p
	}
	for p := range flags {
		byIno[inoOf(p)] = p
	}
	savedType, savedFlags := fsType, dirFlags
	fsType = func(fd int) (int64, error) {
		if m, ok := magic[byIno[ino(fd)]]; ok {
			return m, nil
		}
		return savedType(fd)
	}
	dirFlags = func(fd int) (uint32, error) {
		if f, ok := flags[byIno[ino(fd)]]; ok {
			return f, nil
		}
		return savedFlags(fd)
	}
	t.Cleanup(func() { fsType, dirFlags = savedType, savedFlags })
}

// PL-03: on a case-insensitive filesystem a deny rule could be bypassed by
// changing the case of a name, so such filesystems are never served.
func TestCaseInsensitiveFilesystemsRefused(t *testing.T) {
	for _, tc := range []struct {
		name  string
		magic int64
		flags uint32
	}{
		{"vfat", 0x4d44, 0},
		{"9p (WSL drvfs)", 0x01021997, 0},
		{"cifs", 0xff534d42, 0},
		{"exfat", 0x2011bab0, 0},
		{"ntfs3", 0x7366746e, 0},
		{"ext4 casefold", 0xef53, fsCasefoldFL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := tree(t)
			g := guardFor(t, root)
			if tc.flags != 0 {
				fakeFS(t, nil, map[string]uint32{root + "/public": tc.flags})
			} else {
				fakeFS(t, map[string]int64{root + "/public": tc.magic}, nil)
			}
			for _, p := range []string{"/public/a.txt", "/public/deep/b.txt", "/public/missing.txt"} {
				if _, err := readAll(t, g, root+p); !errors.Is(err, fs.ErrPermission) {
					t.Errorf("read %s: %v, want permission denied", p, err)
				}
			}
			if _, _, err := g.Stat("anna", root+"/public/a.txt"); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("stat: %v, want permission denied", err)
			}
			if _, _, err := g.List("anna", root+"/public"); !errors.Is(err, fs.ErrPermission) {
				t.Errorf("list: %v, want permission denied", err)
			}
			if err := CheckCaseSensitive(g.Policy()); err == nil || !strings.Contains(err.Error(), "public") {
				t.Errorf("start-up check: %v, want an error naming the directory", err)
			}
			// Other directories are still served.
			if _, err := readAll(t, g, root+"/projects/plan.md"); err != nil {
				t.Errorf("read on a case-sensitive filesystem: %v", err)
			}
		})
	}
}

// PL-03: the check also covers writes, and listings through a symlink
// into a case-insensitive directory.
func TestCaseInsensitiveWriteAndLinkTarget(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	fakeFS(t, map[string]int64{root + "/projects": 0x4d44}, nil)
	if _, _, err := g.OpenWrite("anna", root+"/projects/plan.md", WriteFlags{}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("write: %v, want permission denied", err)
	}
	if _, _, err := g.OpenWrite("anna", root+"/projects/new.md", WriteFlags{Create: true}); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("create: %v, want permission denied", err)
	}
	if _, err := readAll(t, g, root+"/public/link-to-plan"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("read through symlink: %v, want permission denied", err)
	}
	infos, _, err := g.List("anna", root+"/public")
	if err != nil {
		t.Fatal(err)
	}
	for _, fi := range infos {
		if fi.Name() == "link-to-plan" {
			t.Error("symlink into a case-insensitive directory shown in listing")
		}
	}
	if err := CheckCaseSensitive(guardFor(t, root+"/public").Policy()); err != nil {
		t.Errorf("rules that only reach case-sensitive directories: %v", err)
	}
}

// PL-12: a process with capabilities (such as CAP_DAC_OVERRIDE, which
// ignores file permissions) refuses to serve.
func TestCapabilitiesRefused(t *testing.T) {
	var st unix.CapUserData
	saved := capget
	defer func() { capget = saved }()
	if err := CheckCapabilities(); err != nil && os.Geteuid() != 0 {
		t.Errorf("unprivileged test process: %v", err)
	}
	for _, tc := range []struct {
		name      string
		eff, perm uint32
	}{{"effective", 1 << unix.CAP_DAC_OVERRIDE, 0}, {"permitted", 0, 1 << unix.CAP_NET_BIND_SERVICE}} {
		capget = func(h *unix.CapUserHeader, d *unix.CapUserData) error {
			st = unix.CapUserData{Effective: tc.eff, Permitted: tc.perm}
			*d = st
			return nil
		}
		if err := CheckCapabilities(); err == nil {
			t.Errorf("%s capability accepted", tc.name)
		}
	}
}

// PL-12: a write refused by a read-only mount (ProtectSystem=strict)
// says how to allow it.
func TestReadOnlyMountHint(t *testing.T) {
	root := tree(t)
	g := guardFor(t, root)
	saved := openat2
	openat2 = func(dirfd int, p string, how *unix.OpenHow) (int, error) {
		if how.Flags&(unix.O_WRONLY|unix.O_RDWR) != 0 {
			return -1, unix.EROFS
		}
		return saved(dirfd, p, how)
	}
	defer func() { openat2 = saved }()
	_, _, err := g.OpenWrite("anna", root+"/projects/plan.md", WriteFlags{})
	if err == nil || !strings.Contains(err.Error(), "ReadWritePaths=") {
		t.Errorf("write on a read-only mount: %v, want a hint about ReadWritePaths=", err)
	}
	if _, err := g.Truncate("anna", root+"/projects/plan.md", 0, nil); err == nil || !strings.Contains(err.Error(), "ReadWritePaths=") {
		t.Errorf("truncate on a read-only mount: %v, want a hint about ReadWritePaths=", err)
	}
}

// F-01 (review 2026-12-04_2): "deny DIR" without "/**", under a broader
// grant, must keep the files in DIR from being read, written, listed or
// walked, and DIR itself out of listings.
func TestDenyDirectoryWithoutStarStar(t *testing.T) {
	root := tree(t)
	r, err := config.ParseRules("rules", []byte(strings.ReplaceAll(`
[anna]
write  ROOT/**
deny   ROOT/secret
`, "ROOT", root)))
	if err != nil {
		t.Fatal(err)
	}
	g := New(policy.New(r))
	p := root + "/secret/personal.csv"
	if _, err := readAll(t, g, p); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("read %s: %v, want permission denied", p, err)
	}
	if _, _, err := g.Stat("anna", p); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("stat %s: %v, want permission denied", p, err)
	}
	if w, _, err := g.OpenWrite("anna", root+"/secret/new.csv", WriteFlags{Create: true}); !errors.Is(err, fs.ErrPermission) {
		if err == nil {
			w.Close()
		}
		t.Errorf("create in denied directory: %v, want permission denied", err)
	}
	if _, _, err := g.List("anna", root+"/secret"); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("list denied directory: %v, want permission denied", err)
	}
	entries, _, err := g.List("anna", root)
	if err != nil {
		t.Fatal(err)
	}
	for _, fi := range entries {
		if fi.Name() == "secret" {
			t.Error("denied directory shown in listing")
		}
	}
	if err := g.Walk("anna", func(a Access) {
		if strings.HasPrefix(a.Path, root+"/secret") {
			t.Errorf("walk reports %s as reachable", a.Path)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := readAll(t, g, root+"/public/a.txt"); err != nil || got != "public a" {
		t.Errorf("file outside the denied directory: %q, %v", got, err)
	}
	if _, err := os.Stat(root + "/secret/new.csv"); err == nil {
		t.Error("file created in denied directory")
	}
}
