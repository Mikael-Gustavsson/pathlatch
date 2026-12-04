// Package fsguard is the only part of Pathlatch that touches the files it
// serves. Every operation follows the same steps:
//
//  1. clean the requested path into an absolute path (".." cannot climb
//     above "/");
//  2. resolve every symlink in it, giving the real path;
//  3. ask the policy engine about the real path;
//  4. open the real path with symlink resolution switched off, so that the
//     file opened is exactly the file that was checked, even if someone
//     swaps a directory for a symlink in between (TOCTOU).
//
// Paths the identity has no rule for are reported as "permission denied"
// whether or not they exist, so that the service cannot be used to probe for
// file names outside the rules.
package fsguard

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// DeniedError is returned when the policy refuses an operation. It matches
// fs.ErrPermission with errors.Is.
type DeniedError struct {
	Path     string // resolved path
	Op       string
	Decision policy.Decision
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("%s %s: permission denied: %s", e.Op, e.Path, e.Decision.Reason)
}

// Is makes errors.Is(err, fs.ErrPermission) true.
func (e *DeniedError) Is(target error) bool { return target == fs.ErrPermission }

// Guard enforces a policy on file operations. The policy can be swapped at
// runtime; each operation uses one consistent policy.
type Guard struct {
	pol atomic.Pointer[policy.Engine]
}

// New returns a guard enforcing p.
func New(p *policy.Engine) *Guard {
	g := &Guard{}
	g.pol.Store(p)
	return g
}

// SetPolicy replaces the policy for subsequent operations.
func (g *Guard) SetPolicy(p *policy.Engine) { g.pol.Store(p) }

// Policy returns the current policy.
func (g *Guard) Policy() *policy.Engine { return g.pol.Load() }

// Clean turns a client-supplied path into a clean absolute path. Relative
// paths are taken relative to "/"; ".." never climbs above "/".
func Clean(p string) string {
	return path.Clean("/" + p)
}

// MaxPathLen is the longest client path accepted, in bytes: Linux's
// PATH_MAX. Longer paths could never be opened anyway, and refusing them
// first bounds the work the policy does for one request.
const MaxPathLen = 4096

// ErrPathTooLong is returned for client paths longer than MaxPathLen.
var ErrPathTooLong = errors.New("path too long")

// cleanChecked cleans p and refuses it if it is too long.
func cleanChecked(p, op string) (string, error) {
	if len(p) > MaxPathLen {
		return "", &os.PathError{Op: op, Path: p[:64] + "...", Err: ErrPathTooLong}
	}
	clean := Clean(p)
	if len(clean) > MaxPathLen {
		return "", &os.PathError{Op: op, Path: clean[:64] + "...", Err: ErrPathTooLong}
	}
	return clean, nil
}

// resolve returns the real path of an existing file.
func resolve(clean string) (string, error) {
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return "", err
	}
	return filepath.Clean(real), nil
}

// resolveParent resolves the directory of clean and joins the base name,
// for files that are about to be created.
func resolveParent(clean string) (string, error) {
	dir, base := path.Split(clean)
	if base == "" || base == "." || base == ".." {
		return "", fs.ErrInvalid
	}
	realDir, err := resolve(path.Clean(dir))
	if err != nil {
		return "", err
	}
	return path.Join(realDir, base), nil
}

// openat2 is the system call; tests replace it.
var openat2 = unix.Openat2

// CheckKernel reports whether the kernel has openat2 (Linux 5.6 or later),
// which Pathlatch needs to open exactly the path it checked. There is no
// weaker fallback: on an older kernel Pathlatch does not start.
func CheckKernel() error {
	fd, err := openat2(unix.AT_FDCWD, "/", &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOSYS) {
			return errors.New("the kernel lacks openat2 (Linux 5.6 or later is required)")
		}
		return fmt.Errorf("openat2: %w", err)
	}
	unix.Close(fd)
	return nil
}

// openNoFollow opens an already resolved absolute path without following
// any symlink in any component.
//
// Files are opened with O_NONBLOCK so that a FIFO or device swapped in
// place of a regular file cannot make the open hang; the flag is cleared
// again before the descriptor is used.
func openNoFollow(real string, flags int, mode uint32) (*os.File, error) {
	flags |= unix.O_CLOEXEC
	if flags&unix.O_PATH == 0 {
		flags |= unix.O_NONBLOCK
	}
	if flags&unix.O_CREAT == 0 {
		mode = 0 // openat2 rejects a mode without O_CREAT
	}
	fd, err := openat2(unix.AT_FDCWD, real, &unix.OpenHow{
		Flags:   uint64(flags),
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: real, Err: err}
	}
	if flags&unix.O_PATH == 0 {
		if err := unix.SetNonblock(fd, false); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	return os.NewFile(uintptr(fd), real), nil
}

// statNoFollow returns information about an already resolved path.
func statNoFollow(real string) (fs.FileInfo, error) {
	f, err := openNoFollow(real, unix.O_PATH, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, err
	}
	return fileInfo(path.Base(real), &st), nil
}

// denyOrMissing hides the existence of files outside the rules: a path that
// cannot be resolved is "not found" only if the identity could have read it
// at the place it would really be, after following every symlink on the way
// there. Deciding on the unresolved path would let a symlink that points
// out of the rules reveal which names exist at its target.
func (g *Guard) denyOrMissing(id, clean, op string, resolveErr error) error {
	if errors.Is(resolveErr, fs.ErrNotExist) {
		if real, ok := resolveMissing(clean); ok {
			pol := g.Policy()
			if pol.Check(id, real, policy.OpRead).Allowed || pol.DirVisible(id, real) {
				if err := checkCase(real, false, op); err != nil {
					return err
				}
				return fs.ErrNotExist
			}
		}
	}
	return &DeniedError{Path: clean, Op: op, Decision: policy.Decision{Reason: "no rule matches"}}
}

// resolveMissing returns where the missing path clean would be: the real
// path of its deepest existing ancestor joined with the missing rest. It
// fails if that ancestor cannot be resolved, as with a dangling symlink, so
// that whether a symlink's target exists is never revealed either.
func resolveMissing(clean string) (string, bool) {
	dir, rest := clean, ""
	for dir != "/" {
		parent, base := path.Split(dir)
		rest = path.Join(base, rest)
		dir = path.Clean(parent)
		if _, err := os.Lstat(dir); err == nil {
			break
		}
	}
	real, err := resolve(dir)
	if err != nil {
		return "", false
	}
	return path.Join(real, rest), true
}

// Resolved describes the result of a successful check, for logging.
type Resolved struct {
	Real     string
	Decision policy.Decision
}

// AppendOnly reports whether the decision allows writing only at the end
// of the file.
func (r Resolved) AppendOnly() bool { return r.Decision.Granted != config.PermWrite }

// Before is called once every check on a change has passed, right before
// the file is created or changed. An error stops the change: the caller
// uses it to write the audit entry first, and refuses when it cannot.
type Before func(Resolved) error

// OpenRead opens a regular file for reading.
func (g *Guard) OpenRead(id, p string) (*os.File, Resolved, error) {
	clean, err := cleanChecked(p, "read")
	if err != nil {
		return nil, Resolved{}, err
	}
	real, err := resolve(clean)
	if err != nil {
		return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, "read", err)
	}
	d := g.Policy().Check(id, real, policy.OpRead)
	res := Resolved{Real: real, Decision: d}
	if !d.Allowed {
		return nil, res, &DeniedError{Path: real, Op: "read", Decision: d}
	}
	if err := checkCase(real, false, "read"); err != nil {
		return nil, res, err
	}
	f, err := openNoFollow(real, unix.O_RDONLY, 0)
	if err != nil {
		return nil, res, err
	}
	if err := requireServable(f, "read"); err != nil {
		f.Close()
		return nil, res, err
	}
	return f, res, nil
}

// WriteFlags describe how a client opens a file for writing.
type WriteFlags struct {
	Read   bool // also open for reading
	Create bool // create if missing
	Trunc  bool // truncate to zero length
	Excl   bool // fail if it exists
	// Before, if set, runs after the checks and before the file is
	// created or truncated; an error leaves the file untouched.
	Before Before
}

// Writer is a file opened for writing through the guard.
type Writer interface {
	WriteAt(p []byte, off int64) (int, error)
	ReadAt(p []byte, off int64) (int, error)
	Close() error
	// Size returns the current size of the file.
	Size() (int64, error)
	// AppendOnly reports whether writes are restricted to the end of file.
	AppendOnly() bool
}

// OpenWrite opens a file for writing. Creating or truncating a file needs
// write permission. Writing to an existing file without truncating needs at
// least append permission; with only append permission every write must
// start exactly at the current end of the file.
func (g *Guard) OpenWrite(id, p string, wf WriteFlags) (Writer, Resolved, error) {
	clean, err := cleanChecked(p, "write")
	if err != nil {
		return nil, Resolved{}, err
	}
	real, err := resolve(clean)
	exists := err == nil
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) || !wf.Create {
			return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, "write", err)
		}
		real, err = resolveParent(clean)
		if err != nil {
			return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, "write", err)
		}
	}
	need := policy.OpAppend
	if !exists || wf.Trunc {
		need = policy.OpWrite
	}
	d := g.Policy().Check(id, real, need)
	res := Resolved{Real: real, Decision: d}
	if !d.Allowed {
		return nil, res, &DeniedError{Path: real, Op: need.String(), Decision: d}
	}
	if err := checkCase(real, false, need.String()); err != nil {
		return nil, res, err
	}
	if exists && wf.Excl {
		return nil, res, fs.ErrExist
	}
	flags := unix.O_WRONLY
	if wf.Read {
		flags = unix.O_RDWR
	}
	if !exists {
		flags |= unix.O_CREAT | unix.O_EXCL
		if err := runBefore(wf.Before, res); err != nil {
			return nil, res, err
		}
	}
	// No O_TRUNC: the kernel would empty the file before requireServable
	// sees that it is, say, a hard link to a file outside the rules. It is
	// truncated below, once it has passed.
	appendOnly := res.AppendOnly()
	if appendOnly {
		// The kernel places every write at the end of the file, so that
		// two handles (or another process) appending at the same time can
		// never overwrite each other's data.
		flags |= unix.O_APPEND
	}
	f, err := openNoFollow(real, flags, NewFileMode)
	if err != nil {
		return nil, res, readOnlyHint(err)
	}
	if err := requireServable(f, need.String()); err != nil {
		f.Close()
		return nil, res, err
	}
	if exists {
		if err := runBefore(wf.Before, res); err != nil {
			f.Close()
			return nil, res, err
		}
	}
	if wf.Trunc && exists {
		if err := f.Truncate(0); err != nil {
			f.Close()
			return nil, res, readOnlyHint(err)
		}
	}
	if !appendOnly {
		return &plainWriter{f}, res, nil
	}
	return &appendWriter{f: f}, res, nil
}

type plainWriter struct{ *os.File }

func (w *plainWriter) AppendOnly() bool { return false }

func (w *plainWriter) Size() (int64, error) { return fileSize(w.File) }

func fileSize(f *os.File) (int64, error) {
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// NewFileMode is the mode of files created through SFTP: readable by the
// service's group, not by other local users.
const NewFileMode = 0o640

// appendWriter accepts a write only if it starts at the current end of file.
// The file is opened with O_APPEND, so the kernel decides where the data
// goes: if another writer got there first, the data lands after theirs
// instead of overwriting it.
type appendWriter struct {
	mu sync.Mutex
	f  *os.File
}

// ErrNotAtEnd is returned for a write to an append-only file that does not
// start at the end of the file.
var ErrNotAtEnd = errors.New("append-only file: writes must start at the end of the file")

func (w *appendWriter) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	fi, err := w.f.Stat()
	if err != nil {
		return 0, err
	}
	if off != fi.Size() {
		return 0, fmt.Errorf("%w (offset %d, size %d): %w", ErrNotAtEnd, off, fi.Size(), fs.ErrPermission)
	}
	return w.f.Write(p)
}

func (w *appendWriter) ReadAt(p []byte, off int64) (int, error) { return w.f.ReadAt(p, off) }
func (w *appendWriter) Close() error                            { return w.f.Close() }
func (w *appendWriter) AppendOnly() bool                        { return true }
func (w *appendWriter) Size() (int64, error)                    { return fileSize(w.f) }

// hardLinkReason is why a file with several hard links is refused. A hard
// link inside the rules to a file outside them would otherwise give access
// to that file, and its other names cannot be found to check them.
const hardLinkReason = "file has more than one hard link"

// requireServable refuses anything but a regular file with one link.
func requireServable(f *os.File, op string) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return &os.PathError{Op: "open", Path: f.Name(), Err: errors.New("not a regular file")}
	}
	if st.Nlink > 1 {
		return &DeniedError{Path: f.Name(), Op: op, Decision: policy.Decision{Reason: hardLinkReason}}
	}
	return nil
}

// Stat returns information about a file the identity may read or a
// directory it may see.
func (g *Guard) Stat(id, p string) (fs.FileInfo, Resolved, error) {
	clean, err := cleanChecked(p, "stat")
	if err != nil {
		return nil, Resolved{}, err
	}
	real, err := resolve(clean)
	if err != nil {
		return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, "stat", err)
	}
	if err := checkCase(real, false, "stat"); err != nil {
		return nil, Resolved{Real: real}, err
	}
	fi, err := statNoFollow(real)
	if err != nil {
		return nil, Resolved{Real: real}, err
	}
	res, err := g.checkVisible(id, real, fi)
	if err != nil {
		return nil, res, err
	}
	return renamed(fi, path.Base(clean)), res, nil
}

func (g *Guard) checkVisible(id, real string, fi fs.FileInfo) (Resolved, error) {
	pol := g.Policy()
	switch {
	case fi.IsDir():
		if real == "/" || pol.DirVisible(id, real) {
			return Resolved{Real: real, Decision: policy.Decision{Allowed: true, Reason: "directory leads to allowed files"}}, nil
		}
		d := policy.Decision{Reason: "no rule reaches into this directory"}
		return Resolved{Real: real, Decision: d}, &DeniedError{Path: real, Op: "stat", Decision: d}
	case fi.Mode().IsRegular() && links(fi) > 1:
		d := policy.Decision{Reason: hardLinkReason}
		return Resolved{Real: real, Decision: d}, &DeniedError{Path: real, Op: "stat", Decision: d}
	case fi.Mode().IsRegular():
		d := pol.Check(id, real, policy.OpRead)
		if !d.Allowed {
			return Resolved{Real: real, Decision: d}, &DeniedError{Path: real, Op: "stat", Decision: d}
		}
		return Resolved{Real: real, Decision: d}, nil
	default:
		d := policy.Decision{Reason: "not a regular file or directory"}
		return Resolved{Real: real, Decision: d}, &DeniedError{Path: real, Op: "stat", Decision: d}
	}
}

// List returns the entries of a directory that the identity may see:
// readable files and directories that lead to allowed files. Symlinks are
// shown as what they point to, and only if that target is allowed.
func (g *Guard) List(id, p string) ([]fs.FileInfo, Resolved, error) {
	clean, err := cleanChecked(p, "list")
	if err != nil {
		return nil, Resolved{}, err
	}
	real, err := resolve(clean)
	if err != nil {
		return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, "list", err)
	}
	fi, err := statNoFollow(real)
	if err != nil {
		return nil, Resolved{Real: real}, err
	}
	if err := checkCase(real, fi.IsDir(), "list"); err != nil {
		return nil, Resolved{Real: real}, err
	}
	if !fi.IsDir() {
		res, err := g.checkVisible(id, real, fi)
		if err != nil {
			return nil, res, err
		}
		return []fs.FileInfo{renamed(fi, path.Base(clean))}, res, nil
	}
	res, err := g.checkVisible(id, real, fi)
	if err != nil {
		return nil, res, err
	}
	d, err := openNoFollow(real, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, res, err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return nil, res, err
	}
	out := make([]fs.FileInfo, 0, len(entries))
	for _, e := range entries {
		child := path.Join(real, e.Name())
		target := child
		if e.Type()&fs.ModeSymlink != 0 {
			t, err := resolve(child)
			if err != nil || checkCase(t, false, "list") != nil {
				continue
			}
			target = t
		}
		cfi, err := statNoFollow(target)
		if err != nil {
			continue
		}
		if _, err := g.checkVisible(id, target, cfi); err != nil {
			continue
		}
		out = append(out, renamed(cfi, e.Name()))
	}
	return out, res, nil
}

// Truncate changes the size of a file. It needs write permission.
func (g *Guard) Truncate(id, p string, size int64, before Before) (Resolved, error) {
	f, res, err := g.openForMeta(id, p, "truncate")
	if err != nil {
		return res, err
	}
	defer f.Close()
	if err := runBefore(before, res); err != nil {
		return res, err
	}
	return res, f.Truncate(size)
}

// SetTimes changes access and modification times. It needs write
// permission.
func (g *Guard) SetTimes(id, p string, atime, mtime int64, before Before) (Resolved, error) {
	f, res, err := g.openForMeta(id, p, "set times")
	if err != nil {
		return res, err
	}
	defer f.Close()
	if err := runBefore(before, res); err != nil {
		return res, err
	}
	tv := []unix.Timeval{{Sec: atime}, {Sec: mtime}}
	return res, unix.Futimes(int(f.Fd()), tv)
}

// runBefore calls b, if set.
func runBefore(b Before, res Resolved) error {
	if b == nil {
		return nil
	}
	return b(res)
}

func (g *Guard) openForMeta(id, p, op string) (*os.File, Resolved, error) {
	clean, err := cleanChecked(p, op)
	if err != nil {
		return nil, Resolved{}, err
	}
	real, err := resolve(clean)
	if err != nil {
		return nil, Resolved{Real: clean}, g.denyOrMissing(id, clean, op, err)
	}
	d := g.Policy().Check(id, real, policy.OpWrite)
	res := Resolved{Real: real, Decision: d}
	if !d.Allowed {
		return nil, res, &DeniedError{Path: real, Op: op, Decision: d}
	}
	if err := checkCase(real, false, op); err != nil {
		return nil, res, err
	}
	f, err := openNoFollow(real, unix.O_WRONLY, 0)
	if err != nil {
		return nil, res, readOnlyHint(err)
	}
	if err := requireServable(f, op); err != nil {
		f.Close()
		return nil, res, err
	}
	return f, res, nil
}

// Access is one entry reported by Walk.
type Access struct {
	Path     string // path as found while walking (may be a symlink)
	Real     string // resolved path the decision was made on
	Decision policy.Decision
}

// Walk visits every existing regular file that identity can read, write or
// append to, by walking the static prefix of each of its grant rules. It is
// used by "pathlatch check".
func (g *Guard) Walk(id string, fn func(Access)) error {
	pol := g.Policy()
	seen := map[string]bool{}
	visit := func(p string) {
		real, err := resolve(p)
		if err != nil || seen[p] {
			return
		}
		seen[p] = true
		fi, err := statNoFollow(real)
		if err != nil || !fi.Mode().IsRegular() || links(fi) > 1 || checkCase(real, false, "check") != nil {
			return
		}
		d := pol.Check(id, real, policy.OpRead)
		if d.Allowed {
			fn(Access{Path: p, Real: real, Decision: d})
		}
	}
	for _, root := range pol.Roots(id) {
		err := filepath.WalkDir(root, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable or missing: nothing to report
			}
			if e.IsDir() {
				if p != root && !pol.DirVisible(id, p) {
					return filepath.SkipDir
				}
				return nil
			}
			visit(p)
			return nil
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Explanation is the answer to "pathlatch explain".
type Explanation struct {
	Requested string
	Real      string
	Exists    bool
	IsDir     bool
	Visible   bool // for directories: shown in listings
	Read      policy.Decision
	Append    policy.Decision
	Write     policy.Decision
}

// Explain reports how the rules apply to p for identity, following
// symlinks exactly as a real request would.
func (g *Guard) Explain(id, p string) Explanation {
	pol := g.Policy()
	ex := Explanation{Requested: Clean(p)}
	real, err := resolve(ex.Requested)
	if err == nil {
		ex.Exists = true
		if fi, err := statNoFollow(real); err == nil {
			ex.IsDir = fi.IsDir()
		}
	} else if r, perr := resolveParent(ex.Requested); perr == nil {
		real = r
	} else {
		real = ex.Requested
	}
	ex.Real = real
	ex.Read = pol.Check(id, real, policy.OpRead)
	ex.Append = pol.Check(id, real, policy.OpAppend)
	ex.Write = pol.Check(id, real, policy.OpWrite)
	if ex.IsDir {
		ex.Visible = real == "/" || pol.DirVisible(id, real)
	}
	return ex
}

// Exists reports whether a path exists, without following a final symlink.
// It is used to warn about rules that point at nothing.
func Exists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

// Recheck asks the current policy again whether identity may still perform
// op on the resolved path real of a file opened earlier. It is called
// before every read and write on an open handle, so that a rule change
// takes effect at once and not only for files opened after it.
func (g *Guard) Recheck(id, real string, op policy.Op) error {
	d := g.Policy().Check(id, real, op)
	if d.Allowed {
		return nil
	}
	d.Reason = "rules changed while the file was open: " + d.Reason
	return &DeniedError{Path: real, Op: op.String(), Decision: d}
}

// capget is the system call; tests replace it.
var capget = unix.Capget

// CheckCapabilities refuses to run with any Linux capability in the
// effective or permitted set. CAP_DAC_OVERRIDE or CAP_DAC_READ_SEARCH
// would let Pathlatch read files that the operating system would otherwise
// keep from it, removing the second line of defence behind the rules.
func CheckCapabilities() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := capget(&hdr, &data[0]); err != nil {
		return fmt.Errorf("cannot read the process's capabilities: %w", err)
	}
	eff := uint64(data[1].Effective)<<32 | uint64(data[0].Effective)
	perm := uint64(data[1].Permitted)<<32 | uint64(data[0].Permitted)
	if eff|perm != 0 {
		return fmt.Errorf("the process has Linux capabilities (effective %#x, permitted %#x); "+
			"run pathlatch with CapabilityBoundingSet= and AmbientCapabilities= empty, as in deploy/pathlatch.service", eff, perm)
	}
	return nil
}

// readOnlyHint explains a write refused by a read-only mount: under
// systemd with ProtectSystem=strict, only directories listed in
// ReadWritePaths= can be written.
func readOnlyHint(err error) error {
	if errors.Is(err, unix.EROFS) {
		return fmt.Errorf("%w (under systemd with ProtectSystem=strict, add the directory to ReadWritePaths= in the unit)", err)
	}
	return err
}
