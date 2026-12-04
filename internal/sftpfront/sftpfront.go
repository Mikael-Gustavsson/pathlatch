// Package sftpfront translates SFTP requests into calls to fsguard and
// writes an audit entry for each of them. It holds no file access logic of
// its own: every decision is made by the policy through fsguard.
//
// Error details (resolved paths, rule lines) go to the audit log only; the
// client sees plain SFTP status codes.
package sftpfront

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// Session serves SFTP requests for one authenticated identity.
type Session struct {
	ID       string // random session id, for the log
	Identity string
	Key      string // key fingerprint
	Remote   string // client address
	Guard    *fsguard.Guard
	Log      *audit.Logger
	// Activity, if set, is called for every SFTP request (for the idle
	// timeout).
	Activity func()

	// Rate limit for denied events (see log).
	mu         sync.Mutex
	window     time.Time
	inWindow   int
	suppressed int
}

// MaxDeniedPerSecond bounds the denied events one session writes to the
// audit log per second. Further refusals in the same second are counted
// and reported in one summary line, so that a client cannot flood the log.
// Nothing is lost that grants access: suppressed events are refusals.
const MaxDeniedPerSecond = 20

// log writes an event, unless it is a refusal over the rate limit. It
// returns the logger's error: an access whose record could not be written
// must be refused.
func (s *Session) log(e audit.Event) error {
	s.mu.Lock()
	now := time.Now()
	if now.Sub(s.window) >= time.Second {
		s.flushLocked()
		s.window, s.inWindow = now, 0
	}
	if e.Result == audit.Denied {
		if s.inWindow >= MaxDeniedPerSecond {
			s.suppressed++
			s.mu.Unlock()
			return nil
		}
		s.inWindow++
	}
	s.mu.Unlock()
	return s.Log.Log(e)
}

// flushLocked writes the summary of suppressed refusals, if any.
func (s *Session) flushLocked() {
	if s.suppressed == 0 {
		return
	}
	s.Log.Log(audit.Event{
		Event: "rate-limit", Session: s.ID, Remote: s.Remote, Identity: s.Identity, Key: s.Key,
		Result: audit.Denied, Reason: fmt.Sprintf("%d denied events not logged (limit %d per second)", s.suppressed, MaxDeniedPerSecond),
	})
	s.suppressed = 0
}

// Close writes any pending summary. Call it when the session ends.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.flushLocked()
}

// errNoAuditLog refuses an access while the audit log cannot be written.
var errNoAuditLog = fmt.Errorf("audit log cannot be written: %w", fs.ErrPermission)

// logOrRefuse logs an event for an access that succeeded. If the event
// cannot be written, the access is refused: nothing is opened, listed or
// shown without a record.
func (s *Session) logOrRefuse(e audit.Event) error {
	if err := s.log(e); err != nil {
		return errNoAuditLog
	}
	return nil
}

// logFirst returns an fsguard.Before that writes the entry for an allowed
// change before the change happens, and stops the change when the entry
// cannot be written. *ran records that it was called.
func (s *Session) logFirst(ev, p string, op func(fsguard.Resolved) string, ran *bool) fsguard.Before {
	return func(res fsguard.Resolved) error {
		*ran = true
		return s.logOrRefuse(s.event(ev, op(res), p, res, nil))
	}
}

// logNotDone logs a change that was refused or failed, unless it failed
// because its own entry could not be written.
func (s *Session) logNotDone(ev, op, p string, res fsguard.Resolved, err error, ran bool) {
	if ran && errors.Is(err, errNoAuditLog) {
		return
	}
	s.log(s.event(ev, op, p, res, err))
}

func fixedOp(op string) func(fsguard.Resolved) string {
	return func(fsguard.Resolved) string { return op }
}

func writeOp(res fsguard.Resolved) string {
	if res.AppendOnly() {
		return "append"
	}
	return "write"
}

// refuseIfLogFailing refuses an access that is not logged when it
// succeeds while the audit log is failing. The refusal itself is logged, which also notices
// when the log works again.
func (s *Session) refuseIfLogFailing(ev, op, p string) error {
	if !s.Log.Failing() {
		return nil
	}
	s.log(audit.Event{
		Event: ev, Session: s.ID, Remote: s.Remote, Identity: s.Identity, Key: s.Key,
		Op: op, Path: p, Result: audit.Denied, Reason: "audit log cannot be written",
	})
	return sftp.ErrSSHFxPermissionDenied
}

// active records an SFTP request.
func (s *Session) active() {
	if s.Activity != nil {
		s.Activity()
	}
}

// Handlers returns the pkg/sftp handlers for this session.
func (s *Session) Handlers() sftp.Handlers {
	return sftp.Handlers{FileGet: s, FilePut: s, FileCmd: s, FileList: s}
}

func (s *Session) event(ev, op, p string, res fsguard.Resolved, err error) audit.Event {
	e := audit.Event{
		Event: ev, Session: s.ID, Remote: s.Remote, Identity: s.Identity, Key: s.Key,
		Op: op, Path: p, Reason: res.Decision.Reason,
	}
	if res.Real != "" && res.Real != fsguard.Clean(p) {
		e.RealPath = res.Real
	}
	if res.Decision.Rule != nil {
		e.RuleLine = res.Decision.Rule.Line
	}
	switch {
	case err == nil:
		e.Result = audit.Allowed
	case errors.Is(err, fs.ErrPermission):
		e.Result = audit.Denied
		var de *fsguard.DeniedError
		if errors.As(err, &de) {
			e.Reason = de.Decision.Reason
			if de.Decision.Rule != nil {
				e.RuleLine = de.Decision.Rule.Line
			}
		} else {
			e.Reason = err.Error()
		}
	default:
		e.Result = audit.Failed
		e.Error = err.Error()
	}
	return e
}

func (s *Session) denyUnsupported(op, p string) error {
	s.log(audit.Event{
		Event: op, Session: s.ID, Remote: s.Remote, Identity: s.Identity, Key: s.Key,
		Op: op, Path: p, Result: audit.Denied, Reason: "operation not supported",
	})
	return sftp.ErrSSHFxPermissionDenied
}

// clientError hides details from the client.
func clientError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrPermission):
		return sftp.ErrSSHFxPermissionDenied
	case errors.Is(err, fs.ErrNotExist):
		return sftp.ErrSSHFxNoSuchFile
	default:
		return sftp.ErrSSHFxFailure
	}
}

// Fileread implements sftp.FileReader.
func (s *Session) Fileread(r *sftp.Request) (io.ReaderAt, error) {
	s.active()
	f, res, err := s.Guard.OpenRead(s.Identity, r.Filepath)
	if err != nil {
		s.log(s.event("open", "read", r.Filepath, res, err))
		return nil, clientError(err)
	}
	if err := s.logOrRefuse(s.event("open", "read", r.Filepath, res, nil)); err != nil {
		f.Close()
		return nil, clientError(err)
	}
	return &trackedFile{s: s, path: r.Filepath, real: res.Real, r: f, closer: f}, nil
}

// Filewrite implements sftp.FileWriter.
func (s *Session) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return s.openWrite(r)
}

// OpenFile implements sftp.OpenFileWriter, for handles opened for both
// reading and writing.
func (s *Session) OpenFile(r *sftp.Request) (sftp.WriterAtReaderAt, error) {
	return s.openWrite(r)
}

func (s *Session) openWrite(r *sftp.Request) (*trackedFile, error) {
	s.active()
	pf := r.Pflags()
	ran := false
	w, res, err := s.Guard.OpenWrite(s.Identity, r.Filepath, fsguard.WriteFlags{
		Read: pf.Read, Create: pf.Creat, Trunc: pf.Trunc, Excl: pf.Excl,
		Before: s.logFirst("open", r.Filepath, writeOp, &ran),
	})
	if err != nil {
		op := "write"
		if ran {
			op = writeOp(res)
		}
		s.logNotDone("open", op, r.Filepath, res, err, ran)
		return nil, clientError(err)
	}
	need := policy.OpWrite
	if w.AppendOnly() {
		need = policy.OpAppend
	}
	return &trackedFile{s: s, path: r.Filepath, real: res.Real, r: w, w: w, closer: w, appendMode: pf.Append, writeOp: need}, nil
}

// trackedFile counts bytes and logs a close event.
type trackedFile struct {
	s          *Session
	path, real string
	r          io.ReaderAt
	w          fsguard.Writer
	closer     io.Closer
	appendMode bool      // SFTP append flag: every write goes to the end
	writeOp    policy.Op // permission each write needs
	read       atomic.Int64
	written    atomic.Int64
	closed     atomic.Bool
}

// recheck refuses a read or write on an open handle when the rules no
// longer allow it, and logs the refusal.
func (t *trackedFile) recheck(ev string, op policy.Op) error {
	err := t.s.Guard.Recheck(t.s.Identity, t.real, op)
	if err != nil {
		t.s.log(t.s.event(ev, op.String(), t.path, fsguard.Resolved{Real: t.real}, err))
		return clientError(err)
	}
	return nil
}

func (t *trackedFile) ReadAt(p []byte, off int64) (int, error) {
	t.s.active()
	if err := t.recheck("read", policy.OpRead); err != nil {
		return 0, err
	}
	n, err := t.r.ReadAt(p, off)
	t.read.Add(int64(n))
	return n, err
}

func (t *trackedFile) WriteAt(p []byte, off int64) (int, error) {
	t.s.active()
	if t.w == nil {
		return 0, sftp.ErrSSHFxPermissionDenied
	}
	if err := t.recheck("write", t.writeOp); err != nil {
		return 0, err
	}
	if t.appendMode {
		// With the SFTP append flag the offset is ignored and data goes
		// to the end of the file.
		size, err := t.size()
		if err != nil {
			return 0, clientError(err)
		}
		off = size
	}
	n, err := t.w.WriteAt(p, off)
	t.written.Add(int64(n))
	if err != nil {
		t.s.log(t.s.event("write", t.writeOp.String(), t.path, fsguard.Resolved{Real: t.real}, err))
		return n, clientError(err)
	}
	return n, nil
}

func (t *trackedFile) size() (int64, error) { return t.w.Size() }

func (t *trackedFile) Close() error {
	if !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := t.closer.Close()
	t.s.Log.Log(audit.Event{
		Event: "close", Session: t.s.ID, Remote: t.s.Remote, Identity: t.s.Identity, Key: t.s.Key,
		Path: t.path, Result: audit.OK, BytesRead: t.read.Load(), BytesWritten: t.written.Load(),
	})
	return err
}

// Filecmd implements sftp.FileCmder. Only setting the size and the
// timestamps of a writable file is supported; everything else is refused.
func (s *Session) Filecmd(r *sftp.Request) error {
	s.active()
	switch r.Method {
	case "Setstat":
		flags := r.AttrFlags()
		attrs := r.Attributes()
		if flags.UidGid || flags.Permissions {
			return s.denyUnsupported("chmod/chown", r.Filepath)
		}
		if flags.Size {
			ran := false
			res, err := s.Guard.Truncate(s.Identity, r.Filepath, int64(attrs.Size),
				s.logFirst("setstat", r.Filepath, fixedOp("truncate"), &ran))
			if err != nil {
				s.logNotDone("setstat", "truncate", r.Filepath, res, err, ran)
				return clientError(err)
			}
		}
		if flags.Acmodtime {
			ran := false
			res, err := s.Guard.SetTimes(s.Identity, r.Filepath, int64(attrs.Atime), int64(attrs.Mtime),
				s.logFirst("setstat", r.Filepath, fixedOp("set-times"), &ran))
			if err != nil {
				s.logNotDone("setstat", "set-times", r.Filepath, res, err, ran)
				return clientError(err)
			}
		}
		return nil
	default:
		// Rename, Remove, Rmdir, Mkdir, Link, Symlink, PosixRename, StatVFS.
		return s.denyUnsupported(lower(r.Method), r.Filepath)
	}
}

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// Filelist implements sftp.FileLister.
func (s *Session) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	s.active()
	switch r.Method {
	case "List":
		infos, res, err := s.Guard.List(s.Identity, r.Filepath)
		if err == nil {
			err = s.logOrRefuse(s.event("list", "list", r.Filepath, res, nil))
		} else {
			s.log(s.event("list", "list", r.Filepath, res, err))
		}
		if err != nil {
			return nil, clientError(err)
		}
		return listerAt(infos), nil
	case "Stat", "Lstat":
		if err := s.refuseIfLogFailing("stat", "stat", r.Filepath); err != nil {
			return nil, err
		}
		fi, res, err := s.Guard.Stat(s.Identity, r.Filepath)
		if err != nil {
			// Successful stats are frequent and harmless; log refusals.
			s.log(s.event("stat", "stat", r.Filepath, res, err))
			return nil, clientError(err)
		}
		return listerAt{fi}, nil
	default:
		// Readlink: symlinks are shown as their targets and never revealed.
		return nil, s.denyUnsupported(lower(r.Method), r.Filepath)
	}
}

type listerAt []os.FileInfo

func (l listerAt) ListAt(dst []os.FileInfo, off int64) (int, error) {
	if off >= int64(len(l)) {
		return 0, io.EOF
	}
	n := copy(dst, l[off:])
	if off+int64(n) >= int64(len(l)) {
		return n, io.EOF
	}
	return n, nil
}
