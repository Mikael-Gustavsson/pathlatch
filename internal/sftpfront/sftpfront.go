// Package sftpfront translates SFTP requests into calls to fsguard and
// writes an audit entry for each of them. It holds no file access logic of
// its own: every decision is made by the policy through fsguard.
//
// Error details (resolved paths, rule lines) go to the audit log only; the
// client sees plain SFTP status codes.
package sftpfront

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sync/atomic"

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
	s.Log.Log(audit.Event{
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
	f, res, err := s.Guard.OpenRead(s.Identity, r.Filepath)
	s.Log.Log(s.event("open", "read", r.Filepath, res, err))
	if err != nil {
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
	pf := r.Pflags()
	w, res, err := s.Guard.OpenWrite(s.Identity, r.Filepath, fsguard.WriteFlags{
		Read: pf.Read, Create: pf.Creat, Trunc: pf.Trunc, Excl: pf.Excl,
	})
	op := "write"
	if err == nil && w.AppendOnly() {
		op = "append"
	}
	s.Log.Log(s.event("open", op, r.Filepath, res, err))
	if err != nil {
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
		t.s.Log.Log(t.s.event(ev, op.String(), t.path, fsguard.Resolved{Real: t.real}, err))
		return clientError(err)
	}
	return nil
}

func (t *trackedFile) ReadAt(p []byte, off int64) (int, error) {
	if err := t.recheck("read", policy.OpRead); err != nil {
		return 0, err
	}
	n, err := t.r.ReadAt(p, off)
	t.read.Add(int64(n))
	return n, err
}

func (t *trackedFile) WriteAt(p []byte, off int64) (int, error) {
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
		e := t.s.event("write", "append", t.path, fsguard.Resolved{Real: t.real}, err)
		t.s.Log.Log(e)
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
	switch r.Method {
	case "Setstat":
		flags := r.AttrFlags()
		attrs := r.Attributes()
		if flags.UidGid || flags.Permissions {
			return s.denyUnsupported("chmod/chown", r.Filepath)
		}
		if flags.Size {
			res, err := s.Guard.Truncate(s.Identity, r.Filepath, int64(attrs.Size))
			s.Log.Log(s.event("setstat", "truncate", r.Filepath, res, err))
			if err != nil {
				return clientError(err)
			}
		}
		if flags.Acmodtime {
			res, err := s.Guard.SetTimes(s.Identity, r.Filepath, int64(attrs.Atime), int64(attrs.Mtime))
			s.Log.Log(s.event("setstat", "set-times", r.Filepath, res, err))
			if err != nil {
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
	switch r.Method {
	case "List":
		infos, res, err := s.Guard.List(s.Identity, r.Filepath)
		s.Log.Log(s.event("list", "list", r.Filepath, res, err))
		if err != nil {
			return nil, clientError(err)
		}
		return listerAt(infos), nil
	case "Stat", "Lstat":
		fi, res, err := s.Guard.Stat(s.Identity, r.Filepath)
		if err != nil {
			// Successful stats are frequent and harmless; log refusals.
			s.Log.Log(s.event("stat", "stat", r.Filepath, res, err))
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
