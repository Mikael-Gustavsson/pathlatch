package sftpfront

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"

	"github.com/pkg/sftp"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

func TestClientErrorHidesDetails(t *testing.T) {
	denied := &fsguard.DeniedError{Path: "/srv/secret/x", Op: "read", Decision: policy.Decision{Reason: "deny rule on line 7"}}
	cases := []struct {
		in   error
		want error
	}{
		{nil, nil},
		{denied, sftp.ErrSSHFxPermissionDenied},
		{fmt.Errorf("wrapped: %w", fs.ErrPermission), sftp.ErrSSHFxPermissionDenied},
		{fs.ErrNotExist, sftp.ErrSSHFxNoSuchFile},
		{errors.New("/srv/secret/x: disk on fire"), sftp.ErrSSHFxFailure},
	}
	for _, c := range cases {
		if got := clientError(c.in); got != c.want {
			t.Errorf("clientError(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestListerAtPaging(t *testing.T) {
	fi, _ := os.Stat(".")
	l := listerAt{fi, fi, fi}
	buf := make([]os.FileInfo, 2)
	n, err := l.ListAt(buf, 0)
	if n != 2 || err != nil {
		t.Errorf("first page: %d %v", n, err)
	}
	n, err = l.ListAt(buf, 2)
	if n != 1 || err != io.EOF {
		t.Errorf("last page: %d %v", n, err)
	}
	n, err = l.ListAt(buf, 3)
	if n != 0 || err != io.EOF {
		t.Errorf("past end: %d %v", n, err)
	}
}

func TestLower(t *testing.T) {
	if lower("PosixRename") != "posixrename" {
		t.Error(lower("PosixRename"))
	}
}

// failingWriter is an fsguard.Writer whose writes fail.
type failingWriter struct{}

func (failingWriter) WriteAt([]byte, int64) (int, error) {
	return 0, errors.New("no space left on device")
}
func (failingWriter) ReadAt([]byte, int64) (int, error) { return 0, io.EOF }
func (failingWriter) Close() error                      { return nil }
func (failingWriter) Size() (int64, error)              { return 0, nil }
func (failingWriter) AppendOnly() bool                  { return false }

// F-09 (review 2026-12-04_2): a failed write is logged with the operation
// the handle was opened for, not always "append".
func TestFailedWriteLogsItsOperation(t *testing.T) {
	r, err := config.ParseRules("rules", []byte("[anna]\nwrite /srv/f.txt\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []policy.Op{policy.OpWrite, policy.OpAppend} {
		var log bytes.Buffer
		s := &Session{Identity: "anna", Guard: fsguard.New(policy.New(r)), Log: audit.New(&log)}
		w := failingWriter{}
		f := &trackedFile{s: s, path: "/srv/f.txt", real: "/srv/f.txt", r: w, w: w, closer: w, writeOp: op}
		if _, err := f.WriteAt([]byte("x"), 0); err == nil {
			t.Fatal("write did not fail")
		}
		var e audit.Event
		if err := json.Unmarshal(log.Bytes(), &e); err != nil {
			t.Fatalf("log %q: %v", log.String(), err)
		}
		if e.Event != "write" || e.Op != op.String() || e.Result != audit.Failed {
			t.Errorf("%s handle: logged event=%q op=%q result=%q, want write/%s/%s", op, e.Event, e.Op, e.Result, op, audit.Failed)
		}
	}
}
