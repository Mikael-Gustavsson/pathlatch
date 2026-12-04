package sftpfront

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"testing"

	"github.com/pkg/sftp"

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
