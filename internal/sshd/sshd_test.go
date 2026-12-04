package sshd

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

const secretMarker = "SECRET-PERSONAL-DATA-1234"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t       *testing.T
	root    string
	addr    string
	srv     *Server
	log     *syncBuf
	anna    ssh.Signer
	agent   ssh.Signer
	hostPub ssh.PublicKey
}

func newSigner(t *testing.T) ssh.Signer {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(id string, s ssh.Signer) string {
	return id + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + "\n"
}

func setup(t *testing.T, idle, maxSession time.Duration) *env {
	t.Helper()
	root, _ := filepath.EvalSymlinks(t.TempDir())
	files := map[string]string{
		"public/a.txt":        "public a",
		"projects/plan.md":    "plan v1",
		"logs/app.log":        "line1\n",
		"secret/personal.csv": secretMarker,
	}
	for name, body := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.Symlink("../secret/personal.csv", filepath.Join(root, "public/escape"))

	e := &env{t: t, root: root, log: &syncBuf{}, anna: newSigner(t), agent: newSigner(t)}
	keys, err := config.ParseKeys("keys", []byte(keyLine("anna", e.anna)+keyLine("anna-agent", e.agent)))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := config.ParseRules("rules", []byte(strings.ReplaceAll(`
[anna]
read   ROOT/public/**
write  ROOT/projects/*.md
append ROOT/logs/*.log

[anna-agent]
read   ROOT/projects/*.md
`, "ROOT", root)))
	if err != nil {
		t.Fatal(err)
	}
	host := newSigner(t)
	e.hostPub = host.PublicKey()
	e.srv = New(Options{
		HostKey: host, Keys: keys, Guard: fsguard.New(policy.New(rules)),
		Log: audit.New(e.log), IdleTimeout: idle, MaxSession: maxSession,
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = l.Addr().String()
	go e.srv.Serve(l)
	t.Cleanup(func() { e.srv.Close() })
	return e
}

func (e *env) dial(auth ...ssh.AuthMethod) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User:            "ignored",
		Auth:            auth,
		HostKeyCallback: ssh.FixedHostKey(e.hostPub),
		Timeout:         5 * time.Second,
	})
}

func (e *env) sftp(s ssh.Signer) (*sftp.Client, *ssh.Client) {
	e.t.Helper()
	c, err := e.dial(ssh.PublicKeys(s))
	if err != nil {
		e.t.Fatalf("dial: %v", err)
	}
	sc, err := sftp.NewClient(c)
	if err != nil {
		c.Close()
		e.t.Fatalf("sftp: %v", err)
	}
	e.t.Cleanup(func() { sc.Close(); c.Close() })
	return sc, c
}

func isPermission(err error) bool {
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	var se *sftp.StatusError
	return errors.As(err, &se) && se.FxCode() == sftp.ErrSSHFxPermissionDenied
}

func TestLoginRequiresKnownKey(t *testing.T) {
	e := setup(t, 0, 0)
	if _, err := e.dial(ssh.PublicKeys(newSigner(t))); err == nil {
		t.Error("unknown key accepted")
	}
	if _, err := e.dial(ssh.Password("hunter2")); err == nil {
		t.Error("password login accepted")
	}
	if _, err := e.dial(ssh.KeyboardInteractive(func(string, string, []string, []bool) ([]string, error) { return nil, nil })); err == nil {
		t.Error("keyboard-interactive login accepted")
	}
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatalf("known key refused: %v", err)
	}
	c.Close()
	// The server logs after the handshake, so the client may finish first.
	for deadline := time.Now().Add(2 * time.Second); !strings.Contains(e.log.String(), `"event":"login"`) ||
		!strings.Contains(e.log.String(), `"identity":"anna"`); {
		if time.Now().After(deadline) {
			t.Fatalf("login not logged:\n%s", e.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestOnlySFTPIsAvailable(t *testing.T) {
	e := setup(t, 0, 0)
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for name, try := range map[string]func(*ssh.Session) error{
		"exec":  func(s *ssh.Session) error { return s.Start("id") },
		"shell": func(s *ssh.Session) error { return s.Shell() },
		"pty":   func(s *ssh.Session) error { return s.RequestPty("xterm", 40, 80, ssh.TerminalModes{}) },
		"other subsystem": func(s *ssh.Session) error {
			return s.RequestSubsystem("netconf")
		},
	} {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := try(s); err == nil {
			t.Errorf("%s accepted", name)
		}
		s.Close()
	}
	// Port forwarding in both directions.
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("direct-tcpip accepted")
	}
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("tcpip-forward accepted")
	}
	log := e.log.String()
	for _, want := range []string{`"op":"exec"`, `"op":"shell"`, `"op":"pty-req"`, `"op":"channel:direct-tcpip"`, `"op":"global:tcpip-forward"`} {
		if !strings.Contains(log, want) {
			t.Errorf("refusal %s not logged", want)
		}
	}
}

func TestReadAndList(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.anna)

	wd, err := sc.Getwd()
	if err != nil || wd != e.root {
		t.Errorf("start directory = %q, %v; want %q", wd, err, e.root)
	}
	f, err := sc.Open(e.root + "/public/a.txt")
	if err != nil {
		t.Fatalf("open allowed: %v", err)
	}
	b, _ := io.ReadAll(f)
	f.Close()
	if string(b) != "public a" {
		t.Errorf("content = %q", b)
	}
	for _, p := range []string{
		e.root + "/secret/personal.csv",
		e.root + "/public/../secret/personal.csv",
		e.root + "/public/escape",
		"/etc/passwd",
		"/etc/shadow-does-not-exist",
	} {
		if f, err := sc.Open(p); !isPermission(err) {
			if f != nil {
				f.Close()
			}
			t.Errorf("open %s: %v, want permission denied", p, err)
		}
	}
	entries, err := sc.ReadDir(e.root)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, fi := range entries {
		names = append(names, fi.Name())
	}
	sort.Strings(names)
	if got := strings.Join(names, ","); got != "logs,projects,public" {
		t.Errorf("listing = %s", got)
	}
	if _, err := sc.ReadDir(e.root + "/secret"); !isPermission(err) {
		t.Errorf("list secret: %v", err)
	}
	if _, err := sc.ReadLink(e.root + "/public/escape"); err == nil {
		t.Error("readlink allowed")
	}
	// Error messages must not reveal resolved paths or rule details.
	_, err = sc.Open(e.root + "/public/escape")
	if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "rule") {
		t.Errorf("client error leaks detail: %v", err)
	}
	if strings.Contains(e.log.String(), secretMarker) {
		t.Error("file contents in the audit log")
	}
}

func TestWrite(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.anna)
	// Overwrite (O_TRUNC) and create where write is granted.
	for _, p := range []string{e.root + "/projects/plan.md", e.root + "/projects/new.md"} {
		f, err := sc.Create(p)
		if err != nil {
			t.Fatalf("create %s: %v", p, err)
		}
		if _, err := f.Write([]byte("v2")); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		f.Close()
		if b, _ := os.ReadFile(p); string(b) != "v2" {
			t.Errorf("%s = %q", p, b)
		}
	}
	// Times can be set on writable files (editors and sshfs do this).
	mt := time.Unix(1_700_000_000, 0)
	if err := sc.Chtimes(e.root+"/projects/plan.md", mt, mt); err != nil {
		t.Errorf("chtimes on writable file: %v", err)
	}
	if err := sc.Truncate(e.root+"/projects/plan.md", 1); err != nil {
		t.Errorf("truncate writable file: %v", err)
	}
	// Refused writes.
	for _, p := range []string{e.root + "/public/a.txt", e.root + "/public/new.txt", e.root + "/secret/personal.csv", e.root + "/logs/app.log", e.root + "/logs/new.log"} {
		if f, err := sc.Create(p); !isPermission(err) {
			if f != nil {
				f.Close()
			}
			t.Errorf("create %s: %v, want permission denied", p, err)
		}
	}
	if b, _ := os.ReadFile(e.root + "/public/a.txt"); string(b) != "public a" {
		t.Error("read-only file changed")
	}
	// Everything that changes the directory structure is refused.
	ops := map[string]func() error{
		"remove":  func() error { return sc.Remove(e.root + "/projects/plan.md") },
		"rename":  func() error { return sc.Rename(e.root+"/projects/plan.md", e.root+"/projects/x.md") },
		"posix":   func() error { return sc.PosixRename(e.root+"/projects/plan.md", e.root+"/projects/x.md") },
		"mkdir":   func() error { return sc.Mkdir(e.root + "/projects/newdir") },
		"rmdir":   func() error { return sc.RemoveDirectory(e.root + "/logs") },
		"symlink": func() error { return sc.Symlink(e.root+"/secret/personal.csv", e.root+"/projects/l.md") },
		"link":    func() error { return sc.Link(e.root+"/secret/personal.csv", e.root+"/projects/h.md") },
		"chmod":   func() error { return sc.Chmod(e.root+"/projects/plan.md", 0o777) },
		"chown":   func() error { return sc.Chown(e.root+"/projects/plan.md", 0, 0) },
	}
	for name, op := range ops {
		if err := op(); err == nil {
			t.Errorf("%s allowed", name)
		}
	}
	if _, err := os.Stat(e.root + "/projects/plan.md"); err != nil {
		t.Error("plan.md was removed or renamed")
	}
}

func TestAppend(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.anna)
	path := e.root + "/logs/app.log"

	// Open without truncation, seek to the end and write: allowed.
	f, err := sc.OpenFile(path, os.O_WRONLY)
	if err != nil {
		t.Fatalf("open for append: %v", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("line2\n")); err != nil {
		t.Fatalf("append at end: %v", err)
	}
	// Writing at the start is refused.
	if _, err := f.WriteAt([]byte("EVIL"), 0); err == nil {
		t.Error("write at offset 0 of append-only file allowed")
	}
	f.Close()

	// With the SFTP append flag, data goes to the end whatever the offset.
	f, err = sc.OpenFile(path, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatalf("open with O_APPEND: %v", err)
	}
	if _, err := f.Write([]byte("line3\n")); err != nil {
		t.Fatalf("O_APPEND write: %v", err)
	}
	f.Close()

	if b, _ := os.ReadFile(path); string(b) != "line1\nline2\nline3\n" {
		t.Errorf("app.log = %q", b)
	}
	// Truncation is refused.
	if err := sc.Truncate(path, 0); !isPermission(err) {
		t.Errorf("truncate append file: %v", err)
	}
	if f, err := sc.OpenFile(path, os.O_WRONLY|os.O_TRUNC); err == nil {
		f.Close()
		t.Error("open with O_TRUNC allowed on append file")
	}
	if !strings.Contains(e.log.String(), `"op":"append"`) {
		t.Error("append open not logged as append")
	}
}

func TestAgentIdentityIsSeparate(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.agent)
	if _, err := sc.Open(e.root + "/projects/plan.md"); err != nil {
		t.Errorf("agent read: %v", err)
	}
	if f, err := sc.Create(e.root + "/projects/plan.md"); !isPermission(err) {
		if f != nil {
			f.Close()
		}
		t.Errorf("agent write: %v, want permission denied", err)
	}
	if _, err := sc.Open(e.root + "/public/a.txt"); !isPermission(err) {
		t.Errorf("agent read outside its rules: %v", err)
	}
	if !strings.Contains(e.log.String(), `"identity":"anna-agent"`) {
		t.Error("agent identity not in log")
	}
}

func TestAuditLogFields(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.anna)
	f, _ := sc.Open(e.root + "/public/a.txt")
	io.ReadAll(f)
	f.Close()
	sc.Open(e.root + "/secret/personal.csv")
	time.Sleep(100 * time.Millisecond)
	log := e.log.String()
	for _, want := range []string{
		`"event":"open","session":`,
		`"op":"read","path":"` + e.root + `/public/a.txt","result":"allowed","rule_line":3`,
		`"event":"close"`, `"bytes_read":8`,
		`"path":"` + e.root + `/secret/personal.csv","result":"denied"`,
		`"key":"SHA256:`, `"remote":"127.0.0.1:`,
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log lacks %s\n%s", want, log)
		}
	}
}

func waitClosed(t *testing.T, c *ssh.Client, within time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(within):
		t.Fatal("connection still open")
	}
}

func TestIdleTimeout(t *testing.T) {
	e := setup(t, 300*time.Millisecond, 0)
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitClosed(t, c, 3*time.Second)
}

func TestMaxSession(t *testing.T) {
	e := setup(t, 0, 400*time.Millisecond)
	sc, c := e.sftp(e.anna)
	// Keep the session busy: the lifetime limit applies anyway.
	go func() {
		for i := 0; i < 50; i++ {
			sc.Stat(e.root + "/public/a.txt")
			time.Sleep(20 * time.Millisecond)
		}
	}()
	waitClosed(t, c, 3*time.Second)
	if !strings.Contains(e.log.String(), "session-expired") {
		t.Error("expiry not logged")
	}
}

func TestRemovedKeyEndsSession(t *testing.T) {
	e := setup(t, 0, 0)
	_, c := e.sftp(e.anna)
	keys, err := config.ParseKeys("keys", []byte(keyLine("anna-agent", e.agent)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetKeys(keys)
	waitClosed(t, c, 3*time.Second)
	if _, err := e.dial(ssh.PublicKeys(e.anna)); err == nil {
		t.Error("removed key can still log in")
	}
	if !strings.Contains(e.log.String(), "session-revoked") {
		t.Error("revocation not logged")
	}
}

func TestSubsystemName(t *testing.T) {
	if subsystemName([]byte{0, 0, 0, 4, 's', 'f', 't', 'p'}) != "sftp" {
		t.Error("valid payload")
	}
	for _, p := range [][]byte{nil, {0, 0, 0}, {0, 0, 0, 9, 's'}, {0, 0, 0, 1, 's', 'x'}} {
		if subsystemName(p) != "" {
			t.Errorf("malformed payload %v accepted", p)
		}
	}
}
