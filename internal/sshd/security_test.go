package sshd

// Regression tests for findings in docs/Säkerhetsgranskning – Pathlatch.md.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// flakyListener fails its first n Accept calls with EMFILE, as a listener
// does when the process runs out of file descriptors.
type flakyListener struct {
	net.Listener
	fails atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.fails.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: syscall.EMFILE}
	}
	return l.Listener.Accept()
}

// PL-05: a temporary Accept error must not stop the server.
func TestAcceptErrorDoesNotStopServer(t *testing.T) {
	e := setup(t, 0, 0)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	fl := &flakyListener{Listener: l}
	fl.fails.Store(5)
	served := make(chan error, 1)
	go func() { served <- e.srv.Serve(fl) }()
	c, err := ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{
		User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(e.anna)},
		HostKeyCallback: ssh.FixedHostKey(e.hostPub), Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("login after EMFILE: %v", err)
	}
	c.Close()
	select {
	case err := <-served:
		t.Fatalf("Serve returned after a temporary error: %v", err)
	default:
	}
	if !strings.Contains(e.log.String(), `"event":"accept"`) {
		t.Errorf("accept failure not logged:\n%s", e.log)
	}
}

// PL-05: connections beyond MaxStartups that have not authenticated are
// closed at once, and authenticated sessions free their slot.
func TestMaxStartups(t *testing.T) {
	e := setup(t, 0, 0)
	e.srv.Close()
	e.srv = New(Options{HostKey: e.srv.opts.HostKey, Keys: e.srv.opts.Keys, Guard: e.srv.opts.Guard,
		Log: audit.New(e.log), MaxStartups: 2})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = l.Addr().String()
	go e.srv.Serve(l)
	t.Cleanup(func() { e.srv.Close() })

	// Two silent connections fill both slots.
	var silent []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		silent = append(silent, c)
	}
	time.Sleep(100 * time.Millisecond)
	// A third is closed without a server banner.
	c, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 64)); err == nil {
		t.Errorf("third unauthenticated connection got %d bytes, want it closed", n)
	}
	c.Close()
	// The server logs after closing, so the client may see the close first.
	for deadline := time.Now().Add(2 * time.Second); !strings.Contains(e.log.String(), "too many unauthenticated connections"); {
		if time.Now().After(deadline) {
			t.Fatalf("refusal not logged:\n%s", e.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Freeing a slot lets a real client in.
	silent[0].Close()
	time.Sleep(100 * time.Millisecond)
	cl, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatalf("login after a slot was freed: %v", err)
	}
	cl.Close()
}

// PL-05: one connection cannot open unlimited session channels.
func TestSessionChannelsLimited(t *testing.T) {
	e := setup(t, 0, 0)
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var sessions []*ssh.Session
	for i := 0; i < MaxSessionsPerConn; i++ {
		s, err := c.NewSession()
		if err != nil {
			t.Fatalf("session %d: %v", i+1, err)
		}
		sessions = append(sessions, s)
	}
	if s, err := c.NewSession(); err == nil {
		s.Close()
		t.Errorf("session %d accepted, limit is %d", MaxSessionsPerConn+1, MaxSessionsPerConn)
	}
	// Closing one frees a slot.
	sessions[0].Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s, err := c.NewSession()
		if err == nil {
			s.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no session after closing one: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, s := range sessions[1:] {
		s.Close()
	}
}

// PL-13: a failed login records the offered key and user name.
func TestFailedLoginLogsKeyAndUser(t *testing.T) {
	e := setup(t, 0, 0)
	stranger := newSigner(t)
	if _, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User: "mallory", Auth: []ssh.AuthMethod{ssh.PublicKeys(stranger)},
		HostKeyCallback: ssh.FixedHostKey(e.hostPub), Timeout: 5 * time.Second,
	}); err == nil {
		t.Fatal("unknown key accepted")
	}
	log := e.log.String()
	if !strings.Contains(log, ssh.FingerprintSHA256(stranger.PublicKey())) || !strings.Contains(log, `"user":"mallory"`) {
		t.Errorf("failed login without key or user:\n%s", log)
	}
}

// skSigner is a software stand-in for a FIDO2 security key
// (sk-ssh-ed25519@openssh.com) that sets the given flags in every
// signature. Flag 0x01 is user presence: the key was touched.
type skSigner struct {
	priv  ed25519.PrivateKey
	pub   ssh.PublicKey
	app   string
	flags byte
}

func newSKSigner(t *testing.T, flags byte) *skSigner {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	app := "ssh:"
	wire := ssh.Marshal(struct {
		Name, Key, App string
	}{ssh.KeyAlgoSKED25519, string(pub), app})
	pk, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	return &skSigner{priv: priv, pub: pk, app: app, flags: flags}
}

func (s *skSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *skSigner) Sign(_ io.Reader, data []byte) (*ssh.Signature, error) {
	appDigest := sha256.Sum256([]byte(s.app))
	dataDigest := sha256.Sum256(data)
	const counter = 1
	signed := append(appDigest[:], s.flags)
	signed = binary.BigEndian.AppendUint32(signed, counter)
	signed = append(signed, dataDigest[:]...)
	rest := binary.BigEndian.AppendUint32([]byte{s.flags}, counter)
	return &ssh.Signature{Format: ssh.KeyAlgoSKED25519, Blob: ed25519.Sign(s.priv, signed), Rest: rest}, nil
}

// PL-08: a FIDO2 signature without the user-presence flag is refused, so a
// key cannot be used without touching it.
func TestFIDO2RequiresTouch(t *testing.T) {
	touched, untouched := newSKSigner(t, 0x01), newSKSigner(t, 0x00)
	e := setup(t, 0, 0)
	keys, err := config.ParseKeys("keys", []byte(keyLine("anna", touched)+keyLine("anna", untouched)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetKeys(keys)
	// Positive control: proves the test signer produces valid signatures.
	c, err := e.dial(ssh.PublicKeys(touched))
	if err != nil {
		t.Fatalf("FIDO2 login with touch refused: %v", err)
	}
	c.Close()
	if c, err := e.dial(ssh.PublicKeys(untouched)); err == nil {
		c.Close()
		t.Fatal("FIDO2 login without touch (user-presence flag 0) accepted")
	}
}

// PL-06: a rule change also applies to files that are already open: the
// next read or write on the handle is checked against the new rules.
func TestRuleChangeAppliesToOpenHandles(t *testing.T) {
	e := setup(t, 0, 0)
	sc, _ := e.sftp(e.anna)
	r, err := sc.Open(e.root + "/public/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w, err := sc.OpenFile(e.root+"/projects/plan.md", os.O_WRONLY)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	a, err := sc.OpenFile(e.root+"/logs/app.log", os.O_WRONLY|os.O_APPEND)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// New rules: public is gone, projects is only appendable, logs is gone.
	rules, err := config.ParseRules("rules", []byte(strings.ReplaceAll(
		"[anna]\nappend ROOT/projects/*.md\n", "ROOT", e.root)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.opts.Guard.SetPolicy(policy.New(rules))

	if _, err := r.ReadAt(make([]byte, 4), 0); !isPermission(err) {
		t.Errorf("read after the rule was removed: %v, want permission denied", err)
	}
	if _, err := w.WriteAt([]byte("X"), 0); !isPermission(err) {
		t.Errorf("overwrite after write became append: %v, want permission denied", err)
	}
	if _, err := a.Write([]byte("more\n")); !isPermission(err) {
		t.Errorf("append after the rule was removed: %v, want permission denied", err)
	}
	if !strings.Contains(e.log.String(), "rules changed") {
		t.Errorf("refusal on an open handle not logged:\n%s", e.log)
	}
	if b, _ := os.ReadFile(e.root + "/projects/plan.md"); string(b) != "plan v1" {
		t.Errorf("plan.md changed to %q", b)
	}
}
