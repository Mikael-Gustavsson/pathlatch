package sshd

// Regression tests for findings in docs/Säkerhetsgranskning – Pathlatch.md.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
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
	// A third is closed without a server banner. The kernel hands
	// connections to Accept in order, so the server sees both silent ones
	// first.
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
	waitLog(t, e, "too many unauthenticated connections")
	// Freeing a slot lets a real client in, once the server has seen it go.
	silent[0].Close()
	dialEventually(t, e).Close()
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

// switchWriter fails every write while fail is set, as a full disk would.
type switchWriter struct {
	w    io.Writer
	fail atomic.Bool
}

func (s *switchWriter) Write(p []byte) (int, error) {
	if s.fail.Load() {
		return 0, syscall.ENOSPC
	}
	return s.w.Write(p)
}

// restart replaces e's server with one built from o (HostKey, Keys and
// Guard are taken from the old one).
func (e *env) restart(o Options) {
	e.t.Helper()
	old := e.srv.opts
	e.srv.Close()
	o.HostKey, o.Keys, o.Guard = old.HostKey, old.Keys, old.Guard
	e.srv = New(o)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	e.addr = l.Addr().String()
	go e.srv.Serve(l)
	e.t.Cleanup(func() { e.srv.Close() })
}

// PL-13: while the audit log cannot be written, no file is opened, listed
// or shown; access resumes when the log works again.
func TestNoAccessWithoutAuditLog(t *testing.T) {
	e := setup(t, 0, 0)
	sw := &switchWriter{w: e.log}
	e.restart(Options{Log: audit.New(sw)})
	sc, _ := e.sftp(e.anna)
	open, err := sc.Open(e.root + "/public/a.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()

	sw.fail.Store(true)
	if f, err := sc.Open(e.root + "/public/a.txt"); err == nil {
		f.Close()
		t.Error("file opened while the audit log fails")
	}
	if _, err := sc.OpenFile(e.root+"/projects/new.md", os.O_WRONLY|os.O_CREATE); err == nil {
		t.Error("file created while the audit log fails")
	}
	if _, err := sc.ReadDir(e.root + "/public"); err == nil {
		t.Error("directory listed while the audit log fails")
	}
	if _, err := sc.Stat(e.root + "/public/a.txt"); err == nil {
		t.Error("file shown while the audit log fails")
	}
	// Files already open stay usable.
	if _, err := open.ReadAt(make([]byte, 4), 0); err != nil {
		t.Errorf("read on a file opened before the failure: %v", err)
	}

	sw.fail.Store(false)
	f, err := sc.Open(e.root + "/public/a.txt")
	if err != nil {
		t.Fatalf("open after the log recovered: %v", err)
	}
	f.Close()
}

// PL-13: a client cannot flood the log with refusals: at most
// MaxDeniedPerSecond denied events per session and second are written,
// and the rest are counted in a summary line.
func TestDeniedEventsRateLimited(t *testing.T) {
	e := setup(t, 0, 0)
	sc, c := e.sftp(e.anna)
	const tries = 200
	for i := 0; i < tries; i++ {
		if f, err := sc.Open(e.root + "/secret/personal.csv"); err == nil {
			f.Close()
			t.Fatal("secret opened")
		}
	}
	sc.Close()
	c.Close()
	waitLog(t, e, `"event":"logout"`)
	log := e.log.String()
	denied := strings.Count(log, `"result":"denied"`)
	if denied >= tries {
		t.Errorf("%d denied events written for %d refusals: not limited", denied, tries)
	}
	if !strings.Contains(log, "denied events not logged") {
		t.Errorf("no summary of suppressed events:\n%s", log)
	}
}

func TestMain(m *testing.M) {
	// Most tests log in from 127.0.0.1 after failed attempts; only the
	// back-off test wants the delay.
	backoffBase = 0
	os.Exit(m.Run())
}

// The tests below never wait a fixed time for the server: what the server
// does after a client has gone (freeing a slot, recording a failed
// handshake, writing a log line) is polled for until it has happened.

// eventually waits until cond holds, for at most five seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// waitLog waits until the audit log contains s.
func waitLog(t *testing.T, e *env, s string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(e.log.String(), s); {
		if time.Now().After(deadline) {
			t.Fatalf("log lacks %q:\n%s", s, e.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// dialEventually logs in as anna, retrying while the server still refuses
// the connection (a slot not yet freed, a back-off not yet over).
func dialEventually(t *testing.T, e *env) *ssh.Client {
	t.Helper()
	var c *ssh.Client
	eventually(t, "a successful login", func() bool {
		var err error
		c, err = e.dial(ssh.PublicKeys(e.anna))
		return err == nil
	})
	return c
}

// backoffState returns the failed handshakes recorded for host and the
// back-off they set. The back-off is measured from the address's last
// connection, so read it before the next one.
func (e *env) backoffState(host string) (failures int, wait time.Duration) {
	s := e.srv
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	a := s.addrs[host]
	if a == nil {
		return 0, 0
	}
	if !a.until.IsZero() {
		wait = a.until.Sub(a.last)
	}
	return a.failures, wait
}

// silentConns opens n TCP connections that never start the handshake.
func silentConns(t *testing.T, addr string, n int) []net.Conn {
	t.Helper()
	var out []net.Conn
	for i := 0; i < n; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		out = append(out, c)
	}
	// No wait needed: the kernel hands connections to Accept in order, so
	// the server sees these before any later connection.
	return out
}

// closedAtOnce reports whether the server closes a new connection without
// sending its banner.
func closedAtOnce(t *testing.T, addr string) bool {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		return true
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c.Read(make([]byte, 64))
	return err != nil
}

// PL-05: one address may hold at most MaxUnauthPerIP connections in the
// handshake, however large MaxStartups is.
func TestUnauthenticatedPerAddressLimited(t *testing.T) {
	e := setup(t, 0, 0)
	silent := silentConns(t, e.addr, MaxUnauthPerIP)
	if !closedAtOnce(t, e.addr) {
		t.Errorf("connection %d from one address got a banner, limit is %d", MaxUnauthPerIP+1, MaxUnauthPerIP)
	}
	silent[0].Close()
	dialEventually(t, e).Close()
}

// PL-05: after failed handshakes an address must wait, twice as long
// after each failure; a successful login clears the delay.
func TestFailedHandshakesBackOff(t *testing.T) {
	// Long enough that the login right after the failure always falls
	// inside the back-off, however slow the machine.
	backoffBase = 2 * time.Second
	defer func() { backoffBase = 0 }()
	const host = "127.0.0.1"
	e := setup(t, 0, 0)
	stranger := newSigner(t)
	failures := func(n int) {
		t.Helper()
		// The server records the failure when the client has gone, which
		// may be after the client's dial has returned.
		eventually(t, fmt.Sprintf("%d recorded failures", n), func() bool { f, _ := e.backoffState(host); return f == n })
	}
	if c, err := e.dial(ssh.PublicKeys(stranger)); err == nil {
		c.Close()
		t.Fatal("unknown key accepted")
	}
	failures(1)
	if _, wait := e.backoffState(host); wait != backoffBase {
		t.Errorf("back-off after one failure = %s, want %s", wait, backoffBase)
	}
	if c, err := e.dial(ssh.PublicKeys(e.anna)); err == nil {
		c.Close()
		t.Error("login accepted during the back-off after a failure")
	}
	waitLog(t, e, "back-off")
	// Once the back-off is over, the key gets in, and the success clears
	// the count.
	dialEventually(t, e).Close()
	failures(0)
	// So one more failure waits the base time again, not twice it.
	if c, err := e.dial(ssh.PublicKeys(stranger)); err == nil {
		c.Close()
	}
	failures(1)
	if _, wait := e.backoffState(host); wait != backoffBase {
		t.Errorf("back-off after a success and one failure = %s, want %s", wait, backoffBase)
	}
	// A second failure in a row doubles it.
	e.srv.addrMu.Lock()
	e.srv.addrs[host].until = time.Time{} // skip the wait; the count stays
	e.srv.addrMu.Unlock()
	if c, err := e.dial(ssh.PublicKeys(stranger)); err == nil {
		c.Close()
	}
	failures(2)
	if _, wait := e.backoffState(host); wait != 2*backoffBase {
		t.Errorf("back-off after two failures = %s, want %s", wait, 2*backoffBase)
	}
}

// PL-05: the total number of connections is bounded.
func TestTotalConnectionsLimited(t *testing.T) {
	maxConns = 3
	defer func() { maxConns = MaxConns }()
	e := setup(t, 0, 0)
	var clients []*ssh.Client
	for i := 0; i < 3; i++ {
		c, err := e.dial(ssh.PublicKeys(e.anna))
		if err != nil {
			t.Fatalf("login %d: %v", i+1, err)
		}
		clients = append(clients, c)
	}
	if c, err := e.dial(ssh.PublicKeys(e.anna)); err == nil {
		c.Close()
		t.Error("connection over the total limit accepted")
	}
	clients[0].Close()
	dialEventually(t, e).Close()
	for _, c := range clients[1:] {
		c.Close()
	}
}

// F-04 (review 2026-12-04): a key revoked while its login is between the
// handshake and the session's registration must not keep the session.
func TestKeyRevokedDuringLoginEndsSession(t *testing.T) {
	e := setup(t, 0, 0)
	keys, err := config.ParseKeys("keys", []byte(keyLine("anna-agent", e.agent)))
	if err != nil {
		t.Fatal(err)
	}
	e.restart(Options{Log: audit.New(e.log), afterHandshake: func() { e.srv.SetKeys(keys) }})
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	waitClosed(t, c, 3*time.Second)
	waitLog(t, e, "session-revoked")
	if strings.Contains(e.log.String(), `"event":"login"`) {
		t.Errorf("revoked login logged as a login:\n%s", e.log)
	}
}

// F-13 (review 2026-12-04): algorithms known to be weak are never
// negotiated, whatever the SSH library still implements.
func TestWeakAlgorithmsRefused(t *testing.T) {
	e := setup(t, 0, 0)
	for name, cfg := range map[string]ssh.Config{
		"SHA-1 key exchange": {KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1}},
		"SHA-1 MAC":          {Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.HMACSHA1}},
		"truncated SHA-1":    {Ciphers: []string{ssh.CipherAES128CTR}, MACs: []string{ssh.InsecureHMACSHA196}},
		"CBC cipher":         {Ciphers: []string{ssh.InsecureCipherAES128CBC}},
		"RC4 cipher":         {Ciphers: []string{ssh.InsecureCipherRC4128}},
	} {
		c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
			Config: cfg, User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(e.anna)},
			HostKeyCallback: ssh.FixedHostKey(e.hostPub), Timeout: 5 * time.Second,
		})
		if err == nil {
			c.Close()
			t.Errorf("%s accepted", name)
		}
	}
	// A client with the library's defaults still gets in.
	c, err := e.dial(ssh.PublicKeys(e.anna))
	if err != nil {
		t.Fatalf("default client refused: %v", err)
	}
	c.Close()
}

// F-13: the server offers everything the SSH library implements except
// the denied algorithms, so stronger algorithms added to the library
// later are offered without a change here.
func TestAlgorithmsFollowLibrary(t *testing.T) {
	got := algorithms()
	lib := ssh.SupportedAlgorithms()
	for kind, pair := range map[string][2][]string{
		"key exchange": {lib.KeyExchanges, got.KeyExchanges},
		"cipher":       {lib.Ciphers, got.Ciphers},
		"MAC":          {lib.MACs, got.MACs},
		"public key":   {lib.PublicKeyAuths, got.PublicKeyAuths},
	} {
		for _, a := range pair[0] {
			if !weakAlgorithm(a) && !slices.Contains(pair[1], a) {
				t.Errorf("%s %s supported by the library but not offered", kind, a)
			}
		}
		for _, a := range pair[1] {
			if weakAlgorithm(a) {
				t.Errorf("weak %s %s offered", kind, a)
			}
		}
		if len(pair[1]) == 0 {
			t.Errorf("no %s algorithms left", kind)
		}
	}
}

// failingOn fails every write that contains all of parts, as a log that
// breaks at exactly that entry would.
type failingOn struct {
	w     io.Writer
	parts []string
}

func (f *failingOn) Write(p []byte) (int, error) {
	for _, s := range f.parts {
		if !strings.Contains(string(p), s) {
			return f.w.Write(p)
		}
	}
	return 0, syscall.ENOSPC
}

// F-05 (review 2026-12-04): the audit entry for creating, overwriting or
// truncating a file is written before the change. If it cannot be
// written, the file is left as it was.
func TestNoChangeWithoutAuditEntry(t *testing.T) {
	for _, c := range []struct {
		name  string
		parts []string
		do    func(sc *sftp.Client, dir string) error
	}{
		{"create", []string{`"op":"write"`, "new.md", `"result":"allowed"`}, func(sc *sftp.Client, dir string) error {
			f, err := sc.Create(dir + "/new.md")
			if err == nil {
				f.Close()
			}
			return err
		}},
		{"overwrite", []string{`"op":"write"`, "plan.md", `"result":"allowed"`}, func(sc *sftp.Client, dir string) error {
			f, err := sc.OpenFile(dir+"/plan.md", os.O_WRONLY|os.O_TRUNC)
			if err == nil {
				f.Close()
			}
			return err
		}},
		{"truncate", []string{`"op":"truncate"`, `"result":"allowed"`}, func(sc *sftp.Client, dir string) error {
			return sc.Truncate(dir+"/plan.md", 0)
		}},
		{"set times", []string{`"op":"set-times"`, `"result":"allowed"`}, func(sc *sftp.Client, dir string) error {
			mt := time.Unix(1_000_000_000, 0)
			return sc.Chtimes(dir+"/plan.md", mt, mt)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := setup(t, 0, 0)
			dir := e.root + "/projects"
			before, err := os.Stat(dir + "/plan.md")
			if err != nil {
				t.Fatal(err)
			}
			e.restart(Options{Log: audit.New(&failingOn{w: e.log, parts: c.parts})})
			sc, _ := e.sftp(e.anna)
			if err := c.do(sc, dir); err == nil {
				t.Error("succeeded without its audit entry")
			}
			if _, err := os.Stat(dir + "/new.md"); err == nil {
				t.Error("file created without an audit entry")
			}
			after, _ := os.Stat(dir + "/plan.md")
			if b, _ := os.ReadFile(dir + "/plan.md"); string(b) != "plan v1" || !after.ModTime().Equal(before.ModTime()) {
				t.Errorf("plan.md changed without an audit entry (%q, %s)", b, after.ModTime())
			}
		})
	}
}

// F-09 (review 2026-12-04): one identity cannot take every connection;
// other identities still get in.
func TestConnectionsPerIdentityLimited(t *testing.T) {
	maxPerIdentity = 2
	defer func() { maxPerIdentity = MaxConnsPerIdentity }()
	e := setup(t, 0, 0)
	var clients []*ssh.Client
	for i := 0; i < 2; i++ {
		c, err := e.dial(ssh.PublicKeys(e.anna))
		if err != nil {
			t.Fatalf("login %d: %v", i+1, err)
		}
		defer c.Close()
		clients = append(clients, c)
	}
	// The third login of the same identity is closed once the server knows
	// who it is.
	if c, err := e.dial(ssh.PublicKeys(e.anna)); err == nil {
		defer c.Close()
		waitClosed(t, c, 3*time.Second)
	}
	waitLog(t, e, "too many connections for this identity")
	agent, err := e.dial(ssh.PublicKeys(e.agent))
	if err != nil {
		t.Fatalf("another identity refused: %v", err)
	}
	agent.Close()
	clients[0].Close()
	dialEventually(t, e).Close()
}

// F-02 (review 2026-12-04): an identity whose rules say "require
// security-key" logs in with a FIDO2 key only, and adding the requirement
// ends its sessions with other keys.
func TestSecurityKeyRequired(t *testing.T) {
	sk := newSKSigner(t, 0x01)
	e := setup(t, 0, 0)
	keys, err := config.ParseKeys("keys", []byte(keyLine("anna", e.anna)+keyLine("anna", sk)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.SetKeys(keys)
	_, plain := e.sftp(e.anna)

	rules, err := config.ParseRules("rules", []byte(strings.ReplaceAll(
		"[anna]\nrequire security-key\nread ROOT/public/**\n", "ROOT", e.root)))
	if err != nil {
		t.Fatal(err)
	}
	e.srv.opts.Guard.SetPolicy(policy.New(rules))
	e.srv.SetKeys(keys) // as a reload does after the new rules
	waitClosed(t, plain, 3*time.Second)

	if c, err := e.dial(ssh.PublicKeys(e.anna)); err == nil {
		c.Close()
		t.Error("software key accepted for an identity that requires a security key")
	}
	waitLog(t, e, "requires a security key")
	c, err := e.dial(ssh.PublicKeys(sk))
	if err != nil {
		t.Fatalf("security key refused: %v", err)
	}
	c.Close()
}

// keepAlive sends an OpenSSH keepalive every interval until stop closes.
func keepAlive(c *ssh.Client, interval time.Duration, stop chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case <-time.After(interval):
			c.SendRequest("keepalive@openssh.com", true, nil)
		}
	}
}

// F-14 (review 2026-12-04): by default keepalives keep a session open; with
// idle_activity = sftp only SFTP requests do.
func TestIdleActivity(t *testing.T) {
	const idle = time.Second
	for _, sftpOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("sftpOnly=%v", sftpOnly), func(t *testing.T) {
			e := setup(t, 0, 0)
			e.restart(Options{Log: audit.New(e.log), IdleTimeout: idle, IdleSFTPOnly: sftpOnly})
			// Keepalives only.
			c, err := e.dial(ssh.PublicKeys(e.anna))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			stop := make(chan struct{})
			defer close(stop)
			go keepAlive(c, idle/5, stop)
			closed := make(chan struct{})
			go func() { c.Wait(); close(closed) }()
			select {
			case <-closed:
				if !sftpOnly {
					t.Error("session with keepalives closed as idle")
				}
			case <-time.After(3 * idle):
				if sftpOnly {
					t.Error("keepalives kept the session open with idle_activity = sftp")
				}
			}
			// SFTP requests keep it open in both modes.
			sc, c2 := e.sftp(e.anna)
			for deadline := time.Now().Add(3 * idle); time.Now().Before(deadline); {
				if _, err := sc.Stat(e.root + "/public/a.txt"); err != nil {
					t.Fatalf("SFTP activity did not keep the session open: %v", err)
				}
				time.Sleep(idle / 5)
			}
			c2.Close()
		})
	}
}

// F-04 (review 2026-12-04_2): with an RSA host key the server must not
// sign with "ssh-rsa" (SHA-1), only with rsa-sha2-256/512.
func TestRSAHostKeyNoSHA1Signature(t *testing.T) {
	e := setup(t, 0, 0)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(rk)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.opts.HostKey = host
	e.hostPub = host.PublicKey()
	e.restart(Options{Log: audit.New(e.log)})
	dial := func(algo string) error {
		c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
			User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(e.anna)},
			HostKeyCallback: ssh.FixedHostKey(e.hostPub), HostKeyAlgorithms: []string{algo},
			Timeout: 5 * time.Second,
		})
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(ssh.KeyAlgoRSASHA256); err != nil {
		t.Fatalf("rsa-sha2-256 refused: %v", err)
	}
	if err := dial(ssh.KeyAlgoRSA); err == nil {
		t.Error("server signed with ssh-rsa (SHA-1)")
	}
}

// F-04: an ed25519 host key keeps its algorithm, and a host key whose
// signature algorithms cannot be restricted is refused.
func TestHostKeyTypes(t *testing.T) {
	hk, err := HostKey(newSigner(t))
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	if got := hk.(ssh.MultiAlgorithmSigner).Algorithms(); !slices.Equal(got, []string{ssh.KeyAlgoED25519}) {
		t.Errorf("ed25519 algorithms = %v", got)
	}
	// A signer whose algorithms cannot be restricted is refused rather
	// than used with whatever it picks.
	ds := plainSigner{newSigner(t)}
	if _, err := HostKey(ds); err == nil {
		t.Error("unrestrictable host key accepted")
	}
}

// plainSigner hides the AlgorithmSigner methods of a signer.
type plainSigner struct{ s ssh.Signer }

func (p plainSigner) PublicKey() ssh.PublicKey { return p.s.PublicKey() }
func (p plainSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return p.s.Sign(r, data)
}
