package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// fixture lays out a configuration as in production, in separate
// directories under one temp dir:
//
//	etc/   pathlatch.conf, keys, rules  (protected whole)
//	state/ host_key                     (protected whole)
//	log/   audit.log                    (only the file is protected)
//	data/  the served files
type fixture struct {
	dir, etc, data, conf, keys, rules, hostKey, log string
	signer                                          ssh.Signer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	etc := filepath.Join(dir, "etc")
	f := &fixture{dir: dir, etc: etc, data: filepath.Join(dir, "data"),
		conf: filepath.Join(etc, "pathlatch.conf"), keys: filepath.Join(etc, "keys"), rules: filepath.Join(etc, "rules"),
		hostKey: filepath.Join(dir, "state", "host_key"), log: filepath.Join(dir, "log", "audit.log")}
	for _, d := range []string{etc, filepath.Dir(f.log)} {
		os.MkdirAll(d, 0o755)
	}
	for name, body := range map[string]string{
		"public/a.txt":           "a",
		"projects/plan.md":       "plan",
		"projects/internal-x.md": "x",
		"secret/personal.csv":    "secret",
	} {
		p := filepath.Join(f.data, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(body), 0o644)
	}
	os.Symlink("../projects/plan.md", filepath.Join(f.data, "public/plan-link"))
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.signer, _ = ssh.NewSignerFromKey(priv)
	keyLine := "anna " + string(ssh.MarshalAuthorizedKey(f.signer.PublicKey()))
	os.WriteFile(f.keys, []byte(keyLine), 0o644)
	f.writeRules(t, `
[anna]
read   DATA/public/**
write  DATA/projects/*.md
deny   DATA/projects/internal-*.md
`)
	os.WriteFile(f.conf, []byte("listen = 127.0.0.1:0\nkeys_file = keys\nrules_file = rules\nhost_key_file = ../state/host_key\nlog_file = ../log/audit.log\n"), 0o644)
	return f
}

func (f *fixture) writeRules(t *testing.T, src string) {
	t.Helper()
	writeAtomic(t, f.rules, strings.ReplaceAll(src, "DATA", f.data))
}

// writeAtomic replaces a file the running server watches in one step, so
// its poller never loads a truncated or half-written file.
func writeAtomic(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func (f *fixture) run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), append(args[:1:1], append([]string{"-config", f.conf}, args[1:]...)...), &out, &errb)
	return code, out.String(), errb.String()
}

func TestMain(m *testing.M) {
	// Test binaries have no module information; see TestServeChecksDependencies.
	checkDependencies = func() error { return nil }
	// The fixture's files belong to the user running the tests, who can
	// write them; see TestServeChecksPermissions.
	checkPermissions = func(config.Settings) error { return nil }
	os.Exit(m.Run())
}

func TestServeChecksDependencies(t *testing.T) {
	geteuid = func() int { return 1000 }
	checkDependencies = func() error { return errors.New("built with golang.org/x/crypto v0.40.0") }
	defer func() { geteuid = os.Geteuid; checkDependencies = func() error { return nil } }()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"serve"}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "v0.40.0") {
		t.Errorf("code %d, stderr %q: want a refusal naming the version", code, stderr.String())
	}
}

// PL-09: serve refuses to start on a kernel without openat2.
func TestServeChecksKernel(t *testing.T) {
	geteuid = func() int { return 1000 }
	checkKernel = func() error { return errors.New("the kernel lacks openat2") }
	defer func() { geteuid = os.Geteuid; checkKernel = fsguard.CheckKernel }()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"serve"}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "openat2") {
		t.Errorf("code %d, stderr %q: want a refusal naming openat2", code, stderr.String())
	}
}

// PL-12: serve refuses to start with Linux capabilities.
func TestServeChecksCapabilities(t *testing.T) {
	geteuid = func() int { return 1000 }
	checkCapabilities = func() error { return errors.New("the process has Linux capabilities") }
	defer func() { geteuid = os.Geteuid; checkCapabilities = fsguard.CheckCapabilities }()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"serve"}, &stdout, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "capabilities") {
		t.Errorf("code %d, stderr %q: want a refusal naming capabilities", code, stderr.String())
	}
}

func TestValidate(t *testing.T) {
	f := newFixture(t)
	code, out, errs := f.run("validate")
	if code != 0 || !strings.Contains(out, "configuration is valid: 1 keys for 1 identities, 1 rule sections") {
		t.Fatalf("code %d\n%s\n%s", code, out, errs)
	}
	// A rule pointing at a missing directory gives a warning (C4).
	f.writeRules(t, "[anna]\nread DATA/missing/*.txt\n")
	_, out, _ = f.run("validate")
	if !strings.Contains(out, "warning:") || !strings.Contains(out, "matches nothing") {
		t.Errorf("no warning for missing target:\n%s", out)
	}
	// Errors give exit code 1 and line numbers (C2).
	f.writeRules(t, "[anna]\nread DATA/public/**\nwrtie DATA/x\nread relative\n")
	code, _, errs = f.run("validate")
	if code != 1 || !strings.Contains(errs, "rules:3:") || !strings.Contains(errs, "rules:4:") || !strings.Contains(errs, "NOT valid") {
		t.Errorf("code %d\n%s", code, errs)
	}
}

func TestCheck(t *testing.T) {
	f := newFixture(t)
	code, out, errs := f.run("check", "anna")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errs)
	}
	for _, want := range []string{
		"read        line 3  " + f.data + "/public/a.txt",
		"write       line 4  " + f.data + "/projects/plan.md",
		f.data + "/public/plan-link -> " + f.data + "/projects/plan.md",
		"3 files reachable by anna",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("check output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"internal-x.md", "personal.csv"} {
		if strings.Contains(out, bad) {
			t.Errorf("check lists %s", bad)
		}
	}
	if code, _, _ := f.run("check", "nobody"); code != 1 {
		t.Error("check of unknown identity succeeded")
	}
}

func TestExplain(t *testing.T) {
	f := newFixture(t)
	_, out, _ := f.run("explain", "anna", f.data+"/projects/internal-x.md")
	if !regexp.MustCompile(`read:\s+denied, denied by deny rule on line 5`).MatchString(out) {
		t.Errorf("deny not explained:\n%s", out)
	}
	_, out, _ = f.run("explain", "anna", f.data+"/public/plan-link")
	if !regexp.MustCompile(`resolves to:\s+`+regexp.QuoteMeta(f.data+"/projects/plan.md")).MatchString(out) || !regexp.MustCompile(`write:\s+allowed`).MatchString(out) {
		t.Errorf("symlink not explained:\n%s", out)
	}
	_, out, _ = f.run("explain", "anna", f.data+"/secret/personal.csv")
	if !regexp.MustCompile(`read:\s+denied, no rule matches`).MatchString(out) {
		t.Errorf("no-rule case:\n%s", out)
	}
	_, out, _ = f.run("explain", "anna", f.data+"/projects")
	if !strings.Contains(out, "directory, visible") {
		t.Errorf("directory case:\n%s", out)
	}
	_, out, _ = f.run("explain", "anna", f.data+"/projects/new.md")
	if !regexp.MustCompile(`exists:\s+no`).MatchString(out) || !regexp.MustCompile(`write:\s+allowed`).MatchString(out) {
		t.Errorf("missing-file case:\n%s", out)
	}
}

func TestFingerprintStable(t *testing.T) {
	f := newFixture(t)
	_, a, _ := f.run("fingerprint")
	_, b, _ := f.run("fingerprint")
	if !strings.HasPrefix(a, "SHA256:") || a != b {
		t.Errorf("fingerprints %q %q", a, b)
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if run(context.Background(), []string{"frobnicate"}, &out, &errb) != 2 {
		t.Error("unknown command accepted")
	}
	if run(context.Background(), nil, &out, &errb) != 2 {
		t.Error("no command accepted")
	}
	out.Reset()
	if run(context.Background(), []string{"version"}, &out, &errb) != 0 || !strings.HasPrefix(out.String(), "pathlatch ") {
		t.Errorf("version: %q", out.String())
	}
	f := newFixture(t)
	if code, _, _ := f.run("explain", "anna"); code != 2 {
		t.Error("explain with missing argument accepted")
	}
	if code, _, errs := run3(context.Background(), "validate", "-config", f.dir+"/nope.conf"); code != 1 || !strings.Contains(errs, "nope.conf") {
		t.Errorf("missing explicit config: %d %s", code, errs)
	}
}

func run3(ctx context.Context, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(ctx, args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestServeRefusesRoot(t *testing.T) {
	f := newFixture(t)
	geteuid = func() int { return 0 }
	defer func() { geteuid = os.Geteuid }()
	code, _, errs := f.run("serve")
	if code != 1 || !strings.Contains(errs, "refusing to run as root") {
		t.Errorf("code %d: %s", code, errs)
	}
}

func TestServeRefusesInvalidConfig(t *testing.T) {
	f := newFixture(t)
	geteuid = func() int { return 1000 }
	defer func() { geteuid = os.Geteuid }()
	f.writeRules(t, "[anna]\nbogus DATA/x\n")
	code, _, errs := f.run("serve")
	if code != 1 || !strings.Contains(errs, "not starting") {
		t.Errorf("code %d: %s", code, errs)
	}
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// server is a running "pathlatch serve" started by startServe.
type server struct {
	t         *testing.T
	f         *fixture
	addr      string
	out, errb *lockedBuf
	stop      func() int
}

// startServe runs "pathlatch serve" for f until the test ends.
func startServe(t *testing.T, f *fixture) *server {
	t.Helper()
	geteuid = func() int { return 1000 }
	pollInterval = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	s := &server{t: t, f: f, out: &lockedBuf{}, errb: &lockedBuf{}}
	done := make(chan int, 1)
	go func() { done <- run(ctx, []string{"serve", "-config", f.conf}, s.out, s.errb) }()
	stopped := false
	code := 0
	s.stop = func() int {
		if !stopped {
			stopped = true
			cancel()
			select {
			case code = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("serve did not stop")
			}
		}
		return code
	}
	t.Cleanup(func() { s.stop(); geteuid = os.Geteuid; pollInterval = 5 * time.Second })
	re := regexp.MustCompile(`listening on (127\.0\.0\.1:\d+)`)
	waitFor(t, "listening", func() bool {
		select {
		case code := <-done:
			t.Fatalf("serve exited with %d: %s", code, s.errb.String())
		default:
		}
		return re.MatchString(s.errb.String())
	})
	s.addr = re.FindStringSubmatch(s.errb.String())[1]
	return s
}

func (s *server) dial() (*sftp.Client, *ssh.Client) {
	s.t.Helper()
	c, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(s.f.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	if err != nil {
		s.t.Fatal(err)
	}
	sc, err := sftp.NewClient(c)
	if err != nil {
		s.t.Fatal(err)
	}
	return sc, c
}

func (s *server) canRead(p string) bool {
	sc, c := s.dial()
	defer c.Close()
	defer sc.Close()
	fh, err := sc.Open(p)
	if err != nil {
		return false
	}
	fh.Close()
	return true
}

// End to end: start the server, read a file, then change the rules file
// and see the change take effect; a broken rules file keeps the old rules.
func TestServeAndReload(t *testing.T) {
	f := newFixture(t)
	s := startServe(t, f)
	target := f.data + "/public/a.txt"
	if !s.canRead(target) {
		t.Fatal("cannot read allowed file")
	}
	// Remove the read rule: access stops after the file is picked up.
	f.writeRules(t, "[anna]\nwrite DATA/projects/*.md\n")
	waitFor(t, "reload", func() bool { return strings.Count(s.out.String(), `"event":"reload","result":"ok"`) >= 1 })
	if s.canRead(target) {
		t.Error("read still allowed after rule removed")
	}
	// A broken rules file is rejected and the previous rules stay in force.
	f.writeRules(t, "[anna]\nread DATA/public/**\nnonsense\n")
	waitFor(t, "failed reload", func() bool { return strings.Contains(s.out.String(), `"event":"reload","result":"error"`) })
	if s.canRead(target) {
		t.Error("broken rules file took effect")
	}
	if !strings.Contains(s.errb.String(), "reload failed; previous configuration kept") {
		t.Error("failed reload not reported")
	}
	// The audit log file gets the same entries as stdout.
	b, _ := os.ReadFile(f.log)
	if !strings.Contains(string(b), `"event":"reload"`) {
		t.Error("log file not written")
	}
	if code := s.stop(); code != 0 {
		t.Errorf("serve exit code %d: %s", code, s.errb.String())
	}
}

// PL-03: rules over a case-insensitive filesystem stop the service from
// starting, and a reload that adds one keeps the previous rules.
func TestCaseInsensitiveFilesystemChecked(t *testing.T) {
	f := newFixture(t)
	checkCaseSensitive = func(p *policy.Engine) error {
		for _, r := range p.AllRoots() {
			if strings.HasSuffix(r, "/projects") {
				return errors.New("rules reach " + r + ": case-insensitive filesystem (9p)")
			}
		}
		return nil
	}
	// Registered before startServe, so it runs after the server stops.
	t.Cleanup(func() { checkCaseSensitive = fsguard.CheckCaseSensitive })
	f.writeRules(t, "[anna]\nread DATA/projects/**\n")
	geteuid = func() int { return 1000 }
	defer func() { geteuid = os.Geteuid }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if code, _, errs := run3(ctx, "serve", "-config", f.conf); code != 1 || !strings.Contains(errs, "case-insensitive") {
		t.Fatalf("serve over a case-insensitive filesystem: code %d: %s", code, errs)
	}
	f.writeRules(t, "[anna]\nread DATA/public/**\n")
	s := startServe(t, f)
	f.writeRules(t, "[anna]\nread DATA/public/**\nread DATA/projects/**\n")
	waitFor(t, "failed reload", func() bool { return strings.Contains(s.out.String(), `"event":"reload","result":"error"`) })
	if s.canRead(f.data + "/projects/plan.md") {
		t.Error("rules over a case-insensitive filesystem took effect on reload")
	}
	if !s.canRead(f.data + "/public/a.txt") {
		t.Error("previous rules lost")
	}
}

// PL-07: a rule that covers Pathlatch's own files still cannot reach them,
// nor anything else in the configuration and state directories; next to
// the log file, other files stay reachable.
func TestOwnFilesNeverReachable(t *testing.T) {
	f := newFixture(t)
	f.writeRules(t, "[anna]\nwrite "+f.dir+"/**\n")
	if _, _, err := config.LoadOrCreateHostKey(f.hostKey); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(f.log, nil, 0o640)
	extra := map[string]bool{ // file -> reachable
		filepath.Join(f.etc, "keys.bak"):                  false,
		filepath.Join(f.etc, "sub", "x.txt"):              false,
		filepath.Join(filepath.Dir(f.hostKey), "old_key"): false,
		filepath.Join(filepath.Dir(f.log), "other.txt"):   true,
	}
	for p := range extra {
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("x"), 0o644)
	}
	code, out, errs := f.run("check", "anna")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errs)
	}
	for _, own := range []string{f.keys, f.rules, f.conf, f.hostKey, f.log} {
		if strings.Contains(out, own+"\n") {
			t.Errorf("check lists %s:\n%s", own, out)
		}
	}
	for p, reachable := range extra {
		if strings.Contains(out, p+"\n") != reachable {
			t.Errorf("%s reachable: %v, want %v:\n%s", p, !reachable, reachable, out)
		}
	}
	if !strings.Contains(out, f.data+"/public/a.txt") {
		t.Errorf("check lost ordinary files:\n%s", out)
	}
	code, out, _ = f.run("explain", "anna", filepath.Join(f.etc, "keys.bak"))
	if code != 0 || !strings.Contains(out, "never served") {
		t.Errorf("explain file in the config directory: code %d\n%s", code, out)
	}
}

// PL-07: serve refuses a configuration that pathlatch could change
// itself, and a reload to one keeps the previous configuration.
func TestServeChecksPermissions(t *testing.T) {
	f := newFixture(t)
	var bad atomic.Bool
	checkPermissions = func(config.Settings) error {
		if bad.Load() {
			return errors.New("rules file " + f.rules + ": pathlatch can write it")
		}
		return nil
	}
	// Registered before startServe, so it runs after the server stops.
	t.Cleanup(func() { checkPermissions = func(config.Settings) error { return nil } })
	bad.Store(true)
	geteuid = func() int { return 1000 }
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if code, _, errs := run3(ctx, "serve", "-config", f.conf); code != 1 || !strings.Contains(errs, "pathlatch can write") {
		t.Fatalf("serve with a writable configuration: code %d: %s", code, errs)
	}
	bad.Store(false)
	s := startServe(t, f)
	bad.Store(true)
	f.writeRules(t, "[anna]\nread DATA/public/**\nread DATA/secret/**\n")
	waitFor(t, "failed reload", func() bool { return strings.Contains(s.out.String(), `"event":"reload","result":"error"`) })
	if s.canRead(f.data + "/secret/personal.csv") {
		t.Error("rules from a writable configuration took effect on reload")
	}
}

// PL-06: removing a key takes effect even when the edited keys file has
// errors elsewhere; keys added in the same edit are not accepted.
func TestKeyRemovalAppliesDespiteErrors(t *testing.T) {
	f := newFixture(t)
	s := startServe(t, f)
	sc, c := s.dial()
	sc.Close()
	c.Close()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	bob, _ := ssh.NewSignerFromKey(priv)
	keys := "bob " + string(ssh.MarshalAuthorizedKey(bob.PublicKey())) + "carl not-a-key\n"
	writeAtomic(t, f.keys, keys)
	waitFor(t, "failed reload", func() bool { return strings.Contains(s.out.String(), `"event":"reload","result":"error"`) })
	waitFor(t, "key revocation", func() bool { return strings.Contains(s.out.String(), `"event":"keys-revoked"`) })
	for name, signer := range map[string]ssh.Signer{"removed key": f.signer, "added key": bob} {
		c, err := ssh.Dial("tcp", s.addr, &ssh.ClientConfig{User: "x", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
		if err == nil {
			c.Close()
			t.Errorf("%s accepted after a reload with errors", name)
		}
	}
}

// F-16 (review 2026-12-04): check and explain list what the user running
// them can reach; run as root, they say so.
func TestCheckWarnsAsRoot(t *testing.T) {
	f := newFixture(t)
	t.Cleanup(func() { geteuid = os.Geteuid })
	for _, args := range [][]string{{"check", "anna"}, {"explain", "anna", f.data + "/public/a.txt"}} {
		geteuid = func() int { return 0 }
		_, _, errs := f.run(args...)
		if !strings.Contains(errs, "running as root") {
			t.Errorf("%s as root without a warning: %q", args[0], errs)
		}
		geteuid = func() int { return 1000 }
		_, _, errs = f.run(args...)
		if strings.Contains(errs, "running as root") {
			t.Errorf("%s warns when not root: %q", args[0], errs)
		}
	}
}

// F-08 (review 2026-12-04): validate points out rules that make directory
// names visible through a wildcard in a directory part.
func TestValidateWarnsWildcardDirectories(t *testing.T) {
	f := newFixture(t)
	f.writeRules(t, "[anna]\nread DATA/*/a.txt\nread DATA/public/**\n")
	_, out, _ := f.run("validate")
	if !strings.Contains(out, "DATA/*/a.txt"[len("DATA"):]) || !strings.Contains(out, "directory name under") {
		t.Errorf("no warning for a wildcard directory:\n%s", out)
	}
	if strings.Contains(out, "public/**: every") {
		t.Errorf("warning for a rule without a wildcard directory:\n%s", out)
	}
}
