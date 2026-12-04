package config

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func authLine(t *testing.T, pub any) string {
	t.Helper()
	p, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(p)))
}

func ed25519Line(t *testing.T) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	return authLine(t, pub)
}

// skEd25519Line builds the public half of a FIDO2 sk-ssh-ed25519 key.
func skEd25519Line(t *testing.T) string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	wire := ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{ssh.KeyAlgoSKED25519, pub, "ssh:"})
	pk, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

func errLines(err error) []int {
	var out []int
	var walk func(error)
	walk = func(e error) {
		if j, ok := e.(interface{ Unwrap() []error }); ok {
			for _, x := range j.Unwrap() {
				walk(x)
			}
			return
		}
		var le *LineError
		if errors.As(e, &le) {
			out = append(out, le.Line)
		}
	}
	walk(err)
	return out
}

func TestParseRulesValid(t *testing.T) {
	src := `# example
[anna]
read    /srv/data/public/**
write   /srv/data/projects/*.md
append  /srv/data/logs/*.log
deny    /srv/data/projects/internal-*.md

[anna-agent]
read	/srv/data/projects/*.md
read    /srv/data/with space/file name.txt
`
	r, err := ParseRules("rules", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	anna := r.ByIdentity["anna"]
	if len(anna) != 4 {
		t.Fatalf("anna has %d rules, want 4", len(anna))
	}
	if anna[0].Perm != PermRead || anna[1].Perm != PermWrite || anna[2].Perm != PermAppend || anna[3].Perm != PermDeny {
		t.Errorf("wrong permissions: %+v", anna)
	}
	if anna[1].Line != 4 {
		t.Errorf("write rule line = %d, want 4", anna[1].Line)
	}
	agent := r.ByIdentity["anna-agent"]
	if len(agent) != 2 || agent[1].Pattern.String() != "/srv/data/with space/file name.txt" {
		t.Errorf("agent rules = %+v", agent)
	}
}

func TestParseRulesReportsEveryErrorWithLine(t *testing.T) {
	src := `read /srv/outside-section
[Anna]
[anna]
grant /srv/x
read
write relative/path
read /srv/../etc/passwd
[anna]
read /srv/ok
[broken
`
	_, err := ParseRules("rules", []byte(src))
	if err == nil {
		t.Fatal("expected errors")
	}
	got := errLines(err)
	want := []int{1, 2, 4, 5, 6, 7, 8, 9, 10}
	if len(got) != len(want) {
		t.Fatalf("error lines = %v, want %v\n%v", got, want, err)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("error lines = %v, want %v\n%v", got, want, err)
		}
	}
	if !strings.Contains(err.Error(), "rules:4:") {
		t.Errorf("error text lacks file:line prefix: %v", err)
	}
}

func TestParseKeys(t *testing.T) {
	ed := ed25519Line(t)
	sk := skEd25519Line(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecLine := authLine(t, &ec.PublicKey)
	src := "# comment\nanna " + ed + "\nanna " + sk + "\nbertil   " + ecLine + "\n"
	ks, err := ParseKeys("keys", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if len(ks.List) != 3 {
		t.Fatalf("got %d keys", len(ks.List))
	}
	if !ks.HasIdentity("anna") || !ks.HasIdentity("bertil") || ks.HasIdentity("cecilia") {
		t.Error("HasIdentity wrong")
	}
	if ks.List[1].PublicKey.Type() != ssh.KeyAlgoSKED25519 {
		t.Errorf("second key type %s", ks.List[1].PublicKey.Type())
	}
	k, ok := ks.Lookup(ks.List[2].PublicKey)
	if !ok || k.Identity != "bertil" {
		t.Errorf("Lookup = %+v, %v", k, ok)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	op, _ := ssh.NewPublicKey(other)
	if _, ok := ks.Lookup(op); ok {
		t.Error("unknown key found")
	}
}

func TestParseKeysRejects(t *testing.T) {
	ed := ed25519Line(t)
	small, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	cases := map[string]string{
		"bad identity":       "Anna " + ed,
		"unknown flag":       "anna no-pty " + ed,
		"verify-required":    "anna verify-required " + skEd25519Line(t),
		"missing key":        "anna",
		"garbage key":        "anna ssh-ed25519 notbase64!!",
		"small rsa":          "anna " + authLine(t, &small.PublicKey),
		"p384 not allowed":   "anna " + authLine(t, &p384.PublicKey),
		"authorized options": `anna command="/bin/sh" ` + ed,
	}
	for name, line := range cases {
		if _, err := ParseKeys("keys", []byte(line+"\n")); err == nil {
			t.Errorf("%s: accepted %q", name, line)
		}
	}
	// The same key under two identities is an error.
	if _, err := ParseKeys("keys", []byte("anna "+ed+"\nbertil "+ed+"\n")); err == nil || !strings.Contains(err.Error(), "already listed on line 1") {
		t.Errorf("duplicate key: err = %v", err)
	}
}

func TestParseKeysAcceptsRSA3072(t *testing.T) {
	if testing.Short() {
		t.Skip("RSA key generation is slow")
	}
	big, _ := rsa.GenerateKey(rand.Reader, 3072)
	if _, err := ParseKeys("keys", []byte("anna "+authLine(t, &big.PublicKey)+"\n")); err != nil {
		t.Fatal(err)
	}
}

func TestParseSettings(t *testing.T) {
	src := `# settings
listen = 0.0.0.0:2022
keys_file = keys
rules_file = /etc/pl/rules
idle_timeout = 5m
max_session = 2h
log_file = audit.log
`
	s, err := ParseSettings("pathlatch.conf", []byte(src), "/etc/pl")
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "0.0.0.0:2022" || s.KeysFile != "/etc/pl/keys" || s.RulesFile != "/etc/pl/rules" ||
		s.IdleTimeout != 5*time.Minute || s.MaxSession != 2*time.Hour || s.LogFile != "/etc/pl/audit.log" {
		t.Errorf("settings = %+v", s)
	}
	if s.HostKeyFile != DefaultSettings().HostKeyFile {
		t.Errorf("default host key not kept")
	}
	bad := "listen\nfoo = bar\nidle_timeout = 1s\nmax_session = soon\nlisten = a\nlisten = b\n"
	_, err = ParseSettings("c", []byte(bad), "/")
	if got := errLines(err); len(got) != 5 {
		t.Errorf("error lines = %v (%v)", got, err)
	}
}

func TestDefaultsAreSecure(t *testing.T) {
	d := DefaultSettings()
	if !strings.HasPrefix(d.Listen, "127.0.0.1:") {
		t.Errorf("default listen address %q is not loopback", d.Listen)
	}
	if d.IdleTimeout <= 0 || d.MaxSession <= 0 {
		t.Error("timeouts must be on by default")
	}
}

func TestBuildWarnings(t *testing.T) {
	s := DefaultSettings()
	keys := "anna " + ed25519Line(t) + "\norphan " + ed25519Line(t) + "\n"
	rules := "[anna]\nread /srv/a\n[nobody]\nread /srv/b\n"
	c, err := Build(s, []byte(keys), []byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(c.Warnings, "\n")
	if !strings.Contains(joined, "[nobody] has no key") || !strings.Contains(joined, `"orphan" has no section`) {
		t.Errorf("warnings = %q", joined)
	}
}

func TestBuildFailsOnEitherFile(t *testing.T) {
	s := DefaultSettings()
	if _, err := Build(s, []byte("anna "+ed25519Line(t)), []byte("[anna]\nbogus /x\n")); err == nil {
		t.Error("bad rules accepted")
	}
	if _, err := Build(s, []byte("anna nokey"), []byte("[anna]\nread /x\n")); err == nil {
		t.Error("bad keys accepted")
	}
}

func TestHostKeyCreateAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "host_key")
	s1, created, err := LoadOrCreateHostKey(path)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
	}
	s2, created, err := LoadOrCreateHostKey(path)
	if err != nil || created {
		t.Fatalf("reload: %v %v", created, err)
	}
	if ssh.FingerprintSHA256(s1.PublicKey()) != ssh.FingerprintSHA256(s2.PublicKey()) {
		t.Error("reloaded key differs")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateHostKey(path); err == nil {
		t.Error("world-readable host key accepted")
	}
}

func TestExampleFilesAreValid(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("..", "..", "examples", name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := ParseRules("examples/rules", read("rules")); err != nil {
		t.Errorf("examples/rules: %v", err)
	}
	if _, err := ParseKeys("examples/keys", read("keys")); err != nil {
		t.Errorf("examples/keys: %v", err)
	}
	s, err := ParseSettings("examples/pathlatch.conf", read("pathlatch.conf"), "/etc/pathlatch")
	if err != nil {
		t.Errorf("examples/pathlatch.conf: %v", err)
	}
	s.File = "" // the only field that names the file rather than a setting
	if s != DefaultSettings() {
		t.Errorf("example settings differ from the defaults they document:\n%+v\n%+v", s, DefaultSettings())
	}
}
