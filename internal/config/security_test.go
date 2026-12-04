package config

// Regression tests for PL-07 in docs/Säkerhetsgranskning – Pathlatch.md.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHostKeySymlinkRefused(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real_key")
	if _, _, err := LoadOrCreateHostKey(real); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link_key")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateHostKey(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Errorf("host key through a symlink: %v, want a refusal", err)
	}
	if _, created, err := LoadOrCreateHostKey(real); err != nil || created {
		t.Errorf("reload real key: created=%v, %v", created, err)
	}
}

func TestProtectedPaths(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "keys")
	os.WriteFile(keys, nil, 0o644)
	os.Symlink(keys, filepath.Join(dir, "keys-link"))
	s := Settings{
		File: filepath.Join(dir, "pathlatch.conf"), KeysFile: filepath.Join(dir, "keys-link"),
		RulesFile: filepath.Join(dir, "rules"), HostKeyFile: filepath.Join(dir, "host"),
		LogFile: filepath.Join(dir, "audit.log"),
	}
	got := ProtectedPaths(s)
	for _, want := range []string{s.File, s.KeysFile, keys, s.RulesFile, s.HostKeyFile, s.LogFile} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not protected; got %v", want, got)
		}
	}
	if slices.Contains(ProtectedPaths(Settings{}), "") {
		t.Error("empty path protected")
	}
}

// PL-06: ValidKeys keeps the good lines of a broken keys file, and
// Intersect keeps only keys still listed for the same identity.
func TestValidKeysAndIntersect(t *testing.T) {
	a, b, c := ed25519Line(t), ed25519Line(t), ed25519Line(t)
	cur, err := ParseKeys("keys", []byte("anna "+a+"\nbob "+b+"\ncarl "+c+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	// anna kept, bob's key moved to mallory, carl removed, a broken line
	// and a new key for dave.
	edited := []byte("anna " + a + "\nmallory " + b + "\nbroken line\ndave " + ed25519Line(t) + "\n")
	if _, err := ParseKeys("keys", edited); err == nil {
		t.Fatal("broken keys file accepted")
	}
	kept := cur.Intersect(ValidKeys("keys", edited))
	var ids []string
	for _, k := range kept.List {
		ids = append(ids, k.Identity)
	}
	if !slices.Equal(ids, []string{"anna"}) {
		t.Errorf("kept %v, want [anna]", ids)
	}
	if !kept.HasIdentity("anna") || kept.HasIdentity("bob") || kept.HasIdentity("dave") {
		t.Error("identity set does not match the kept keys")
	}
	if got := LoadValidKeys(filepath.Join(t.TempDir(), "missing")); len(got.List) != 0 {
		t.Errorf("missing keys file gave %d keys", len(got.List))
	}
}

// PL-06: an edit that keeps the size and resets the modification time is
// still noticed.
func TestFileStampSeesSameSizeEdit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rules")
	if err := os.WriteFile(p, []byte("[anna]\nread /data/a/**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Stat(p)
	before := FileStamp(p)
	if err := os.WriteFile(p, []byte("[anna]\nread /data/b/**\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	if FileStamp(p) == before {
		t.Error("same-size edit with restored mtime not noticed")
	}
	if FileStamp(p) != FileStamp(p) {
		t.Error("stamp of an unchanged file differs")
	}
}

// PL-07: the directories holding the configuration and the host key are
// protected whole; the log file's directory is not.
func TestProtectedDirs(t *testing.T) {
	s := Settings{
		File: "/etc/pathlatch/pathlatch.conf", KeysFile: "/etc/pathlatch/keys",
		RulesFile: "/srv/rules/rules", HostKeyFile: "/var/lib/pathlatch/host",
		LogFile: "/var/log/pathlatch/audit.log",
	}
	got := ProtectedDirs(s)
	for _, want := range []string{"/etc/pathlatch", "/srv/rules", "/var/lib/pathlatch"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not protected; got %v", want, got)
		}
	}
	if slices.Contains(got, "/var/log/pathlatch") {
		t.Errorf("log directory protected: %v", got)
	}
}

// PL-07: Pathlatch refuses configuration files that it can write itself,
// or that its group or others can write, and the same for their
// directories: whoever controls them controls access.
func TestCheckPermissions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anything")
	}
	setup := func(t *testing.T, dirMode, fileMode os.FileMode) Settings {
		dir := filepath.Join(t.TempDir(), "etc")
		os.Mkdir(dir, 0o755)
		s := Settings{File: filepath.Join(dir, "pathlatch.conf"), KeysFile: filepath.Join(dir, "keys"), RulesFile: filepath.Join(dir, "rules")}
		for _, p := range []string{s.File, s.KeysFile, s.RulesFile} {
			if err := os.WriteFile(p, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			os.Chmod(p, fileMode)
		}
		os.Chmod(dir, dirMode)
		t.Cleanup(func() { os.Chmod(dir, 0o755) })
		return s
	}
	if err := CheckPermissions(setup(t, 0o555, 0o444)); err != nil {
		t.Errorf("read-only configuration refused: %v", err)
	}
	for _, tc := range []struct {
		name              string
		dirMode, fileMode os.FileMode
		want              string
	}{
		{"file writable by pathlatch", 0o555, 0o644, "pathlatch can write"},
		{"file writable by group", 0o555, 0o464, "group or others can write"},
		{"file writable by others", 0o555, 0o446, "group or others can write"},
		{"directory writable by pathlatch", 0o755, 0o444, "pathlatch can write"},
		{"directory writable by others", 0o557, 0o444, "group or others can write"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckPermissions(setup(t, tc.dirMode, tc.fileMode))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// Without a settings file only keys and rules are checked.
	s := setup(t, 0o555, 0o444)
	s.File = ""
	if err := CheckPermissions(s); err != nil {
		t.Errorf("built-in settings: %v", err)
	}
}

// F-02 (review 2026-12-04): an identity can require FIDO2 security keys.
func TestRequireSecurityKey(t *testing.T) {
	r, err := ParseRules("rules", []byte("[anna]\nrequire security-key\nread /data/**\n[bertil]\nread /data/**\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !r.RequiresSecurityKey("anna") || r.RequiresSecurityKey("bertil") {
		t.Errorf("anna requires %v, bertil requires %v", r.RequiresSecurityKey("anna"), r.RequiresSecurityKey("bertil"))
	}
	for _, bad := range []string{
		"[anna]\nrequire password\n",
		"[anna]\nrequire\n",
		"require security-key\n[anna]\n",
	} {
		if _, err := ParseRules("rules", []byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// F-02: validate points out keys an identity that requires a security
// key can no longer use.
func TestRequireSecurityKeyWarnings(t *testing.T) {
	c, err := Build(DefaultSettings(), []byte("anna "+ed25519Line(t)+"\n"),
		[]byte("[anna]\nrequire security-key\nread /srv/a\n"))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(c.Warnings, "\n")
	if !strings.Contains(joined, "requires a security key") || !strings.Contains(joined, "no security key") {
		t.Errorf("warnings = %q", joined)
	}
}

// F-14 (review 2026-12-04): what keeps a session from the idle timeout is
// a setting; by default any traffic, keepalives included, does.
func TestIdleActivitySetting(t *testing.T) {
	if DefaultSettings().IdleSFTPOnly {
		t.Error("keepalives must count as activity by default")
	}
	s, err := ParseSettings("conf", []byte("idle_activity = sftp\n"), "/")
	if err != nil || !s.IdleSFTPOnly {
		t.Errorf("idle_activity = sftp: %+v, %v", s.IdleSFTPOnly, err)
	}
	s, err = ParseSettings("conf", []byte("idle_activity = traffic\n"), "/")
	if err != nil || s.IdleSFTPOnly {
		t.Errorf("idle_activity = traffic: %+v, %v", s.IdleSFTPOnly, err)
	}
	if _, err := ParseSettings("conf", []byte("idle_activity = never\n"), "/"); err == nil {
		t.Error("unknown idle_activity accepted")
	}
}
