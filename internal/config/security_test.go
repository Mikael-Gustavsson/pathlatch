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
