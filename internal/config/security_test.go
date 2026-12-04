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
