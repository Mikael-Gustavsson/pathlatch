package sshd

import (
	"debug/buildinfo"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestCheckDeps(t *testing.T) {
	mod := func(v string, repl *debug.Module) *debug.BuildInfo {
		return &debug.BuildInfo{Deps: []*debug.Module{{Path: cryptoModule, Version: v, Replace: repl}}}
	}
	for _, tc := range []struct {
		bi *debug.BuildInfo
		ok bool
	}{
		{mod("v0.59.0", nil), true},
		{mod("v0.52.0", nil), true},
		{mod("v1.0.0", nil), true},
		{mod("v0.51.9", nil), false},
		{mod("v0.9.0", nil), false},
		{mod("v0.53.1-0.20261101000000-abcdef123456", nil), true},
		{mod("v0.59.0", &debug.Module{Path: "../crypto"}), false}, // local replace: unknown
		{mod("v0.59.0", &debug.Module{Path: "example.com/fork", Version: "v0.40.0"}), false},
		{mod("v0.52.0-0.20260101000000-abcdef123456", nil), false}, // before v0.52.0
		{mod("v0.52.0+incompatible", nil), true},
		{mod("garbage", nil), false},
		{&debug.BuildInfo{}, false},
	} {
		if err := checkDeps(tc.bi); (err == nil) != tc.ok {
			v := "none"
			if len(tc.bi.Deps) > 0 {
				v = tc.bi.Deps[0].Version
			}
			t.Errorf("version %s: err=%v, want ok=%v", v, err, tc.ok)
		}
	}
}

// The real pathlatch binary must pass the check. Test binaries carry no
// module information, so build one.
func TestBuiltBinaryHasSafeCrypto(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not in PATH")
	}
	out := filepath.Join(t.TempDir(), "pathlatch")
	cmd := exec.Command(goBin, "build", "-o", out, "../../cmd/pathlatch")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, b)
	}
	bi, err := buildinfo.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkDeps(bi); err != nil {
		t.Fatal(err)
	}
}
