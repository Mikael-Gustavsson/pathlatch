package sshd

import (
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
)

// cryptoModule is the SSH library. Versions before minCryptoVersion accept
// FIDO2 signatures without the user-presence (touch) flag
// (CVE-2026-39831); TestFIDO2RequiresTouch checks the behaviour itself.
const (
	cryptoModule     = "golang.org/x/crypto"
	minCryptoVersion = "v0.52.0"
)

// CheckDependencies refuses a binary built with an SSH library older than
// minCryptoVersion, for example after a careless "go get" or a replace
// directive. A binary without module information is refused too, since its
// library version cannot be known.
func CheckDependencies() error {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return fmt.Errorf("cannot read build information to check the %s version", cryptoModule)
	}
	return checkDeps(bi)
}

func checkDeps(bi *debug.BuildInfo) error {
	for _, m := range bi.Deps {
		if m.Path != cryptoModule {
			continue
		}
		v := m.Version
		if m.Replace != nil {
			v = m.Replace.Version
		}
		if !versionAtLeast(v, minCryptoVersion) {
			return fmt.Errorf("built with %s %s; at least %s is required (FIDO2 touch enforcement)", cryptoModule, v, minCryptoVersion)
		}
		return nil
	}
	return fmt.Errorf("built without %s module information; cannot check its version", cryptoModule)
}

// versionAtLeast compares semantic versions "vMAJOR.MINOR.PATCH[-pre]".
// Anything it cannot parse (such as a local replacement without a
// version) is treated as too old.
func versionAtLeast(v, min string) bool {
	a, preA, ok1 := parseVersion(v)
	b, _, ok2 := parseVersion(min)
	if !ok1 || !ok2 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	// Same base version: a pre-release (or a pseudo-version built on an
	// earlier release) comes before the release itself.
	return !preA
}

// parseVersion returns the base version and whether it has a pre-release
// part. A pseudo-version vX.Y.(Z+1)-0.date-hash is newer than vX.Y.Z and
// older than vX.Y.(Z+1).
func parseVersion(v string) (out [3]int, pre bool, ok bool) {
	v, ok = strings.CutPrefix(v, "v")
	if !ok {
		return out, false, false
	}
	if i := strings.Index(v, "+"); i >= 0 {
		v = v[:i] // build metadata does not order
	}
	if i := strings.Index(v, "-"); i >= 0 {
		v, pre = v[:i], true
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false, false
		}
		out[i] = n
	}
	return out, pre, true
}
