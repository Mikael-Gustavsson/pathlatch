package glob

// Regression tests for PL-04 in docs/Säkerhetsgranskning – Pathlatch.md:
// matching must not backtrack exponentially or polynomially in the number
// of "**" segments.

import (
	"math/rand"
	"strings"
	"testing"
	"time"
)

func TestDoubleStarMatchingIsLinear(t *testing.T) {
	p, err := Compile("/srv/**/a/**/a/**/b")
	if err != nil {
		t.Fatal(err)
	}
	// 2,000 segments is the most a 4,096-byte path can hold.
	name := "/srv" + strings.Repeat("/a", 2000)
	start := time.Now()
	for i := 0; i < 20; i++ {
		p.Match(name)
		p.CouldMatchBelow(name)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("20 matches of a 2,000-segment path took %v", d)
	}
}

// refMatch and refPrefix are the original backtracking implementations,
// kept as an oracle for the new matcher.
func refMatch(pat, name []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for i := 0; i <= len(name); i++ {
				if refMatch(pat[1:], name[i:]) {
					return true
				}
			}
			return false
		}
		if len(name) == 0 || !MatchSegment(pat[0], name[0]) {
			return false
		}
		pat, name = pat[1:], name[1:]
	}
	return len(name) == 0
}

func refPrefix(pat, dir []string) bool {
	if len(pat) == 0 {
		return false
	}
	if pat[0] == "**" {
		if len(pat) == 1 {
			return true
		}
		if refPrefix(pat[1:], dir) {
			return true
		}
		if len(dir) > 0 {
			return refPrefix(pat, dir[1:])
		}
		return false
	}
	if len(dir) == 0 {
		return true
	}
	if !MatchSegment(pat[0], dir[0]) {
		return false
	}
	return refPrefix(pat[1:], dir[1:])
}

func TestMatcherAgreesWithReference(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	patSegs := []string{"**", "a", "b", "*", "a*", "?", "**"}
	nameSegs := []string{"a", "b", "ab", "ba", "c"}
	for i := 0; i < 200000; i++ {
		pat := make([]string, 1+rng.Intn(5))
		for j := range pat {
			pat[j] = patSegs[rng.Intn(len(patSegs))]
		}
		name := make([]string, 1+rng.Intn(6))
		for j := range name {
			name[j] = nameSegs[rng.Intn(len(nameSegs))]
		}
		p, err := Compile("/" + strings.Join(pat, "/"))
		if err != nil {
			t.Fatal(err)
		}
		n := "/" + strings.Join(name, "/")
		if got, want := p.Match(n), refMatch(pat, name); got != want {
			t.Fatalf("Match(%s, %s) = %v, reference %v", p, n, got, want)
		}
		if got, want := p.CouldMatchBelow(n), refPrefix(pat, name); got != want {
			t.Fatalf("CouldMatchBelow(%s, %s) = %v, reference %v", p, n, got, want)
		}
	}
	// The root directory.
	for _, raw := range []string{"/**", "/a", "/a/**", "/*/b"} {
		p, _ := Compile(raw)
		if !p.CouldMatchBelow("/") {
			t.Errorf("CouldMatchBelow(%s, /) = false", raw)
		}
	}
}
