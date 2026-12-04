package config

import (
	"bufio"
	"bytes"
	"crypto/rsa"
	"strings"

	"golang.org/x/crypto/ssh"
)

// MinRSABits is the smallest RSA key Pathlatch accepts.
const MinRSABits = 3072

// allowedKeyTypes lists the public key algorithms accepted in the keys file.
var allowedKeyTypes = map[string]bool{
	ssh.KeyAlgoED25519:    true,
	ssh.KeyAlgoECDSA256:   true,
	ssh.KeyAlgoSKED25519:  true,
	ssh.KeyAlgoSKECDSA256: true,
	ssh.KeyAlgoRSA:        true, // only with at least MinRSABits
}

// Key is one entry of the keys file.
type Key struct {
	Identity       string
	PublicKey      ssh.PublicKey
	Fingerprint    string // SHA256:... as printed by ssh-keygen -l
	VerifyRequired bool
	Line           int
}

// Keys holds every accepted key.
type Keys struct {
	File  string
	List  []Key
	byFP  map[string]int
	idSet map[string]bool
}

// Lookup returns the key entry matching pub, if any.
func (k *Keys) Lookup(pub ssh.PublicKey) (Key, bool) {
	if k == nil {
		return Key{}, false
	}
	i, ok := k.byFP[ssh.FingerprintSHA256(pub)]
	if !ok {
		return Key{}, false
	}
	entry := k.List[i]
	// Compare the full key, not only the fingerprint.
	if !bytes.Equal(entry.PublicKey.Marshal(), pub.Marshal()) {
		return Key{}, false
	}
	return entry, true
}

// HasIdentity reports whether at least one key belongs to id.
func (k *Keys) HasIdentity(id string) bool { return k != nil && k.idSet[id] }

// ParseKeys parses a keys file. name is used in error messages.
//
// Format, one key per line:
//
//	# identity   [flags]            key as in a .pub file
//	anna                            ssh-ed25519 AAAA... anna@laptop
//	bertil       verify-required    sk-ssh-ed25519@openssh.com AAAA...
func ParseKeys(name string, data []byte) (*Keys, error) {
	ks, err := parseKeys(name, data)
	if err != nil {
		return nil, err
	}
	return ks, nil
}

// ValidKeys returns the keys on the lines of a keys file that have no
// errors, ignoring the others. It is used only to take keys away: when an
// edited keys file has errors, keys missing from its valid lines are
// revoked at once, while nothing it adds is accepted until it is fixed.
func ValidKeys(name string, data []byte) *Keys {
	ks, _ := parseKeys(name, data)
	return ks
}

// Intersect returns the keys of k that other also lists for the same
// identity.
func (k *Keys) Intersect(other *Keys) *Keys {
	out := &Keys{File: k.File, byFP: map[string]int{}, idSet: map[string]bool{}}
	for _, e := range k.List {
		if o, ok := other.Lookup(e.PublicKey); ok && o.Identity == e.Identity {
			out.byFP[e.Fingerprint] = len(out.List)
			out.idSet[e.Identity] = true
			out.List = append(out.List, e)
		}
	}
	return out
}

func parseKeys(name string, data []byte) (*Keys, error) {
	ks := &Keys{File: name, byFP: map[string]int{}, idSet: map[string]bool{}}
	el := &errList{file: name}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		id := fields[0]
		if !ValidIdentity(id) {
			el.add(lineNo, "invalid identity name %q (use lowercase letters, digits, '.', '_' and '-')", id)
			continue
		}
		rest := strings.TrimSpace(line[len(id):])
		verifyRequired := false
		bad := false
		for {
			tok, after := rest, ""
			if i := strings.IndexAny(rest, " \t"); i >= 0 {
				tok, after = rest[:i], rest[i+1:]
			}
			if tok == "" || looksLikeKeyType(tok) {
				break
			}
			switch tok {
			case "verify-required":
				verifyRequired = true
			default:
				el.add(lineNo, "unknown flag %q (the only flag is verify-required)", tok)
				bad = true
			}
			rest = strings.TrimSpace(after)
		}
		if bad {
			continue
		}
		if rest == "" {
			el.add(lineNo, "missing public key for identity %q", id)
			continue
		}
		pub, _, opts, _, err := ssh.ParseAuthorizedKey([]byte(rest))
		if err != nil {
			el.add(lineNo, "cannot parse public key: %v", err)
			continue
		}
		if len(opts) > 0 {
			el.add(lineNo, "authorized_keys options are not supported")
			continue
		}
		if msg := checkKeyType(pub); msg != "" {
			el.add(lineNo, "%s", msg)
			continue
		}
		if verifyRequired {
			// Fail closed: the SSH library verifies the touch (user
			// presence) flag but does not expose the PIN (user
			// verification) flag, so the requirement cannot be enforced.
			el.add(lineNo, "verify-required is not supported in this version: the PIN (UV) flag cannot be checked yet; remove the flag or the key")
			continue
		}
		fp := ssh.FingerprintSHA256(pub)
		if prev, dup := ks.byFP[fp]; dup {
			el.add(lineNo, "key already listed on line %d (identity %q)", ks.List[prev].Line, ks.List[prev].Identity)
			continue
		}
		ks.byFP[fp] = len(ks.List)
		ks.idSet[id] = true
		ks.List = append(ks.List, Key{Identity: id, PublicKey: pub, Fingerprint: fp, VerifyRequired: verifyRequired, Line: lineNo})
	}
	if err := sc.Err(); err != nil {
		el.add(lineNo+1, "read error: %v", err)
	}
	return ks, el.err()
}

func looksLikeKeyType(tok string) bool {
	return strings.HasPrefix(tok, "ssh-") || strings.HasPrefix(tok, "ecdsa-") ||
		strings.HasPrefix(tok, "sk-") || strings.HasPrefix(tok, "rsa-")
}

// IsSecurityKey reports whether pub is a FIDO2 security key (sk-...).
func IsSecurityKey(pub ssh.PublicKey) bool {
	return strings.HasPrefix(pub.Type(), "sk-")
}

func checkKeyType(pub ssh.PublicKey) string {
	t := pub.Type()
	if !allowedKeyTypes[t] {
		return "key type " + t + " is not allowed (use ed25519, ecdsa-nistp256, a FIDO2 sk- key or RSA >= 3072 bits)"
	}
	if t == ssh.KeyAlgoRSA {
		cpk, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return "cannot inspect RSA key"
		}
		rk, ok := cpk.CryptoPublicKey().(*rsa.PublicKey)
		if !ok || rk.N.BitLen() < MinRSABits {
			return "RSA keys must be at least 3072 bits"
		}
	}
	return ""
}
