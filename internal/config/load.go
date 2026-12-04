package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// Config is a fully loaded and validated configuration.
type Config struct {
	Settings Settings
	Keys     *Keys
	Rules    *Rules
	// Warnings are problems that do not stop the service but that the
	// data steward should see, such as a section with no keys.
	Warnings []string
}

// LoadSettings reads the settings file at path, or returns the defaults if
// path is empty.
func LoadSettings(path string) (Settings, error) {
	if path == "" {
		return DefaultSettings(), nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return Settings{}, err
	}
	return ParseSettings(path, data, filepath.Dir(path))
}

// Load reads the keys and rules files named in s and cross-checks them.
func Load(s Settings) (*Config, error) {
	kdata, err := os.ReadFile(s.KeysFile)
	if err != nil {
		return nil, fmt.Errorf("keys file: %w", err)
	}
	rdata, err := os.ReadFile(s.RulesFile)
	if err != nil {
		return nil, fmt.Errorf("rules file: %w", err)
	}
	return Build(s, kdata, rdata)
}

// Build parses keys and rules from memory and cross-checks them.
func Build(s Settings, keysData, rulesData []byte) (*Config, error) {
	keys, kerr := ParseKeys(s.KeysFile, keysData)
	rules, rerr := ParseRules(s.RulesFile, rulesData)
	if err := errors.Join(kerr, rerr); err != nil {
		return nil, err
	}
	c := &Config{Settings: s, Keys: keys, Rules: rules}
	ids := make([]string, 0, len(rules.SectionLine))
	for id := range rules.SectionLine {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if !keys.HasIdentity(id) {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s:%d: section [%s] has no key in %s", rules.File, rules.SectionLine[id], id, keys.File))
		}
	}
	for _, k := range keys.List {
		if _, ok := rules.SectionLine[k.Identity]; !ok {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s:%d: identity %q has no section in %s and can reach nothing", keys.File, k.Line, k.Identity, rules.File))
		}
	}
	return c, nil
}

// LoadValidKeys reads the keys file at path and returns the keys on its
// lines without errors (see ValidKeys). A file that cannot be read gives no
// keys at all.
func LoadValidKeys(path string) *Keys {
	data, err := os.ReadFile(path)
	if err != nil {
		data = nil
	}
	return ValidKeys(path, data)
}

// LoadOrCreateHostKey loads the server's private host key, creating a new
// ed25519 key with mode 0600 if the file does not exist. An existing key
// file that group or others can read is rejected.
func LoadOrCreateHostKey(path string) (signer ssh.Signer, created bool, err error) {
	data, err := readHostKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		_, priv, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			return nil, false, gerr
		}
		block, merr := ssh.MarshalPrivateKey(priv, "pathlatch host key")
		if merr != nil {
			return nil, false, merr
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, false, err
		}
		f, oerr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if oerr != nil {
			return nil, false, oerr
		}
		if werr := pem.Encode(f, block); werr != nil {
			f.Close()
			return nil, false, werr
		}
		if cerr := f.Close(); cerr != nil {
			return nil, false, cerr
		}
		signer, err = ssh.NewSignerFromKey(priv)
		return signer, true, err
	}
	if err != nil {
		return nil, false, err
	}
	signer, err = ssh.ParsePrivateKey(data)
	return signer, false, err
}

// readHostKey reads an existing host key. It refuses a symlink and checks
// the mode on the descriptor it reads from, so the file checked is the file
// read.
func readHostKey(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("host key %s is a symlink; point host_key_file at the real file", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("host key %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("host key %s is readable by group or others (mode %v); run chmod 600", path, fi.Mode().Perm())
	}
	return io.ReadAll(f)
}

// ProtectedPaths returns Pathlatch's own files: the settings, keys and
// rules files, the host key and the log file, each both as configured and
// with symlinks resolved. No rule can grant access to them: the host key
// would let a client impersonate the server, the keys and rules files would
// let it grant itself access, and the log would let it hide its tracks.
func ProtectedPaths(s Settings) []string {
	var out []string
	for _, p := range []string{s.File, s.KeysFile, s.RulesFile, s.HostKeyFile, s.LogFile} {
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		out = append(out, filepath.Clean(p))
		if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
			out = append(out, filepath.Clean(real))
		}
	}
	return out
}

// OpenLogFile opens the audit log file for appending, creating it with mode
// 0640 if needed.
func OpenLogFile(path string) (io.WriteCloser, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640)
}

// Stamp identifies a version of a file, to notice edits to the keys and
// rules files. It covers the inode (a file replaced by rename), the change
// time (which, unlike the modification time, cannot be set back) and a
// SHA-256 of the content, so that no edit goes unnoticed.
type Stamp struct {
	Ino    uint64
	Ctime  int64
	Sum    [sha256.Size]byte
	Exists bool
}

// FileStamp returns the current stamp of path.
func FileStamp(path string) Stamp {
	f, err := os.Open(path)
	if err != nil {
		return Stamp{}
	}
	defer f.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return Stamp{}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return Stamp{}
	}
	s := Stamp{Ino: st.Ino, Ctime: st.Ctim.Nano(), Exists: true}
	h.Sum(s.Sum[:0])
	return s
}

// FileExists reports whether path exists.
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
