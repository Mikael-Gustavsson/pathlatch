package config

import (
	"bufio"
	"bytes"
	"path/filepath"
	"strings"
	"time"
)

// Settings are the operational settings from the optional settings file.
type Settings struct {
	File        string // the settings file itself; empty for built-in defaults
	Listen      string
	KeysFile    string
	RulesFile   string
	HostKeyFile string
	LogFile     string // empty: log to stdout only
	IdleTimeout time.Duration
	// IdleSFTPOnly: only SFTP requests count as activity for IdleTimeout
	// (idle_activity = sftp). By default any traffic does, including the
	// keepalives that clients send to keep an idle connection open.
	IdleSFTPOnly bool
	MaxSession   time.Duration
}

// DefaultSettings returns secure defaults. The service listens only on the
// loopback interface unless told otherwise.
func DefaultSettings() Settings {
	return Settings{
		Listen:      "127.0.0.1:2222",
		KeysFile:    "/etc/pathlatch/keys",
		RulesFile:   "/etc/pathlatch/rules",
		HostKeyFile: "/var/lib/pathlatch/host_ed25519_key",
		IdleTimeout: 15 * time.Minute,
		MaxSession:  8 * time.Hour,
	}
}

const minTimeout = 10 * time.Second

// ParseSettings parses a settings file on top of the defaults. Relative file
// paths are resolved against baseDir (normally the settings file's directory).
//
// Format: one "key = value" per line, # for comments. Keys: listen,
// keys_file, rules_file, host_key_file, log_file, idle_timeout,
// idle_activity, max_session.
func ParseSettings(name string, data []byte, baseDir string) (Settings, error) {
	s := DefaultSettings()
	s.File = name
	el := &errList{file: name}
	seen := map[string]int{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			el.add(lineNo, "expected key = value")
			continue
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if first, dup := seen[k]; dup {
			el.add(lineNo, "%s is already set on line %d", k, first)
			continue
		}
		seen[k] = lineNo
		path := func() string {
			if v == "" || filepath.IsAbs(v) {
				return v
			}
			return filepath.Join(baseDir, v)
		}
		dur := func() time.Duration {
			d, err := time.ParseDuration(v)
			if err != nil {
				el.add(lineNo, "%s: %v (use for example 15m or 8h)", k, err)
				return 0
			}
			if d < minTimeout {
				el.add(lineNo, "%s must be at least %s", k, minTimeout)
				return 0
			}
			return d
		}
		switch k {
		case "listen":
			if v == "" {
				el.add(lineNo, "listen must not be empty")
			}
			s.Listen = v
		case "keys_file":
			s.KeysFile = path()
		case "rules_file":
			s.RulesFile = path()
		case "host_key_file":
			s.HostKeyFile = path()
		case "log_file":
			s.LogFile = path()
		case "idle_timeout":
			s.IdleTimeout = dur()
		case "idle_activity":
			switch v {
			case "traffic":
				s.IdleSFTPOnly = false
			case "sftp":
				s.IdleSFTPOnly = true
			default:
				el.add(lineNo, "idle_activity must be traffic or sftp")
			}
		case "max_session":
			s.MaxSession = dur()
		default:
			el.add(lineNo, "unknown setting %q", k)
		}
	}
	if err := el.err(); err != nil {
		return Settings{}, err
	}
	return s, nil
}
