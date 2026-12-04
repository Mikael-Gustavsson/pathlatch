// Package audit writes Pathlatch's audit log: one JSON object per line for
// every connection, login attempt, file access and refusal. It never logs
// file contents.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Event is one audit log entry. Empty fields are left out.
type Event struct {
	Time         string `json:"time"`
	Event        string `json:"event"`
	Session      string `json:"session,omitempty"`
	Remote       string `json:"remote,omitempty"`
	User         string `json:"user,omitempty"` // SSH user name, logged for failed logins only
	Identity     string `json:"identity,omitempty"`
	Key          string `json:"key,omitempty"`
	Op           string `json:"op,omitempty"`
	Path         string `json:"path,omitempty"`
	RealPath     string `json:"real_path,omitempty"`
	Result       string `json:"result,omitempty"`
	RuleLine     int    `json:"rule_line,omitempty"`
	Reason       string `json:"reason,omitempty"`
	BytesRead    int64  `json:"bytes_read,omitempty"`
	BytesWritten int64  `json:"bytes_written,omitempty"`
	Error        string `json:"error,omitempty"`
}

// Results used in the Result field.
const (
	Allowed = "allowed"
	Denied  = "denied"
	Failed  = "error"
	OK      = "ok"
)

// MaxFieldLen is the longest value written for a client-controlled text
// field (path, user name, reason, error), in bytes. Longer values are cut
// and marked, so that one request cannot write megabytes to the log.
const MaxFieldLen = 1024

func truncate(s string) string {
	if len(s) <= MaxFieldLen {
		return s
	}
	return s[:MaxFieldLen] + "...[truncated]"
}

// Logger writes events to one or more writers. It is safe for concurrent use.
type Logger struct {
	mu  sync.Mutex
	out []io.Writer
	now func() time.Time
	// failing is set while the last write to some writer failed.
	failing atomic.Bool
}

// New returns a logger writing to every writer in out.
func New(out ...io.Writer) *Logger {
	return &Logger{out: out, now: time.Now}
}

// Log writes one event. The time is filled in if empty. It returns an
// error if any writer failed; callers must then refuse the access the
// event records (see Failing).
func (l *Logger) Log(e Event) error {
	if l == nil {
		return nil
	}
	if e.Time == "" {
		e.Time = l.now().UTC().Format(time.RFC3339Nano)
	}
	e.Path, e.RealPath, e.User = truncate(e.Path), truncate(e.RealPath), truncate(e.User)
	e.Reason, e.Error = truncate(e.Reason), truncate(e.Error)
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	var first error
	for _, w := range l.out {
		if _, err := w.Write(b); err != nil && first == nil {
			first = err
		}
	}
	l.failing.Store(first != nil)
	return first
}

// Failing reports whether the last event could not be written. The next
// successful write clears it.
func (l *Logger) Failing() bool { return l != nil && l.failing.Load() }
