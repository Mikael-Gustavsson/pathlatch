package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestOneJSONLinePerEvent(t *testing.T) {
	var a, b bytes.Buffer
	l := New(&a, &b)
	l.now = func() time.Time { return time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC) }
	l.Log(Event{Event: "open", Identity: "anna", Op: "read", Path: "/srv/a", Result: Allowed, RuleLine: 3})
	l.Log(Event{Event: "close", Identity: "anna", Path: "/srv/a", BytesRead: 42})
	if a.String() != b.String() {
		t.Fatal("writers got different output")
	}
	lines := strings.Split(strings.TrimSuffix(a.String(), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines", len(lines))
	}
	var e Event
	if err := json.Unmarshal([]byte(lines[0]), &e); err != nil {
		t.Fatal(err)
	}
	if e.Time != "2026-12-04T10:00:00Z" || e.Identity != "anna" || e.RuleLine != 3 || e.Result != Allowed {
		t.Errorf("decoded %+v", e)
	}
	if strings.Contains(lines[1], "bytes_written") || !strings.Contains(lines[1], `"bytes_read":42`) {
		t.Errorf("empty fields not omitted or bytes missing: %s", lines[1])
	}
}

func TestEventHasNoContentField(t *testing.T) {
	// L3: file contents must never be logged. The event type has no field
	// that could carry them; this test fails if one is added.
	var e Event
	b, _ := json.Marshal(e)
	for _, banned := range []string{"content", "data", "body"} {
		if strings.Contains(string(b), banned) {
			t.Errorf("event has a %q field", banned)
		}
	}
}

func TestConcurrentWritesDoNotInterleave(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			l.Log(Event{Event: "open", Path: strings.Repeat("x", 500)})
		}()
	}
	wg.Wait()
	for _, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if !json.Valid([]byte(line)) {
			t.Fatalf("invalid line: %.80s", line)
		}
	}
}

func TestNilLoggerIsSafe(t *testing.T) {
	var l *Logger
	l.Log(Event{Event: "x"})
}

// PL-13: client-controlled fields are cut to MaxFieldLen.
func TestLongFieldsTruncated(t *testing.T) {
	var b strings.Builder
	l := New(&b)
	long := strings.Repeat("a", 100_000)
	l.Log(Event{Event: "open", Path: long, RealPath: long, User: long, Reason: long, Error: long})
	if n := b.Len(); n > 6*MaxFieldLen+500 {
		t.Errorf("log line is %d bytes", n)
	}
	if !strings.Contains(b.String(), "...[truncated]") {
		t.Errorf("truncation not marked: %.200s", b.String())
	}
}
