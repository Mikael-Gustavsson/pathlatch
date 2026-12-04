// Package config reads and validates Pathlatch's configuration files: the
// keys file, the rules file and the optional settings file.
//
// Every parser collects all problems it finds and reports each one with the
// file name and line number, so that a data steward can fix a file in one go.
// A file with any error is rejected as a whole: Pathlatch never runs on a
// partially understood configuration.
package config

import (
	"errors"
	"fmt"
	"regexp"
)

// LineError is a problem on one line of a configuration file.
type LineError struct {
	File string
	Line int
	Msg  string
}

func (e *LineError) Error() string {
	return fmt.Sprintf("%s:%d: %s", e.File, e.Line, e.Msg)
}

type errList struct {
	file string
	errs []error
}

func (l *errList) add(line int, format string, args ...any) {
	l.errs = append(l.errs, &LineError{File: l.file, Line: line, Msg: fmt.Sprintf(format, args...)})
}

func (l *errList) err() error { return errors.Join(l.errs...) }

var identityRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// ValidIdentity reports whether name is an acceptable identity name:
// lowercase letters, digits, '.', '_' and '-', starting with a letter or
// digit, at most 64 characters.
func ValidIdentity(name string) bool { return identityRe.MatchString(name) }
