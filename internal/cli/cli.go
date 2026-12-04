// Package cli implements the pathlatch command line: serve, validate,
// check, explain and fingerprint.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
	"github.com/Mikael-Gustavsson/pathlatch/internal/sshd"
)

// Version is set at build time with -ldflags "-X .../cli.Version=...".
var Version = "0.1.0-poc"

// DefaultConfigPath is used when -config is not given. If it does not
// exist, built-in defaults apply.
const DefaultConfigPath = "/etc/pathlatch/pathlatch.conf"

// Hooks that tests replace.
var (
	geteuid      = os.Geteuid
	pollInterval = 5 * time.Second
	// checkDependencies is replaced in tests: test binaries carry no
	// module information. sshd's tests check a real build instead.
	checkDependencies = sshd.CheckDependencies
	checkKernel       = fsguard.CheckKernel
	checkCapabilities = fsguard.CheckCapabilities
	// checkCaseSensitive is replaced in tests, which cannot mount a
	// case-insensitive filesystem.
	checkCaseSensitive = fsguard.CheckCaseSensitive
	// checkPermissions is replaced in tests, whose files belong to the
	// user running them.
	checkPermissions = config.CheckPermissions
)

const usage = `Pathlatch serves selected files over SFTP according to a rules file.

Usage:
  pathlatch serve       [-config FILE]
  pathlatch validate    [-config FILE]
  pathlatch check       [-config FILE] IDENTITY
  pathlatch explain     [-config FILE] IDENTITY PATH
  pathlatch fingerprint [-config FILE]
  pathlatch version

The settings file (default ` + DefaultConfigPath + `) names the keys file,
the rules file and the host key. Without it, built-in defaults are used.
`

// Run executes the command line and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, args, stdout, stderr)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "settings file (default "+DefaultConfigPath+" if it exists)")
	switch cmd {
	case "version":
		fmt.Fprintln(stdout, "pathlatch", Version)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "serve", "validate", "check", "explain", "fingerprint":
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	settings, err := loadSettings(*cfgPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	switch cmd {
	case "serve":
		return serve(ctx, settings, stdout, stderr)
	case "validate":
		return validate(settings, stdout, stderr)
	case "check":
		if fs.NArg() != 1 {
			fmt.Fprintln(stderr, "usage: pathlatch check [-config FILE] IDENTITY")
			return 2
		}
		return check(settings, fs.Arg(0), stdout, stderr)
	case "explain":
		if fs.NArg() != 2 {
			fmt.Fprintln(stderr, "usage: pathlatch explain [-config FILE] IDENTITY PATH")
			return 2
		}
		return explain(settings, fs.Arg(0), fs.Arg(1), stdout, stderr)
	default: // fingerprint
		return fingerprint(settings, stdout, stderr)
	}
}

func loadSettings(path string) (config.Settings, error) {
	if path == "" {
		if !config.FileExists(DefaultConfigPath) {
			return config.DefaultSettings(), nil
		}
		path = DefaultConfigPath
	}
	return config.LoadSettings(path)
}

func printErr(w io.Writer, err error) {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			printErr(w, e)
		}
		return
	}
	fmt.Fprintln(w, "error:", err)
}

// newPolicy builds the policy for c, with Pathlatch's own files protected.
func newPolicy(c *config.Config) *policy.Engine {
	return policy.New(c.Rules).Protect(config.ProtectedPaths(c.Settings)...).
		ProtectDirs(config.ProtectedDirs(c.Settings)...)
}

func load(s config.Settings, stderr io.Writer) (*config.Config, bool) {
	c, err := config.Load(s)
	if err != nil {
		printErr(stderr, err)
		return nil, false
	}
	return c, true
}

// ruleWarnings lists rules whose fixed part does not exist (C4).
func ruleWarnings(c *config.Config) []string {
	var out []string
	ids := make([]string, 0, len(c.Rules.ByIdentity))
	for id := range c.Rules.ByIdentity {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		for _, r := range c.Rules.ByIdentity[id] {
			if p := r.Pattern.StaticPrefix(); !fsguard.Exists(p) {
				out = append(out, fmt.Sprintf("%s:%d: [%s] %s %s matches nothing: %s does not exist",
					c.Rules.File, r.Line, id, r.Perm, r.Pattern, p))
			}
			if r.Perm != config.PermDeny && r.Pattern.WildcardDir() {
				out = append(out, fmt.Sprintf("%s:%d: [%s] %s %s: every directory name under %s that the wildcard could match is visible to %s, also where nothing below is allowed (wildcard in a directory part)",
					c.Rules.File, r.Line, id, r.Perm, r.Pattern, r.Pattern.StaticPrefix(), id))
			}
		}
	}
	return out
}

func validate(s config.Settings, stdout, stderr io.Writer) int {
	c, ok := load(s, stderr)
	if !ok {
		fmt.Fprintln(stderr, "configuration is NOT valid")
		return 1
	}
	for _, w := range append(c.Warnings, ruleWarnings(c)...) {
		fmt.Fprintln(stdout, "warning:", w)
	}
	ids := map[string]bool{}
	for _, k := range c.Keys.List {
		ids[k.Identity] = true
	}
	fmt.Fprintf(stdout, "configuration is valid: %d keys for %d identities, %d rule sections\n",
		len(c.Keys.List), len(ids), len(c.Rules.ByIdentity))
	return 0
}

// warnIfRoot says that check and explain show what the user running them
// can reach, which for root is more than the service account can.
func warnIfRoot(stderr io.Writer) {
	if geteuid() == 0 {
		fmt.Fprintln(stderr, "warning: running as root, so this shows what root can reach; run it as the service account (sudo -u pathlatch ...) to see what the service can reach")
	}
}

func check(s config.Settings, id string, stdout, stderr io.Writer) int {
	c, ok := load(s, stderr)
	if !ok {
		return 1
	}
	warnIfRoot(stderr)
	if _, has := c.Rules.ByIdentity[id]; !has {
		fmt.Fprintf(stderr, "identity %q has no section in %s; it can reach nothing\n", id, c.Rules.File)
		return 1
	}
	g := fsguard.New(newPolicy(c))
	var rows []fsguard.Access
	if err := g.Walk(id, func(a fsguard.Access) { rows = append(rows, a) }); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Path < rows[j].Path })
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PERMISSION\tRULE\tPATH")
	for _, a := range rows {
		p := a.Path
		if a.Real != a.Path {
			p += " -> " + a.Real
		}
		fmt.Fprintf(tw, "%s\tline %d\t%s\n", a.Decision.Granted, a.Decision.Rule.Line, p)
	}
	tw.Flush()
	fmt.Fprintf(stdout, "%d files reachable by %s\n", len(rows), id)
	return 0
}

func explain(s config.Settings, id, p string, stdout, stderr io.Writer) int {
	c, ok := load(s, stderr)
	if !ok {
		return 1
	}
	warnIfRoot(stderr)
	ex := fsguard.New(newPolicy(c)).Explain(id, p)
	tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "identity:\t%s\n", id)
	fmt.Fprintf(tw, "path:\t%s\n", ex.Requested)
	if ex.Real != ex.Requested {
		fmt.Fprintf(tw, "resolves to:\t%s\n", ex.Real)
	}
	switch {
	case !ex.Exists:
		fmt.Fprintf(tw, "exists:\tno\n")
	case ex.IsDir:
		vis := "hidden"
		if ex.Visible {
			vis = "visible (leads to allowed files)"
		}
		fmt.Fprintf(tw, "type:\tdirectory, %s\n", vis)
	default:
		fmt.Fprintf(tw, "type:\tfile\n")
	}
	if !ex.IsDir {
		for _, d := range []struct {
			name string
			d    policy.Decision
		}{{"read", ex.Read}, {"append", ex.Append}, {"write", ex.Write}} {
			verdict := "denied"
			if d.d.Allowed {
				verdict = "allowed"
			}
			fmt.Fprintf(tw, "%s:\t%s, %s\n", d.name, verdict, d.d.Reason)
		}
	}
	tw.Flush()
	return 0
}

func fingerprint(s config.Settings, stdout, stderr io.Writer) int {
	signer, created, err := config.LoadOrCreateHostKey(s.HostKeyFile)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if created {
		fmt.Fprintln(stderr, "created new host key", s.HostKeyFile)
	}
	fmt.Fprintln(stdout, ssh.FingerprintSHA256(signer.PublicKey()))
	return 0
}

func serve(ctx context.Context, s config.Settings, stdout, stderr io.Writer) int {
	if geteuid() == 0 {
		fmt.Fprintln(stderr, "error: refusing to run as root; run pathlatch as its own unprivileged user")
		return 1
	}
	for _, check := range []func() error{checkDependencies, checkKernel, checkCapabilities} {
		if err := check(); err != nil {
			fmt.Fprintln(stderr, "error: refusing to start:", err)
			return 1
		}
	}
	c, ok := load(s, stderr)
	if !ok {
		fmt.Fprintln(stderr, "not starting: fix the configuration and try again")
		return 1
	}
	for _, w := range append(c.Warnings, ruleWarnings(c)...) {
		fmt.Fprintln(stderr, "warning:", w)
	}
	if err := checkPermissions(s); err != nil {
		printErr(stderr, err)
		fmt.Fprintln(stderr, "not starting: the configuration must not be writable by pathlatch, its group or others")
		return 1
	}
	signer, created, err := config.LoadOrCreateHostKey(s.HostKeyFile)
	if err == nil {
		_, err = sshd.HostKey(signer)
	}
	if err != nil {
		fmt.Fprintln(stderr, "error: host key:", err)
		return 1
	}
	if created {
		fmt.Fprintln(stderr, "created new host key", s.HostKeyFile)
	}
	outs := []io.Writer{stdout}
	if s.LogFile != "" {
		lf, err := config.OpenLogFile(s.LogFile)
		if err != nil {
			fmt.Fprintln(stderr, "error: log file:", err)
			return 1
		}
		defer lf.Close()
		outs = append(outs, lf)
	}
	log := audit.New(outs...)
	pol := newPolicy(c)
	if err := checkCaseSensitive(pol); err != nil {
		printErr(stderr, err)
		fmt.Fprintln(stderr, "not starting: rules must not reach a case-insensitive filesystem")
		return 1
	}
	guard := fsguard.New(pol)
	srv := sshd.New(sshd.Options{
		HostKey: signer, Keys: c.Keys, Guard: guard, Log: log,
		IdleTimeout: s.IdleTimeout, IdleSFTPOnly: s.IdleSFTPOnly, MaxSession: s.MaxSession,
	})
	l, err := net.Listen("tcp", s.Listen)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fp := ssh.FingerprintSHA256(signer.PublicKey())
	fmt.Fprintf(stderr, "pathlatch %s listening on %s, host key %s\n", Version, l.Addr(), fp)
	log.Log(audit.Event{Event: "start", Result: audit.OK, Reason: fmt.Sprintf("listening on %s, host key %s", l.Addr(), fp)})

	keys := c.Keys
	reload := func(why string) {
		err := checkPermissions(s)
		var nc *config.Config
		if err == nil {
			nc, err = config.Load(s)
		}
		var np *policy.Engine
		if err == nil {
			np = newPolicy(nc)
			err = checkCaseSensitive(np)
		}
		if err != nil {
			var msgs []string
			if j, ok := err.(interface{ Unwrap() []error }); ok {
				for _, e := range j.Unwrap() {
					msgs = append(msgs, e.Error())
				}
			} else {
				msgs = append(msgs, err.Error())
			}
			log.Log(audit.Event{Event: "reload", Result: audit.Failed, Reason: why + "; previous configuration kept", Error: strings.Join(msgs, "; ")})
			printErr(stderr, err)
			fmt.Fprintln(stderr, "reload failed; previous configuration kept")
			// Taking a key away must not wait for the rest of the file to
			// be fixed: revoke every key its valid lines no longer list.
			kept := keys.Intersect(config.LoadValidKeys(s.KeysFile))
			if n := len(keys.List) - len(kept.List); n > 0 {
				keys = kept
				srv.SetKeys(keys)
				log.Log(audit.Event{Event: "keys-revoked", Result: audit.OK,
					Reason: fmt.Sprintf("%d keys no longer in the keys file revoked despite the errors; no keys added", n)})
				fmt.Fprintf(stderr, "%d removed keys revoked anyway\n", n)
			}
			return
		}
		guard.SetPolicy(np)
		keys = nc.Keys
		srv.SetKeys(keys)
		log.Log(audit.Event{Event: "reload", Result: audit.OK, Reason: why})
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(l) }()
	stamps := func() [2]config.Stamp {
		return [2]config.Stamp{config.FileStamp(s.KeysFile), config.FileStamp(s.RulesFile)}
	}
	last := stamps()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			srv.Close()
			log.Log(audit.Event{Event: "stop", Result: audit.OK})
			return 0
		case err := <-errc:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				fmt.Fprintln(stderr, "error:", err)
				return 1
			}
			return 0
		case <-hup:
			last = stamps()
			reload("SIGHUP")
		case <-tick.C:
			if now := stamps(); now != last {
				last = now
				reload("configuration file changed")
			}
		}
	}
}
