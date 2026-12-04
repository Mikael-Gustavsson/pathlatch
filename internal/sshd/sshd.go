// Package sshd is Pathlatch's SSH server. It accepts public-key logins
// only, offers nothing but the SFTP subsystem, and enforces an idle timeout
// and a maximum session lifetime. It does not use the system sshd, PAM or
// Unix accounts.
package sshd

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/Mikael-Gustavsson/pathlatch/internal/audit"
	"github.com/Mikael-Gustavsson/pathlatch/internal/config"
	"github.com/Mikael-Gustavsson/pathlatch/internal/fsguard"
	"github.com/Mikael-Gustavsson/pathlatch/internal/sftpfront"
)

const (
	extIdentity = "pathlatch-identity"
	extKey      = "pathlatch-key"
	// HandshakeTimeout bounds how long an unauthenticated client may hold
	// a connection.
	HandshakeTimeout = 30 * time.Second
	// DefaultMaxStartups is the default number of connections that may be
	// in the handshake (not yet authenticated) at once. Further
	// connections are closed at once, as with OpenSSH's MaxStartups, so
	// that unauthenticated clients cannot exhaust file descriptors.
	DefaultMaxStartups = 64
	// MaxSessionsPerConn bounds the session channels one connection may
	// have open at once (OpenSSH's MaxSessions). SFTP needs one.
	MaxSessionsPerConn = 10
	// maxAcceptBackoff is the longest pause after a failed Accept.
	maxAcceptBackoff = time.Second
	// MaxUnauthPerIP is the number of connections one address may have in
	// the handshake at once.
	MaxUnauthPerIP = 2
	// MaxConns bounds all connections, authenticated or not.
	MaxConns = 256
	// MaxConnsPerIdentity bounds the sessions of one identity, so that one
	// identity (or one stolen key) cannot take every connection.
	MaxConnsPerIdentity = 16
	// MaxBackoff is the longest an address must wait after failed
	// handshakes; ForgetAfter is how long an address with no connections
	// is remembered.
	MaxBackoff  = 5 * time.Minute
	ForgetAfter = time.Hour
)

// Values that tests change. New copies them into the Server.
var (
	// backoffBase is the wait after the first failed handshake from an
	// address; it doubles with each further failure up to MaxBackoff. 0
	// disables the back-off.
	backoffBase = time.Second
	maxConns    = MaxConns
	// maxPerIdentity is MaxConnsPerIdentity; tests lower it.
	maxPerIdentity = MaxConnsPerIdentity
)

// addrState is what the server remembers about one client address.
type addrState struct {
	pending  int       // connections in the handshake
	failures int       // failed handshakes since the last successful login
	until    time.Time // no new connections before this
	last     time.Time // last connection or handshake end
}

// Options configure a Server.
type Options struct {
	HostKey     ssh.Signer
	Keys        *config.Keys
	Guard       *fsguard.Guard
	Log         *audit.Logger
	IdleTimeout time.Duration // 0 disables (tests only)
	// IdleSFTPOnly: only SFTP requests reset IdleTimeout, not other
	// traffic such as keepalives.
	IdleSFTPOnly bool
	MaxSession   time.Duration // 0 disables (tests only)
	MaxStartups  int           // 0 means DefaultMaxStartups

	// afterHandshake, if set, runs between a successful handshake and the
	// session's registration (tests only).
	afterHandshake func()
}

// Server is a running SSH/SFTP server.
type Server struct {
	opts  Options
	keys  atomic.Pointer[config.Keys]
	cfg   *ssh.ServerConfig
	mu    sync.Mutex
	conns map[*ssh.ServerConn]string // connection -> key fingerprint
	lis   []net.Listener
	done  chan struct{}
	// startups holds one token per connection still in the handshake.
	startups chan struct{}
	// dropped counts connections refused because startups was full since
	// the last log entry about it; lastDropLog is when that entry was
	// written (unix nanoseconds). Together they keep a flood of refused
	// connections from flooding the log.
	dropped     atomic.Int64
	lastDropLog atomic.Int64

	// Per-address limits and the total connection count, under addrMu.
	addrMu    sync.Mutex
	addrs     map[string]*addrState
	total     int
	lastPrune time.Time
	// Copies of backoffBase and maxConns, taken by New.
	backoffBase time.Duration
	maxConns    int
	maxPerID    int
}

// weakNames are parts of algorithm names that mark them as weak: SHA-1
// (key exchange, MACs, "ssh-rsa" signatures), MD5, CBC mode and the RC4
// and 3DES ciphers.
var weakNames = []string{"sha1", "md5", "cbc", "arcfour", "rc4", "3des"}

// weakAlgorithm reports whether a is known to be weak: listed as insecure
// by the SSH library, or named after one of weakNames.
func weakAlgorithm(a string) bool {
	in := ssh.InsecureAlgorithms()
	for _, l := range [][]string{in.KeyExchanges, in.Ciphers, in.MACs, in.HostKeys, in.PublicKeyAuths} {
		if slices.Contains(l, a) {
			return true
		}
	}
	lower := strings.ToLower(a)
	for _, w := range weakNames {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// algorithms is what the server negotiates: everything the SSH library
// implements except the weak algorithms. It is a deny list on purpose:
// stronger algorithms added to the library are offered without a change
// here.
func algorithms() ssh.Algorithms {
	lib := ssh.SupportedAlgorithms()
	keep := func(l []string) []string {
		return slices.DeleteFunc(l, weakAlgorithm)
	}
	return ssh.Algorithms{
		KeyExchanges:   keep(lib.KeyExchanges),
		Ciphers:        keep(lib.Ciphers),
		MACs:           keep(lib.MACs),
		HostKeys:       keep(lib.HostKeys),
		PublicKeyAuths: keep(lib.PublicKeyAuths),
	}
}

// HostKey restricts a host key to the signature algorithms algorithms()
// offers, so that an RSA key never signs with "ssh-rsa" (SHA-1). It fails
// for a key that has no algorithm left, or whose algorithms cannot be
// restricted.
func HostKey(signer ssh.Signer) (ssh.Signer, error) {
	as, ok := signer.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("host key type %s: cannot restrict its signature algorithms", signer.PublicKey().Type())
	}
	var keep []string
	for _, a := range algorithms().HostKeys {
		if _, err := ssh.NewSignerWithAlgorithms(as, []string{a}); err == nil {
			keep = append(keep, a)
		}
	}
	if len(keep) == 0 {
		return nil, fmt.Errorf("host key type %s has only weak signature algorithms; use an ed25519 key", signer.PublicKey().Type())
	}
	return ssh.NewSignerWithAlgorithms(as, keep)
}

// New creates a server. A host key that HostKey refuses is not used, so
// no client can connect; check it with HostKey first.
func New(o Options) *Server {
	if o.MaxStartups <= 0 {
		o.MaxStartups = DefaultMaxStartups
	}
	s := &Server{opts: o, conns: map[*ssh.ServerConn]string{}, done: make(chan struct{}),
		startups: make(chan struct{}, o.MaxStartups), addrs: map[string]*addrState{},
		backoffBase: backoffBase, maxConns: maxConns, maxPerID: maxPerIdentity}
	s.keys.Store(o.Keys)
	algs := algorithms()
	s.cfg = &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: algs.KeyExchanges,
			Ciphers:      algs.Ciphers,
			MACs:         algs.MACs,
		},
		PublicKeyAuthAlgorithms: algs.PublicKeyAuths,
		ServerVersion:           "SSH-2.0-pathlatch",
		PublicKeyCallback:       s.publicKey,
		AuthLogCallback:         s.authLog,
		MaxAuthTries:            6,
		// No PasswordCallback and no KeyboardInteractiveCallback: those
		// methods are not offered at all.
	}
	if hk, err := HostKey(o.HostKey); err == nil {
		s.cfg.AddHostKey(hk)
	}
	return s
}

func (s *Server) publicKey(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
	k, ok := s.keys.Load().Lookup(pub)
	if !ok {
		return nil, &unknownKeyError{fingerprint: ssh.FingerprintSHA256(pub)}
	}
	if !s.keyTypeAllowed(k.Identity, pub) {
		return nil, &unknownKeyError{fingerprint: ssh.FingerprintSHA256(pub),
			reason: "identity " + k.Identity + " requires a security key"}
	}
	// Note: "no-touch-required" is never set, so the SSH library requires
	// the user-presence (touch) flag on every FIDO2 signature.
	return &ssh.Permissions{Extensions: map[string]string{
		extIdentity: k.Identity,
		extKey:      k.Fingerprint,
	}}, nil
}

func (s *Server) authLog(meta ssh.ConnMetadata, method string, err error) {
	if err == nil || method == "none" {
		return
	}
	s.opts.Log.Log(audit.Event{
		Event: "auth", Remote: meta.RemoteAddr().String(), Op: method,
		Result: audit.Denied, Reason: err.Error(),
		User: meta.User(), Key: offeredKey(err),
	})
}

// unknownKeyError is returned for a key that is not in the keys file. It
// carries the fingerprint so that the audit log can name the key.
type unknownKeyError struct{ fingerprint, reason string }

func (e *unknownKeyError) Error() string {
	if e.reason != "" {
		return e.reason
	}
	return "unknown key"
}

// keyTypeAllowed reports whether the current rules let identity id log
// in with pub: an identity that requires a security key needs an sk- key.
func (s *Server) keyTypeAllowed(id string, pub ssh.PublicKey) bool {
	return !s.opts.Guard.Policy().RequiresSecurityKey(id) || config.IsSecurityKey(pub)
}

// offeredKey returns the fingerprint of the key a failed public-key attempt
// offered.
func offeredKey(err error) string {
	var uk *unknownKeyError
	if errors.As(err, &uk) {
		return uk.fingerprint
	}
	return ""
}

// SetKeys replaces the accepted keys and closes every open session whose
// key is no longer accepted for the same identity.
func (s *Server) SetKeys(k *config.Keys) {
	s.keys.Store(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, fp := range s.conns {
		id := c.Permissions.Extensions[extIdentity]
		if !s.accepts(k, fp, id) {
			s.opts.Log.Log(audit.Event{
				Event: "session-revoked", Remote: c.RemoteAddr().String(), Identity: id, Key: fp,
				Result: audit.OK, Reason: "key removed from keys file, or no longer allowed by the rules",
			})
			c.Close()
		}
	}
}

// sessionsLocked counts the open sessions of identity id. s.mu is held.
func (s *Server) sessionsLocked(id string) int {
	n := 0
	for c := range s.conns {
		if c.Permissions.Extensions[extIdentity] == id {
			n++
		}
	}
	return n
}

// accepts reports whether k and the current rules still accept the key
// fp for identity id.
func (s *Server) accepts(k *config.Keys, fp, id string) bool {
	for _, e := range k.List {
		if e.Fingerprint == fp && e.Identity == id {
			return s.keyTypeAllowed(id, e.PublicKey)
		}
	}
	return false
}

// Serve accepts connections on l until Close is called.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	s.lis = append(s.lis, l)
	s.mu.Unlock()
	var backoff time.Duration
	for {
		nc, err := l.Accept()
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Anything else, such as EMFILE when file descriptors run
			// out, is temporary: wait and try again rather than ending
			// every session (as net/http does).
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else {
				backoff = min(2*backoff, maxAcceptBackoff)
			}
			s.opts.Log.Log(audit.Event{Event: "accept", Result: audit.Failed, Error: err.Error(),
				Reason: fmt.Sprintf("retrying in %s", backoff)})
			select {
			case <-s.done:
				return nil
			case <-time.After(backoff):
			}
			continue
		}
		backoff = 0
		host := hostOf(nc.RemoteAddr())
		if reason := s.admit(host); reason != "" {
			s.refuse(nc, reason)
			continue
		}
		select {
		case s.startups <- struct{}{}:
			go s.handle(nc, host)
		default:
			s.handshakeDone(host, false, false)
			s.refuse(nc, fmt.Sprintf("too many unauthenticated connections (limit %d)", cap(s.startups)))
		}
	}
}

func hostOf(a net.Addr) string {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.String()
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

// admit decides whether a new connection from host may start the
// handshake. It returns the reason for a refusal, or "" and counts the
// connection.
func (s *Server) admit(host string) string {
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	now := time.Now()
	s.pruneLocked(now)
	if s.total >= s.maxConns {
		return fmt.Sprintf("too many connections (limit %d)", s.maxConns)
	}
	a := s.addrs[host]
	if a == nil {
		a = &addrState{}
		s.addrs[host] = a
	}
	a.last = now
	if now.Before(a.until) {
		return fmt.Sprintf("address in back-off after %d failed handshakes, for %s more", a.failures, a.until.Sub(now).Round(time.Second))
	}
	if a.pending >= MaxUnauthPerIP {
		return fmt.Sprintf("too many unauthenticated connections from this address (limit %d)", MaxUnauthPerIP)
	}
	a.pending++
	s.total++
	return ""
}

// handshakeDone records the end of a handshake from host. A failure
// doubles the address's back-off; a success clears it. If the connection
// stays open (ok), it still counts towards the total until connClosed.
func (s *Server) handshakeDone(host string, ok, stays bool) {
	s.addrMu.Lock()
	defer s.addrMu.Unlock()
	a := s.addrs[host]
	if a == nil {
		return
	}
	a.pending--
	a.last = time.Now()
	if !stays {
		s.total--
	}
	if ok {
		a.failures, a.until = 0, time.Time{}
		return
	}
	a.failures++
	if s.backoffBase > 0 {
		wait := MaxBackoff
		if a.failures < 20 {
			wait = min(s.backoffBase<<(a.failures-1), MaxBackoff)
		}
		a.until = a.last.Add(wait)
	}
}

// connClosed releases an authenticated connection's place in the total.
func (s *Server) connClosed() {
	s.addrMu.Lock()
	s.total--
	s.addrMu.Unlock()
}

// pruneLocked forgets addresses that have had no connection for
// ForgetAfter, at most once a minute.
func (s *Server) pruneLocked(now time.Time) {
	if now.Sub(s.lastPrune) < time.Minute {
		return
	}
	s.lastPrune = now
	for h, a := range s.addrs {
		if a.pending == 0 && now.Sub(a.last) > ForgetAfter && !now.Before(a.until) {
			delete(s.addrs, h)
		}
	}
}

// refuse closes a connection that may not start the handshake. At most
// one log entry is written per 10 seconds, with the number of connections
// refused since the last one, so that a flood cannot flood the log.
func (s *Server) refuse(nc net.Conn, reason string) {
	remote := nc.RemoteAddr().String()
	nc.Close()
	n := s.dropped.Add(1)
	now := time.Now().UnixNano()
	last := s.lastDropLog.Load()
	if now-last < int64(10*time.Second) || !s.lastDropLog.CompareAndSwap(last, now) {
		return
	}
	s.dropped.Add(-n)
	s.opts.Log.Log(audit.Event{Event: "connect", Remote: remote, Result: audit.Denied,
		Reason: fmt.Sprintf("%s; %d connections refused since the last entry", reason, n)})
}

// Close stops accepting connections and closes all sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
	default:
		close(s.done)
	}
	for _, l := range s.lis {
		l.Close()
	}
	for c := range s.conns {
		c.Close()
	}
	return nil
}

func newSessionID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handle(nc net.Conn, host string) {
	sid := newSessionID()
	remote := nc.RemoteAddr().String()
	ic := &idleConn{Conn: nc, idle: s.opts.IdleTimeout, sftpOnly: s.opts.IdleSFTPOnly}
	_ = nc.SetDeadline(time.Now().Add(HandshakeTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(ic, s.cfg)
	<-s.startups // the handshake is over, successful or not
	s.handshakeDone(host, err == nil, err == nil)
	if err != nil {
		s.opts.Log.Log(audit.Event{Event: "connect", Session: sid, Remote: remote, Result: audit.Denied, Reason: err.Error()})
		nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	// From here on, every read and write pushes the idle deadline forward.
	ic.arm()
	id := sconn.Permissions.Extensions[extIdentity]
	fp := sconn.Permissions.Extensions[extKey]
	if s.opts.afterHandshake != nil {
		s.opts.afterHandshake()
	}
	// SetKeys stores the new keys before it takes s.mu to close the
	// sessions they no longer accept. Checking again under s.mu, after
	// the handshake checked the old keys, closes the gap between the two:
	// either SetKeys sees this session, or this check sees the new keys.
	s.mu.Lock()
	if !s.accepts(s.keys.Load(), fp, id) {
		s.mu.Unlock()
		s.connClosed()
		s.opts.Log.Log(audit.Event{
			Event: "session-revoked", Session: sid, Remote: remote, Identity: id, Key: fp,
			Result: audit.OK, Reason: "key removed from keys file during login",
		})
		sconn.Close()
		return
	}
	if n := s.sessionsLocked(id); n >= s.maxPerID {
		s.mu.Unlock()
		s.connClosed()
		s.opts.Log.Log(audit.Event{
			Event: "connect", Session: sid, Remote: remote, Identity: id, Key: fp, Result: audit.Denied,
			Reason: fmt.Sprintf("too many connections for this identity (limit %d)", s.maxPerID),
		})
		sconn.Close()
		return
	}
	s.conns[sconn] = fp
	s.mu.Unlock()
	start := time.Now()
	s.opts.Log.Log(audit.Event{Event: "login", Session: sid, Remote: remote, Identity: id, Key: fp, Result: audit.Allowed})
	sess := &sftpfront.Session{ID: sid, Identity: id, Key: fp, Remote: remote, Guard: s.opts.Guard, Log: s.opts.Log,
		Activity: ic.activity}
	var lifetime *time.Timer
	if s.opts.MaxSession > 0 {
		lifetime = time.AfterFunc(s.opts.MaxSession, func() {
			s.opts.Log.Log(audit.Event{Event: "session-expired", Session: sid, Identity: id, Result: audit.OK, Reason: "maximum session lifetime reached"})
			sconn.Close()
		})
	}
	defer func() {
		if lifetime != nil {
			lifetime.Stop()
		}
		s.connClosed()
		s.mu.Lock()
		delete(s.conns, sconn)
		s.mu.Unlock()
		sess.Close()
		s.opts.Log.Log(audit.Event{Event: "logout", Session: sid, Remote: remote, Identity: id, Key: fp, Result: audit.OK,
			Reason: fmt.Sprintf("session lasted %s", time.Since(start).Round(time.Second))})
	}()

	go s.globalRequests(sess, reqs)
	var open atomic.Int32
	for nch := range chans {
		if nch.ChannelType() != "session" {
			s.reject(sess, "channel:"+nch.ChannelType())
			nch.Reject(ssh.Prohibited, "only SFTP is available")
			continue
		}
		if open.Load() >= MaxSessionsPerConn {
			s.reject(sess, "channel:session (limit reached)")
			nch.Reject(ssh.ResourceShortage, "too many sessions on this connection")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		open.Add(1)
		go func() {
			defer open.Add(-1)
			s.session(sess, ch, creqs)
		}()
	}
	sconn.Wait()
}

func (s *Server) reject(sess *sftpfront.Session, what string) {
	s.opts.Log.Log(audit.Event{
		Event: "request", Session: sess.ID, Remote: sess.Remote, Identity: sess.Identity, Key: sess.Key,
		Op: what, Result: audit.Denied, Reason: "only the SFTP subsystem is available",
	})
}

func (s *Server) globalRequests(sess *sftpfront.Session, reqs <-chan *ssh.Request) {
	for r := range reqs {
		if r.Type != "keepalive@openssh.com" {
			s.reject(sess, "global:"+r.Type)
		}
		if r.WantReply {
			r.Reply(false, nil)
		}
	}
}

func (s *Server) session(sess *sftpfront.Session, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	started := false
	for r := range reqs {
		if !started && r.Type == "subsystem" && subsystemName(r.Payload) == "sftp" {
			started = true
			r.Reply(true, nil)
			go func() {
				srv := sftp.NewRequestServer(ch, sess.Handlers(),
					sftp.WithStartDirectory(sess.Guard.Policy().StartDir(sess.Identity)))
				_ = srv.Serve()
				srv.Close()
				ch.Close()
			}()
			continue
		}
		// shell, exec, pty-req, x11-req, auth-agent-req, env, a second
		// subsystem, ...: all refused. env is too common to log.
		if r.Type != "env" {
			s.reject(sess, r.Type)
		}
		if r.WantReply {
			r.Reply(false, nil)
		}
	}
}

func subsystemName(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(payload)
	if uint64(n) != uint64(len(payload)-4) {
		return ""
	}
	return string(payload[4:])
}

// idleConn closes the connection when no data has moved in either
// direction for the idle duration. It is armed after the handshake.
type idleConn struct {
	net.Conn
	idle     time.Duration
	sftpOnly bool // only activity() resets the timeout, not traffic
	armed    atomic.Bool
}

func (c *idleConn) arm() {
	if c.idle > 0 {
		c.armed.Store(true)
		_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	}
}

func (c *idleConn) touch() {
	if c.armed.Load() {
		_ = c.Conn.SetDeadline(time.Now().Add(c.idle))
	}
}

// activity records an SFTP request.
func (c *idleConn) activity() { c.touch() }

func (c *idleConn) Read(b []byte) (int, error) {
	if !c.sftpOnly {
		c.touch()
	}
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	if !c.sftpOnly {
		c.touch()
	}
	return c.Conn.Write(b)
}
