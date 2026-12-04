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
)

// Options configure a Server.
type Options struct {
	HostKey     ssh.Signer
	Keys        *config.Keys
	Guard       *fsguard.Guard
	Log         *audit.Logger
	IdleTimeout time.Duration // 0 disables (tests only)
	MaxSession  time.Duration // 0 disables (tests only)
	MaxStartups int           // 0 means DefaultMaxStartups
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
}

// New creates a server.
func New(o Options) *Server {
	if o.MaxStartups <= 0 {
		o.MaxStartups = DefaultMaxStartups
	}
	s := &Server{opts: o, conns: map[*ssh.ServerConn]string{}, done: make(chan struct{}),
		startups: make(chan struct{}, o.MaxStartups)}
	s.keys.Store(o.Keys)
	s.cfg = &ssh.ServerConfig{
		ServerVersion:     "SSH-2.0-pathlatch",
		PublicKeyCallback: s.publicKey,
		AuthLogCallback:   s.authLog,
		MaxAuthTries:      6,
		// No PasswordCallback and no KeyboardInteractiveCallback: those
		// methods are not offered at all.
	}
	s.cfg.AddHostKey(o.HostKey)
	return s
}

func (s *Server) publicKey(meta ssh.ConnMetadata, pub ssh.PublicKey) (*ssh.Permissions, error) {
	k, ok := s.keys.Load().Lookup(pub)
	if !ok {
		return nil, &unknownKeyError{fingerprint: ssh.FingerprintSHA256(pub)}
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
type unknownKeyError struct{ fingerprint string }

func (e *unknownKeyError) Error() string { return "unknown key" }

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
		still := false
		for _, e := range k.List {
			if e.Fingerprint == fp && e.Identity == id {
				still = true
				break
			}
		}
		if !still {
			s.opts.Log.Log(audit.Event{
				Event: "session-revoked", Remote: c.RemoteAddr().String(), Identity: id, Key: fp,
				Result: audit.OK, Reason: "key removed from keys file",
			})
			c.Close()
		}
	}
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
		select {
		case s.startups <- struct{}{}:
			go s.handle(nc)
		default:
			s.refuse(nc)
		}
	}
}

// refuse closes a connection that arrived while MaxStartups handshakes
// were already in progress. At most one log entry is written per 10
// seconds, with the number of connections refused since the last one.
func (s *Server) refuse(nc net.Conn) {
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
		Reason: fmt.Sprintf("too many unauthenticated connections (limit %d); %d refused", cap(s.startups), n)})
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

func (s *Server) handle(nc net.Conn) {
	sid := newSessionID()
	remote := nc.RemoteAddr().String()
	ic := &idleConn{Conn: nc, idle: s.opts.IdleTimeout}
	_ = nc.SetDeadline(time.Now().Add(HandshakeTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(ic, s.cfg)
	<-s.startups // the handshake is over, successful or not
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
	s.mu.Lock()
	s.conns[sconn] = fp
	s.mu.Unlock()
	start := time.Now()
	s.opts.Log.Log(audit.Event{Event: "login", Session: sid, Remote: remote, Identity: id, Key: fp, Result: audit.Allowed})
	sess := &sftpfront.Session{ID: sid, Identity: id, Key: fp, Remote: remote, Guard: s.opts.Guard, Log: s.opts.Log}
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
	idle  time.Duration
	armed atomic.Bool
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

func (c *idleConn) Read(b []byte) (int, error) {
	c.touch()
	return c.Conn.Read(b)
}

func (c *idleConn) Write(b []byte) (int, error) {
	c.touch()
	return c.Conn.Write(b)
}
