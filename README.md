# Pathlatch

Pathlatch gives remote access to selected files on a server that also holds
files that must never leave it. It is a single executable with its own SSH
server that offers nothing but SFTP, and every file operation is checked
against a plain-text rules file:

```
[anna]
read    /srv/data/public/**
write   /srv/data/projects/*.md
append  /srv/data/logs/*.log
deny    /srv/data/projects/internal-*.md
```

Anything not allowed by a rule is denied. There is no shell, no command
execution and no port forwarding, and the system's own sshd and Unix
accounts are not involved.

> **Status: proof of concept.** Not externally audited. See
> [Limitations of this version](#limitations-of-this-version).

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Commands](#commands)
- [Connecting](#connecting)
- [For data stewards](#for-data-stewards)
- [Security model](#security-model)
- [Guarantees and their tests](#guarantees-and-their-tests)
- [Limitations of this version](#limitations-of-this-version)
- [Development](#development)

## How it works

```
client ──SSH──▶ sshd ──▶ sftpfront ──▶ policy ──▶ fsguard ──▶ filesystem
               (keys,     (SFTP        (allow/     (the only code that
               SFTP only)  requests)    deny)       touches served files)
                    └──────────────┬───────────────────┘
                                 audit (JSON lines)
```

1. `internal/sshd` accepts public-key logins only and maps the key to an
   identity using the keys file. It refuses every channel and request except
   the SFTP subsystem.
2. `internal/sftpfront` turns each SFTP request into one call to `fsguard`
   and writes an audit entry. Clients get plain SFTP status codes; reasons
   and resolved paths go only to the log.
3. `internal/fsguard` cleans the path, resolves every symlink, asks
   `internal/policy` about the **real** path, and then opens that exact path
   with `openat2(RESOLVE_NO_SYMLINKS)`, so a symlink swapped in after the
   check cannot redirect the open.
4. `internal/policy` evaluates the rules. It never touches the filesystem.

## Quick start

Requirements: Linux (kernel 5.6 or later, for `openat2`; Pathlatch refuses
to start on older kernels). Go 1.26 or later only if you build from
source.

**From a release (recommended):** download the archive for your CPU from
[Releases](https://github.com/Mikael-Gustavsson/pathlatch/releases), verify
it against `SHA256SUMS` and its build provenance (`gh attestation verify`),
and follow the `GETTING_STARTED.md` inside it (also
in [`docs/GETTING_STARTED.md`](docs/GETTING_STARTED.md)). The archive holds
the static binary, the example configuration and the systemd unit.

**From source:**

```sh
# Build
CGO_ENABLED=0 go build -trimpath -o pathlatch ./cmd/pathlatch

# Install
sudo install -m 0755 pathlatch /usr/local/bin/
sudo useradd --system --home-dir /var/lib/pathlatch --shell /usr/sbin/nologin pathlatch
sudo install -d -m 0750 -o root -g pathlatch /etc/pathlatch
sudo install -m 0640 -o root -g pathlatch examples/pathlatch.conf examples/keys examples/rules /etc/pathlatch/

# Edit /etc/pathlatch/keys and /etc/pathlatch/rules, then check them
# (as the service account, which is what can read them)
sudo -u pathlatch pathlatch validate -config /etc/pathlatch/pathlatch.conf
sudo -u pathlatch pathlatch check -config /etc/pathlatch/pathlatch.conf anna

# Run as a systemd service
sudo install -m 0644 deploy/pathlatch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pathlatch
journalctl -u pathlatch          # shows the host key fingerprint and the audit log
```

The `pathlatch` user needs read access to the served files (and write
access where rules allow writing) — and should have **no** access to the
sensitive files. That Unix-level separation is a second, independent
barrier.

Pathlatch refuses to start as root, or with any Linux capability. It also
refuses a configuration it could change itself: the settings, keys and
rules files and their directories must not be writable by the `pathlatch`
user, its group or others. Owned by root, group `pathlatch`, with mode
0640 for the files and 0750 for the directory, as above, is right: the
service can read them, and other local users cannot see the identities
and directory layout the rules reveal.

The unit makes the whole filesystem read-only for Pathlatch
(`ProtectSystem=strict`). If rules grant `write` or `append`, list those
directories in `ReadWritePaths=` in the unit; a write refused for this
reason is logged with a hint.

## Configuration

Three plain-text files, all with `#` comments. Examples with every option
explained are in [`examples/`](examples).

| File | Purpose |
| --- | --- |
| `pathlatch.conf` | Optional settings: listen address (default `127.0.0.1:2222`), paths of the other files, idle timeout (15m), maximum session length (8h), extra log file |
| `keys` | Who may log in: `identity  public-key` per line |
| `rules` | What each identity may do: `[identity]` sections with `permission  path` lines |

**Permissions:** `read` (open, list), `append` (read, and add at the end of
an existing file), `write` (read, create, overwrite, truncate), `deny`.

**Semantics:**

1. Anything that matches no rule is denied.
2. `deny` always wins.
3. Otherwise the strongest matching permission applies: write > append > read.
4. `*` matches within one directory level, `?` one byte, `**` (a whole
   segment) any number of levels. Nothing else is special.
5. Rules are matched against the real path after symlinks are followed.
6. Matching is case-sensitive and byte-exact.
7. A directory is shown if some rule could match something below it, even
   if nothing there matches yet: with `read /home/*/public/**`, a listing of
   `/home` shows every home directory. Avoid wildcards in directory parts of
   a rule when directory names are themselves sensitive. File names outside
   the rules are never shown, and a missing file outside the rules looks the
   same as an existing one ("permission denied"), also behind symlinks.
8. Pathlatch's own files are never served, whatever the rules say:
   everything in the directories holding the settings, keys and rules files
   and the host key, and the log file itself.
9. Files with more than one hard link are never served: a hard link inside
   the rules could otherwise give access to a file outside them.
10. Directories on case-insensitive filesystems are never served (vfat,
    exFAT, NTFS, CIFS/SMB, 9p such as WSL's `/mnt/c`, HFS, VirtualBox
    shares, and casefolded ext4/f2fs/tmpfs directories): there, a `deny`
    rule could be bypassed by changing letter case. Pathlatch refuses to
    start if a rule's fixed part lies on one, and refuses each request that
    passes through one.

**Reloading:** Pathlatch rereads the keys and rules files when they change
(checked every 5 seconds by content, inode and change time) or on `SIGHUP`
(`systemctl reload pathlatch`). If a changed file has an error, or fails the
checks above, the previous configuration stays in force and the error is
logged, with one exception: keys removed from the keys file are revoked at
once even if the file has errors elsewhere (keys it adds wait until it is
fixed). Removing a key ends that key's open sessions; a rule change applies
to open files from their next read or write.

## Commands

| Command | Does |
| --- | --- |
| `pathlatch serve` | Runs the service |
| `pathlatch validate` | Checks the configuration; lists errors with line numbers and warns about rules that point at nothing |
| `pathlatch check IDENTITY` | Lists every existing file the identity can reach, with permission and rule line |
| `pathlatch explain IDENTITY PATH` | Shows how the rules apply to one path, following symlinks |
| `pathlatch fingerprint` | Prints the host key fingerprint to give to users |
| `pathlatch version` | Prints the version |

All take `-config FILE` (default `/etc/pathlatch/pathlatch.conf`, or
built-in defaults if that file does not exist).

## Connecting

Users compare the host key fingerprint their client shows with the one from
`pathlatch fingerprint` the first time they connect.

```sh
sftp -P 2222 anna@server                     # interactive
sshfs -p 2222 anna@server:/srv/data ~/data   # mount, then use any editor
```

The user name is ignored; the key decides the identity.

**Editors:** many editors save by writing a temporary file and renaming it
over the original. Pathlatch does not allow renames in this version, so turn
off "safe write" or "atomic save" in editors that have it. Plain
overwrites work.

**Append-only files** accept writes only at the current end of the file.
`sftp`'s `reput` and the SFTP append flag work; an editor that rewrites the
whole file is refused.

**LLM agents** should get their own identity and key, with narrower rules,
so their actions show up separately in the audit log.

## For data stewards

You manage access with two text files and check the result with two
commands. You never need to read code.

1. To add a person, add a line to `keys` with a name and their public key
   (`.pub` file). They can log in but reach nothing yet.
2. To grant access, add a `[name]` section to `rules` with one line per
   permission and path.
3. Run `pathlatch validate`. Fix any line it reports.
4. Run `pathlatch check name` and read the list: it is exactly what that
   person can reach. Use `pathlatch explain name path` when something is
   reachable (or not) and you do not understand why.
5. Save. The service picks up the change within seconds.

To revoke access, remove the key line (open sessions end at once, even if
you made a mistake elsewhere in the file) or the rules (files already open
lose access at their next read or write). The audit log (`journalctl -u pathlatch`, or the log file) records
every login, file open and close with byte counts, and every refusal with
the rule line that decided it. File contents are never logged.

## Security model

**Protects against** anyone who can reach the port, including users with a
valid key, trying to:

| Threat | Mitigation |
| --- | --- |
| Log in without an accepted key | Public-key authentication only; password and keyboard-interactive are not offered |
| Use a FIDO2 key without touching it | `golang.org/x/crypto` ≥ 0.52.0 enforces the user-presence flag (CVE-2026-39831); Pathlatch never sets `no-touch-required`, and refuses to start if built with an older library |
| Get a shell, run commands, open tunnels | Only the `sftp` subsystem is served; everything else is refused and logged |
| Escape with `..` or symlinks | Rules are matched against the fully resolved path |
| Swap a directory for a symlink between check and open | The checked path is opened with `openat2(RESOLVE_NO_SYMLINKS)`; without `openat2` (kernel before 5.6) the service does not start |
| Bypass a `deny` rule by changing letter case | Case-insensitive filesystems and casefolded directories are refused, at start-up and on every request |
| Reach a file outside the rules through a hard link inside them | Files with more than one hard link are refused |
| Discover file names | Listings are filtered; missing and forbidden files give the same error, also through symlinks that point outside the rules |
| Overwrite an append-only file | Append-only files are opened with `O_APPEND`, so the kernel puts every write at the end, even with several writers at once; writes must start at the end of the file; truncation is refused |
| Read the host key, or edit the keys or rules files, through a broad rule | Pathlatch's own files, and everything in the configuration and host key directories, are denied ahead of every rule |
| Change the rules after taking over the service process | The service refuses to start (and keeps the old configuration on reload) if it can write its settings, keys or rules files or their directories; it refuses to run with capabilities; the unit makes the filesystem read-only except where `ReadWritePaths=` allows |
| Exhaust the service with connections | At most 256 connections in all, 64 in the handshake at once and 2 in the handshake per address (more are closed at once); after a failed handshake an address waits 1 s, doubling up to 5 minutes; at most 10 sessions per connection; a failed `accept` (for example out of file descriptors) is retried instead of stopping the service |
| Exhaust the CPU with long paths or many `**` | Paths longer than 4,096 bytes are refused; matching takes time proportional to path length times pattern length |
| Rename, delete, chmod, chown, mkdir, link | Refused in this version |
| Exploit a broken rules file | Fail closed: errors stop startup, or keep the previous rules on reload |
| Keep access after revocation | Removing a key ends its open sessions, even if the edited keys file has errors; a rule change applies to open files from their next read or write |
| Act unrecorded while the audit log cannot be written (for example a full disk) | Nothing is opened, listed or shown without an audit entry; access resumes when the log works again |
| Flood the audit log with refusals | At most 20 denied events per session and second are written; the rest are counted in one summary line |
| Install a tampered release | Release archives carry a signed build provenance attestation (`gh attestation verify`) and a CycloneDX SBOM |
| Hang the service with a FIFO | Files are opened non-blocking and must be regular files |

**Does not protect against:** root on the server; a stolen private key
without FIDO2 (use FIDO2 keys for write access); rules that grant too much
(use `check` and `explain`); allowed files that themselves contain personal
data; bind mounts that make a sensitive directory appear inside an allowed
one (rules apply to paths: make sure the `pathlatch` user has no Unix access
to sensitive files); case-insensitive filesystems that Pathlatch cannot
recognise: ZFS datasets with `casesensitivity=insensitive` or `mixed`, JFS
created case-insensitive, and FUSE filesystems (such as `sshfs` or
`mergerfs`) over a case-insensitive one. Do not serve those.

## Guarantees and their tests

Every guarantee above is tested. Run `go test -race ./...`.

| Guarantee | Tests |
| --- | --- |
| Default deny, deny wins, strongest grant applies, rules per identity | `internal/policy/policy_test.go` `TestCheck` |
| `..` and symlink escapes are refused | `internal/fsguard/fsguard_test.go` `TestOpenRead`; `internal/sshd/sshd_test.go` `TestReadAndList` |
| Symlink swap after the check cannot redirect the open; no start without `openat2` | `TestSymlinkSwapAfterCheck`, `TestOpenNoFollowRejectsSymlinkComponents`, `TestNoOpenat2Refused`; `internal/cli` `TestServeChecksKernel` |
| Case-insensitive filesystems are refused | `TestCaseInsensitiveFilesystemsRefused`, `TestCaseInsensitiveWriteAndLinkTarget`; `internal/cli` `TestCaseInsensitiveFilesystemChecked` |
| Files with more than one hard link are refused | `TestHardLinksRefused` |
| No existence oracle outside the rules, also through symlinks | `TestNoExistenceOracle`, `TestNoExistenceOracleThroughSymlink` |
| Listings show only allowed entries | `TestListFiltersEntries`, `TestReadAndList` |
| Append-only is enforced, also with concurrent writers | `TestAppendOnly`, `TestAppendRaceAcrossHandles`, `internal/sshd` `TestAppend` |
| Create/overwrite only where `write` is granted; rename, delete, mkdir, symlink, link, chmod, chown refused | `TestOpenWrite`, `internal/sshd` `TestWrite` |
| Public-key login only | `TestLoginRequiresKnownKey` |
| FIDO2 keys need touch; the binary has a fixed SSH library | `internal/sshd` `TestFIDO2RequiresTouch`, `TestBuiltBinaryHasSafeCrypto`; `internal/cli` `TestServeChecksDependencies` |
| Connection and session limits, per address and in all; back-off after failed handshakes; `accept` errors do not stop the service | `TestMaxStartups`, `TestUnauthenticatedPerAddressLimited`, `TestFailedHandshakesBackOff`, `TestTotalConnectionsLimited`, `TestSessionChannelsLimited`, `TestAcceptErrorDoesNotStopServer` |
| Pathlatch's own files and directories are never served | `internal/policy` `TestProtectedPathsAlwaysDenied`, `TestProtectedDirsAlwaysDenied`; `internal/cli` `TestOwnFilesNeverReachable` |
| No start with a configuration Pathlatch could change, or with capabilities; read-only mounts explained | `internal/config` `TestCheckPermissions`; `internal/cli` `TestServeChecksPermissions`, `TestServeChecksCapabilities`; `TestCapabilitiesRefused`, `TestReadOnlyMountHint` |
| New files are not readable by other users | `TestNewFilesNotWorldReadable` |
| Long paths and many `**` cannot exhaust the CPU | `TestOverlongPathsRefused`; `internal/glob` `TestDoubleStarMatchingIsLinear`, `TestMatcherAgreesWithReference` |
| SFTP only: exec, shell, pty, other subsystems, forwarding refused | `TestOnlySFTPIsAvailable` |
| Idle timeout and maximum session length | `TestIdleTimeout`, `TestMaxSession` |
| Removing a key ends its sessions, also from a keys file with errors; rule changes apply to open files; every edit is noticed | `TestRemovedKeyEndsSession`, `internal/cli` `TestKeyRemovalAppliesDespiteErrors`, `internal/config` `TestValidKeysAndIntersect`, `TestFileStampSeesSameSizeEdit`; `internal/sshd` `TestRuleChangeAppliesToOpenHandles` |
| No access without an audit entry; refusals are rate-limited in the log | `TestNoAccessWithoutAuditLog`, `TestDeniedEventsRateLimited` |
| Invalid configuration: line-numbered errors, no start, old rules kept on reload | `internal/config/config_test.go`; `internal/cli/cli_test.go` `TestValidate`, `TestServeRefusesInvalidConfig`, `TestServeAndReload` |
| Refuses to run as root | `TestServeRefusesRoot` |
| Clients get no paths or rule details in errors | `internal/sftpfront` `TestClientErrorHidesDetails`, `TestReadAndList` |
| Audit log has identity, key, address, path, rule line, bytes; never contents; failed logins name the key and user; long fields are cut | `internal/audit`, `TestAuditLogFields`, `TestReadAndList`, `TestFailedLoginLogsKeyAndUser`, `TestLongFieldsTruncated` |
| Only `fsguard` touches served files (only `fsguard` and `config` touch the filesystem at all) | `internal/archtest` `TestOnlyFsguardTouchesTheFilesystem` |
| Pattern matching never matches unclean paths; literals match only themselves | `internal/glob` fuzz tests |

Security-critical code (`internal/policy`, `internal/glob`,
`internal/fsguard`) is about 1,400 lines.

## Limitations of this version

- `verify-required` (FIDO2 PIN) is **rejected** in the keys file: the SSH
  library does not expose the user-verification flag, so the requirement
  cannot be enforced yet. Touch (user presence) is enforced.
- No Landlock or seccomp self-restriction yet; use the systemd hardening in
  `deploy/pathlatch.service` and a dedicated Unix user.
- No rename, so editors' "safe save" must be off.
- No hash-chained audit log yet: someone with write access to the log file
  could edit it. Forward the log off the server (for example journald to a
  remote syslog) if it must be tamper-evident.
- Tested end to end with Go's SSH and SFTP clients, and manually with
  OpenSSH `sftp`; not yet with `sshfs` or graphical clients.
- Pathlatch must be able to open every directory on the way to the served
  files for reading, to check that none of them ignores case.
- No MCP interface (planned as an adapter on the same core).

## Development

```sh
go vet ./...
go test -race ./...
go test ./internal/glob -run '^$' -fuzz FuzzMatchNoPanicNoDotDot -fuzztime 30s
```

The tests use Linux-only system calls (`openat2`), so run them on Linux
(or WSL). CI (`.github/workflows/ci.yml`) runs gofmt, vet, the tests with
the race detector, short fuzzing, govulncheck and a static build for amd64
and arm64 on every push and pull request, and every Monday so that newly
published vulnerabilities in dependencies are noticed.

Tests that need what an unprivileged test cannot set up (a vfat or 9p
mount, a kernel without `openat2`, capabilities, a full disk) replace the
system call behind a small hook; the end-to-end behaviour was also checked
manually under systemd.

**Releasing:** push a tag such as `v0.1.0`. The release workflow
(`.github/workflows/release.yml`) runs the same checks, builds
`pathlatch-<tag>-linux-{amd64,arm64}.tar.gz` with the version stamped in,
writes a CycloneDX SBOM per archive and `SHA256SUMS`, attests the build
provenance of archives and binaries (verify with `gh attestation verify`),
and publishes a GitHub release with the getting-started guide as release
notes.

The module path is `github.com/Mikael-Gustavsson/pathlatch`.

Layout:

```
cmd/pathlatch        main
internal/cli         commands
internal/config      keys, rules and settings files; host key
internal/glob        path patterns
internal/policy      rules engine (no filesystem access)
internal/fsguard     the only code that touches served files
internal/sftpfront   SFTP requests -> fsguard, audit entries (no access without one)
internal/sshd        SSH server: keys only, SFTP only, timeouts, connection limits
internal/audit       JSON-lines audit log
internal/archtest    architecture checks
examples/            commented example configuration
deploy/              systemd unit
```

## Licence

[MIT](LICENSE).
