# PRD – Pathlatch

Dec 4, 2026 · @Micke

## Background and problem

Pathlatch gives remote access to selected, non-sensitive files on a server that also holds sensitive personal data, without the sensitive files ever becoming reachable from outside.

Today there are two poor options. A regular SSH login grants access to the whole machine. Separating the files requires the organisation to change its directory structure, which we cannot assume. Existing tools (SFTPGo, OpenSSH with chroot, MCP filesystem servers, Podman mounts) each solve part of the problem but require several systems to be configured together, and none offers a rule format with read, write and append-only per file with wildcards.

Pathlatch is therefore a small, purpose-built service: one executable that listens on a port and is controlled by two configuration files that a non-technical data steward can understand and review.

## Goals and non-goals for version 1

Version 1 delivers SFTP access governed by a rules file, with key-based login (including FIDO2) and a complete audit log.

**Goals**

1. Access is denied by default. Only files that a rule explicitly names are reachable, and only in the way the rule states: read, write or append-only.
2. Administration requires two configuration files and nothing else: a keys file and a rules file.
3. A data steward can verify what an identity can reach without reading code (`pathlatch check`, `pathlatch explain`).
4. Every read, write and denied attempt is logged by the service itself.
5. The service installs as a single executable, with no container, database or changes to the system sshd.
6. Security measures are visible and verifiable: every guarantee in the README links to a test or a command.

**Non-goals**

- An MCP interface. The core is built protocol-agnostic so that MCP can be added as an adapter later.
- Shells, command execution, port forwarding and tunnels. They cannot be enabled.
- Password login.
- Protection against someone who already has root on the server.
- A web interface for administration.
- Platforms other than Linux.

## Audiences and roles

The service has four roles, and rules apply per identity (a named key), not per Unix user.

| Role | Who | Does |
| --- | --- | --- |
| Data steward | Responsible for which data may leave the server, usually not technical | Edits the keys file and rules file, verifies access with `check` and `explain`, reads the log |
| End user | Works with the non-sensitive files from their own workstation | Connects with an SFTP client or `sshfs`, reads and edits according to their rules |
| Agent identity | An LLM agent run by an end user, with its own key | Connects as a separate identity with narrower rules, so the agent's actions show up separately in the log |
| Operator | Installs the binary on the server | Installs, creates the service user, starts it as a systemd service |

Operator and data steward may be the same person, but the service must not assume so.

## Solution overview and architecture

Pathlatch is a Go binary with its own SSH server that offers only SFTP. Every request passes through the rules engine and then through `fsguard`, the only package that touches the filesystem.

&#91;embedded content: architecture · 8 components, one path to the filesystem\]

The client logs in with a key in `sshd`, and `sftpfront` turns every SFTP request into a question to `policy`. Only after an allow does `fsguard` open the file, and both `sshd` and `fsguard` write log entries. The whole process restricts itself with Landlock and seccomp. The system's own sshd and Unix accounts are not used.

## Functional requirements

Requirements are numbered so that tests and the README can refer to them. "Must" is a version 1 requirement, "should" is desirable.

**Authentication (A)**

1. A1. The service must accept public-key login only. Password and keyboard-interactive authentication must be disabled.
2. A2. Allowed key types: `ssh-ed25519`, `ecdsa-sha2-nistp256`, `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`. RSA keys below 3072 bits must be rejected.
3. A3. FIDO2 keys must always require user presence (touch). Per key it must be possible to require PIN verification (`verify-required`), in which case the service must check the UV flag in the signature.
4. A4. Every key in the keys file must have an identity name. Rules, log entries and `check` use that name.
5. A5. Sessions must have an idle timeout and a maximum lifetime, both configurable. Active sessions for a key removed from the keys file must be terminated on reload.
6. A6. The host key must be generated on first start and its fingerprint printed on every start.

**Channels (K)**

1. K1. The service must offer the SFTP subsystem only. Requests for shell, exec, pty, port forwarding, agent and X11 forwarding must be rejected and logged.
2. K2. SCP is not supported in version 1.

**File access (F)**

1. F1. Every SFTP operation must be checked against the rules file before any filesystem call is made.
2. F2. Directory listings must show only files the identity has a rule for, plus the directories needed to reach them. Other file names must not be visible.
3. F3. `read` allows opening for reading, stat and listing.
4. F4. `append` additionally allows writing at the end of an existing file. Writes at any offset other than end of file, truncation and size changes must be rejected.
5. F5. `write` additionally allows creating, overwriting and truncating files that match the rule.
6. F6. Delete, rename, symlink creation, and changes of owner and permissions must be rejected in version 1. Rename is reconsidered in a later version (see open questions).
7. F7. New directories may not be created in version 1.

**Configuration (C)**

1. C1. The service must read exactly two configuration files, the keys file and the rules file, plus an optional settings file (port, timeouts, log path).
2. C2. A rules file with errors must make the service refuse to start, with line number and explanation in the error message.
3. C3. When the configuration files change (or on SIGHUP) the service must reload them. If they contain errors, the previous rules are kept and the error is logged.
4. C4. The service must warn at startup if a rule matches no existing file or directory.

**Commands (CLI)**

| Command | Does |
| --- | --- |
| `pathlatch serve` | Starts the service |
| `pathlatch validate` | Checks the configuration files without starting |
| `pathlatch check <identity>` | Lists every file the identity can reach, and with which permission |
| `pathlatch explain <identity> <path>` | Shows which rule matches and why |
| `pathlatch fingerprint` | Shows the host key fingerprint |

**Logging (L)**

1. L1. Every connection, login attempt, file open, file close and denied action must be logged as one JSON line.
2. L2. Every entry must contain time, identity, key fingerprint, client IP address, operation, path, matched rule (line number), result and number of bytes read or written.
3. L3. File contents must never be logged.
4. L4. The log must be written to stdout (for journald) and may additionally be written to a file.
5. L5. Log entries should be hash-chained so that removed or altered lines can be detected.

## Configuration file format and semantics

Both files are plain text with one entry per line, so that a data steward can read them without prior knowledge and review changes line by line.

**The keys file (`keys`)**

One line per key: identity name, optional flags, then the public key exactly as it appears in a `.pub` file.

```
# identity     flags              key
anna                               sk-ssh-ed25519@openssh.com AAAA... anna@laptop
anna-agent                         ssh-ed25519 AAAA... anna-agent
bertil         verify-required     sk-ecdsa-sha2-nistp256@openssh.com AAAA...
```

The same identity may have several keys, for example one per computer. The `verify-required` flag requires a PIN on the FIDO2 key.

**The rules file (`rules`)**

One section per identity, one permission and one path per line.

```
[anna]
read    /srv/data/public/**
write   /srv/data/projects/*.md
append  /srv/data/logs/*.log
deny    /srv/data/projects/internal-*.md

[anna-agent]
read    /srv/data/projects/*.md
```

**Semantics**

1. Anything that matches no rule is denied.
2. `deny` always wins over other rules.
3. If several allowing rules match, the strongest applies: `write` before `append` before `read`.
4. `write` and `append` also grant read access.
5. `*` matches characters within one path segment, `**` matches zero or more segments, `?` matches one character. No other special characters.
6. Paths must be absolute. `..`, `.` and double slashes in a rule are errors and stop startup.
7. Matching is done against the fully resolved path, after following symlinks. A symlink that leads to a file with no rule results in denied access.
8. Matching is case-sensitive and byte-exact, without Unicode normalisation.
9. A section without keys, or a key without a section, produces a warning at startup.

**Settings (optional `pathlatch.conf`)**

Listen port and address, idle timeout, maximum session lifetime, log file and paths to the other two files. Defaults must be secure; the file is only needed to change them.

## Security requirements and threat model

The service protects the sensitive files against anyone who can reach the port, even with a valid key. It does not protect against someone who already controls the server.

**Threats addressed**

| Threat | Mitigation |
| --- | --- |
| Unauthorised login | Public key only (A1), no password login |
| FIDO2 signature without touch | User presence bit required (A3); dependency on `golang.org/x/crypto` ≥ 0.52.0, which fixes CVE-2026-39831 |
| Shell, commands or tunnel over SSH | Only the SFTP subsystem exists (K1) |
| Path escape via `..` or symlinks | Resolved path is matched (rule 7), opened via `openat2` with `RESOLVE_BENEATH` against an opened root directory |
| Race between check and open (TOCTOU) | Check and open use the same file handle; no second path lookup |
| File names leaked in listings | Listings are filtered (F2) |
| Append file overwritten | Offset must equal file size; truncation rejected (F4) |
| Broken rules file lets everything through | Fail closed: errors stop startup or keep the previous rules (C2, C3) |
| Bug in the service | Runs as its own unprivileged user, refuses to run as root, restricts itself with Landlock and seccomp |
| Tampered log | Log to journald and hash-chained entries (L5) |
| Tampered binary | Signed releases, SBOM and build provenance |

**Threats not addressed**

- An attacker with root on the server.
- A stolen private key without FIDO2. Recommend FIDO2 for all access to writable files.
- Incorrect rules written by the data steward. `check` and `explain` exist to catch them.
- An allowed file that itself contains personal data.

**Process self-restriction**

1. The service runs as a dedicated user, for example `pathlatch`, and refuses to start as root.
2. After reading the configuration, the process restricts itself with Landlock to the fixed part of each rule (the path before the first wildcard), with read or write access according to the rule. This is a second layer; the rules engine is the primary protection.
3. seccomp forbids `execve`, outgoing `connect` and other system calls the service does not need.
4. If the kernel lacks Landlock, the service starts with a clear warning, or refuses if the `require_sandbox` setting is set.

**Verifiability requirements**

All file access goes through a single package (`internal/fsguard`). CI must fail if filesystem calls are made anywhere else. The README must contain the threat model above and a table in which every guarantee links to its test.

## Non-functional requirements

The service must be small enough to be reviewed and simple enough to be run by someone who is not a developer.

| Area | Requirement |
| --- | --- |
| Delivery | A statically linked binary for Linux amd64 and arm64, plus an example systemd unit |
| Installation | Done in under 15 minutes following the README, with no internet access on the server after download |
| Platform | Linux kernel 5.13 or later for Landlock; older kernels per self-restriction item 4 |
| Code size | Security-critical code (rules engine and `fsguard`) should stay under 1,500 lines, stated in the README |
| Dependencies | At most a handful of direct dependencies, each justified in the README |
| Performance | At least 20 concurrent sessions and rules files of 1,000 lines without noticeable delay |
| Error messages | In English, with line numbers for configuration errors |
| Documentation | README with installation, rule format, threat model, guarantee table and troubleshooting; a separate guide for data stewards |
| Licence | Open source (licence to be decided) |

## Implementation

The service is written in Go, which gives a static binary and well-tested libraries for both SSH and SFTP.

**Dependencies**

| Dependency | Used for | Requirement |
| --- | --- | --- |
| `golang.org/x/crypto/ssh` | SSH server, key verification including FIDO2 | Version ≥ 0.52.0; the service checks the version at startup |
| `github.com/pkg/sftp` | SFTP protocol via the request server with custom handlers | Handlers call only `fsguard` |
| `golang.org/x/sys/unix` | `openat2`, Landlock, seccomp | – |

Wildcard matching is written in-house (about 100 lines) rather than pulled in as a dependency, so that the semantics of rule 5 are exactly what is tested.

**Package layout**

| Package | Responsibility |
| --- | --- |
| `cmd/pathlatch` | Commands: `serve`, `validate`, `check`, `explain`, `fingerprint` |
| `internal/config` | Reads and validates the keys file, rules file and settings |
| `internal/policy` | The rules engine: takes identity, path and operation, answers allow or deny plus the matched rule. No filesystem calls |
| `internal/fsguard` | The only package that touches the filesystem: resolution, `openat2`, append check, filtered listings |
| `internal/sshd` | The SSH server: key login, FIDO2 flags, rejection of every channel except SFTP, timeouts |
| `internal/sftpfront` | Translates SFTP requests into `policy` + `fsguard`. A future MCP adapter plugs in the same way |
| `internal/audit` | JSON log entries and hash chain |
| `internal/sandbox` | Landlock, seccomp, user check |

**Tests**

1. Unit tests for the rules engine with a table of identity, path, operation and expected answer.
2. Fuzzing of wildcard matching and path resolution.
3. An attack suite against a running server: `..`, symlinks out and in, symlink swap during an operation, Unicode and case variants, append at the wrong offset, truncation, requests for shell and port forwarding.
4. FIDO2 tests with signatures lacking the presence bit and the UV bit respectively.
5. Tests that a broken rules file stops startup and that a reload with errors keeps the previous rules.
6. Integration tests with OpenSSH's `sftp` client and `sshfs`.
7. A CI check that rejects filesystem calls (`os.Open`, `os.Create` and similar) outside `internal/fsguard`.

**Release and supply chain**

- Built in GitHub Actions with reproducible builds.
- Signed with Sigstore/cosign, with SBOM and SLSA provenance.
- `govulncheck` and OpenSSF Scorecard in CI.
- `SECURITY.md` with a vulnerability reporting process.
- The README states clearly "not externally audited" until an audit has been done.

## Delivery plan, later versions and open questions

Version 1 is built in five steps. Each step is done only when its tests exist and pass.

1. **Rules engine and configuration:** `internal/config` and `internal/policy`, plus `validate`, `check` and `explain`. Usable and reviewable before any network code exists.
2. **fsguard:** resolution, `openat2`, append check and filtered listings, with the path attack suite.
3. **SSH and SFTP:** key login, FIDO2 flags, channel rejection, timeouts and the SFTP handlers.
4. **Logging and self-restriction:** `internal/audit` and `internal/sandbox`.
5. **Release:** README with threat model and guarantee table, data steward guide, signed binaries.

**Later versions**

- An MCP adapter on top of the same core, with `append_file` as a tool of its own.
- Rename, to support editors' safe-save behaviour.
- Log shipping to an external syslog server.
- Possibly X.509 certificates or SSH certificates (CA) instead of a list of keys.

**Open questions**

- [ ] How are editors handled that save via a temporary file and rename? Proposal for version 1: document how to turn the feature off in common clients.
- [ ] May `write` create new files that match the pattern, or only overwrite existing ones? Requirement F5 currently allows it.
- [ ] Does `golang.org/x/crypto/ssh` expose the UV flag so that A3 can be met without custom signature verification? Must be verified before step 3.
- [ ] Which defaults apply for idle timeout and maximum session lifetime?
- [ ] Which SFTP clients are officially supported? Many graphical clients lack support for FIDO2 keys.
- [ ] Which licence?
