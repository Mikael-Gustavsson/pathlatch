# User specification v1 – Pathlatch

Dec 4, 2026 · @Micke

## Purpose, scope and actors

This specification describes the 13 use cases that version 1 of Pathlatch solves, from the users' point of view. Requirement IDs in parentheses (for example F4) refer to the PRD.

Version 1 covers SFTP access with key login, rules per identity, verification commands and logging. MCP, a web interface and file renaming are not included.

| Actor | Description |
| --- | --- |
| Data steward | Decides who may access which files. Edits text files and runs commands in a terminal, but does not write code |
| End user | Works with the non-sensitive files from their own computer using an SFTP client or `sshfs` |
| Agent | An LLM agent run by the end user, with its own key and its own rules |
| Operator | Installs and starts the service on the server |

Each use case has an ID, an actor, a precondition, a flow and an outcome. The outcome is what must be testable.

## Data steward and operations

The data steward controls all access through two text files and verifies the result with two commands, without reading code.

### UC-1 Install and start the service

**Actor:** operator. **Precondition:** a Linux server and a downloaded, verified binary.

1. Creates the service user `pathlatch` and puts the binary in place.
2. Creates empty `keys` and `rules` files.
3. Installs the bundled systemd unit and starts the service.
4. The service generates a host key and prints its fingerprint (A6).

**Outcome:** the service listens on the port and denies all access, since no rules exist. It refuses to start as root.

### UC-2 Add a user

**Actor:** data steward. **Precondition:** the user has sent their public key (`.pub` file).

1. Adds a line to `keys` with an identity name and the key, for example `anna`.
2. Optionally adds the `verify-required` flag to require a PIN on a FIDO2 key.
3. Runs `pathlatch validate`.

**Outcome:** the service reloads the file (C3). Anna can log in but reaches no files until she has rules.

### UC-3 Grant access to files

**Actor:** data steward.

1. Adds an `[anna]` section to `rules` with one line per permission and path, for example `write /srv/data/projects/*.md`.
2. Runs `pathlatch validate`. On error, the line number and cause are shown (C2).
3. Saves the file. The service reloads the rules.

**Outcome:** the new rules apply to new operations. If the file is invalid, the previous rules are kept and the error is logged.

### UC-4 Check what an identity can reach

**Actor:** data steward.

1. Runs `pathlatch check anna`.

**Outcome:** a list of every existing file Anna can reach, with permission and rule line. No other files are mentioned.

### UC-5 Understand why a file is or is not reachable

**Actor:** data steward.

1. Runs `pathlatch explain anna /srv/data/projects/internal-plan.md`.

**Outcome:** an answer such as "denied by `deny` on line 12" or "no rule matches", with the resolved path if the file is a symlink.

### UC-6 Revoke access

**Actor:** data steward.

1. Removes the key line from `keys`, or the rules from `rules`.
2. Saves the file.

**Outcome:** new logins and operations are denied immediately. Active sessions using a removed key are terminated.

### UC-7 Review the access log

**Actor:** data steward.

1. Reads the log via `journalctl -u pathlatch` or the log file.
2. Filters by identity, path or denied actions.

**Outcome:** for every read, write and denied attempt, the time, identity, key fingerprint, IP address, path, rule line and number of bytes are visible (L2). File contents are never visible.

## End users

The end user works with the files in their usual tools and sees only the files they have rules for.

### UC-8 Connect for the first time

**Actor:** end user. **Precondition:** key and rules are set up (UC-2, UC-3), and the user has received the host key fingerprint from the data steward.

1. Connects with `sftp -P <port> anna@server`, a graphical SFTP client or `sshfs`.
2. Compares the fingerprint shown by the client with the one received, and accepts it.
3. Lists the directories.

**Outcome:** the user sees only files matching their rules and the directories leading to them (F2). Attempts to get a shell or open a tunnel are rejected (K1).

### UC-9 Read and edit a file in their editor

**Actor:** end user. **Precondition:** a `write` rule for the file.

1. Mounts with `sshfs` and opens the file in, for example, VS Code, or opens it through the SFTP client.
2. Edits and saves.

**Outcome:** the file is overwritten on the server and the change is logged. The editor's safe-save via temporary file and rename must be turned off in version 1; the README explains how for common tools.

With only a `read` rule the file can be opened but not saved, and the client gets a permission denied error.

### UC-10 Append lines to an append-only file

**Actor:** end user. **Precondition:** an `append` rule for the file, for example a log or journal.

1. Writes to the end of the file, for example with the `sftp` command `reput` or a script that opens the file in append mode.

**Outcome:** new lines are added. Attempts to overwrite, truncate or write in the middle of the file are rejected (F4). A regular editor that saves the whole file will be rejected, which the README explains.

### UC-11 Log in with a FIDO2 key and PIN

**Actor:** end user. **Precondition:** the key was created with `ssh-keygen -t ed25519-sk -O verify-required` and has the `verify-required` flag in `keys`. The client is based on OpenSSH 8.2 or later.

1. Connects.
2. Enters the PIN and touches the key when it blinks.

**Outcome:** login succeeds only with both touch and PIN (A3). The session closes after the idle timeout or the maximum lifetime, after which touch is required again (A5).

## Agents

An LLM agent never gets the user's own key. It gets an identity of its own with its own, usually narrower, rules, so that what the agent did is always visible.

### UC-12 Give an agent its own, restricted access

**Actor:** end user and data steward.

1. The end user creates a separate key for the agent, without FIDO2, and sends the public part.
2. The data steward adds it as an identity of its own, for example `anna-agent`, with its own section in `rules`, for example `read` only.
3. The end user mounts with the agent key via `sshfs` in a separate directory, or lets the agent use `sftp` with that key.

**Outcome:** the agent reaches only what `anna-agent` has rules for, independent of Anna's own permissions. `pathlatch check anna-agent` shows exactly what the agent can reach.

### UC-13 See what the agent has done

**Actor:** data steward or end user.

1. Filters the log on the identity `anna-agent`.

**Outcome:** every read, write and denied attempt made by the agent is visible, separate from Anna's own actions.

## Error cases and denied actions

Anything not explicitly allowed is denied, logged and produces an understandable error. The table shows what the user sees in each case.

| Situation | What happens | Requirement |
| --- | --- | --- |
| Unknown key or password attempt | Login denied | A1 |
| FIDO2 signature without touch, or without PIN where PIN is required | Login denied | A3 |
| Request for shell, command or tunnel | Channel rejected, session continues | K1 |
| Opening a file with no rule | "Permission denied", file not shown in listings | F1, F2 |
| Path with `..` or symlink to a file with no rule | "Permission denied" | Rule 7 |
| Saving a file with only `read` | "Permission denied" | F3 |
| Overwriting or truncating an append file | "Permission denied" | F4 |
| Deleting, renaming or creating a directory | "Permission denied" | F6, F7 |
| Data steward saves a rules file with errors | Previous rules kept, error logged with line number | C3 |
| Service started with a broken rules file | Service does not start | C2 |
| Service started as root | Service does not start | Security requirements |
| Idle timeout or maximum session lifetime reached | Session closed | A5 |

The SFTP protocol has few error codes, so the client usually sees only "Permission denied". The exact cause is in the log and in `pathlatch explain`.

## Out of scope for version 1

These needs are known but not addressed in version 1. Users who need them are referred to a later version.

- An LLM connecting directly via MCP, or append as a dedicated tool for agents.
- Editors that save via temporary file and rename, and renaming and deletion in general.
- Creating new directories.
- Touching the FIDO2 key for every single file access. In version 1, touch happens per session.
- Login with password, one-time code (TOTP) or X.509 certificate.
- Graphical clients without support for FIDO2 keys. They work with regular keys.
- Administration via a web interface.
- Windows and macOS servers.
