# Security policy

Pathlatch is a proof of concept and has **not been externally audited**.
Do not rely on it as the only barrier in front of sensitive data until it
has been.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
"Report a vulnerability" button on the repository's Security tab, not in
a public issue. Include the version (`pathlatch version`), your rules file
(with paths anonymised if needed) and the steps to reproduce.

## Scope

In scope: anything that lets a client read, list, create or change a file
that the rules do not allow, run commands, open tunnels, log in without an
accepted key, bypass the FIDO2 touch requirement, keep a session or an open
file after its key or rule was removed, act without an audit log entry, or
make Pathlatch serve a case-insensitive filesystem or a file with several
hard links, log in with a non-FIDO2 key where `require security-key`
applies, or negotiate an algorithm that uses SHA-1, MD5, CBC, RC4 or 3DES.

Out of scope: attacks that need root on the server; rules files that
grant more than intended (use `pathlatch check` and `pathlatch explain`);
attacks by local users who can write the directories above the served
files (see below); and the case-insensitive filesystems the README lists as undetectable
(ZFS with `casesensitivity=insensitive`, case-insensitive JFS, FUSE over a
case-insensitive filesystem).

## Known properties

These are documented behaviour, not vulnerabilities:

- **Directories swapped by local users.** Pathlatch resolves a path,
  checks the rules on the real path and then opens that path with
  `openat2(RESOLVE_NO_SYMLINKS)`, so no symlink can be swapped in between.
  A real directory can still be renamed into its place in that window by a
  local user who can write a directory above the served files. Pathlatch
  does not defend against this: the served trees are meant to be written
  only by the data stewards, and the service account's Unix permissions
  still limit what can be reached. Do not give other local users write
  access above the served directories.
- **Metadata is shown without an audit entry.** Size and times of files the
  identity may read are returned without a log entry; every refusal, open,
  listing and change is logged.
- **Files are opened before their type is checked**, non-blocking, so that
  the check applies to the file actually opened. Opening a device file can
  have side effects; the systemd unit hides `/dev` (`PrivateDevices=yes`),
  and rules should never reach device files.
- **Allowed requests are not rate-limited**, only refusals: an identity can
  fill the log's disk with allowed requests, after which nobody gets access
  until there is space. Monitor the disk.
- **Keepalives keep a session open** by default (`idle_activity = traffic`);
  `max_session` still ends it.

## How releases are built

Release archives are built by `.github/workflows/release.yml` from the
tagged commit on GitHub's runners. The actions it uses are pinned by commit
SHA; Go modules, including the one tool the job installs
(`cyclonedx-gomod`, for the SBOM, pinned by version), are verified against
`go.sum` and Go's checksum database, so a version cannot be changed after
it was published. The build provenance attestation (`gh attestation
verify`) shows that an archive came from that workflow and commit; it
cannot show that the workflow's dependencies were themselves sound. If you
need that assurance, build from a reviewed commit yourself
(`CGO_ENABLED=0 go build -trimpath ./cmd/pathlatch`).
