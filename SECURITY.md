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
hard links.

Out of scope: attacks that need root on the server; rules files that
grant more than intended (use `pathlatch check` and `pathlatch explain`);
and the case-insensitive filesystems the README lists as undetectable
(ZFS with `casesensitivity=insensitive`, case-insensitive JFS, FUSE over a
case-insensitive filesystem).
