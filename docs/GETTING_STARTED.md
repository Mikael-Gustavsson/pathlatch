# Getting started with a Pathlatch release

This guide installs a released binary on a Linux server. To build from
source instead, see the README.

> **Status: proof of concept.** Not externally audited. Do not rely on
> Pathlatch as the only barrier in front of sensitive data.

## 1. Download and verify

Pick the archive for your CPU (`amd64` for most servers, `arm64` for ARM),
then check it against `SHA256SUMS` before unpacking:

```sh
VERSION=vX.Y.Z      # the release you want, e.g. v0.1.0
ARCH=amd64          # or arm64
BASE=https://github.com/Mikael-Gustavsson/pathlatch/releases/download/$VERSION

curl -LO "$BASE/pathlatch-$VERSION-linux-$ARCH.tar.gz"
curl -LO "$BASE/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf "pathlatch-$VERSION-linux-$ARCH.tar.gz"
cd "pathlatch-$VERSION-linux-$ARCH"
./pathlatch version
```

`SHA256SUMS` only shows that the download is intact. To check that the
archive was built by this repository's release workflow from the tagged
source, verify its signed build provenance with the GitHub CLI:

```sh
gh attestation verify "pathlatch-$VERSION-linux-$ARCH.tar.gz" --repo Mikael-Gustavsson/pathlatch
```

Each release also has a CycloneDX SBOM per archive
(`pathlatch-$VERSION-linux-$ARCH.cdx.json`) listing the Go modules
compiled into the binary, for vulnerability scanners.

The archive contains the static `pathlatch` binary, this guide, the
README, the licence, commented example configuration (`examples/`) and a
hardened systemd unit (`deploy/pathlatch.service`).

Requirements: Linux, kernel 5.6 or later (`openat2`); Pathlatch refuses to
start on older kernels. No other dependencies.

## 2. Install

```sh
sudo install -m 0755 pathlatch /usr/local/bin/
sudo useradd --system --home-dir /var/lib/pathlatch --shell /usr/sbin/nologin pathlatch
sudo install -d -m 0750 -o root -g pathlatch /etc/pathlatch
sudo install -m 0640 -o root -g pathlatch examples/pathlatch.conf examples/keys examples/rules /etc/pathlatch/
```

Give the `pathlatch` user read access to the files it should serve (and
write access where rules allow writing), and **no** access to sensitive
files. That Unix-level separation is a second, independent barrier.

Pathlatch refuses to start:

- as root, or with any Linux capability;
- if the `pathlatch` user, its group or others can write the files in
  `/etc/pathlatch` or the directory itself (the commands above get this
  right: owned by root with group `pathlatch`, mode 0640/0750, so that
  other local users cannot read the keys and rules either);
- if a rule reaches a case-insensitive filesystem (vfat, exFAT, NTFS,
  SMB, WSL's `/mnt/c`, casefolded ext4 and others), where `deny` rules
  could be bypassed by changing letter case.

Files with more than one hard link are never served.

## 3. Configure

1. `/etc/pathlatch/pathlatch.conf`: the default listens on
   `127.0.0.1:2222` only. Set `listen = 0.0.0.0:2222` to accept remote
   connections.
2. `/etc/pathlatch/keys`: one line per identity, `name  public-key`
   (the contents of the user's `.pub` file).
3. `/etc/pathlatch/rules`: one `[name]` section per identity with
   `read`, `append`, `write` or `deny` lines, for example:

   ```
   [anna]
   read    /srv/data/public/**
   write   /srv/data/projects/*.md
   deny    /srv/data/projects/internal-*.md
   ```

   Anything no rule allows is denied, and `deny` always wins. Add a line
   `require security-key` to the section of every identity that can reach
   sensitive data, so that only FIDO2 keys (`sk-...`) can log in as it.
   The README's "Running with sensitive data" lists the rest.

Check the result before starting. Run the checks as the service account:
it is the one that can read the configuration, and `check` then lists
what the service itself can reach, not what root can:

```sh
sudo -u pathlatch pathlatch validate -config /etc/pathlatch/pathlatch.conf
sudo -u pathlatch pathlatch check    -config /etc/pathlatch/pathlatch.conf anna
sudo -u pathlatch pathlatch explain  -config /etc/pathlatch/pathlatch.conf anna /srv/data/projects/plan.md
```

## 4. Run as a service

The unit makes the whole filesystem read-only for Pathlatch. If your
rules grant `write` or `append`, first uncomment `ReadWritePaths=` in
`deploy/pathlatch.service` and list those directories (for the example
above, `/srv/data/projects`).

```sh
sudo install -m 0644 deploy/pathlatch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now pathlatch
sudo -u pathlatch pathlatch fingerprint -config /etc/pathlatch/pathlatch.conf
journalctl -u pathlatch      # startup message, host key fingerprint, audit log
```

Give users the host key fingerprint so they can verify it on first connect.
Changes to `keys` and `rules` are picked up within seconds, or at once with
`sudo systemctl reload pathlatch`.

## 5. Connect

```sh
sftp -P 2222 anna@server
sshfs -p 2222 anna@server:/srv/data ~/data
```

The user name is ignored; the key decides the identity. Turn off "safe
write" / "atomic save" in editors, since renames are not supported in this
version.

## More

- Full documentation: [README](https://github.com/Mikael-Gustavsson/pathlatch#readme)
- Reporting vulnerabilities: [SECURITY.md](https://github.com/Mikael-Gustavsson/pathlatch/blob/main/SECURITY.md)
