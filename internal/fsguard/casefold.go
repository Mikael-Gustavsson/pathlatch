package fsguard

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Mikael-Gustavsson/pathlatch/internal/policy"
)

// Rules match names exactly, byte for byte. On a filesystem that ignores
// case when it looks up a name, "Secret" and "secret" are the same file,
// so a deny rule could be bypassed by changing the case of a name. Such
// filesystems are never served: every directory whose lookup a request
// passes through is checked, at start-up for the rules' fixed prefixes and
// again on every request.

// caseInsensitive names, by statfs magic number, filesystem types whose
// lookups ignore case or may do so depending on another machine (network
// and virtual machine shares). They are refused whatever their options.
var caseInsensitive = map[uint32]string{
	0x4d44:     "vfat/msdos",
	0x2011bab0: "exfat",
	0x7366746e: "ntfs3",
	0x5346544e: "ntfs",
	0xff534d42: "cifs",
	0xfe534d42: "smb2",
	0x517b:     "smb",
	0x01021997: "9p (such as WSL's drvfs)",
	0x4244:     "hfs",
	0x482b:     "hfsplus",
	0x786f4256: "vboxsf",
}

// fsCasefoldFL is FS_CASEFOLD_FL: a directory whose lookups ignore case
// (ext4, f2fs, tmpfs and bcachefs with the casefold feature).
const fsCasefoldFL = 0x40000000

// Hooks that tests replace: they cannot mount these filesystems.
var (
	fsType = func(fd int) (int64, error) {
		var st unix.Statfs_t
		err := unix.Fstatfs(fd, &st)
		return int64(st.Type), err
	}
	dirFlags = func(fd int) (uint32, error) {
		v, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
		if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			return 0, nil // no inode flags on this filesystem, so no casefold
		}
		return v, err
	}
)

func caseDenied(dir, op, reason string) error {
	return &DeniedError{Path: dir, Op: op, Decision: policy.Decision{Reason: reason}}
}

// checkDir refuses a directory whose lookups may ignore case. fd must be
// open for reading: the inode flags cannot be read through O_PATH.
func checkDir(fd int, dir, op string) error {
	m, err := fsType(fd)
	if err != nil {
		return caseDenied(dir, op, "cannot check the filesystem type: "+err.Error())
	}
	if name, bad := caseInsensitive[uint32(m)]; bad {
		return caseDenied(dir, op, fmt.Sprintf("case-insensitive filesystem (%s): never served", name))
	}
	flags, err := dirFlags(fd)
	if err != nil {
		return caseDenied(dir, op, "cannot check whether the directory ignores case: "+err.Error())
	}
	if flags&fsCasefoldFL != 0 {
		return caseDenied(dir, op, "case-insensitive directory (casefold): never served")
	}
	return nil
}

// checkCase checks every directory in which a lookup of the resolved path
// real takes place: "/" and each ancestor, and real itself if self is set
// (for a directory whose entries are then looked up). Components that do
// not exist end the walk: the lookup that failed took place in the last
// directory checked.
func checkCase(real string, self bool, op string) error {
	comps := strings.Split(strings.Trim(real, "/"), "/")
	if comps[0] == "" {
		comps = nil
	}
	if !self && len(comps) > 0 {
		comps = comps[:len(comps)-1]
	}
	const how = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	resolve := uint64(unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS)
	dir := "/"
	fd, err := openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: how, Resolve: resolve})
	if err != nil {
		return caseDenied(dir, op, "cannot open the directory to check it: "+err.Error())
	}
	for i := 0; ; i++ {
		err := checkDir(fd, dir, op)
		if err != nil || i == len(comps) {
			unix.Close(fd)
			return err
		}
		next, err := openat2(fd, comps[i], &unix.OpenHow{Flags: how, Resolve: resolve})
		unix.Close(fd)
		dir = filepath.Join(dir, comps[i])
		switch {
		case errors.Is(err, unix.ENOENT):
			return nil
		case err != nil:
			return caseDenied(dir, op, "cannot open the directory to check it: "+err.Error())
		}
		fd = next
	}
}

// CheckCaseSensitive checks the fixed prefixes of every grant rule, so
// that a rule over a case-insensitive filesystem stops the service from
// starting (or a reload from taking effect) instead of failing request by
// request. Prefixes that do not exist are skipped. Filesystems mounted
// below a prefix later are still caught on each request.
func CheckCaseSensitive(p *policy.Engine) error {
	var errs []error
	for _, root := range p.AllRoots() {
		real, err := resolve(root)
		if err != nil {
			continue
		}
		fi, err := statNoFollow(real)
		if err != nil {
			continue
		}
		if err := checkCase(real, fi.IsDir(), "check"); err != nil {
			errs = append(errs, fmt.Errorf("rules reach %s: %w", root, err))
		}
	}
	return errors.Join(errs...)
}
