package fsguard

import (
	"io/fs"
	"time"

	"golang.org/x/sys/unix"
)

type statInfo struct {
	name  string
	size  int64
	mode  fs.FileMode
	mtime time.Time
	atime time.Time
	uid   uint32
	gid   uint32
	nlink uint64
}

func fileInfo(name string, st *unix.Stat_t) fs.FileInfo {
	mode := fs.FileMode(st.Mode & 0o777)
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFREG:
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	default:
		mode |= fs.ModeIrregular
	}
	return &statInfo{
		name:  name,
		size:  st.Size,
		mode:  mode,
		mtime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec),
		atime: time.Unix(st.Atim.Sec, st.Atim.Nsec),
		uid:   st.Uid,
		gid:   st.Gid,
		nlink: uint64(st.Nlink),
	}
}

func (s *statInfo) Name() string       { return s.name }
func (s *statInfo) Size() int64        { return s.size }
func (s *statInfo) Mode() fs.FileMode  { return s.mode }
func (s *statInfo) ModTime() time.Time { return s.mtime }
func (s *statInfo) IsDir() bool        { return s.mode.IsDir() }
func (s *statInfo) Sys() any           { return nil }

// links returns the number of hard links of a FileInfo made by fileInfo,
// or 1 for any other FileInfo.
func links(fi fs.FileInfo) uint64 {
	if s, ok := fi.(*statInfo); ok {
		return s.nlink
	}
	if r, ok := fi.(renamedInfo); ok {
		return links(r.FileInfo)
	}
	return 1
}

// AccessTime returns the last access time.
func (s *statInfo) AccessTime() time.Time { return s.atime }

type renamedInfo struct {
	fs.FileInfo
	name string
}

func (r renamedInfo) Name() string { return r.name }

// renamed returns fi reported under another name, used when a directory
// entry is a symlink shown as its target.
func renamed(fi fs.FileInfo, name string) fs.FileInfo {
	if fi.Name() == name {
		return fi
	}
	return renamedInfo{FileInfo: fi, name: name}
}
