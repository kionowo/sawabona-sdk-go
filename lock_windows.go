//go:build windows

package sawabona

// Windows advisory locking via LockFileEx/UnlockFileEx (kernel32), reached
// through a lazy DLL so the SDK keeps zero third-party dependencies (no
// golang.org/x/sys). This mirrors the POSIX flock path in lock_unix.go and the
// Python SDK's msvcrt fallback: a blocking, exclusive lock on byte 0 of the
// adjacent .lock file.
//
// NOTE: this file compiles only under GOOS=windows and could not be
// compile-verified in the Linux+cgo build environment it was authored in
// (cross-compiling the cgo proof kernel to Windows needs a mingw toolchain).
// The LockFileEx/UnlockFileEx argument layout below follows the documented
// Win32 signatures.

import (
	"syscall"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

// LOCKFILE_EXCLUSIVE_LOCK; no LOCKFILE_FAIL_IMMEDIATELY => the call blocks
// until the lock is granted, matching flock(LOCK_EX).
const lockfileExclusiveLock = 0x00000002

func flockExclusive(fd uintptr) error {
	var ol syscall.Overlapped
	// LockFileEx(hFile, dwFlags, dwReserved=0, nBytesLow=1, nBytesHigh=0, &overlapped)
	r1, _, err := procLockFileEx.Call(
		fd, uintptr(lockfileExclusiveLock), 0, 1, 0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		return err
	}
	return nil
}

func flockUnlock(fd uintptr) error {
	var ol syscall.Overlapped
	// UnlockFileEx(hFile, dwReserved=0, nBytesLow=1, nBytesHigh=0, &overlapped)
	r1, _, err := procUnlockFileEx.Call(
		fd, 0, 1, 0, uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		return err
	}
	return nil
}
