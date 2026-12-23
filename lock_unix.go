//go:build !windows

package sawabona

import "syscall"

// flockExclusive takes a blocking, exclusive advisory lock on the open file
// description behind fd (POSIX flock). It blocks until the lock is granted.
func flockExclusive(fd uintptr) error {
	return syscall.Flock(int(fd), syscall.LOCK_EX)
}

// flockUnlock releases the advisory lock held on fd.
func flockUnlock(fd uintptr) error {
	return syscall.Flock(int(fd), syscall.LOCK_UN)
}
