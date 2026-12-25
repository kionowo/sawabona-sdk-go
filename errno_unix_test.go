//go:build !windows

package sawabona

import (
	"errors"
	"syscall"
)

// isDirNotEmpty: os.Remove of a non-empty directory. POSIX allows either
// errno for rmdir(2); Linux and macOS return ENOTEMPTY.
func isDirNotEmpty(err error) bool {
	return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
}
