//go:build windows

package sawabona

import (
	"errors"
	"syscall"
)

// isDirNotEmpty: os.Remove of a non-empty directory. Windows answers
// ERROR_DIR_NOT_EMPTY (145, "The directory is not empty."); syscall.ENOTEMPTY
// is only Go's invented constant there and never matches a real error.
func isDirNotEmpty(err error) bool {
	return errors.Is(err, syscall.Errno(145))
}
