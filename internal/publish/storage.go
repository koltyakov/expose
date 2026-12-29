//go:build !windows

package publish

import (
	"errors"
	"syscall"
)

// IsStorageFull reports a full publication volume or exhausted disk quota.
func IsStorageFull(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT)
}
