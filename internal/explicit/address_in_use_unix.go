//go:build !windows

package explicit

import (
	"errors"
	"syscall"
)

func isAddressInUseError(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
