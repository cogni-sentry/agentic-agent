//go:build !windows

package transparent

import (
	"errors"
	"syscall"
)

func isAddressInUseError(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}
