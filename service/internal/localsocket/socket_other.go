//go:build !linux

package localsocket

import (
	"errors"
	"net"
)

var errUnsupported = errors.New("local status requires Linux")

func CheckDir(string, bool) error { return errUnsupported }

// Listen reports that the local status listener requires Linux.
func Listen(string) (net.Listener, error) { return nil, errUnsupported }
