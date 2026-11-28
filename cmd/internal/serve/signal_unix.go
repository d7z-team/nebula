//go:build unix

package serve

import (
	"os"
	"syscall"
)

var reloadSignal os.Signal = syscall.SIGHUP
