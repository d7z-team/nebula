//go:build !unix

package serve

import "os"

var reloadSignal os.Signal
