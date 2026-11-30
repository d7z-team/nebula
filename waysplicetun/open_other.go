//go:build !linux

package waysplicetun

import (
	"errors"

	"gopkg.d7z.net/waysplice"
)

// Open reports that a native mesh TUN requires Linux.
func Open(_ *waysplice.Node, _ Options) (*Device, error) {
	return nil, errors.New("TUN devices require Linux")
}
