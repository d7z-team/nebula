//go:build !linux

package nebulatun

import (
	"errors"

	"gopkg.d7z.net/nebula"
)

// Open reports that a native mesh TUN requires Linux.
func Open(_ *nebula.Node, _ Options) (*Device, error) {
	return nil, errors.New("TUN devices require Linux")
}
