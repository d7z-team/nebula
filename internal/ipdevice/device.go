// Package ipdevice bridges packet-oriented host devices to a node.
package ipdevice

import (
	"context"
	"errors"
	"io"
	"sync"

	"gopkg.d7z.net/nebula"
)

// Device attaches a datagram device to the exclusive IP port of a node.
type Device struct {
	file io.ReadWriteCloser
	port *nebula.IPPort
	once sync.Once
}

// Attach takes ownership of file on success. Closing file must interrupt reads and writes.
// onWriteError receives host delivery failures when the host treats them as fatal.
func Attach(node *nebula.Node, file io.ReadWriteCloser, opts nebula.IPPortOptions, onWriteError func(error)) (*Device, error) {
	opts.Deliver = func(_ nebula.PeerID, b []byte) {
		n, err := file.Write(b)
		if err == nil && n != len(b) {
			err = io.ErrShortWrite
		}
		if err != nil && onWriteError != nil {
			onWriteError(err)
		}
	}
	port, err := node.OpenIPPort(opts)
	if err != nil {
		return nil, err
	}
	return &Device{file: file, port: port}, nil
}

// Run reads one IP datagram at a time until cancellation, Close or a device error.
func (d *Device) Run(ctx context.Context) error {
	stop := context.AfterFunc(ctx, d.Close)
	defer stop()
	defer d.Close()
	buf := make([]byte, nebula.MaxIPPacketSize+1)
	for {
		n, err := d.file.Read(buf)
		if err == nil {
			err = d.port.WriteIP(nebula.PeerID{}, buf[:n])
			if !errors.Is(err, nebula.ErrPortClosed) && !errors.Is(err, nebula.ErrNodeClosed) && !errors.Is(err, nebula.ErrNodeNotStarted) {
				continue
			}
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		return err
	}
}

// Close wakes pending I/O and releases the interface and attachment.
func (d *Device) Close() {
	d.once.Do(func() {
		_ = d.file.Close()
		d.port.Close()
	})
}
