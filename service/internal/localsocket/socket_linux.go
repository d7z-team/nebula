//go:build linux

package localsocket

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A socket is accessible only inside its owner's private directory.
func CheckDir(path string, create bool) error {
	if !filepath.IsAbs(path) {
		return errors.New("absolute socket path required")
	}
	dir := filepath.Dir(path)
	if create {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%s: expected a private directory owned by the service user", dir)
	}
	return nil
}

type lockedListener struct {
	net.Listener
	lock *os.File
}

func (l *lockedListener) Close() error {
	err := l.Listener.Close()
	_ = l.lock.Close()
	return err
}

// Listen opens the local status listener at the specified absolute path.
func Listen(path string) (net.Listener, error) {
	if err := CheckDir(path, true); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("lock socket %s: %w", path, err)
	}
	// Only the lock owner can replace a stale socket from the previous run.
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode()&os.ModeSocket == 0:
		err = fmt.Errorf("%s is not a socket", path)
	case err == nil:
		var conn net.Conn
		conn, err = net.DialTimeout("unix", path, 300*time.Millisecond)
		switch {
		case err == nil:
			conn.Close()
			err = fmt.Errorf("socket %s already in use", path)
		case errors.Is(err, syscall.ECONNREFUSED):
			err = os.Remove(path)
		}
	case errors.Is(err, os.ErrNotExist):
		err = nil
	}
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		l.Close()
		_ = lock.Close()
		return nil, err
	}
	return &lockedListener{l, lock}, nil
}

func (l *lockedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		raw, err := c.(*net.UnixConn).SyscallConn()
		var cred *unix.Ucred
		if err == nil {
			err = raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		}
		if err == nil && cred != nil && cred.Uid == uint32(os.Geteuid()) {
			return c, nil
		}
		c.Close()
	}
}
