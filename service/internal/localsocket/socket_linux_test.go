package localsocket

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStatusListenerRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "waysplice.sock")
	l, err := Listen(path)
	require.NoError(t, err)
	socketInfo, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), socketInfo.Mode().Perm())
	_, err = Listen(path)
	require.Error(t, err)
	conn, err := net.Dial("unix", path)
	require.NoError(t, err)
	conn.Close()
	require.NoError(t, l.Close())
	require.NoFileExists(t, path)
	// Leave a socket inode behind as after an interrupted process.
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	require.NoError(t, err)
	_, err = Listen(path)
	require.ErrorContains(t, err, "already in use")
	old.SetUnlinkOnClose(false)
	require.NoError(t, old.Close())
	l, err = Listen(path)
	require.NoError(t, err)
	defer l.Close()
	info, err := os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
}
