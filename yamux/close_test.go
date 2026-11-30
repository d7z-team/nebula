package yamux

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestStreamCloseTimer(t *testing.T) {
	for _, action := range []string{"session shutdown", "peer FIN", "unanswered FIN"} {
		t.Run(action, func(t *testing.T) {
			a, b := net.Pipe()
			cfg := DefaultConfig()
			if action == "unanswered FIN" {
				cfg.StreamCloseTimeout = 200 * time.Millisecond
			}
			cfg.EnableKeepAlive = false
			cfg.LogOutput = io.Discard
			client, err := Client(a, cfg)
			require.NoError(t, err)
			defer client.Close()
			server, err := Server(b, cfg)
			require.NoError(t, err)
			defer server.Close()
			outgoing, err := client.OpenStream()
			require.NoError(t, err)
			incoming, err := server.AcceptStream()
			require.NoError(t, err)
			require.NoError(t, outgoing.Close())
			outgoing.stateLock.Lock()
			armed := outgoing.closeTimer != nil
			outgoing.stateLock.Unlock()
			require.True(t, armed)
			switch action {
			case "session shutdown":
				require.NoError(t, client.Close())
				require.Nil(t, outgoing.closeTimer)
			case "peer FIN":
				_, err = incoming.Write([]byte("reply"))
				require.NoError(t, err)
				require.NoError(t, incoming.Close())
				data, err := io.ReadAll(outgoing)
				require.NoError(t, err)
				require.Equal(t, "reply", string(data))
			case "unanswered FIN":
				require.Eventually(t, func() bool { return client.NumStreams() == 0 && server.NumStreams() == 0 }, 3*time.Second, time.Millisecond)
			}
		})
	}
}
