package service

import (
	"context"
	"io"
	"log"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/waysplice"

	"github.com/stretchr/testify/require"
)

type intermittentContact struct {
	attempts  []time.Time
	connected bool
	cancel    context.CancelFunc
}

func (c *intermittentContact) EndpointDialNeeded(waysplice.PeerID, waysplice.Endpoint) bool {
	online := c.connected
	c.connected = false
	return !online
}

func (c *intermittentContact) ConnectEndpoint(context.Context, waysplice.Endpoint) (waysplice.PeerID, error) {
	c.attempts = append(c.attempts, time.Now())
	switch len(c.attempts) {
	case 7:
		c.connected = true
		return waysplice.PeerID{1}, nil
	case 9:
		c.cancel()
	}
	return waysplice.PeerID{}, waysplice.ErrPeerUnavailable
}

func TestStaticPeerRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		peer := &intermittentContact{cancel: cancel}
		maintainContact(ctx, peer, waysplice.Endpoint{Network: "tcp"}, log.New(io.Discard, "", 0))
		require.Len(t, peer.attempts, 9)
		for i, ceiling := range []time.Duration{2, 4, 8, 16, 30, 30, 2, 2} {
			maxWait := ceiling * time.Second
			wait := peer.attempts[i+1].Sub(peer.attempts[i])
			if i == 6 {
				// One healthy check delayed the next dial by one more second.
				require.Equal(t, 2*time.Second, wait)
			} else {
				require.GreaterOrEqual(t, wait, 3*maxWait/4)
				require.Less(t, wait, maxWait)
			}
		}
	})
}
