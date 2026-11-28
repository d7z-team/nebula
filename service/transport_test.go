package service

import (
	"context"
	"io"
	"log"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.d7z.net/nebula"

	"github.com/stretchr/testify/require"
)

type intermittentContact struct {
	attempts  []time.Time
	connected bool
	cancel    context.CancelFunc
}

func (c *intermittentContact) EndpointDialNeeded(nebula.PeerID, nebula.Endpoint) bool {
	online := c.connected
	c.connected = false
	return !online
}

func (c *intermittentContact) ConnectEndpoint(context.Context, nebula.Endpoint) (nebula.PeerID, error) {
	c.attempts = append(c.attempts, time.Now())
	switch len(c.attempts) {
	case 7:
		c.connected = true
		return nebula.PeerID{1}, nil
	case 9:
		c.cancel()
	}
	return nebula.PeerID{}, nebula.ErrPeerUnavailable
}

func TestStaticPeerRetryBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		peer := &intermittentContact{cancel: cancel}
		maintainContact(ctx, peer, nebula.Endpoint{Network: "tcp"}, log.New(io.Discard, "", 0))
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
