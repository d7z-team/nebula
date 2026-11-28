package netlisten

import (
	"errors"
	"net"
	"time"
)

// AcceptTCP retries transient listener failures with bounded backoff. Closing
// done interrupts backoff; close the listener to interrupt a blocked Accept.
func AcceptTCP(l net.Listener, done <-chan struct{}) (net.Conn, error) {
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, time.Second) {
		conn, err := l.Accept()
		if err == nil {
			return conn, nil
		}
		netErr, ok := errors.AsType[net.Error](err)
		//nolint:staticcheck // Like net/http, honor listeners that mark an Accept error as retryable.
		if !ok || (!netErr.Timeout() && !netErr.Temporary()) {
			return nil, err
		}
		select {
		case <-done:
			return nil, net.ErrClosed
		case <-time.After(delay):
		}
	}
}
