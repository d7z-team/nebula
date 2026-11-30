package pkihttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// ResponseError preserves the HTTP status for renewal recovery decisions.
type ResponseError struct {
	Path string
	Code int
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.Path, e.Code, http.StatusText(e.Code))
}

func NewClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: dial, IdleConnTimeout: 30 * time.Second}, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func Post(ctx context.Context, client *http.Client, url string, payload []byte) ([]byte, error) {
	return fetch(ctx, client, http.MethodPost, url, payload)
}

func FetchCRL(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	return fetch(ctx, client, http.MethodGet, url, nil)
}

// ReadCRL reads the bounded DER representation used for downloads and caches.
// A negative size denotes a stream of unknown length.
func ReadCRL(r io.Reader, size int64) ([]byte, error) {
	if size > pki.MaxCRLBytes {
		return nil, pki.ErrCRLTooLarge
	}
	data, err := io.ReadAll(io.LimitReader(r, pki.MaxCRLBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > pki.MaxCRLBytes {
		return nil, pki.ErrCRLTooLarge
	}
	if len(data) == 0 || data[0] != 0x30 {
		return nil, errors.New("expected a DER CRL")
	}
	return data, nil
}

func fetch(ctx context.Context, client *http.Client, method, url string, payload []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &ResponseError{Path: req.URL.Path, Code: resp.StatusCode}
	}
	if method == http.MethodGet {
		return ReadCRL(resp.Body, resp.ContentLength)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessage+1))
	if len(data) > MaxMessage {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", req.URL.Path, MaxMessage)
	}
	return data, err
}
