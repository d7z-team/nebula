package pkihttp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// ResponseError preserves the HTTP status for renewal recovery decisions.
type ResponseError struct {
	Path string
	Code int
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("%s: HTTP %d %s", e.Path, e.Code, http.StatusText(e.Code))
}

func Post(ctx context.Context, client *http.Client, url string, payload []byte) ([]byte, error) {
	return fetch(ctx, client, http.MethodPost, url, payload, MaxMessage)
}

func NewClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	return &http.Client{
		Transport: &http.Transport{DialContext: dial, IdleConnTimeout: 30 * time.Second}, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func FetchCRL(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	return fetch(ctx, client, http.MethodGet, url, nil, 16<<20)
}

func fetch(ctx context.Context, client *http.Client, method, url string, payload []byte, limit int64) ([]byte, error) {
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", req.URL.Path, limit)
	}
	return data, err
}
