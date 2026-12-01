package pkihttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.d7z.net/waysplice/pki"
)

// CRLCache holds HTTP validators for the last accepted representation.
type CRLCache struct {
	url    string
	header http.Header
	fresh  time.Time
}

// DownloadCRL returns nil data when the previously verified representation is still usable.
// Commit the returned metadata only after accepting the signed representation.
func DownloadCRL(ctx context.Context, client *http.Client, point string, cache CRLCache, nextUpdate time.Time) ([]byte, CRLCache, error) {
	stored := cache.url == point && cache.header != nil
	now := time.Now()
	valid := stored && now.Before(nextUpdate)
	if valid && now.Before(cache.fresh) {
		return nil, cache, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, point, nil)
	if err != nil {
		return nil, CRLCache{}, err
	}
	if valid {
		if tag := cache.header.Get("ETag"); tag != "" {
			req.Header.Set("If-None-Match", tag)
		}
		if modified := cache.header.Get("Last-Modified"); modified != "" {
			req.Header.Set("If-Modified-Since", modified)
		}
	}
	conditional := len(req.Header) > 0
	if stored {
		req.Header.Set("Cache-Control", "no-cache")
	}
	sent := time.Now()
	res, err := client.Do(req)
	if err != nil {
		return nil, CRLCache{}, err
	}
	defer res.Body.Close()
	received := time.Now()
	var data []byte
	var header http.Header
	switch res.StatusCode {
	case http.StatusOK:
		data, err = readCRL(res.Body, res.ContentLength)
		if err != nil {
			return nil, CRLCache{}, err
		}
	case http.StatusNotModified:
		if !conditional || !received.Before(nextUpdate) {
			return nil, CRLCache{}, errors.New("unexpected CRL 304")
		}
		if tag, old := res.Header.Get("ETag"), req.Header.Get("If-None-Match"); tag != "" && old != "" && strings.TrimPrefix(tag, "W/") != strings.TrimPrefix(old, "W/") {
			return nil, CRLCache{}, errors.New("CRL 304 validator mismatch")
		}
		header = cache.header.Clone()
		header.Del("Age")
		header.Del("Date")
	default:
		return nil, CRLCache{}, &ResponseError{Path: point, Code: res.StatusCode}
	}
	if header == nil {
		header = make(http.Header)
	}
	for _, key := range []string{"Cache-Control", "Date", "Age", "Expires", "Vary", "Etag", "Last-Modified"} {
		if values := res.Header.Values(key); len(values) != 0 {
			header[key] = slices.Clone(values)
		}
	}
	return data, responseCache(point, header, sent, received), nil
}

func readCRL(r io.Reader, size int64) ([]byte, error) {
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

func splitDirectives(value string) []string {
	var parts []string
	start := 0
	var quoted, escaped bool
	for i, r := range value {
		switch {
		case escaped:
			escaped = false
		case quoted && r == '\\':
			escaped = true
		case r == '"':
			quoted = !quoted
		case !quoted && r == ',':
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}
	return append(parts, value[start:])
}

func responseCache(point string, header http.Header, sent, received time.Time) CRLCache {
	entry := CRLCache{url: point, header: header}
	entry.fresh = received
	var lifetime time.Duration
	var hasMaxAge, revalidate bool
	date, err := http.ParseTime(entry.header.Get("Date"))
	if err != nil {
		date = received
	}
	if expires, err := http.ParseTime(entry.header.Get("Expires")); err == nil {
		lifetime = expires.Sub(date)
	}
	for _, value := range entry.header.Values("Cache-Control") {
		for _, directive := range splitDirectives(value) {
			name, val, _ := strings.Cut(strings.TrimSpace(directive), "=")
			switch strings.ToLower(name) {
			case "no-store":
				entry.header = nil
				return entry
			case "no-cache":
				revalidate = true
			case "max-age":
				seconds, err := strconv.ParseUint(strings.Trim(val, "\""), 10, 31)
				if err != nil || hasMaxAge {
					revalidate = true
				}
				lifetime = time.Duration(seconds) * time.Second
				hasMaxAge = true
			}
		}
	}
	for _, vary := range entry.header.Values("Vary") {
		if !strings.EqualFold(strings.TrimSpace(vary), "Accept-Encoding") {
			entry.header = nil
			return entry
		}
	}
	age := time.Duration(0)
	if raw := entry.header.Get("Age"); raw != "" {
		seconds, err := strconv.ParseUint(raw, 10, 31)
		if err != nil {
			revalidate = true
		}
		age = time.Duration(seconds) * time.Second
	}
	age = max(received.Sub(date), age+received.Sub(sent))
	if !revalidate && lifetime > age {
		entry.fresh = received.Add(lifetime - age)
	}
	return entry
}
