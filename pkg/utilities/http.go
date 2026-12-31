package utilities

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultUserAgent identifies DNSGod to external providers.
const DefaultUserAgent = "DNSGod/1.0"

// HTTPOptions configures HTTPGet.
type HTTPOptions struct {
	// Timeout bounds each attempt (default 10s).
	Timeout time.Duration
	// Attempts is the total number of tries for transient failures (default 3).
	Attempts int
	// MaxBytes caps the response body (default 1 MiB).
	MaxBytes int64
	// Headers are added to every request; User-Agent defaults to DefaultUserAgent.
	Headers map[string]string
}

// HTTPResult is the outcome of an HTTPGet call.
type HTTPResult struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	Attempts   int
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func retryAfter(h http.Header) time.Duration {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
		return time.Duration(sec) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

func httpGetOnce(ctx context.Context, rawURL string, opts HTTPOptions) (HTTPResult, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return HTTPResult{}, false, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", DefaultUserAgent)
	for k, v := range opts.Headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: opts.Timeout}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return HTTPResult{}, false, ctx.Err()
		}
		return HTTPResult{}, true, err
	}
	defer resp.Body.Close()
	res := HTTPResult{StatusCode: resp.StatusCode, Header: resp.Header.Clone()}
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return res, true, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, opts.MaxBytes+1))
	if err != nil {
		return res, true, fmt.Errorf("read response body: %w", err)
	}
	if int64(len(body)) > opts.MaxBytes {
		return res, false, fmt.Errorf("response body exceeds %d bytes", opts.MaxBytes)
	}
	res.Body = body
	return res, false, nil
}

// HTTPGet performs a GET with bounded body size and retries on transient
// transport failures, HTTP 429 and HTTP 5xx. Non-retryable HTTP statuses are
// returned without an error; callers decide how to handle them. Retry-After is
// honored up to 5 seconds.
func HTTPGet(ctx context.Context, rawURL string, opts HTTPOptions) (HTTPResult, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.Attempts <= 0 {
		opts.Attempts = 3
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = 1 << 20
	}
	backoff := 300 * time.Millisecond
	var lastResult HTTPResult
	var lastErr error
	for attempt := 1; attempt <= opts.Attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return HTTPResult{}, err
		}
		res, retryable, err := httpGetOnce(ctx, rawURL, opts)
		res.Attempts = attempt
		lastResult = res
		if err == nil {
			if !retryable {
				return res, nil
			}
			if attempt == opts.Attempts {
				return res, nil
			}
			wait := backoff
			if ra := retryAfter(res.Header); ra > 0 {
				wait = ra
			}
			if wait > 5*time.Second {
				wait = 5 * time.Second
			}
			if err := sleepContext(ctx, wait); err != nil {
				return HTTPResult{}, err
			}
			backoff *= 2
			continue
		}
		lastErr = err
		if !retryable || attempt == opts.Attempts {
			return res, err
		}
		if err := sleepContext(ctx, backoff); err != nil {
			return HTTPResult{}, err
		}
		backoff *= 2
	}
	if lastErr != nil {
		return lastResult, lastErr
	}
	return lastResult, nil
}
