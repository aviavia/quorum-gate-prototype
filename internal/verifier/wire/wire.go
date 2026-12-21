// Package wire holds the few HTTP pieces the plain-HTTPS model adapters
// share. It knows nothing about any vendor.
package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// maxResponseBytes bounds what is read from a vendor. An answer is a few
// hundred bytes; anything near this size is not an answer.
const maxResponseBytes = 1 << 20

// DefaultTimeout bounds one call when the caller's context has no deadline
// of its own. The gate's timeout is shorter in practice.
const DefaultTimeout = 60 * time.Second

var modelRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)

// CheckModel refuses a model name that could not be a model name. Some
// vendors put the name in the URL.
func CheckModel(name string) error {
	if !modelRe.MatchString(name) || strings.Contains(name, "..") {
		return errors.New("invalid model name")
	}
	return nil
}

// CheckBaseURL accepts https, or http to this machine only (a model the
// customer hosts beside the verifier, and tests).
func CheckBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid base URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return errors.New("base URL must be https, or http on this machine")
}

// SameModel reports whether the model a vendor says answered is the
// configured one, or a dated release of it.
func SameModel(got, want string) bool {
	return got == want || strings.HasPrefix(got, want+"-")
}

// Client returns c, or a client with DefaultTimeout when c is nil.
func Client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{
		Timeout: DefaultTimeout,
		// A redirect could carry this verifier's key to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Post sends in as JSON and decodes a 200 reply into out. It makes one
// attempt and follows no redirect to another host. Any other status, an
// oversized reply or a reply that is not JSON is an error. The error never
// includes the reply body, which may hold text chosen by an attacker.
func Post(ctx context.Context, c *http.Client, endpoint string, headers map[string]string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("build request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		// The transport's error can quote the URL, which for some vendors
		// is fine, but never a key: keys travel in headers only.
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return errors.New("reading the reply failed")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vendor answered with status %d", resp.StatusCode)
	}
	if len(raw) > maxResponseBytes {
		return errors.New("reply too large")
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return errors.New("reply is not the expected JSON")
	}
	return nil
}
