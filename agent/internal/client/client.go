package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Client struct {
	Endpoint string
	CAFile   string
	CertFile string
	KeyFile  string
	Verify   bool
	Connect  time.Duration
	Timeout  time.Duration
	mu       sync.Mutex
	hc       *http.Client
}

type APIError struct {
	Status int
	Body   string
}

func (e *APIError) Error() string { return fmt.Sprintf("http %d: %s", e.Status, e.Body) }

func (c *Client) Reload() { c.mu.Lock(); c.hc = nil; c.mu.Unlock() }

func (c *Client) http() (*http.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hc != nil {
		return c.hc, nil
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CAFile != "" {
		b, err := os.ReadFile(c.CAFile)
		switch {
		case err == nil:
			p := x509.NewCertPool()
			if !p.AppendCertsFromPEM(b) {
				return nil, fmt.Errorf("ca file %s contains no valid certificate", c.CAFile)
			}
			tc.RootCAs = p
		case !errors.Is(err, os.ErrNotExist):
			return nil, fmt.Errorf("read ca file: %w", err)
		}
	}
	if cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); err == nil {
		tc.Certificates = []tls.Certificate{cert}
	}
	c.hc = &http.Client{Timeout: c.Timeout, Transport: &http.Transport{
		TLSClientConfig:     tc,
		DialContext:         (&net.Dialer{Timeout: c.Connect}).DialContext,
		TLSHandshakeTimeout: c.Connect,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
	}}
	return c.hc, nil
}

func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	hc, err := c.http()
	if err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Endpoint, "/")+"/api/v1/agent"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Body: string(data)}
	}
	if out == nil {
		return nil
	}
	if b, ok := out.(*[]byte); ok {
		*b = data
		return nil
	}
	return json.Unmarshal(data, out)
}
