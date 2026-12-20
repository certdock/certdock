// Package server serves the health check, the metrics and the status
// report over HTTP.
package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"
)

// The paths of the health check and the status report.
const (
	HealthPath = "/healthz"
	StatusPath = "/status"
)

// maxBody limits a response that Get reads.
const maxBody = 4 << 20

const (
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = time.Second
)

// Handler serves HealthPath, /metrics and StatusPath. The health check
// answers 200 if healthy returns true, and 503 if not.
func Handler(healthy func() bool, metrics, status http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		if !healthy() {
			http.Error(w, "not connected to Docker", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.Handle("GET /metrics", metrics)
	mux.Handle("GET "+StatusPath, status)
	return mux
}

// Serve answers requests on l until ctx is canceled. Requests in progress
// get a moment to finish, then all connections are closed. Serve closes l.
func Serve(ctx context.Context, l net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: readHeaderTimeout}

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()

	select {
	case err := <-failed:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
	}

	// ctx is already canceled, so the shutdown needs its own timeout.
	stopCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(stopCtx); err != nil {
		// A client holds a connection open without sending a request.
		srv.Close()
	}
	return nil
}

// Check asks the server that listens on the address listen whether it is
// healthy. It runs on the same host as the server.
func Check(ctx context.Context, listen string) error {
	_, err := Get(ctx, listen, HealthPath)
	if err != nil {
		return fmt.Errorf("unhealthy: %w", err)
	}
	return nil
}

// Get returns the body of path from the server that listens on the address
// listen. It runs on the same host as the server. An answer other than 200
// is an error.
func Get(ctx context.Context, listen, path string) ([]byte, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, err
	}
	// The server listens on all addresses. Use the local one.
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+path, nil)
	if err != nil {
		return nil, err
	}
	// A plain transport ignores HTTP_PROXY.
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, fmt.Errorf("%s: %s", resp.Status, bytes.TrimSpace(body))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, fmt.Errorf("%s: answer is larger than %d bytes", path, maxBody)
	}
	return body, nil
}
