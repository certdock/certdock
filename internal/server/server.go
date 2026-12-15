// Package server serves the health check and the metrics over HTTP.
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

// HealthPath is the path of the health check.
const HealthPath = "/healthz"

const (
	readHeaderTimeout = 5 * time.Second
	shutdownTimeout   = time.Second
)

// Handler serves HealthPath and /metrics. The health check answers 200 if
// healthy returns true, and 503 if not.
func Handler(healthy func() bool, metrics http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+HealthPath, func(w http.ResponseWriter, _ *http.Request) {
		if !healthy() {
			http.Error(w, "not connected to Docker", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.Handle("GET /metrics", metrics)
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
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	// The server listens on all addresses. Use the local one.
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+HealthPath, nil)
	if err != nil {
		return err
	}
	// A plain transport ignores HTTP_PROXY.
	resp, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("unhealthy: %s: %s", resp.Status, bytes.TrimSpace(body))
	}
	return nil
}
