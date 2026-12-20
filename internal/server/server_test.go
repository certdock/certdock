package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestServe(t *testing.T) {
	var healthy atomic.Bool
	metrics := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "some_metric 1\n") })
	status := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"containers":[]}`) })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, Handler(healthy.Load, metrics, status)) }()

	addr := l.Addr().String()
	if err := Check(t.Context(), addr); err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "not connected to Docker") {
		t.Errorf("Check() while not connected = %v, want a 503 error", err)
	}
	healthy.Store(true)
	if err := Check(t.Context(), addr); err != nil {
		t.Errorf("Check() = %v", err)
	}

	// An address without a host, as in the default setting.
	_, port, _ := net.SplitHostPort(addr)
	for _, listen := range []string{":" + port, "0.0.0.0:" + port} {
		if err := Check(t.Context(), listen); err != nil {
			t.Errorf("Check(%q) = %v", listen, err)
		}
	}

	body, err := Get(t.Context(), ":"+port, StatusPath)
	if err != nil || string(body) != `{"containers":[]}` {
		t.Errorf("Get(%s) = %q, %v", StatusPath, body, err)
	}
	if _, err := Get(t.Context(), addr, "/nothing"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("Get(/nothing) = %v, want a 404 error", err)
	}

	for path, want := range map[string]int{"/metrics": 200, "/": 404} {
		resp, err := http.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Serve() did not stop")
	}
	if err := Check(t.Context(), addr); err == nil {
		t.Error("Check() after stop = nil, want an error")
	}
}

func TestServeStopsWithOpenConnection(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, http.NotFoundHandler()) }()

	// Connect, but send nothing. The later request makes sure that the
	// server has accepted this connection.
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := Check(t.Context(), l.Addr().String()); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("Check() = %v, want a 404 error", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("Serve() = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve() did not stop while a connection was open")
	}
}

func TestServeClosedListener(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if err := Serve(t.Context(), l, http.NotFoundHandler()); err == nil {
		t.Error("Serve() on a closed listener = nil, want an error")
	}
}

func TestCheckInvalidAddress(t *testing.T) {
	if err := Check(t.Context(), "no-port"); err == nil {
		t.Error("Check() = nil, want an error")
	}
}

func TestGetTooLarge(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", maxBody+1)
	go Serve(t.Context(), l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, big) }))

	if _, err := Get(t.Context(), l.Addr().String(), "/"); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("Get() = %v, want a size error", err)
	}
	if _, err := Get(t.Context(), "no-port", "/"); err == nil {
		t.Error("Get(no-port) = nil, want an error")
	}
}
