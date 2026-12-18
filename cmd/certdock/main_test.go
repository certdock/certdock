package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/llewis1234/certdock/internal/config"
	"github.com/llewis1234/certdock/internal/docker"
)

func TestDescribe(t *testing.T) {
	now := time.Date(2026, 12, 13, 16, 4, 5, 0, time.UTC)
	tests := []struct {
		name string
		ev   docker.Event
		want string
	}{
		{
			name: "valid labels",
			ev: docker.Event{Action: docker.ActionSync, ID: "0123456789abcdef", Name: "web-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "web.example.internal", "step.duration": "1h", "step.reload": "signal:SIGHUP",
			}},
			want: "16:04:05 sync    web-1 (0123456789ab)  name=web.example.internal sans=web.example.internal duration=1h0m0s renew=true reload=signal:SIGHUP",
		},
		{
			name: "default duration",
			ev: docker.Event{Action: docker.ActionStart, ID: "abc", Name: "web-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "web.example.internal", "step.renew": "false",
			}},
			want: "16:04:05 start   web-1 (abc)  name=web.example.internal sans=web.example.internal duration=default renew=false reload=restart",
		},
		{
			name: "invalid labels on one line",
			ev: docker.Event{Action: docker.ActionCreate, ID: "abc", Name: "bad-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "bad.example.internal", "step.duration": "48h", "step.mode": "999",
			}},
			want: "16:04:05 create  bad-1 (abc)  INVALID: step.duration: must be from 5m0s to 24h0m0s, got \"48h\"; step.mode: must be an octal mode from 0001 to 0777, got \"999\"",
		},
		{
			name: "destroy",
			ev:   docker.Event{Action: docker.ActionDestroy, ID: "abc", Name: "web-1"},
			want: "16:04:05 destroy web-1 (abc)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := describe(tt.ev, now)
			if got != tt.want {
				t.Errorf("describe() =\n  %s\nwant\n  %s", got, tt.want)
			}
			if strings.Contains(got, "\n") {
				t.Error("describe() returned more than one line")
			}
		})
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	log := newLogger(&buf, "info", "json")
	log.Debug("hidden")
	log.Info("certificate written", "name", "app.example.internal", "in", 166*time.Second)

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("output %q is not one JSON object: %v", buf.String(), err)
	}
	for key, want := range map[string]string{"level": "INFO", "msg": "certificate written", "name": "app.example.internal", "in": "2m46s"} {
		if rec[key] != want {
			t.Errorf("%s = %v, want %q", key, rec[key], want)
		}
	}
	if _, ok := rec["time"]; !ok {
		t.Error("no time field")
	}

	buf.Reset()
	log = newLogger(&buf, "debug", "text")
	log.Debug("shown", "name", "app.example.internal")
	if got := buf.String(); !strings.Contains(got, `level=DEBUG msg=shown name=app.example.internal`) {
		t.Errorf("text output = %q", got)
	}

	buf.Reset()
	log = newLogger(&buf, "bogus", "json")
	log.Debug("hidden")
	log.Info("shown")
	if got := buf.String(); strings.Contains(got, "hidden") || !strings.Contains(got, "shown") {
		t.Errorf("invalid level should fall back to info, output = %q", got)
	}
}

func TestHealthcheck(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	t.Setenv(config.EnvListen, srv.Listener.Addr().String())

	status.Store(http.StatusOK)
	if err := run([]string{"healthcheck"}, io.Discard); err != nil {
		t.Errorf("healthy: error = %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	if err := run([]string{"healthcheck"}, io.Discard); err == nil {
		t.Error("unhealthy: error = nil")
	}
	t.Setenv(config.EnvListen, config.ListenOff)
	if err := run([]string{"healthcheck"}, io.Discard); err == nil || !strings.Contains(err.Error(), "CERTDOCK_LISTEN is off") {
		t.Errorf("server off: error = %v", err)
	}
}

func TestACMENotAvailable(t *testing.T) {
	t.Setenv(config.EnvCAURL, "https://ca.example.internal:9443")
	t.Setenv(config.EnvRoot, "/run/secrets/root_ca.pem")
	t.Setenv(config.EnvCertDir, t.TempDir())
	t.Setenv(config.EnvACMEDirectory, "https://ca.example.internal:9443/acme/acme/directory")
	for _, args := range [][]string{{"run"}, {"issue", "--name", "a.example.internal"}} {
		if err := run(args, io.Discard); !errors.Is(err, errACMENotAvailable) {
			t.Errorf("run(%q) error = %v, want %v", args, err, errACMENotAvailable)
		}
	}
}
