package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/certdock/certdock/internal/config"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/server"
	"github.com/certdock/certdock/internal/status"
)

func TestShortDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                                     "0s",
		42*time.Second + 400*time.Millisecond: "42s",
		5 * time.Minute:                       "5m",
		5*time.Hour + 3*time.Minute + 20*time.Second: "5h3m",
		16 * time.Hour: "16h",
		16*time.Hour + 59*time.Minute + 50*time.Second: "17h",
	} {
		if got := shortDuration(d); got != want {
			t.Errorf("shortDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestPrintStatus(t *testing.T) {
	local := time.Local
	time.Local = time.UTC
	t.Cleanup(func() { time.Local = local })

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var buf bytes.Buffer
	if err := printStatus(&buf, status.Report{Time: now}); err != nil || buf.String() != "No managed containers.\n" {
		t.Errorf("empty report: %q, %v", buf.String(), err)
	}

	r := status.Report{Time: now, Containers: []status.Item{
		{Container: "web-1", Name: "web.example.internal", State: status.StateOK, Renew: true, Reload: "signal:SIGHUP",
			Expires: now.Add(24 * time.Hour), NextRenewal: now.Add(16 * time.Hour)},
		{Container: "db-1", Name: "db.example.internal", State: status.StateFailing, Renew: true, Reload: "restart",
			Expires: now.Add(-time.Hour), Error: "renew: CA unavailable", Failures: 3},
		{Container: "once-1", Name: "once.example.internal", State: status.StateOK, Reload: "none", Expires: now.Add(time.Hour)},
		{Container: "bad-1", State: status.StateSkipped, Error: "labels: step.name: is required"},
	}}
	buf.Reset()
	if err := printStatus(&buf, r); err != nil {
		t.Fatal(err)
	}
	want := `NAME                   CONTAINER  STATE    EXPIRES                    NEXT RENEWAL               RELOAD
web.example.internal   web-1      ok       2026-12-21 12:00 (in 24h)  2026-12-21 04:00 (in 16h)  signal:SIGHUP
db.example.internal    db-1       failing  2026-12-20 11:00 (1h ago)  -                          restart
once.example.internal  once-1     ok       2026-12-20 13:00 (in 1h)   off                        none
-                      bad-1      skipped  -                          -                          -

Errors:
  db-1 (3 attempts): renew: CA unavailable
  bad-1: labels: step.name: is required
`
	if buf.String() != want {
		t.Errorf("printStatus() =\n%s\nwant\n%s", buf.String(), want)
	}
}

func TestStatusCommand(t *testing.T) {
	board := status.New()
	cfg := labels.Config{Name: "web.example.internal", SANs: []string{"web.example.internal"}, Renew: true}
	board.Certificate("id1", "web-1", cfg, time.Now().Add(time.Hour), true)
	board.RenewFailed("id1", errors.New("CA unavailable"))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.Serve(t.Context(), l, server.Handler(func() bool { return true }, http.NotFoundHandler(), board))
	t.Setenv(config.EnvListen, l.Addr().String())

	var out bytes.Buffer
	if err := run([]string{"status"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"web.example.internal", "web-1", "failing", "renew: CA unavailable"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output does not contain %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if err := run([]string{"status", "--json"}, &out); err != nil || !strings.HasPrefix(out.String(), `{"time":`) {
		t.Errorf("status --json = %q, %v", out.String(), err)
	}

	if err := run([]string{"status", "extra"}, io.Discard); err == nil {
		t.Error("status with an argument: error = nil")
	}
	if err := run([]string{"status", "-h"}, io.Discard); err != nil {
		t.Errorf("status -h: error = %v", err)
	}
	if err := run([]string{"status", "--nope"}, io.Discard); err == nil {
		t.Error("status with an unknown flag: error = nil")
	}

	l.Close()
	if err := run([]string{"status"}, io.Discard); err == nil || !strings.Contains(err.Error(), "cannot get the status") {
		t.Errorf("daemon not running: error = %v", err)
	}
	t.Setenv(config.EnvListen, config.ListenOff)
	if err := run([]string{"status"}, io.Discard); err == nil || !strings.Contains(err.Error(), "CERTDOCK_LISTEN is off") {
		t.Errorf("server off: error = %v", err)
	}
	t.Setenv(config.EnvLogFormat, "xml")
	if err := run([]string{"status"}, io.Discard); err == nil {
		t.Error("invalid config: error = nil")
	}
}
