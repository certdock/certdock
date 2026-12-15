package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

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
				"step.enable": "true", "step.name": "web.lab.internal", "step.duration": "1h", "step.reload": "signal:SIGHUP",
			}},
			want: "16:04:05 sync    web-1 (0123456789ab)  name=web.lab.internal sans=web.lab.internal duration=1h0m0s renew=true reload=signal:SIGHUP",
		},
		{
			name: "default duration",
			ev: docker.Event{Action: docker.ActionStart, ID: "abc", Name: "web-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "web.lab.internal", "step.renew": "false",
			}},
			want: "16:04:05 start   web-1 (abc)  name=web.lab.internal sans=web.lab.internal duration=default renew=false reload=restart",
		},
		{
			name: "invalid labels on one line",
			ev: docker.Event{Action: docker.ActionCreate, ID: "abc", Name: "bad-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "bad.lab.internal", "step.duration": "48h", "step.mode": "999",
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
	log.Info("certificate written", "name", "app.example.internal")

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("output %q is not one JSON object: %v", buf.String(), err)
	}
	for key, want := range map[string]string{"level": "INFO", "msg": "certificate written", "name": "app.example.internal"} {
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
