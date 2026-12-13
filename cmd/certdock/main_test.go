package main

import (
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
