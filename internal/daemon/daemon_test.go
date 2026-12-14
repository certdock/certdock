package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/llewis1234/certdock/internal/certs"
	"github.com/llewis1234/certdock/internal/docker"
	"github.com/llewis1234/certdock/internal/labels"
)

var (
	t0      = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	testKey = "-----BEGIN EC PRIVATE KEY-----\nsecret\n-----END EC PRIVATE KEY-----\n"
)

type fakeIssuer struct {
	calls []string
	err   error
}

func (f *fakeIssuer) Issue(_ context.Context, name string, sans []string, d time.Duration) (*certs.Bundle, error) {
	f.calls = append(f.calls, "issue "+name+" "+strings.Join(sans, ",")+" "+d.String())
	if f.err != nil {
		return nil, f.err
	}
	return &certs.Bundle{Cert: []byte("cert"), Key: []byte(testKey), NotAfter: t0.Add(24 * time.Hour)}, nil
}

func (f *fakeIssuer) Root() []byte { return []byte("root") }

type fakeStore struct {
	status   certs.Status
	checkErr error
	writeErr error
	writes   []certs.FileOptions
	checked  []string
}

func (f *fakeStore) Check(name string, sans []string, root []byte, now time.Time) (certs.Status, error) {
	f.checked = append(f.checked, name+" "+strings.Join(sans, ",")+" "+string(root))
	return f.status, f.checkErr
}

func (f *fakeStore) Write(name string, b *certs.Bundle, opts certs.FileOptions) error {
	f.writes = append(f.writes, opts)
	return f.writeErr
}

type fakeReloader struct {
	calls []string
	err   error
}

func (f *fakeReloader) Reload(_ context.Context, id string, r labels.Reload) error {
	f.calls = append(f.calls, "reload "+id+" "+r.String())
	return f.err
}

func (f *fakeReloader) Restart(_ context.Context, id string) error {
	f.calls = append(f.calls, "restart "+id)
	return f.err
}

func testLabels(extra map[string]string) map[string]string {
	l := map[string]string{"step.enable": "true", "step.name": "app.lab.internal", "name": "app-1", "image": "x"}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func newTest(store *fakeStore, issuer *fakeIssuer, reloader *fakeReloader) (*Daemon, *bytes.Buffer) {
	var logs bytes.Buffer
	d := New(issuer, store, reloader, slog.New(slog.NewTextHandler(&logs, nil)))
	d.now = func() time.Time { return t0 }
	return d, &logs
}

var (
	missing = certs.Status{State: certs.StateMissing, Reason: "site.crt does not exist"}
	invalid = certs.Status{State: certs.StateInvalid, Reason: "certificate expired"}
	// valid was written an hour before t0.
	valid = certs.Status{State: certs.StateValid, Modified: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}
)

func TestHandle(t *testing.T) {
	tests := []struct {
		name        string
		action      docker.Action
		eventTime   time.Time
		labels      map[string]string
		status      certs.Status
		wantIssue   bool
		wantReload  []string
		wantLog     string
		wantNoCheck bool
	}{
		{
			name: "destroy", action: docker.ActionDestroy, status: missing,
			wantLog: "keeping certificate files", wantNoCheck: true,
		},
		{
			name: "invalid labels", action: docker.ActionStart, status: missing,
			labels:  map[string]string{"step.enable": "true", "step.name": "Bad"},
			wantLog: "invalid labels, skipping container", wantNoCheck: true,
		},

		// Files valid.
		{name: "sync, valid", action: docker.ActionSync, status: valid, wantLog: "certificate is valid"},
		{name: "create, valid", action: docker.ActionCreate, eventTime: t0, status: valid, wantLog: "certificate is valid"},
		{name: "start, valid", action: docker.ActionStart, eventTime: t0, status: valid, wantLog: "certificate is valid"},

		// Files missing.
		{name: "create, missing", action: docker.ActionCreate, eventTime: t0, status: missing, wantIssue: true},
		{
			name: "start, missing", action: docker.ActionStart, eventTime: t0, status: missing, wantIssue: true,
			wantReload: []string{"restart c1"}, wantLog: "started without a certificate",
		},
		{
			name: "sync, missing", action: docker.ActionSync, status: missing, wantIssue: true,
			wantReload: []string{"restart c1"}, wantLog: "started without a certificate",
		},

		// Files invalid.
		{name: "create, invalid", action: docker.ActionCreate, eventTime: t0, status: invalid, wantIssue: true},
		{
			name: "start, invalid", action: docker.ActionStart, eventTime: t0, status: invalid, wantIssue: true,
			wantReload: []string{"restart c1"},
		},
		{
			name: "sync, invalid, default reload", action: docker.ActionSync, status: invalid, wantIssue: true,
			wantReload: []string{"reload c1 restart"}, wantLog: `reason="certificate expired"`,
		},
		{
			name: "sync, invalid, signal", action: docker.ActionSync, status: invalid, wantIssue: true,
			labels:     testLabels(map[string]string{"step.reload": "signal:SIGHUP"}),
			wantReload: []string{"reload c1 signal:SIGHUP"},
		},
		{
			name: "sync, invalid, none", action: docker.ActionSync, status: invalid, wantIssue: true,
			labels: testLabels(map[string]string{"step.reload": "none"}),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &fakeStore{status: tt.status}
			issuer := &fakeIssuer{}
			reloader := &fakeReloader{}
			d, logs := newTest(store, issuer, reloader)

			l := tt.labels
			if l == nil {
				l = testLabels(nil)
			}
			d.Handle(context.Background(), docker.Event{Action: tt.action, ID: "c1", Name: "app-1", Time: tt.eventTime, Labels: l})

			if tt.wantNoCheck != (len(store.checked) == 0) {
				t.Errorf("checked = %v, want check: %v", store.checked, !tt.wantNoCheck)
			}
			if tt.wantIssue != (len(issuer.calls) == 1) {
				t.Errorf("issue calls = %v, want issue: %v", issuer.calls, tt.wantIssue)
			}
			if tt.wantIssue && len(store.writes) != 1 {
				t.Errorf("writes = %d, want 1", len(store.writes))
			}
			if !reflect.DeepEqual(reloader.calls, tt.wantReload) {
				t.Errorf("reloader calls = %v, want %v", reloader.calls, tt.wantReload)
			}
			if !strings.Contains(logs.String(), tt.wantLog) {
				t.Errorf("logs do not contain %q:\n%s", tt.wantLog, logs)
			}
			if strings.Contains(logs.String(), "secret") {
				t.Errorf("logs contain the private key:\n%s", logs)
			}
		})
	}
}

func TestHandlePassesSettings(t *testing.T) {
	store := &fakeStore{status: missing}
	issuer := &fakeIssuer{}
	d, _ := newTest(store, issuer, &fakeReloader{})

	d.Handle(context.Background(), docker.Event{Action: docker.ActionCreate, ID: "c1", Labels: testLabels(map[string]string{
		"step.sans":     "app.lab.internal,192.168.0.110",
		"step.duration": "1h",
		"step.owner":    "999:998",
		"step.mode":     "0640",
	})})

	if want := []string{"app.lab.internal app.lab.internal,192.168.0.110 root"}; !reflect.DeepEqual(store.checked, want) {
		t.Errorf("Check() called with %v, want %v", store.checked, want)
	}
	if want := []string{"issue app.lab.internal app.lab.internal,192.168.0.110 1h0m0s"}; !reflect.DeepEqual(issuer.calls, want) {
		t.Errorf("Issue() called with %v, want %v", issuer.calls, want)
	}
	want := certs.FileOptions{Mode: 0o640, Owner: &labels.Owner{UID: 999, GID: 998}}
	if len(store.writes) != 1 || !reflect.DeepEqual(store.writes[0], want) {
		t.Errorf("Write() options = %+v, want %+v", store.writes, want)
	}
}

func TestHandleErrors(t *testing.T) {
	tests := []struct {
		name       string
		store      *fakeStore
		issuer     *fakeIssuer
		reloader   *fakeReloader
		action     docker.Action
		wantLog    string
		wantWrites int
		wantReload int
	}{
		{
			name:  "check fails",
			store: &fakeStore{checkErr: errors.New("permission denied")}, issuer: &fakeIssuer{}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot check certificate files",
		},
		{
			name:  "issue fails",
			store: &fakeStore{status: missing}, issuer: &fakeIssuer{err: errors.New("dns name not allowed")}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot issue certificate",
		},
		{
			name:  "write fails",
			store: &fakeStore{status: missing, writeErr: errors.New("disk full")}, issuer: &fakeIssuer{}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot write certificate files", wantWrites: 1,
		},
		{
			name:  "restart fails",
			store: &fakeStore{status: missing}, issuer: &fakeIssuer{}, reloader: &fakeReloader{err: errors.New("no such container")},
			action: docker.ActionStart, wantLog: "restart failed", wantWrites: 1, wantReload: 1,
		},
		{
			name:  "reload fails",
			store: &fakeStore{status: invalid}, issuer: &fakeIssuer{}, reloader: &fakeReloader{err: errors.New("exit code 1")},
			action: docker.ActionSync, wantLog: "reload failed", wantWrites: 1, wantReload: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, logs := newTest(tt.store, tt.issuer, tt.reloader)
			d.Handle(context.Background(), docker.Event{Action: tt.action, ID: "c1", Time: t0, Labels: testLabels(nil)})
			if !strings.Contains(logs.String(), tt.wantLog) || !strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("logs do not contain an error %q:\n%s", tt.wantLog, logs)
			}
			if len(tt.store.writes) != tt.wantWrites {
				t.Errorf("writes = %d, want %d", len(tt.store.writes), tt.wantWrites)
			}
			if len(tt.reloader.calls) != tt.wantReload {
				t.Errorf("reloader calls = %v, want %d", tt.reloader.calls, tt.wantReload)
			}
		})
	}
}

func TestIssuedOnCreateRestartsOnce(t *testing.T) {
	store := &fakeStore{status: missing}
	reloader := &fakeReloader{}
	d, logs := newTest(store, &fakeIssuer{}, reloader)
	ctx := context.Background()
	ev := func(a docker.Action) docker.Event {
		return docker.Event{Action: a, ID: "c1", Name: "app-1", Labels: testLabels(nil)}
	}

	// create issues the certificate; the container may already be starting.
	d.Handle(ctx, ev(docker.ActionCreate))
	if len(reloader.calls) != 0 {
		t.Fatalf("create: reloader calls = %v, want none", reloader.calls)
	}

	// The start event finds valid files and restarts the container once.
	store.status = valid
	d.Handle(ctx, ev(docker.ActionStart))
	if !reflect.DeepEqual(reloader.calls, []string{"restart c1"}) {
		t.Fatalf("start: reloader calls = %v, want one restart", reloader.calls)
	}
	if !strings.Contains(logs.String(), "restarting it once") {
		t.Errorf("logs:\n%s", logs)
	}

	// The start event of that restart (and any later start) changes nothing.
	d.Handle(ctx, ev(docker.ActionStart))
	d.Handle(ctx, ev(docker.ActionStart))
	if len(reloader.calls) != 1 {
		t.Errorf("later starts: reloader calls = %v, want still one restart", reloader.calls)
	}
}

func TestIssuedOnCreateForgottenOnDestroy(t *testing.T) {
	store := &fakeStore{status: missing}
	reloader := &fakeReloader{}
	d, _ := newTest(store, &fakeIssuer{}, reloader)
	ctx := context.Background()

	// docker create, then docker rm without starting.
	d.Handle(ctx, docker.Event{Action: docker.ActionCreate, ID: "c1", Labels: testLabels(nil)})
	d.Handle(ctx, docker.Event{Action: docker.ActionDestroy, ID: "c1"})
	if len(d.issuedOnCreate) != 0 {
		t.Errorf("issuedOnCreate = %v, want empty after destroy", d.issuedOnCreate)
	}
}

func TestIssueFailedOnCreate(t *testing.T) {
	// If issuing fails on create, the start event issues again and restarts
	// because the files are still missing.
	store := &fakeStore{status: missing}
	issuer := &fakeIssuer{err: errors.New("CA unreachable")}
	reloader := &fakeReloader{}
	d, _ := newTest(store, issuer, reloader)
	ctx := context.Background()

	d.Handle(ctx, docker.Event{Action: docker.ActionCreate, ID: "c1", Labels: testLabels(nil)})
	issuer.err = nil
	d.Handle(ctx, docker.Event{Action: docker.ActionStart, ID: "c1", Labels: testLabels(nil)})
	if len(issuer.calls) != 2 || !reflect.DeepEqual(reloader.calls, []string{"restart c1"}) {
		t.Errorf("issue calls = %v, reloader calls = %v, want 2 issues and one restart", issuer.calls, reloader.calls)
	}
}

func TestShortID(t *testing.T) {
	if got := shortID("0123456789abcdef"); got != "0123456789ab" {
		t.Errorf("shortID() = %q", got)
	}
	if got := shortID("abc"); got != "abc" {
		t.Errorf("shortID() = %q", got)
	}
}
