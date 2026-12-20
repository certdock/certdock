package daemon

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"maps"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/docker"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/metrics"
	"github.com/certdock/certdock/internal/renew"
	"github.com/certdock/certdock/internal/status"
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

func (f *fakeStore) Check(name string, sans []string, duration time.Duration, formats []labels.Format, root []byte, now time.Time) (certs.Status, error) {
	check := name + " " + strings.Join(sans, ",") + " " + duration.String() + " " + string(root)
	for _, ft := range formats {
		check += " " + string(ft)
	}
	f.checked = append(f.checked, check)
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

type fakeRenewer struct {
	starts []string
	stops  []string
}

func (f *fakeRenewer) Start(_ context.Context, t renew.Target, notBefore, notAfter time.Time) {
	f.starts = append(f.starts, t.ID+" "+t.Container+" "+t.Config.Name+" until "+notAfter.Format(time.TimeOnly))
}

func (f *fakeRenewer) Stop(id string) {
	f.stops = append(f.stops, id)
}

func renewerOf(d *Daemon) *fakeRenewer { return d.renewer.(*fakeRenewer) }

func testLabels(extra map[string]string) map[string]string {
	l := map[string]string{"step.enable": "true", "step.name": "app.example.internal", "name": "app-1", "image": "x"}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func newTest(store *fakeStore, issuer *fakeIssuer, reloader *fakeReloader) (*Daemon, *bytes.Buffer) {
	var logs bytes.Buffer
	d := New(issuer, store, reloader, &fakeRenewer{}, &certs.Locks{}, slog.New(slog.NewTextHandler(&logs, nil)))
	d.now = func() time.Time { return t0 }
	d.restartDelay = 0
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

		{
			name: "die", action: docker.ActionDie, status: missing,
			wantLog: "no renewal until it starts", wantNoCheck: true,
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

			r := renewerOf(d)
			var wantStarts, wantStops []string
			switch {
			case tt.action == docker.ActionDestroy || tt.action == docker.ActionDie:
				wantStops = []string{"c1"}
			case tt.action == docker.ActionCreate: // renewed from the start event on
			case tt.wantIssue:
				wantStarts = []string{"c1 app-1 app.example.internal until 12:00:00"} // new certificate, t0 + 24h
			case !tt.wantNoCheck:
				wantStarts = []string{"c1 app-1 app.example.internal until 13:00:00"} // valid certificate, t0 + 1h
			}
			if !slices.Equal(r.starts, wantStarts) || !slices.Equal(r.stops, wantStops) {
				t.Errorf("renewal starts %q, stops %q; want %q, %q", r.starts, r.stops, wantStarts, wantStops)
			}
		})
	}
}

func TestHandlePassesSettings(t *testing.T) {
	store := &fakeStore{status: missing}
	issuer := &fakeIssuer{}
	d, _ := newTest(store, issuer, &fakeReloader{})

	d.Handle(context.Background(), docker.Event{Action: docker.ActionCreate, ID: "c1", Labels: testLabels(map[string]string{
		"step.sans":     "app.example.internal,192.0.2.10",
		"step.duration": "1h",
		"step.owner":    "999:998",
		"step.mode":     "0640",
		"step.format":   "p12,combined",
	})})

	if want := []string{"app.example.internal app.example.internal,192.0.2.10 1h0m0s root combined p12"}; !reflect.DeepEqual(store.checked, want) {
		t.Errorf("Check() called with %v, want %v", store.checked, want)
	}
	if want := []string{"issue app.example.internal app.example.internal,192.0.2.10 1h0m0s"}; !reflect.DeepEqual(issuer.calls, want) {
		t.Errorf("Issue() called with %v, want %v", issuer.calls, want)
	}
	want := certs.FileOptions{Mode: 0o640, Owner: &labels.Owner{UID: 999, GID: 998},
		Formats: []labels.Format{labels.FormatCombined, labels.FormatP12}}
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
		wantStart  bool
		wantFailed string
		wantError  string
	}{
		{
			name:  "check fails",
			store: &fakeStore{checkErr: errors.New("permission denied")}, issuer: &fakeIssuer{}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot check certificate files", wantFailed: "issue",
			wantError: "check: permission denied",
		},
		{
			name:  "issue fails",
			store: &fakeStore{status: missing}, issuer: &fakeIssuer{err: errors.New("dns name not allowed")}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot issue certificate", wantFailed: "issue",
			wantError: "issue: dns name not allowed",
		},
		{
			name:  "write fails",
			store: &fakeStore{status: missing, writeErr: errors.New("disk full")}, issuer: &fakeIssuer{}, reloader: &fakeReloader{},
			action: docker.ActionSync, wantLog: "cannot write certificate files", wantWrites: 1, wantFailed: "issue",
			wantError: "write: disk full",
		},
		{
			name:  "restart fails",
			store: &fakeStore{status: missing}, issuer: &fakeIssuer{}, reloader: &fakeReloader{err: errors.New("no such container")},
			action: docker.ActionStart, wantLog: "restart failed", wantWrites: 1, wantReload: 1, wantStart: true, wantFailed: "reload",
			wantError: "restart: no such container",
		},
		{
			name:  "reload fails",
			store: &fakeStore{status: invalid}, issuer: &fakeIssuer{}, reloader: &fakeReloader{err: errors.New("exit code 1")},
			action: docker.ActionSync, wantLog: "reload failed", wantWrites: 1, wantReload: 1, wantStart: true, wantFailed: "reload",
			wantError: "reload: exit code 1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, logs := newTest(tt.store, tt.issuer, tt.reloader)
			d.Metrics = metrics.New()
			d.Status = status.New()
			retry := d.Handle(context.Background(), docker.Event{Action: tt.action, ID: "c1", Time: t0, Labels: testLabels(nil)})
			if items := d.Status.Snapshot(); len(items) != 1 || items[0].Error != tt.wantError {
				t.Errorf("status = %+v, want error %q", items, tt.wantError)
			} else if wantState := tt.wantFailed == "issue"; (items[0].State == status.StateFailing) != wantState {
				t.Errorf("status state = %s, want failing: %v", items[0].State, wantState)
			}
			if want := tt.wantFailed == "issue"; retry != want {
				t.Errorf("Handle() = %v, want %v", retry, want)
			}
			if want := `certdock_failures_total{operation="` + tt.wantFailed + `"} 1`; !strings.Contains(scrape(d.Metrics), want) {
				t.Errorf("metrics do not contain %q", want)
			}
			if !strings.Contains(logs.String(), tt.wantLog) || !strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("logs do not contain an error %q:\n%s", tt.wantLog, logs)
			}
			if len(tt.store.writes) != tt.wantWrites {
				t.Errorf("writes = %d, want %d", len(tt.store.writes), tt.wantWrites)
			}
			if len(tt.reloader.calls) != tt.wantReload {
				t.Errorf("reloader calls = %v, want %d", tt.reloader.calls, tt.wantReload)
			}
			if started := len(renewerOf(d).starts) == 1; started != tt.wantStart {
				t.Errorf("renewal starts = %q, want start: %v", renewerOf(d).starts, tt.wantStart)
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

func TestHandleExecOff(t *testing.T) {
	execLabels := testLabels(map[string]string{"step.reload": "exec:nginx -s reload"})
	ev := docker.Event{Action: docker.ActionSync, ID: "c1", Labels: execLabels}

	store := &fakeStore{status: missing}
	issuer := &fakeIssuer{}
	d, logs := newTest(store, issuer, &fakeReloader{})
	d.Handle(context.Background(), ev)

	if len(store.checked) != 0 || len(issuer.calls) != 0 || len(renewerOf(d).starts) != 0 {
		t.Errorf("checked %v, issued %v, renewals %v; want none", store.checked, issuer.calls, renewerOf(d).starts)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), "CERTDOCK_ALLOW_EXEC=false") {
		t.Errorf("logs:\n%s", logs)
	}

	// With exec allowed, the container is handled.
	store = &fakeStore{status: invalid}
	reloader := &fakeReloader{}
	d, _ = newTest(store, &fakeIssuer{}, reloader)
	d.AllowExec = true
	d.Handle(context.Background(), ev)
	if want := []string{"reload c1 exec:nginx -s reload"}; !reflect.DeepEqual(reloader.calls, want) {
		t.Errorf("reloader calls = %v, want %v", reloader.calls, want)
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

func TestHandleWaitsForLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &fakeStore{status: valid}
		d, _ := newTest(store, &fakeIssuer{}, &fakeReloader{})
		unlock, err := d.locks.Lock(context.Background(), "app.example.internal")
		if err != nil {
			t.Fatal(err)
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			d.Handle(context.Background(), docker.Event{Action: docker.ActionSync, ID: "c1", Labels: testLabels(nil)})
		}()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("Handle did not wait for the lock")
		default:
		}

		unlock()
		<-done
		if len(store.checked) != 1 {
			t.Errorf("checked %d times, want 1", len(store.checked))
		}
	})
}

func TestHandleCanceledWhileWaitingForLock(t *testing.T) {
	store := &fakeStore{status: missing}
	d, logs := newTest(store, &fakeIssuer{}, &fakeReloader{})
	unlock, err := d.locks.Lock(context.Background(), "app.example.internal")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.Handle(ctx, docker.Event{Action: docker.ActionSync, ID: "c1", Labels: testLabels(nil)})

	if len(store.checked) != 0 || len(renewerOf(d).starts) != 0 {
		t.Errorf("checked %v, renewal starts %v; want none", store.checked, renewerOf(d).starts)
	}
	if !strings.Contains(logs.String(), "stopped while waiting") {
		t.Errorf("logs:\n%s", logs)
	}
}

// recordingHandler replaces Handle in Dispatch tests. Events of container
// "slow" wait until release is closed.
type recordingHandler struct {
	mu      sync.Mutex
	handled []string
	release chan struct{}
}

func (h *recordingHandler) handle(ctx context.Context, ev docker.Event) bool {
	if ev.ID == "slow" {
		<-h.release
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.handled = append(h.handled, ev.ID+" "+string(ev.Action))
	return false
}

func (h *recordingHandler) list() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.handled)
}

func TestDispatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newTest(&fakeStore{}, &fakeIssuer{}, &fakeReloader{})
		h := &recordingHandler{release: make(chan struct{})}
		d.handle = h.handle
		ctx := context.Background()
		ev := func(id string, a docker.Action) docker.Event { return docker.Event{ID: id, Action: a} }

		d.Dispatch(ctx, ev("slow", docker.ActionCreate))
		d.Dispatch(ctx, ev("slow", docker.ActionStart))
		d.Dispatch(ctx, ev("fast", docker.ActionCreate))
		d.Dispatch(ctx, ev("fast", docker.ActionStart))
		synctest.Wait()

		// The slow container does not delay the other one.
		if got, want := h.list(), []string{"fast create", "fast start"}; !slices.Equal(got, want) {
			t.Errorf("handled %q while slow was blocked, want %q", got, want)
		}

		close(h.release)
		d.Wait()

		// The events of each container are handled in order.
		want := []string{"fast create", "fast start", "slow create", "slow start"}
		if got := h.list(); !slices.Equal(got, want) {
			t.Errorf("handled %q, want %q", got, want)
		}
		if len(d.queues) != 0 {
			t.Errorf("queues = %v, want none left", d.queues)
		}

		// A container gets a new worker after its queue was emptied.
		d.Dispatch(ctx, ev("fast", docker.ActionDestroy))
		d.Wait()
		if got := h.list(); got[len(got)-1] != "fast destroy" {
			t.Errorf("last handled %q, want fast destroy", got[len(got)-1])
		}
	})
}

func TestDispatchDropsQueuedEventsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newTest(&fakeStore{}, &fakeIssuer{}, &fakeReloader{})
		h := &recordingHandler{release: make(chan struct{})}
		d.handle = h.handle
		ctx, cancel := context.WithCancel(context.Background())

		d.Dispatch(ctx, docker.Event{ID: "slow", Action: docker.ActionCreate})
		d.Dispatch(ctx, docker.Event{ID: "slow", Action: docker.ActionStart})
		synctest.Wait()
		cancel()
		close(h.release)
		d.Wait()

		if got, want := h.list(), []string{"slow create"}; !slices.Equal(got, want) {
			t.Errorf("handled %q, want %q (start dropped)", got, want)
		}
	})
}

func TestDispatchRetries(t *testing.T) {
	const s = time.Second
	tests := []struct {
		name string
		fail int // the first calls that fail
		// events are dispatched at these times after the start
		events map[time.Duration]docker.Action
		want   []string
	}{
		{
			name: "until it succeeds", fail: 3,
			events: map[time.Duration]docker.Action{0: docker.ActionStart},
			want:   []string{"0s start", "30s start", "1m30s start", "3m30s start"},
		},
		{
			name: "a newer event replaces it", fail: 2,
			events: map[time.Duration]docker.Action{0: docker.ActionCreate, 10 * s: docker.ActionStart},
			want:   []string{"0s create", "10s start", "1m10s start"},
		},
		{
			name: "not after the container stopped", fail: 1,
			events: map[time.Duration]docker.Action{0: docker.ActionStart, 10 * s: docker.ActionDie},
			want:   []string{"0s start", "10s die"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d, _ := newTest(&fakeStore{}, &fakeIssuer{}, &fakeReloader{})
				start := time.Now()
				var got []string
				d.handle = func(_ context.Context, ev docker.Event) bool {
					got = append(got, time.Since(start).String()+" "+string(ev.Action))
					return len(got) <= tt.fail
				}
				for _, at := range slices.Sorted(maps.Keys(tt.events)) {
					time.Sleep(at - time.Since(start))
					d.Dispatch(t.Context(), docker.Event{ID: "c1", Action: tt.events[at]})
					synctest.Wait()
				}
				d.Wait()
				if !slices.Equal(got, tt.want) {
					t.Errorf("handled %q, want %q", got, tt.want)
				}
				if len(d.queues) != 0 {
					t.Errorf("queues = %v, want none left", d.queues)
				}
			})
		})
	}
}

func TestDispatchCancelWhileWaitingToRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, _ := newTest(&fakeStore{}, &fakeIssuer{}, &fakeReloader{})
		calls := 0
		d.handle = func(context.Context, docker.Event) bool { calls++; return true }
		ctx, cancel := context.WithCancel(t.Context())
		d.Dispatch(ctx, docker.Event{ID: "c1", Action: docker.ActionStart})
		synctest.Wait()
		cancel()
		d.Wait()
		if calls != 1 {
			t.Errorf("handled %d times, want 1", calls)
		}
	})
}

// scrape returns the metrics as Prometheus reads them.
func scrape(m *metrics.Metrics) string {
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	return rec.Body.String()
}

func TestExpiryMetric(t *testing.T) {
	const series = "certdock_certificate_expiration_timestamp_seconds{"
	valid := certs.Status{State: certs.StateValid, NotBefore: t0, NotAfter: t0.Add(time.Hour)}
	for name, status := range map[string]certs.Status{"valid": valid, "issued": missing} {
		t.Run(name, func(t *testing.T) {
			d, _ := newTest(&fakeStore{status: status}, &fakeIssuer{}, &fakeReloader{})
			d.Metrics = metrics.New()

			// Without renewal, the expiry matters most.
			l := testLabels(map[string]string{labels.KeyRenew: "false"})
			for _, step := range []struct {
				action docker.Action
				want   bool
			}{
				{docker.ActionCreate, false}, {docker.ActionStart, true}, {docker.ActionDie, false},
				{docker.ActionStart, true}, {docker.ActionDestroy, false},
			} {
				d.Handle(t.Context(), docker.Event{Action: step.action, ID: "c1", Labels: l})
				if got := strings.Contains(scrape(d.Metrics), series); got != step.want {
					t.Errorf("after %s: expiry reported = %v, want %v", step.action, got, step.want)
				}
			}
		})
	}
}

func TestStatusBoard(t *testing.T) {
	d, _ := newTest(&fakeStore{status: valid}, &fakeIssuer{}, &fakeReloader{})
	d.Status = status.New()
	state := func() status.State {
		t.Helper()
		items := d.Status.Snapshot()
		if len(items) == 0 {
			return ""
		}
		if len(items) > 1 || items[0].Container != "app-1" || items[0].Name != "app.example.internal" {
			t.Fatalf("status = %+v", items)
		}
		return items[0].State
	}

	for _, step := range []struct {
		action docker.Action
		want   status.State
	}{
		{docker.ActionCreate, status.StateCreated}, {docker.ActionStart, status.StateOK},
		{docker.ActionDie, status.StateStopped}, {docker.ActionSync, status.StateOK}, {docker.ActionDestroy, ""},
	} {
		d.Handle(t.Context(), docker.Event{Action: step.action, ID: "c1", Name: "app-1", Labels: testLabels(nil)})
		if got := state(); got != step.want {
			t.Errorf("after %s: state = %q, want %q", step.action, got, step.want)
		}
	}

	for _, l := range []map[string]string{
		testLabels(map[string]string{labels.KeyDuration: "1s"}),
		testLabels(map[string]string{labels.KeyReload: "exec:nginx -s reload"}),
	} {
		d.Handle(t.Context(), docker.Event{Action: docker.ActionStart, ID: "c1", Name: "app-1", Labels: l})
		items := d.Status.Snapshot()
		if got := state(); got != status.StateSkipped || !strings.HasPrefix(items[0].Error, "labels: ") {
			t.Errorf("invalid labels %v: status = %+v", l, items)
		}
	}
}

func TestHandleDefaultName(t *testing.T) {
	issuer := &fakeIssuer{}
	d, logs := newTest(&fakeStore{status: missing}, issuer, &fakeReloader{})
	l := map[string]string{labels.KeyEnable: "true", labels.KeyComposeService: "web"}

	d.Handle(t.Context(), docker.Event{Action: docker.ActionStart, ID: "c1", Name: "app-web-1", Labels: l})
	if len(issuer.calls) != 0 || !strings.Contains(logs.String(), "step.name is required") {
		t.Errorf("without a domain: issues = %q, logs:\n%s", issuer.calls, logs)
	}

	d.Labels = labels.Options{Domain: "example.internal"}
	d.Handle(t.Context(), docker.Event{Action: docker.ActionStart, ID: "c1", Name: "app-web-1", Labels: l})
	if want := []string{"issue web.example.internal web.example.internal 0s"}; !slices.Equal(issuer.calls, want) {
		t.Errorf("with a domain: issues = %q, want %q", issuer.calls, want)
	}
}

func TestHandleNotManaged(t *testing.T) {
	issuer := &fakeIssuer{}
	store := &fakeStore{status: missing}
	d, logs := newTest(store, issuer, &fakeReloader{})
	d.Labels = labels.Options{Domain: "example.internal", EnableProjects: []string{"media"}}

	l := map[string]string{labels.KeyComposeProject: "media", labels.KeyComposeService: "db", labels.KeyEnable: "false"}
	if d.Handle(t.Context(), docker.Event{Action: docker.ActionStart, ID: "c1", Labels: l}) {
		t.Error("Handle() = true, want no retry")
	}
	if len(store.checked) != 0 || strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("checks = %q, logs:\n%s", store.checked, logs)
	}

	delete(l, labels.KeyEnable)
	d.Handle(t.Context(), docker.Event{Action: docker.ActionStart, ID: "c1", Labels: l})
	if want := []string{"issue db.example.internal db.example.internal 0s"}; !slices.Equal(issuer.calls, want) {
		t.Errorf("issues = %q, want %q", issuer.calls, want)
	}
}

// timedReloader records when each restart happens. Use it in a synctest
// bubble, where time.Since(start) is exact.
type timedReloader struct {
	start time.Time
	mu    sync.Mutex
	calls []string
}

func (f *timedReloader) Reload(_ context.Context, id string, r labels.Reload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, time.Since(f.start).String()+" reload "+id)
	return nil
}

func (f *timedReloader) Restart(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, time.Since(f.start).String()+" restart "+id)
	return nil
}

func TestRestartDelay(t *testing.T) {
	const s = time.Second
	tests := []struct {
		name   string
		status certs.Status
		events map[time.Duration]docker.Action // dispatched at these times after the start
		cancel time.Duration                   // cancel the context then, if not 0
		want   []string
		log    string
	}{
		{
			name: "start without certificate", status: missing,
			events: map[time.Duration]docker.Action{0: docker.ActionStart},
			want:   []string{"2s restart c1"},
		},
		{
			name: "issued on create", status: missing,
			events: map[time.Duration]docker.Action{0: docker.ActionCreate, s / 2: docker.ActionStart},
			want:   []string{"2.5s restart c1"},
		},
		{
			name: "sync of a running container is not delayed", status: missing,
			events: map[time.Duration]docker.Action{0: docker.ActionSync},
			want:   []string{"0s restart c1"},
		},
		{
			name: "stopped while waiting", status: missing,
			events: map[time.Duration]docker.Action{0: docker.ActionStart, s: docker.ActionDie},
			want:   nil,
			log:    "container changed while waiting to restart it, not restarting",
		},
		{
			name: "canceled while waiting", status: missing,
			events: map[time.Duration]docker.Action{0: docker.ActionStart},
			cancel: s,
			want:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				reloader := &timedReloader{start: start}
				var logs syncBuffer
				store := &fakeStore{status: tt.status}
				d := New(&fakeIssuer{}, store, reloader, &fakeRenewer{}, &certs.Locks{}, slog.New(slog.NewTextHandler(&logs, nil)))
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tt.cancel > 0 {
					time.AfterFunc(tt.cancel, cancel)
				}

				for _, at := range slices.Sorted(maps.Keys(tt.events)) {
					time.Sleep(at - time.Since(start))
					d.Dispatch(ctx, docker.Event{ID: "c1", Name: "app-1", Action: tt.events[at], Labels: testLabels(nil)})
					synctest.Wait()
					// The certificate exists after the first event.
					store.status = valid
				}
				time.Sleep(10 * s)
				d.Wait()

				reloader.mu.Lock()
				defer reloader.mu.Unlock()
				if !slices.Equal(reloader.calls, tt.want) {
					t.Errorf("reloads = %q, want %q", reloader.calls, tt.want)
				}
				if !strings.Contains(logs.String(), tt.log) {
					t.Errorf("logs do not contain %q:\n%s", tt.log, logs.String())
				}
			})
		})
	}
}

// syncBuffer is a bytes.Buffer that several goroutines can write.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
