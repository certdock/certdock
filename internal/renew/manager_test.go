package renew

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/metrics"
	"github.com/certdock/certdock/internal/status"
)

// lifetime of the fake certificates. Without jitter, they are renewed
// 20 minutes after they are issued.
const lifetime = 30 * time.Minute

type fakeIssuer struct {
	mu        sync.Mutex
	renewErrs []error // one per Renew call, nil = success; then success
	issueErrs []error
	block     bool // Renew waits until its context is done
	renews    []time.Time
	issues    []time.Time
	issueArgs []string
}

func (f *fakeIssuer) Renew(ctx context.Context, current *certs.Bundle) (*certs.Bundle, error) {
	f.mu.Lock()
	f.renews = append(f.renews, time.Now())
	block := f.block
	err := pop(&f.renewErrs)
	f.mu.Unlock()

	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return newFakeBundle(current.Key), nil
}

func (f *fakeIssuer) Issue(ctx context.Context, name string, sans []string, d time.Duration) (*certs.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issues = append(f.issues, time.Now())
	f.issueArgs = append(f.issueArgs, fmt.Sprintf("%s %v %v", name, sans, d))
	if err := pop(&f.issueErrs); err != nil {
		return nil, err
	}
	return newFakeBundle([]byte("new secret key")), nil
}

func newFakeBundle(key []byte) *certs.Bundle {
	now := time.Now()
	return &certs.Bundle{
		Cert: []byte("cert"), Key: key, Root: []byte("root"),
		NotBefore: now, NotAfter: now.Add(lifetime),
	}
}

type fakeStore struct {
	onWrite   func() // called during each write, without the lock
	mu        sync.Mutex
	loadErr   error
	writeErrs []error
	writes    []string
}

func (f *fakeStore) Load(name string) (*certs.Bundle, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return nil, f.loadErr
	}
	return newFakeBundle([]byte("secret key")), nil
}

func (f *fakeStore) Write(name string, b *certs.Bundle, opts certs.FileOptions) error {
	if f.onWrite != nil {
		f.onWrite()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := pop(&f.writeErrs); err != nil {
		return err
	}
	f.writes = append(f.writes, fmt.Sprintf("%s mode=%o owner=%d:%d", name, opts.Mode, opts.Owner.UID, opts.Owner.GID))
	return nil
}

type fakeReloader struct {
	mu       sync.Mutex
	err      error
	calls    []string
	onReload func() // called during each reload, without the lock
}

func (f *fakeReloader) Reload(ctx context.Context, id string, r labels.Reload) error {
	if f.onReload != nil {
		f.onReload()
		synctest.Wait()
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, id+" "+r.String())
	return f.err
}

// Accessors for the recorded calls. The manager's goroutines write them,
// so the test must read them under the same lock.

func (f *fakeIssuer) Renews() []time.Time { return locked(&f.mu, &f.renews) }
func (f *fakeIssuer) Issues() []time.Time { return locked(&f.mu, &f.issues) }
func (f *fakeIssuer) IssueArgs() []string { return locked(&f.mu, &f.issueArgs) }
func (f *fakeStore) Writes() []string     { return locked(&f.mu, &f.writes) }
func (f *fakeReloader) Calls() []string   { return locked(&f.mu, &f.calls) }

// locked returns a copy of *s, read while mu is held.
func locked[T any](mu *sync.Mutex, s *[]T) []T {
	mu.Lock()
	defer mu.Unlock()
	return slices.Clone(*s)
}

// pop removes and returns the first error of errs, or nil if errs is empty.
func pop(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

// syncBuffer is a bytes.Buffer that is safe to use from several goroutines.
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

type testEnv struct {
	m        *Manager
	issuer   *fakeIssuer
	store    *fakeStore
	reloader *fakeReloader
	locks    *certs.Locks
	logs     *syncBuffer
	start    time.Time
}

// newTestEnv returns a manager with fakes and no jitter. Call it inside a
// synctest bubble.
func newTestEnv() *testEnv {
	e := &testEnv{
		issuer:   &fakeIssuer{},
		store:    &fakeStore{},
		reloader: &fakeReloader{},
		locks:    &certs.Locks{},
		logs:     &syncBuffer{},
		start:    time.Now(),
	}
	log := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.m = NewManager(e.issuer, e.store, e.reloader, e.locks, log)
	e.m.schedule = func(notBefore, notAfter, now time.Time) time.Duration {
		return nextRenewal(notBefore, notAfter, now, func(int64) int64 { return 0 })
	}
	return e
}

// startTarget starts renewing a certificate issued now.
func (e *testEnv) startTarget(ctx context.Context, t Target) {
	now := time.Now()
	e.m.Start(ctx, t, now, now.Add(lifetime))
}

// advance moves the fake clock forward by d and lets all goroutines run.
func advance(d time.Duration) {
	time.Sleep(d)
	synctest.Wait()
}

// offsets returns the times as durations since start.
func offsets(start time.Time, times []time.Time) []time.Duration {
	out := make([]time.Duration, len(times))
	for i, t := range times {
		out[i] = t.Sub(start)
	}
	return out
}

const testID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func testTarget() Target {
	return Target{
		ID:        testID,
		Container: "app-1",
		Config: labels.Config{
			Name:     "app.example.internal",
			SANs:     []string{"app.example.internal", "192.0.2.10"},
			Duration: lifetime,
			Owner:    &labels.Owner{UID: 999, GID: 998},
			Mode:     0o640,
			Renew:    true,
			Reload:   labels.Reload{Kind: labels.ReloadSignal, Signal: "SIGHUP"},
		},
	}
}

func TestManagerRenewsOnSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())

		advance(20*time.Minute - time.Second)
		if n := len(e.issuer.Renews()); n != 0 {
			t.Fatalf("%d renewals before the renewal time, want 0", n)
		}

		advance(time.Second + 20*time.Minute + 20*time.Minute)
		want := []time.Duration{20 * time.Minute, 40 * time.Minute, 60 * time.Minute}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if n := len(e.issuer.Issues()); n != 0 {
			t.Errorf("%d new certificates, want 0", n)
		}

		wantWrite := "app.example.internal mode=640 owner=999:998"
		if len(e.store.Writes()) != 3 || e.store.Writes()[0] != wantWrite {
			t.Errorf("writes = %q, want 3 times %q", e.store.Writes(), wantWrite)
		}
		wantReload := testID + " signal:SIGHUP"
		if len(e.reloader.Calls()) != 3 || e.reloader.Calls()[0] != wantReload {
			t.Errorf("reloads = %q, want 3 times %q", e.reloader.Calls(), wantReload)
		}

		logs := e.logs.String()
		for _, want := range []string{"certificate renewed", "next renewal scheduled", "container=app-1", "id=0123456789ab"} {
			if !strings.Contains(logs, want) {
				t.Errorf("logs do not contain %q:\n%s", want, logs)
			}
		}
		if strings.Contains(logs, "secret") {
			t.Errorf("logs contain key material:\n%s", logs)
		}
	})
}

func TestManagerRetriesWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		fail := errors.New("CA unavailable")
		e.issuer.renewErrs = []error{fail, fail, fail}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(time.Hour)

		// 20m, then 30s, 1m and 2m later; the next one 20m after success.
		m := time.Minute
		want := []time.Duration{20 * m, 20*m + 30*time.Second, 21*m + 30*time.Second, 23*m + 30*time.Second, 43*m + 30*time.Second}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if n := len(e.store.Writes()); n != 2 {
			t.Errorf("%d writes, want 2", n)
		}
		if n := len(e.reloader.Calls()); n != 2 {
			t.Errorf("%d reloads, want 2", n)
		}
		if logs := e.logs.String(); !strings.Contains(logs, `"CA unavailable" attempt=3 retry_in=2m0s`) {
			t.Errorf("logs do not show the third failure:\n%s", logs)
		}
	})
}

func TestManagerTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.issuer.block = true
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(22 * time.Minute)

		want := []time.Duration{20 * time.Minute, 20*time.Minute + RenewTimeout + 30*time.Second}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if !strings.Contains(e.logs.String(), "context deadline exceeded") {
			t.Errorf("logs do not show the timeout:\n%s", e.logs.String())
		}
	})
}

func TestManagerIssuesNewCertificate(t *testing.T) {
	tests := []struct {
		name      string
		setup     func(e *testEnv)
		wantRenew int
		wantLog   string
	}{
		{
			name: "certificate expired",
			setup: func(e *testEnv) {
				e.issuer.renewErrs = []error{fmt.Errorf("renew app.example.internal: %w", certs.ErrExpired)}
			},
			wantRenew: 1,
			wantLog:   "certificate has expired, getting a new one",
		},
		{
			name:      "files missing",
			setup:     func(e *testEnv) { e.store.loadErr = fmt.Errorf("load: %w", fs.ErrNotExist) },
			wantRenew: 0,
			wantLog:   "cannot read current certificate, getting a new one",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTestEnv()
				tt.setup(e)
				ctx, cancel := context.WithCancel(context.Background())
				defer func() { cancel(); e.m.Wait() }()

				e.startTarget(ctx, testTarget())
				advance(20 * time.Minute)

				if n := len(e.issuer.Renews()); n != tt.wantRenew {
					t.Errorf("%d renewals, want %d", n, tt.wantRenew)
				}
				want := []string{"app.example.internal [app.example.internal 192.0.2.10] 30m0s"}
				if !slices.Equal(e.issuer.IssueArgs(), want) {
					t.Errorf("issued %q, want %q", e.issuer.IssueArgs(), want)
				}
				if len(e.store.Writes()) != 1 || len(e.reloader.Calls()) != 1 {
					t.Errorf("writes %d, reloads %d; want 1 and 1", len(e.store.Writes()), len(e.reloader.Calls()))
				}
				if !strings.Contains(e.logs.String(), tt.wantLog) {
					t.Errorf("logs do not contain %q:\n%s", tt.wantLog, e.logs.String())
				}
			})
		})
	}
}

func TestManagerIssueFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.store.loadErr = fs.ErrNotExist
		e.issuer.issueErrs = []error{errors.New("policy denied")}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(20*time.Minute + 30*time.Second)

		want := []time.Duration{20 * time.Minute, 20*time.Minute + 30*time.Second}
		if got := offsets(e.start, e.issuer.Issues()); !slices.Equal(got, want) {
			t.Errorf("issues at %v, want %v", got, want)
		}
		if n := len(e.store.Writes()); n != 1 {
			t.Errorf("%d writes, want 1", n)
		}
	})
}

func TestManagerWriteFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.store.writeErrs = []error{errors.New("disk full")}
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(21 * time.Minute)

		want := []time.Duration{20 * time.Minute, 20*time.Minute + 30*time.Second}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if n := len(e.reloader.Calls()); n != 1 {
			t.Errorf("%d reloads, want 1 (only after the successful write)", n)
		}
	})
}

func TestManagerReloadFailsIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.reloader.err = errors.New("no such container")
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(30 * time.Minute)

		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, []time.Duration{20 * time.Minute}) {
			t.Errorf("renewals at %v, want only 20m", got)
		}
		if !strings.Contains(e.logs.String(), "reload failed") {
			t.Errorf("logs do not contain the reload error:\n%s", e.logs.String())
		}
	})
}

func TestManagerReloadNone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		target := testTarget()
		target.Config.Reload = labels.Reload{Kind: labels.ReloadNone}
		e.startTarget(ctx, target)
		advance(20 * time.Minute)

		if len(e.store.Writes()) != 1 || len(e.reloader.Calls()) != 0 {
			t.Errorf("writes %d, reloads %d; want 1 and 0", len(e.store.Writes()), len(e.reloader.Calls()))
		}
	})
}

func TestManagerRenewOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(10 * time.Minute)

		// The labels changed to step.renew=false: the running renewal stops.
		off := testTarget()
		off.Config.Renew = false
		e.startTarget(ctx, off)
		advance(48 * time.Hour)

		if n := len(e.issuer.Renews()) + len(e.issuer.Issues()); n != 0 {
			t.Errorf("%d renewals, want 0", n)
		}
		if !strings.Contains(e.logs.String(), "renewal is off") {
			t.Errorf("logs do not say that renewal is off:\n%s", e.logs.String())
		}
	})
}

func TestManagerStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(10 * time.Minute)
		e.m.Stop(testID)
		e.m.Stop(testID) // a second Stop does nothing
		e.m.Stop("unknown")
		advance(48 * time.Hour)

		if n := len(e.issuer.Renews()); n != 0 {
			t.Errorf("%d renewals after Stop, want 0", n)
		}
	})
}

func TestManagerStartReplaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(5 * time.Minute)
		e.startTarget(ctx, testTarget()) // for example after a new certificate
		advance(21 * time.Minute)

		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, []time.Duration{25 * time.Minute}) {
			t.Errorf("renewals at %v, want only 25m", got)
		}
	})
}

func TestManagerSeveralContainers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		a, b := testTarget(), testTarget()
		b.ID, b.Container, b.Config.Name = "b"+testID[1:], "other-1", "other.example.internal"
		e.startTarget(ctx, a)
		advance(10 * time.Minute)
		e.startTarget(ctx, b)
		advance(20 * time.Minute)

		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, []time.Duration{20 * time.Minute, 30 * time.Minute}) {
			t.Errorf("renewals at %v, want 20m and 30m", got)
		}
	})
}

func TestManagerCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())

		e.startTarget(ctx, testTarget())
		advance(time.Minute)
		cancel()
		e.m.Wait() // returns once the goroutine has stopped
		advance(time.Hour)

		if n := len(e.issuer.Renews()); n != 0 {
			t.Errorf("%d renewals after cancel, want 0", n)
		}
	})
}

func TestManagerStartSameCertificateKeepsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		notBefore, notAfter := e.start, e.start.Add(lifetime)
		e.m.Start(ctx, testTarget(), notBefore, notAfter)
		advance(5 * time.Minute)
		// For example a sync after Docker reconnected: same certificate.
		e.m.Start(ctx, testTarget(), notBefore, notAfter)
		advance(16 * time.Minute)

		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, []time.Duration{20 * time.Minute}) {
			t.Errorf("renewals at %v, want only 20m", got)
		}
		if n := strings.Count(e.logs.String(), "next renewal scheduled"); n != 2 {
			t.Errorf("%d schedules logged, want 2 (start and after the renewal)", n)
		}
	})
}

func TestManagerRestartReloadKeepsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		target := testTarget()
		target.Config.Reload = labels.Reload{Kind: labels.ReloadRestart}

		// The restart causes a start event. The daemon then finds the new
		// certificate and calls Start with its expiry, while the reload is
		// still running.
		e.reloader.onReload = func() {
			now := time.Now()
			go e.m.Start(ctx, target, now, now.Add(lifetime))
		}
		e.startTarget(ctx, target)
		advance(41 * time.Minute)

		want := []time.Duration{20 * time.Minute, 40 * time.Minute}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if strings.Contains(e.logs.String(), "reload failed") {
			t.Errorf("the reload was canceled:\n%s", e.logs.String())
		}
	})
}

// A restart makes Docker send die and start events while the reload is
// still running. The restart must finish, and renewal must continue.
func TestManagerStopDuringReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.reloader.onReload = func() {
			notBefore := time.Now()
			go func() {
				e.m.Stop(testID)
				e.m.Start(ctx, testTarget(), notBefore, notBefore.Add(lifetime))
			}()
		}
		e.startTarget(ctx, testTarget())
		advance(41 * time.Minute)

		want := []time.Duration{20 * time.Minute, 40 * time.Minute}
		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, want) {
			t.Errorf("renewals at %v, want %v", got, want)
		}
		if n := len(e.reloader.Calls()); n != 2 || strings.Contains(e.logs.String(), "reload failed") {
			t.Errorf("%d reloads finished, want 2:\n%s", n, e.logs.String())
		}
	})
}

// A container that stops during its renewal must not be reloaded: a restart
// would start it again.
func TestManagerStopDuringRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.store.onWrite = func() {
			go e.m.Stop(testID)
			synctest.Wait()
		}
		e.startTarget(ctx, testTarget())
		advance(time.Hour)

		if w, r := len(e.store.Writes()), len(e.reloader.Calls()); w != 1 || r != 0 {
			t.Errorf("%d writes and %d reloads, want 1 and 0", w, r)
		}
	})
}

func TestManagerWaitsForLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(19 * time.Minute)
		// Another task (the daemon) works on the same files.
		unlock, err := e.locks.Lock(ctx, "app.example.internal")
		if err != nil {
			t.Fatal(err)
		}
		advance(5 * time.Minute)
		if n := len(e.issuer.Renews()); n != 0 {
			t.Fatalf("%d renewals while the files were locked, want 0", n)
		}
		unlock()
		synctest.Wait()

		if got := offsets(e.start, e.issuer.Renews()); !slices.Equal(got, []time.Duration{24 * time.Minute}) {
			t.Errorf("renewals at %v, want 24m (when the lock was freed)", got)
		}
	})
}

func TestManagerMetrics(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.m.Metrics = metrics.New()
		e.issuer.renewErrs = []error{errors.New("CA unavailable")}
		e.reloader.err = errors.New("no such container")
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		e.startTarget(ctx, testTarget())
		advance(30 * time.Minute)

		rec := httptest.NewRecorder()
		e.m.Metrics.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
		for _, want := range []string{
			`certdock_certificate_expiration_timestamp_seconds{name="app.example.internal"}`,
			`certdock_failures_total{operation="renew"} 1`,
			`certdock_failures_total{operation="reload"} 1`,
		} {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("metrics do not contain %q", want)
			}
		}
	})
}

func TestManagerStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEnv()
		e.issuer.renewErrs = []error{errors.New("CA unavailable")}
		e.reloader.err = errors.New("no such container")
		board := status.New()
		e.m.Status = board
		ctx, cancel := context.WithCancel(context.Background())
		defer func() { cancel(); e.m.Wait() }()

		target := testTarget()
		item := func() status.Item {
			t.Helper()
			items := board.Snapshot()
			if len(items) != 1 {
				t.Fatalf("status = %+v", items)
			}
			return items[0]
		}
		board.Certificate(target.ID, target.Container, target.Config, e.start.Add(lifetime), true)
		e.startTarget(ctx, target)
		synctest.Wait()
		if it := item(); !it.NextRenewal.Equal(e.start.Add(20 * time.Minute)) {
			t.Errorf("next renewal = %v, want in 20m", it.NextRenewal)
		}

		advance(20 * time.Minute)
		if it := item(); it.State != status.StateFailing || it.Error != "renew: CA unavailable" || it.Failures != 1 ||
			!it.NextRenewal.Equal(e.start.Add(20*time.Minute+30*time.Second)) {
			t.Errorf("after a failed renewal: %+v", it)
		}

		advance(30 * time.Second)
		renewedAt := e.start.Add(20*time.Minute + 30*time.Second)
		if it := item(); it.State != status.StateOK || it.Failures != 0 || it.Error != "reload: no such container" ||
			!it.Expires.Equal(renewedAt.Add(lifetime)) || !it.NextRenewal.Equal(renewedAt.Add(20*time.Minute)) {
			t.Errorf("after a renewal with a failed reload: %+v", it)
		}

		target.Config.Renew = false
		e.m.Start(ctx, target, e.start, e.start.Add(lifetime))
		if it := item(); !it.NextRenewal.IsZero() {
			t.Errorf("next renewal with step.renew=false = %v, want none", it.NextRenewal)
		}
	})
}
