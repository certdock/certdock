package renew

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/docker"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/metrics"
	"github.com/certdock/certdock/internal/status"
)

// RenewTimeout limits one renewal: loading the files, getting the
// certificate and writing it. The reload has its own timeout.
const RenewTimeout = time.Minute

// Issuer gets and renews certificates. *certs.Issuer implements it.
type Issuer interface {
	Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*certs.Bundle, error)
	Renew(ctx context.Context, current *certs.Bundle) (*certs.Bundle, error)
}

// Store reads and writes certificate files. certs.Store implements it.
type Store interface {
	Load(name string) (*certs.Bundle, error)
	Write(name string, b *certs.Bundle, opts certs.FileOptions) error
}

// Reloader tells a container about new files. *docker.Reloader implements it.
type Reloader interface {
	Reload(ctx context.Context, id string, r labels.Reload) error
}

var (
	_ Issuer   = (*certs.Issuer)(nil)
	_ Issuer   = (*certs.ACMEIssuer)(nil)
	_ Store    = certs.Store{}
	_ Reloader = (*docker.Reloader)(nil)
)

// Target is a container whose certificate is kept renewed.
type Target struct {
	ID        string // full container ID
	Container string // container name, for logs
	Config    labels.Config
}

// Manager runs one renewal goroutine per container.
type Manager struct {
	// Metrics records renewals and failures. It may be nil.
	Metrics *metrics.Metrics

	// Status records the next renewal and failures. It may be nil.
	Status *status.Board

	issuer   Issuer
	store    Store
	reloader Reloader
	locks    *certs.Locks
	log      *slog.Logger
	schedule func(notBefore, notAfter, now time.Time) time.Duration

	mu   sync.Mutex
	jobs map[string]*job // by container ID
	wg   sync.WaitGroup
}

// job is one running renewal goroutine.
type job struct {
	cancel   context.CancelFunc
	done     chan struct{} // closed when the goroutine has returned
	notAfter time.Time     // expiry of the certificate it renews; guarded by Manager.mu
}

// NewManager returns a manager with no running renewals. locks must be the
// same Locks that every other writer of the certificate files uses.
func NewManager(issuer Issuer, store Store, reloader Reloader, locks *certs.Locks, log *slog.Logger) *Manager {
	return &Manager{
		issuer: issuer, store: store, reloader: reloader, locks: locks, log: log,
		schedule: NextRenewal,
		jobs:     map[string]*job{},
	}
}

// Start keeps the certificate of t renewed. The current certificate is
// valid from notBefore to notAfter.
//
// If a renewal is already running for the container and renews a
// certificate with the same expiry, Start does nothing. This is the case
// when a reload restarts the container and its start event arrives. A
// renewal for another certificate is stopped and replaced. If step.renew is
// false, Start only stops the old renewal.
//
// The renewal stops when ctx is canceled or Stop is called. Call Stop when
// the container stops: a restart reload would start it again.
func (m *Manager) Start(ctx context.Context, t Target, notBefore, notAfter time.Time) {
	log := m.logFor(t)
	if !t.Config.Renew {
		m.Stop(t.ID)
		m.Status.Scheduled(t.ID, time.Time{})
		log.Info("renewal is off (step.renew=false)")
		return
	}

	// Stop cancels only ctx. A restart reload makes the container stop, so
	// Stop is called during the reload and must not interrupt it.
	reloadCtx := ctx
	ctx, cancel := context.WithCancel(ctx)
	j := &job{cancel: cancel, done: make(chan struct{}), notAfter: notAfter}

	m.mu.Lock()
	old := m.jobs[t.ID]
	if old != nil && old.notAfter.Equal(notAfter) {
		m.mu.Unlock()
		cancel()
		log.Debug("renewal already scheduled")
		return
	}
	m.jobs[t.ID] = j
	m.mu.Unlock()

	if old != nil {
		old.cancel()
		<-old.done
	}

	m.wg.Go(func() {
		defer close(j.done)
		m.run(ctx, reloadCtx, log, t, j, notBefore, notAfter)
	})
}

// Stop stops the renewal of container id and waits until it has stopped. A
// reload in progress is finished first.
// It does nothing if no renewal is running for id.
func (m *Manager) Stop(id string) {
	m.mu.Lock()
	j := m.jobs[id]
	delete(m.jobs, id)
	m.mu.Unlock()

	if j != nil {
		j.cancel()
		<-j.done
	}
}

// Wait waits until all renewal goroutines have returned. Call it after the
// context given to Start has been canceled.
func (m *Manager) Wait() {
	m.wg.Wait()
}

// run renews the certificate of t until ctx is canceled. Reloads use
// reloadCtx.
func (m *Manager) run(ctx, reloadCtx context.Context, log *slog.Logger, t Target, j *job, notBefore, notAfter time.Time) {
	wait := m.schedule(notBefore, notAfter, time.Now())
	failures := 0

	for {
		at := time.Now().Add(wait)
		m.Status.Scheduled(t.ID, at)
		log.Info("next renewal scheduled", "in", wait.Round(time.Second), "at", at, "expires", notAfter)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}

		b, err := m.renew(ctx, log, t)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			m.Metrics.Failed(metrics.OpRenew)
			wait = Backoff(failures)
			m.Status.RenewFailed(t.ID, err)
			log.Error("renewal failed", "error", err, "attempt", failures, "retry_in", wait)
			continue
		}
		m.Status.Renewed(t.ID, b.NotAfter)
		log.Info("certificate renewed", "expires", b.NotAfter)

		// Record the new expiry before the reload, so that the start event
		// of a restart does not replace this renewal.
		m.mu.Lock()
		j.notAfter = b.NotAfter
		m.mu.Unlock()

		// The container may have stopped during the renewal.
		if ctx.Err() != nil {
			return
		}
		m.reload(reloadCtx, log, t)
		if ctx.Err() != nil {
			return
		}

		failures = 0
		notBefore, notAfter = b.NotBefore, b.NotAfter
		wait = m.schedule(notBefore, notAfter, time.Now())
	}
}

// renew gets a new certificate and writes it, while it holds the lock of
// the certificate name. It renews over mutual TLS when the current files
// can be used, and gets a new certificate otherwise.
func (m *Manager) renew(ctx context.Context, log *slog.Logger, t Target) (*certs.Bundle, error) {
	cfg := t.Config
	ctx, cancel := context.WithTimeout(ctx, RenewTimeout)
	defer cancel()

	unlock, err := m.locks.Lock(ctx, cfg.Name)
	if err != nil {
		return nil, err
	}
	defer unlock()

	var b *certs.Bundle
	current, err := m.store.Load(cfg.Name)
	if err == nil {
		b, err = m.issuer.Renew(ctx, current)
		if errors.Is(err, certs.ErrExpired) {
			log.Warn("certificate has expired, getting a new one")
			b, err = m.issuer.Issue(ctx, cfg.Name, cfg.SANs, cfg.Duration)
		}
	} else {
		log.Warn("cannot read current certificate, getting a new one", "error", err)
		b, err = m.issuer.Issue(ctx, cfg.Name, cfg.SANs, cfg.Duration)
	}
	if err != nil {
		return nil, err
	}

	if err := m.store.Write(cfg.Name, b, certs.FileOptions{Mode: cfg.Mode, Owner: cfg.Owner, Formats: cfg.Formats}); err != nil {
		return nil, err
	}
	m.Metrics.SetExpiry(t.ID, cfg.Name, b.NotAfter)
	return b, nil
}

// reload applies step.reload. A failure is logged but not retried: the new
// files are written, so renewing again would not help.
func (m *Manager) reload(ctx context.Context, log *slog.Logger, t Target) {
	r := t.Config.Reload
	if r.Kind == labels.ReloadNone {
		return
	}
	log.Info("reloading container", "reload", r.String())
	if err := m.reloader.Reload(ctx, t.ID, r); err != nil {
		m.Metrics.Failed(metrics.OpReload)
		m.Status.ReloadFailed(t.ID, "reload", err)
		log.Error("reload failed", "reload", r.String(), "error", err)
	}
}

func (m *Manager) logFor(t Target) *slog.Logger {
	id := t.ID
	if len(id) > 12 {
		id = id[:12]
	}
	return m.log.With("container", t.Container, "id", id, "name", t.Config.Name)
}
