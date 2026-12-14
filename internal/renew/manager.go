package renew

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/llewis1234/certdock/internal/certs"
	"github.com/llewis1234/certdock/internal/docker"
	"github.com/llewis1234/certdock/internal/labels"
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
	issuer   Issuer
	store    Store
	reloader Reloader
	log      *slog.Logger
	schedule func(notBefore, notAfter, now time.Time) time.Duration

	mu   sync.Mutex
	jobs map[string]*job // by container ID
	wg   sync.WaitGroup
}

// job is one running renewal goroutine.
type job struct {
	cancel context.CancelFunc
	done   chan struct{} // closed when the goroutine has returned
}

// NewManager returns a manager with no running renewals.
func NewManager(issuer Issuer, store Store, reloader Reloader, log *slog.Logger) *Manager {
	return &Manager{
		issuer: issuer, store: store, reloader: reloader, log: log,
		schedule: NextRenewal,
		jobs:     map[string]*job{},
	}
}

// Start keeps the certificate of t renewed. The current certificate is
// valid from notBefore to notAfter. A renewal that is already running for
// the same container is stopped first. If step.renew is false, Start only
// stops the old renewal.
//
// The renewal stops when ctx is canceled or Stop is called.
func (m *Manager) Start(ctx context.Context, t Target, notBefore, notAfter time.Time) {
	if !t.Config.Renew {
		m.Stop(t.ID)
		m.logFor(t).Info("renewal is off (step.renew=false)")
		return
	}

	ctx, cancel := context.WithCancel(ctx)
	j := &job{cancel: cancel, done: make(chan struct{})}

	m.mu.Lock()
	old := m.jobs[t.ID]
	m.jobs[t.ID] = j
	m.mu.Unlock()

	if old != nil {
		old.cancel()
		<-old.done
	}

	m.wg.Go(func() {
		defer close(j.done)
		m.run(ctx, t, notBefore, notAfter)
	})
}

// Stop stops the renewal of container id and waits until it has stopped.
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

// run renews the certificate of t until ctx is canceled.
func (m *Manager) run(ctx context.Context, t Target, notBefore, notAfter time.Time) {
	log := m.logFor(t)
	wait := m.schedule(notBefore, notAfter, time.Now())
	failures := 0

	for {
		log.Info("next renewal scheduled", "in", wait.Round(time.Second), "at", time.Now().Add(wait), "expires", notAfter)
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
			wait = Backoff(failures)
			log.Error("renewal failed", "error", err, "attempt", failures, "retry_in", wait)
			continue
		}

		failures = 0
		notBefore, notAfter = b.NotBefore, b.NotAfter
		wait = m.schedule(notBefore, notAfter, time.Now())
	}
}

// renew gets a new certificate for t, writes it and reloads the container.
// It renews over mutual TLS when the current files can be used, and gets a
// new certificate otherwise. A failed reload is logged but is not an error:
// the new files are written, so renewing again would not help.
func (m *Manager) renew(ctx context.Context, log *slog.Logger, t Target) (*certs.Bundle, error) {
	rctx, cancel := context.WithTimeout(ctx, RenewTimeout)
	defer cancel()
	cfg := t.Config

	var b *certs.Bundle
	current, err := m.store.Load(cfg.Name)
	if err == nil {
		b, err = m.issuer.Renew(rctx, current)
		if errors.Is(err, certs.ErrExpired) {
			log.Warn("certificate has expired, getting a new one")
			b, err = m.issuer.Issue(rctx, cfg.Name, cfg.SANs, cfg.Duration)
		}
	} else {
		log.Warn("cannot read current certificate, getting a new one", "error", err)
		b, err = m.issuer.Issue(rctx, cfg.Name, cfg.SANs, cfg.Duration)
	}
	if err != nil {
		return nil, err
	}

	if err := m.store.Write(cfg.Name, b, certs.FileOptions{Mode: cfg.Mode, Owner: cfg.Owner}); err != nil {
		return nil, err
	}
	log.Info("certificate renewed", "expires", b.NotAfter)

	if cfg.Reload.Kind != labels.ReloadNone {
		log.Info("reloading container", "reload", cfg.Reload.String())
		if err := m.reloader.Reload(ctx, t.ID, cfg.Reload); err != nil {
			log.Error("reload failed", "reload", cfg.Reload.String(), "error", err)
		}
	}
	return b, nil
}

func (m *Manager) logFor(t Target) *slog.Logger {
	id := t.ID
	if len(id) > 12 {
		id = id[:12]
	}
	return m.log.With("container", t.Container, "id", id, "name", t.Config.Name)
}
