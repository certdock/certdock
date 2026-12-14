// Package daemon decides what to do for each container event: check the
// existing certificate, issue a new one if needed, and reload the container.
package daemon

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/llewis1234/certdock/internal/certs"
	"github.com/llewis1234/certdock/internal/docker"
	"github.com/llewis1234/certdock/internal/labels"
)

// IssueTimeout limits getting one certificate from the CA.
const IssueTimeout = time.Minute

// Issuer gets certificates. *certs.Issuer implements it.
type Issuer interface {
	Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*certs.Bundle, error)
	Root() []byte
}

// Store reads and writes certificate files. certs.Store implements it.
type Store interface {
	Check(name string, sans []string, root []byte, now time.Time) (certs.Status, error)
	Write(name string, b *certs.Bundle, opts certs.FileOptions) error
}

// Reloader tells containers about new files. *docker.Reloader implements it.
type Reloader interface {
	Reload(ctx context.Context, id string, r labels.Reload) error
	Restart(ctx context.Context, id string) error
}

// The real types must implement the interfaces. These lines fail to
// compile if one of them changes.
var (
	_ Issuer   = (*certs.Issuer)(nil)
	_ Store    = certs.Store{}
	_ Reloader = (*docker.Reloader)(nil)
)

// Daemon handles container events.
type Daemon struct {
	issuer   Issuer
	store    Store
	reloader Reloader
	log      *slog.Logger
	now      func() time.Time

	// issuedOnCreate holds the IDs of containers whose certificate was
	// issued while handling their create event. The container may have
	// started while the certificate was being issued, so it is restarted
	// once on its start event.
	mu             sync.Mutex
	issuedOnCreate map[string]bool
}

// New returns a daemon.
func New(issuer Issuer, store Store, reloader Reloader, log *slog.Logger) *Daemon {
	return &Daemon{
		issuer: issuer, store: store, reloader: reloader, log: log, now: time.Now,
		issuedOnCreate: map[string]bool{},
	}
}

// Handle processes one container event. Errors are logged, not returned:
// a problem with one container must not stop the others.
//
//   - destroy: nothing to do; the files are kept.
//   - Labels not valid: log one error and skip the container.
//   - Files valid: keep them. On a start event, if the certificate was
//     issued during the container's create event, restart the container
//     once: it may have started before the files were written.
//   - Files missing or not valid: issue a new certificate and write it.
//     Then, for a running container, restart it if it started without
//     usable files (start event, or missing files), or else apply
//     step.reload. A created container is not running yet, so it needs
//     nothing more.
func (d *Daemon) Handle(ctx context.Context, ev docker.Event) {
	log := d.log.With("container", ev.Name, "id", shortID(ev.ID), "event", string(ev.Action))

	if ev.Action == docker.ActionDestroy {
		d.takeIssuedOnCreate(ev.ID)
		log.Info("container removed, keeping certificate files")
		return
	}

	cfg, err := labels.Parse(ev.Labels)
	if err != nil {
		log.Error("invalid labels, skipping container", "error", err)
		return
	}
	log = log.With("name", cfg.Name)

	status, err := d.store.Check(cfg.Name, cfg.SANs, d.issuer.Root(), d.now())
	if err != nil {
		log.Error("cannot check certificate files", "error", err)
		return
	}

	if status.State == certs.StateValid {
		if ev.Action == docker.ActionStart && d.takeIssuedOnCreate(ev.ID) {
			log.Info("certificate was issued while the container was starting, restarting it once")
			d.restart(ctx, log, ev.ID)
			return
		}
		log.Info("certificate is valid", "expires", status.NotAfter)
		return
	}

	log.Info("issuing certificate", "state", status.State.String(), "reason", status.Reason, "sans", cfg.SANs)
	issueCtx, cancel := context.WithTimeout(ctx, IssueTimeout)
	b, err := d.issuer.Issue(issueCtx, cfg.Name, cfg.SANs, cfg.Duration)
	cancel()
	if err != nil {
		log.Error("cannot issue certificate", "error", err)
		return
	}
	if err := d.store.Write(cfg.Name, b, certs.FileOptions{Mode: cfg.Mode, Owner: cfg.Owner}); err != nil {
		log.Error("cannot write certificate files", "error", err)
		return
	}
	log.Info("certificate written", "expires", b.NotAfter)

	switch {
	case ev.Action == docker.ActionCreate:
		// Not running yet, but it may start before this handler returns.
		d.mu.Lock()
		d.issuedOnCreate[ev.ID] = true
		d.mu.Unlock()
	case ev.Action == docker.ActionStart || status.State == certs.StateMissing:
		log.Info("container started without a certificate, restarting it")
		d.restart(ctx, log, ev.ID)
	default:
		if cfg.Reload.Kind == labels.ReloadNone {
			return
		}
		log.Info("reloading container", "reload", cfg.Reload.String())
		if err := d.reloader.Reload(ctx, ev.ID, cfg.Reload); err != nil {
			log.Error("reload failed", "reload", cfg.Reload.String(), "error", err)
		}
	}
}

// takeIssuedOnCreate reports whether the certificate of container id was
// issued during its create event, and forgets it, so that the container is
// restarted at most once for this reason.
func (d *Daemon) takeIssuedOnCreate(id string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	issued := d.issuedOnCreate[id]
	delete(d.issuedOnCreate, id)
	return issued
}

func (d *Daemon) restart(ctx context.Context, log *slog.Logger, id string) {
	if err := d.reloader.Restart(ctx, id); err != nil {
		log.Error("restart failed", "error", err)
	}
}

// shortID returns the first 12 characters of a container ID, as docker ps
// shows it.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
