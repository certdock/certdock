// Package daemon decides what to do for each container event: check the
// existing certificate, issue a new one if needed, reload the container,
// and start or stop its renewal.
package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/llewis1234/certdock/internal/certs"
	"github.com/llewis1234/certdock/internal/docker"
	"github.com/llewis1234/certdock/internal/labels"
	"github.com/llewis1234/certdock/internal/metrics"
	"github.com/llewis1234/certdock/internal/renew"
)

// IssueTimeout limits getting one certificate from the CA.
const IssueTimeout = time.Minute

// errExecOff is the error for a step.reload=exec: label while exec is off.
var errExecOff = errors.New("step.reload=exec: is turned off (CERTDOCK_ALLOW_EXEC=false); use signal: or restart")

// Issuer gets certificates. *certs.Issuer implements it.
type Issuer interface {
	Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*certs.Bundle, error)
	Root() []byte
}

// Store reads and writes certificate files. certs.Store implements it.
type Store interface {
	Check(name string, sans []string, duration time.Duration, root []byte, now time.Time) (certs.Status, error)
	Write(name string, b *certs.Bundle, opts certs.FileOptions) error
}

// Reloader tells containers about new files. *docker.Reloader implements it.
type Reloader interface {
	Reload(ctx context.Context, id string, r labels.Reload) error
	Restart(ctx context.Context, id string) error
}

// Renewer keeps certificates renewed. *renew.Manager implements it.
type Renewer interface {
	Start(ctx context.Context, t renew.Target, notBefore, notAfter time.Time)
	Stop(id string)
}

// The real types must implement the interfaces. These lines fail to
// compile if one of them changes.
var (
	_ Issuer   = (*certs.Issuer)(nil)
	_ Store    = certs.Store{}
	_ Reloader = (*docker.Reloader)(nil)
	_ Renewer  = (*renew.Manager)(nil)
)

// Daemon handles container events.
type Daemon struct {
	// AllowExec allows step.reload=exec:. If it is false, containers with
	// that label are skipped, before any call to the CA.
	AllowExec bool

	// Metrics records certificates and failures. It may be nil.
	Metrics *metrics.Metrics

	issuer   Issuer
	store    Store
	reloader Reloader
	renewer  Renewer
	locks    *certs.Locks
	log      *slog.Logger
	now      func() time.Time
	handle   func(ctx context.Context, ev docker.Event) // Handle; replaced in tests

	// queues holds the events of each container that is being handled, by
	// container ID. One goroutine per container works through its queue.
	qmu    sync.Mutex
	queues map[string][]docker.Event
	wg     sync.WaitGroup

	// issuedOnCreate holds the IDs of containers whose certificate was
	// issued while handling their create event. The container may have
	// started while the certificate was being issued, so it is restarted
	// once on its start event.
	mu             sync.Mutex
	issuedOnCreate map[string]bool
}

// New returns a daemon. locks must be the same Locks that the renewer uses.
func New(issuer Issuer, store Store, reloader Reloader, renewer Renewer, locks *certs.Locks, log *slog.Logger) *Daemon {
	d := &Daemon{
		issuer: issuer, store: store, reloader: reloader, renewer: renewer, locks: locks, log: log,
		now:            time.Now,
		queues:         map[string][]docker.Event{},
		issuedOnCreate: map[string]bool{},
	}
	d.handle = d.Handle
	return d
}

// Dispatch handles ev in the background and returns at once. The events of
// one container are handled one at a time, in the order they arrive. The
// events of different containers are handled at the same time, so a slow
// restart of one container does not delay the others. Events that are
// still queued when ctx is canceled are dropped.
func (d *Daemon) Dispatch(ctx context.Context, ev docker.Event) {
	d.qmu.Lock()
	defer d.qmu.Unlock()
	if q, busy := d.queues[ev.ID]; busy {
		d.queues[ev.ID] = append(q, ev)
		return
	}
	d.queues[ev.ID] = nil
	d.wg.Go(func() { d.work(ctx, ev) })
}

// work handles ev, then the events queued for the same container after it.
func (d *Daemon) work(ctx context.Context, ev docker.Event) {
	for {
		d.handle(ctx, ev)

		d.qmu.Lock()
		q := d.queues[ev.ID]
		if len(q) == 0 || ctx.Err() != nil {
			delete(d.queues, ev.ID)
			d.qmu.Unlock()
			return
		}
		d.queues[ev.ID] = q[1:]
		ev = q[0]
		d.qmu.Unlock()
	}
}

// Wait waits until all events given to Dispatch have been handled or
// dropped.
func (d *Daemon) Wait() {
	d.wg.Wait()
}

// Handle processes one container event. Errors are logged, not returned:
// a problem with one container must not stop the others.
//
//   - destroy: stop the renewal; the files are kept.
//   - Labels not valid: log one error and skip the container.
//   - Files valid: keep them and start the renewal. On a start event, if
//     the certificate was issued during the container's create event,
//     restart the container once: it may have started before the files
//     were written.
//   - Files missing or not valid: issue a new certificate, write it and
//     start the renewal. Then, for a running container, restart it if it
//     started without usable files (start event, or missing files), or else
//     apply step.reload. A created container is not running yet, so it
//     needs nothing more.
func (d *Daemon) Handle(ctx context.Context, ev docker.Event) {
	log := d.log.With("container", ev.Name, "id", shortID(ev.ID), "event", string(ev.Action))

	if ev.Action == docker.ActionDestroy {
		d.takeIssuedOnCreate(ev.ID)
		d.renewer.Stop(ev.ID)
		d.Metrics.Remove(ev.ID)
		log.Info("container removed, keeping certificate files")
		return
	}

	cfg, err := labels.Parse(ev.Labels)
	if err != nil {
		log.Error("invalid labels, skipping container", "error", err)
		return
	}
	if cfg.Reload.Kind == labels.ReloadExec && !d.AllowExec {
		log.Error("invalid labels, skipping container", "error", errExecOff)
		return
	}
	log = log.With("name", cfg.Name)
	target := renew.Target{ID: ev.ID, Container: ev.Name, Config: cfg}

	status, b, ok := d.ensure(ctx, log, ev.ID, cfg)
	if !ok {
		return
	}

	if b == nil {
		d.renewer.Start(ctx, target, status.NotBefore, status.NotAfter)
		if ev.Action == docker.ActionStart && d.takeIssuedOnCreate(ev.ID) {
			log.Info("certificate was issued while the container was starting, restarting it once")
			d.restart(ctx, log, ev.ID)
		}
		return
	}
	d.renewer.Start(ctx, target, b.NotBefore, b.NotAfter)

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
			d.Metrics.Failed(metrics.OpReload)
			log.Error("reload failed", "reload", cfg.Reload.String(), "error", err)
		}
	}
}

// ensure checks the files of cfg.Name, for container id, and replaces them if they are missing
// or not valid. It holds the lock of the name, so that a renewal does not
// write the same files at the same time. It returns the new bundle, or nil
// if the files were valid. ok is false if it failed; the error is logged.
func (d *Daemon) ensure(ctx context.Context, log *slog.Logger, id string, cfg labels.Config) (status certs.Status, b *certs.Bundle, ok bool) {
	unlock, err := d.locks.Lock(ctx, cfg.Name)
	if err != nil {
		log.Warn("stopped while waiting for the certificate files", "error", err)
		return status, nil, false
	}
	defer unlock()

	status, err = d.store.Check(cfg.Name, cfg.SANs, cfg.Duration, d.issuer.Root(), d.now())
	if err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		log.Error("cannot check certificate files", "error", err)
		return status, nil, false
	}
	if status.State == certs.StateValid {
		d.Metrics.SetExpiry(id, cfg.Name, status.NotAfter)
		log.Info("certificate is valid", "expires", status.NotAfter)
		return status, nil, true
	}

	log.Info("issuing certificate", "state", status.State.String(), "reason", status.Reason, "sans", cfg.SANs)
	issueCtx, cancel := context.WithTimeout(ctx, IssueTimeout)
	defer cancel()
	b, err = d.issuer.Issue(issueCtx, cfg.Name, cfg.SANs, cfg.Duration)
	if err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		log.Error("cannot issue certificate", "error", err)
		return status, nil, false
	}
	if err := d.store.Write(cfg.Name, b, certs.FileOptions{Mode: cfg.Mode, Owner: cfg.Owner}); err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		log.Error("cannot write certificate files", "error", err)
		return status, nil, false
	}
	d.Metrics.SetExpiry(id, cfg.Name, b.NotAfter)
	log.Info("certificate written", "expires", b.NotAfter)
	return status, b, true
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
		d.Metrics.Failed(metrics.OpReload)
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
