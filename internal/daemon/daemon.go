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

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/docker"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/metrics"
	"github.com/certdock/certdock/internal/renew"
	"github.com/certdock/certdock/internal/status"
)

// IssueTimeout limits getting one certificate from the CA.
const IssueTimeout = time.Minute

// RestartDelay is how long after a start event a container is restarted
// once. Right after the start, a container's entrypoint script may still run
// as PID 1 and ignore the stop signal; Docker then waits its stop timeout
// (10 s) and kills the container.
const RestartDelay = 2 * time.Second

// errExecOff is the error for a step.reload=exec: label while exec is off.
var errExecOff = errors.New("step.reload=exec: is turned off (CERTDOCK_ALLOW_EXEC=false); use signal: or restart")

// Issuer gets certificates. *certs.Issuer implements it.
type Issuer interface {
	Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*certs.Bundle, error)
	Root() []byte
}

// Store reads and writes certificate files. certs.Store implements it.
type Store interface {
	Check(name string, sans []string, duration time.Duration, formats []labels.Format, root []byte, now time.Time) (certs.Status, error)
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
	_ Issuer   = (*certs.ACMEIssuer)(nil)
	_ Store    = certs.Store{}
	_ Reloader = (*docker.Reloader)(nil)
	_ Renewer  = (*renew.Manager)(nil)
)

// Daemon handles container events.
type Daemon struct {
	// AllowExec allows step.reload=exec:. If it is false, containers with
	// that label are skipped, before any call to the CA.
	AllowExec bool

	// Labels are the settings that change how labels are read, such as the
	// domain of default names.
	Labels labels.Options

	// Metrics records certificates and failures. It may be nil.
	Metrics *metrics.Metrics

	// Status records the state of each container. It may be nil.
	Status *status.Board

	issuer   Issuer
	store    Store
	reloader Reloader
	renewer  Renewer
	locks    *certs.Locks
	log      *slog.Logger
	now      func() time.Time

	restartDelay time.Duration                                           // RestartDelay; replaced in tests
	handle       func(ctx context.Context, ev docker.Event) (retry bool) // Handle; replaced in tests

	// queues holds the queue of each container that is being handled, by
	// container ID. One goroutine per container works through its queue.
	qmu    sync.Mutex
	queues map[string]*queue
	wg     sync.WaitGroup

	// issuedOnCreate holds the IDs of containers whose certificate was
	// issued while handling their create event. The container may have
	// started while the certificate was being issued, so it is restarted
	// once on its start event.
	mu             sync.Mutex
	issuedOnCreate map[string]bool
}

// queue holds the events of one container that wait to be handled. It is
// guarded by Daemon.qmu.
type queue struct {
	events []docker.Event
	wake   chan struct{} // capacity 1; gets a value when an event is added
}

// New returns a daemon. locks must be the same Locks that the renewer uses.
func New(issuer Issuer, store Store, reloader Reloader, renewer Renewer, locks *certs.Locks, log *slog.Logger) *Daemon {
	d := &Daemon{
		issuer: issuer, store: store, reloader: reloader, renewer: renewer, locks: locks, log: log,
		now:            time.Now,
		restartDelay:   RestartDelay,
		queues:         map[string]*queue{},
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
//
// If a certificate cannot be issued, the event is handled again after a
// delay that grows with each failure, until it succeeds or a newer event of
// the container takes its place.
func (d *Daemon) Dispatch(ctx context.Context, ev docker.Event) {
	d.qmu.Lock()
	defer d.qmu.Unlock()
	if q, busy := d.queues[ev.ID]; busy {
		q.events = append(q.events, ev)
		select {
		case q.wake <- struct{}{}:
		default:
		}
		return
	}
	q := &queue{wake: make(chan struct{}, 1)}
	d.queues[ev.ID] = q
	d.wg.Go(func() { d.work(ctx, q, ev) })
}

// work handles ev, then the events queued for the same container after it.
func (d *Daemon) work(ctx context.Context, q *queue, ev docker.Event) {
	failures := 0
	for more := true; more; {
		var delay time.Duration // before handling ev again; 0 = do not
		if d.handle(ctx, ev) {
			failures++
			delay = renew.Backoff(failures)
		} else {
			failures = 0
		}
		ev, more = d.next(ctx, q, ev, delay)
	}
}

// next returns the next queued event. If none is queued and delay is not 0,
// it waits for one, and returns last again after delay. It returns false
// and removes the queue if there is nothing more to do.
func (d *Daemon) next(ctx context.Context, q *queue, last docker.Event, delay time.Duration) (docker.Event, bool) {
	for {
		d.qmu.Lock()
		if ctx.Err() != nil || (len(q.events) == 0 && delay == 0) {
			delete(d.queues, last.ID)
			d.qmu.Unlock()
			return docker.Event{}, false
		}
		if len(q.events) > 0 {
			ev := q.events[0]
			q.events = q.events[1:]
			select {
			case <-q.wake:
			default:
			}
			d.qmu.Unlock()
			return ev, true
		}
		d.qmu.Unlock()

		d.log.Info("no certificate yet, trying again later",
			"container", last.Name, "id", shortID(last.ID), "retry_in", delay)
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-q.wake:
		case <-timer.C:
			return last, true
		}
		timer.Stop()
	}
}

// Wait waits until all events given to Dispatch have been handled or
// dropped.
func (d *Daemon) Wait() {
	d.wg.Wait()
}

// Handle processes one container event. Errors are logged, not returned:
// a problem with one container must not stop the others. It returns true if
// the certificate could not be checked, issued or written, and the event
// should be handled again later.
//
//   - die, destroy: stop the renewal, because a reload could start the
//     container again; the files are kept. A later start event checks them
//     and starts the renewal again.
//   - Labels not valid: log one error and skip the container.
//   - Files valid: keep them and start the renewal. If the container runs and
//     its certificate was issued during its create event, restart it once:
//     it may have started before the files were written.
//   - Files missing or not valid: issue a new certificate, write it and
//     start the renewal. Then, for a running container, restart it if it
//     started without usable files (start event, or missing files), or else
//     apply step.reload.
//   - A created container is not running yet. Its renewal starts with its
//     start event.
func (d *Daemon) Handle(ctx context.Context, ev docker.Event) (retry bool) {
	received := time.Now()
	log := d.log.With("container", ev.Name, "id", shortID(ev.ID), "event", string(ev.Action))

	switch ev.Action {
	case docker.ActionDie:
		d.renewer.Stop(ev.ID)
		d.Metrics.Remove(ev.ID)
		d.Status.Stopped(ev.ID)
		log.Info("container stopped, no renewal until it starts")
		return false
	case docker.ActionDestroy:
		d.takeIssuedOnCreate(ev.ID)
		d.renewer.Stop(ev.ID)
		d.Metrics.Remove(ev.ID)
		d.Status.Remove(ev.ID)
		log.Info("container removed, keeping certificate files")
		return false
	}

	cfg, err := labels.Parse(ev.Labels, d.Labels)
	if errors.Is(err, labels.ErrNotEnabled) {
		// The watcher reports only managed containers. Ignore others.
		log.Debug("container is not managed")
		return false
	}
	if err == nil && cfg.Reload.Kind == labels.ReloadExec && !d.AllowExec {
		err = errExecOff
	}
	if err != nil {
		d.Status.Skipped(ev.ID, ev.Name, ev.Labels[labels.KeyName], err)
		log.Error("invalid labels, skipping container", "error", err)
		return false
	}
	log = log.With("name", cfg.Name)
	target := renew.Target{ID: ev.ID, Container: ev.Name, Config: cfg}

	status, b, ok := d.ensure(ctx, log, ev, cfg)
	if !ok {
		return true
	}

	if ev.Action == docker.ActionCreate {
		if b != nil {
			// Not running yet, but it may start before this handler returns.
			d.mu.Lock()
			d.issuedOnCreate[ev.ID] = true
			d.mu.Unlock()
		}
		return false
	}

	if b == nil {
		d.renewer.Start(ctx, target, status.NotBefore, status.NotAfter)
		if d.takeIssuedOnCreate(ev.ID) {
			log.Info("certificate was issued while the container was starting, restarting it once")
			d.restartOnce(ctx, log, ev, received)
		}
		return false
	}
	d.renewer.Start(ctx, target, b.NotBefore, b.NotAfter)

	switch {
	case ev.Action == docker.ActionStart || status.State == certs.StateMissing:
		log.Info("container started without a certificate, restarting it")
		d.restartOnce(ctx, log, ev, received)
	default:
		if cfg.Reload.Kind == labels.ReloadNone {
			return false
		}
		log.Info("reloading container", "reload", cfg.Reload.String())
		if err := d.reloader.Reload(ctx, ev.ID, cfg.Reload); err != nil {
			d.Metrics.Failed(metrics.OpReload)
			d.Status.ReloadFailed(ev.ID, "reload", err)
			log.Error("reload failed", "reload", cfg.Reload.String(), "error", err)
		}
	}
	return false
}

// ensure checks the files of cfg.Name, for the container of ev, and replaces them if they are missing
// or not valid. It holds the lock of the name, so that a renewal does not
// write the same files at the same time. It returns the new bundle, or nil
// if the files were valid. ok is false if it failed; the error is logged.
func (d *Daemon) ensure(ctx context.Context, log *slog.Logger, ev docker.Event, cfg labels.Config) (status certs.Status, b *certs.Bundle, ok bool) {
	unlock, err := d.locks.Lock(ctx, cfg.Name)
	if err != nil {
		log.Warn("stopped while waiting for the certificate files", "error", err)
		return status, nil, false
	}
	defer unlock()

	status, err = d.store.Check(cfg.Name, cfg.SANs, cfg.Duration, cfg.Formats, d.issuer.Root(), d.now())
	if err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		d.Status.Failed(ev.ID, ev.Name, cfg, "check", err)
		log.Error("cannot check certificate files", "error", err)
		return status, nil, false
	}
	if status.State == certs.StateValid {
		d.setExpiry(ev, cfg, status.NotAfter)
		log.Info("certificate is valid", "expires", status.NotAfter)
		return status, nil, true
	}

	log.Info("issuing certificate", "state", status.State.String(), "reason", status.Reason, "sans", cfg.SANs)
	issueCtx, cancel := context.WithTimeout(ctx, IssueTimeout)
	defer cancel()
	b, err = d.issuer.Issue(issueCtx, cfg.Name, cfg.SANs, cfg.Duration)
	if err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		d.Status.Failed(ev.ID, ev.Name, cfg, "issue", err)
		log.Error("cannot issue certificate", "error", err)
		return status, nil, false
	}
	if err := d.store.Write(cfg.Name, b, certs.FileOptions{Mode: cfg.Mode, Owner: cfg.Owner, Formats: cfg.Formats}); err != nil {
		d.Metrics.Failed(metrics.OpIssue)
		d.Status.Failed(ev.ID, ev.Name, cfg, "write", err)
		log.Error("cannot write certificate files", "error", err)
		return status, nil, false
	}
	d.setExpiry(ev, cfg, b.NotAfter)
	log.Info("certificate written", "expires", b.NotAfter)
	return status, b, true
}

// setExpiry records the expiry of the certificate of the container of ev.
// The metric is only set for a running container: a created container may
// never start, and its certificate is not renewed until then.
func (d *Daemon) setExpiry(ev docker.Event, cfg labels.Config, notAfter time.Time) {
	running := ev.Action != docker.ActionCreate
	d.Status.Certificate(ev.ID, ev.Name, cfg, notAfter, running)
	if running {
		d.Metrics.SetExpiry(ev.ID, cfg.Name, notAfter)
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

// restartOnce restarts the container of ev. After a start event, it first
// waits until restartDelay after received. It does not restart the
// container if a newer event of the container arrives while it waits: that
// event decides, and a stopped container must not be started again.
func (d *Daemon) restartOnce(ctx context.Context, log *slog.Logger, ev docker.Event, received time.Time) {
	if ev.Action == docker.ActionStart && !d.waitAfterStart(ctx, ev.ID, received) {
		log.Info("container changed while waiting to restart it, not restarting")
		return
	}
	d.restart(ctx, log, ev.ID)
}

// waitAfterStart waits until restartDelay after since. It returns false if
// ctx ends or another event of container id is queued.
func (d *Daemon) waitAfterStart(ctx context.Context, id string, since time.Time) bool {
	wait := d.restartDelay - time.Since(since)
	if wait <= 0 {
		return true
	}
	d.qmu.Lock()
	q := d.queues[id]
	d.qmu.Unlock()
	var wake chan struct{} // stays nil, so never ready, if Handle was called without Dispatch
	if q != nil {
		wake = q.wake
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-wake:
			d.qmu.Lock()
			queued := len(q.events) > 0
			d.qmu.Unlock()
			if queued {
				return false
			}
		}
	}
}

func (d *Daemon) restart(ctx context.Context, log *slog.Logger, id string) {
	if err := d.reloader.Restart(ctx, id); err != nil {
		d.Metrics.Failed(metrics.OpReload)
		d.Status.ReloadFailed(id, "restart", err)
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
