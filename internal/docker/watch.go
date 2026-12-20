// Package docker finds the containers that certdock manages and follows
// their lifecycle events.
package docker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/certdock/certdock/internal/labels"
)

// LabelProject is the label that Docker Compose sets to the project name.
const LabelProject = labels.KeyComposeProject

// DefaultRetryDelay is the wait before reconnecting after the event stream
// fails.
const DefaultRetryDelay = 5 * time.Second

// Action says why a container is reported.
type Action string

// The actions. ActionSync reports a container that was already running when
// the watcher connected (or reconnected) to Docker. ActionDie reports a
// container that stopped for any reason, or that is not running any more
// after a reconnect.
const (
	ActionSync    Action = "sync"
	ActionCreate  Action = "create"
	ActionStart   Action = "start"
	ActionDie     Action = "die"
	ActionDestroy Action = "destroy"
)

// Event is a managed container and the reason it is reported.
type Event struct {
	Action Action
	ID     string
	Name   string    // container name, without the leading "/"
	Time   time.Time // when Docker emitted the event; zero for ActionSync

	// Labels holds the container labels. It is empty for a container that
	// disappeared during a reconnect. For events, Docker adds a few other attributes, such as "name" and
	// "image". They are not step.* labels, so labels.Parse ignores them.
	Labels map[string]string
}

// API is the part of the Docker client that the watcher uses.
// *client.Client implements it.
type API interface {
	ContainerList(ctx context.Context, options client.ContainerListOptions) (client.ContainerListResult, error)
	Events(ctx context.Context, options client.EventsListOptions) client.EventsResult
}

// Watcher reports the containers that certdock manages: those with
// step.enable=true, and those of the projects in Labels.EnableProjects.
type Watcher struct {
	// Labels decides which containers are managed, with labels.Enabled.
	// Set it before Run.
	Labels labels.Options

	api        API
	projects   []string
	log        *slog.Logger
	retryDelay time.Duration
	connected  atomic.Bool

	// known holds the names of the reported containers that have not
	// stopped, by ID. Only the goroutine that runs Run uses it.
	known map[string]string
}

// NewWatcher returns a watcher. If projects is not empty, only containers
// whose Compose project is in the list are reported.
func NewWatcher(api API, projects []string, log *slog.Logger) *Watcher {
	return &Watcher{api: api, projects: projects, log: log, retryDelay: DefaultRetryDelay, known: map[string]string{}}
}

// Connected reports whether the watcher follows the event stream of Docker.
// It is false before the first connection and while reconnecting.
func (w *Watcher) Connected() bool {
	return w.connected.Load()
}

// Run calls handle for each running managed container, then for each
// create, start, die and destroy event, until ctx is cancelled. If Docker
// cannot be reached or the event stream fails, Run waits, reconnects,
// reports ActionDie for the containers that are gone, and reports the
// running containers again. A container can therefore be reported more than
// once, and handle must accept that.
//
// handle is called from the goroutine that runs Run, one event at a time.
// Run returns when ctx is cancelled.
func (w *Watcher) Run(ctx context.Context, handle func(Event)) {
	for {
		err := w.watch(ctx, handle)
		if ctx.Err() != nil {
			return
		}
		w.log.Warn("docker connection failed, reconnecting", "error", err, "delay", w.retryDelay)

		timer := time.NewTimer(w.retryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// watch connects once: it opens the event stream, reports the running
// containers, then reports events until the stream fails or ctx ends.
func (w *Watcher) watch(ctx context.Context, handle func(Event)) error {
	// Closes the event stream when watch returns.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Open the event stream before listing. A container that starts between
	// the two calls is then reported by the stream instead of being missed.
	stream := w.api.Events(ctx, client.EventsListOptions{
		Filters: w.managedFilter().
			Add("type", "container").
			Add("event", string(ActionCreate), string(ActionStart), string(ActionDie), string(ActionDestroy)),
	})

	list, err := w.api.ContainerList(ctx, client.ContainerListOptions{Filters: w.managedFilter()})
	if err != nil {
		return fmt.Errorf("list containers: %w", err)
	}
	w.connected.Store(true)
	defer w.connected.Store(false)
	w.log.Debug("connected to docker", "running", len(list.Items))
	w.reportGone(handle, list.Items)
	for _, c := range list.Items {
		w.report(handle, Event{Action: ActionSync, ID: c.ID, Name: containerName(c.Names), Labels: c.Labels})
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-stream.Err:
			if err == nil {
				err = errors.New("event stream closed")
			}
			return fmt.Errorf("event stream: %w", err)
		case msg := <-stream.Messages:
			w.report(handle, Event{
				Action: Action(msg.Action),
				ID:     msg.Actor.ID,
				Name:   msg.Actor.Attributes["name"],
				Time:   time.Unix(0, msg.TimeNano),
				Labels: msg.Actor.Attributes,
			})
		}
	}
}

// reportGone reports the known containers that are not in running. Their
// die or destroy event was missed while Docker was not connected.
func (w *Watcher) reportGone(handle func(Event), running []container.Summary) {
	gone := maps.Clone(w.known)
	for _, c := range running {
		delete(gone, c.ID)
	}
	for id, name := range gone {
		delete(w.known, id)
		handle(Event{Action: ActionDie, ID: id, Name: name})
	}
}

// report calls handle if the container is managed.
func (w *Watcher) report(handle func(Event), ev Event) {
	if !labels.Enabled(ev.Labels, w.Labels) {
		return
	}
	if len(w.projects) > 0 && !slices.Contains(w.projects, ev.Labels[LabelProject]) {
		w.log.Debug("skipping container outside CERTDOCK_PROJECTS",
			"container", ev.Name, "project", ev.Labels[LabelProject])
		return
	}
	if ev.Action == ActionDie || ev.Action == ActionDestroy {
		delete(w.known, ev.ID)
	} else {
		w.known[ev.ID] = ev.Name
	}
	handle(ev)
}

// managedFilter is the part of the filter that Docker applies, for both the
// container list and the event stream. Docker combines label filters with
// AND, so it cannot match "step.enable=true or one of these projects": with
// EnableProjects, report does all the filtering.
func (w *Watcher) managedFilter() client.Filters {
	if len(w.Labels.EnableProjects) > 0 {
		return client.Filters{}
	}
	return client.Filters{}.Add("label", labels.KeyEnable+"=true")
}

// containerName returns the first name of a container without the leading
// "/" that the Docker API adds.
func containerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}
