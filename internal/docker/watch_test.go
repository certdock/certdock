package docker

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/events"
	"github.com/moby/moby/client"

	"github.com/certdock/certdock/internal/labels"
)

// fakeStream is one event stream that a test controls.
type fakeStream struct {
	msgs chan events.Message
	errs chan error
}

func newFakeStream() *fakeStream {
	return &fakeStream{msgs: make(chan events.Message), errs: make(chan error, 1)}
}

// fakeAPI is a Docker API for tests. Each connection takes the next list
// result and the next stream.
type fakeAPI struct {
	mu        sync.Mutex
	calls     []string // "events" and "list", in call order
	lists     []listResult
	streams   []*fakeStream
	eventOpts []client.EventsListOptions
	listOpts  []client.ContainerListOptions
}

type listResult struct {
	items []container.Summary
	err   error
}

func (f *fakeAPI) Events(ctx context.Context, opts client.EventsListOptions) client.EventsResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "events")
	f.eventOpts = append(f.eventOpts, opts)
	s := newFakeStream()
	if len(f.streams) > 0 {
		s, f.streams = f.streams[0], f.streams[1:]
	}
	return client.EventsResult{Messages: s.msgs, Err: s.errs}
}

func (f *fakeAPI) ContainerList(ctx context.Context, opts client.ContainerListOptions) (client.ContainerListResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "list")
	f.listOpts = append(f.listOpts, opts)
	var r listResult
	if len(f.lists) > 0 {
		r, f.lists = f.lists[0], f.lists[1:]
	}
	return client.ContainerListResult{Items: r.items}, r.err
}

func (f *fakeAPI) callOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// start runs w in a goroutine. It returns a channel with the reported
// events and a function that stops the watcher and waits for it.
func start(t *testing.T, w *Watcher) (<-chan Event, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan Event, 100)
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx, func(ev Event) { got <- ev })
	}()
	stop := func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("Run did not return after cancel")
		}
	}
	t.Cleanup(stop)
	return got, stop
}

// next returns the next reported event, or fails after a timeout.
func next(t *testing.T, got <-chan Event) Event {
	t.Helper()
	select {
	case ev := <-got:
		return ev
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for an event")
		return Event{}
	}
}

// none fails if an event is reported within a short time.
func none(t *testing.T, got <-chan Event) {
	t.Helper()
	select {
	case ev := <-got:
		t.Fatalf("unexpected event %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func discard() *slog.Logger { return slog.New(slog.DiscardHandler) }

func summary(id, name, project string) container.Summary {
	l := map[string]string{"step.enable": "true", "step.name": name + ".example.internal"}
	if project != "" {
		l[LabelProject] = project
	}
	return container.Summary{ID: id, Names: []string{"/" + name}, Labels: l}
}

func message(action events.Action, id, name, project string) events.Message {
	attrs := map[string]string{"name": name, "image": "example", "step.enable": "true"}
	if project != "" {
		attrs[LabelProject] = project
	}
	return events.Message{
		Type: events.ContainerEventType, Action: action,
		Actor:    events.Actor{ID: id, Attributes: attrs},
		TimeNano: time.Date(2026, 12, 13, 12, 0, 0, 5, time.UTC).UnixNano(),
	}
}

func TestRunSyncThenEvents(t *testing.T) {
	stream := newFakeStream()
	api := &fakeAPI{
		lists:   []listResult{{items: []container.Summary{summary("id1", "web", ""), summary("id2", "db", "")}}},
		streams: []*fakeStream{stream},
	}
	got, stop := start(t, NewWatcher(api, nil, discard()))

	for _, want := range []struct {
		action   Action
		id, name string
	}{{ActionSync, "id1", "web"}, {ActionSync, "id2", "db"}} {
		ev := next(t, got)
		if ev.Action != want.action || ev.ID != want.id || ev.Name != want.name {
			t.Errorf("got %s %s %s, want %s %s %s", ev.Action, ev.ID, ev.Name, want.action, want.id, want.name)
		}
		if ev.Labels["step.name"] != want.name+".example.internal" {
			t.Errorf("%s: labels = %v", ev.Name, ev.Labels)
		}
	}

	for _, action := range []events.Action{events.ActionCreate, events.ActionStart, events.ActionDie, events.ActionDestroy} {
		stream.msgs <- message(action, "id3", "app", "")
		ev := next(t, got)
		if ev.Action != Action(action) || ev.ID != "id3" || ev.Name != "app" || ev.Labels["step.enable"] != "true" {
			t.Errorf("got %+v, want %s of id3 app", ev, action)
		}
		if want := time.Date(2026, 12, 13, 12, 0, 0, 5, time.UTC); !ev.Time.Equal(want) {
			t.Errorf("Time = %v, want %v", ev.Time, want)
		}
	}
	stop()

	// The stream is opened before the list, so that no start is missed.
	if order := api.callOrder(); len(order) < 2 || order[0] != "events" || order[1] != "list" {
		t.Errorf("call order = %v, want events, then list", order)
	}
}

func TestRunFilters(t *testing.T) {
	api := &fakeAPI{}
	_, stop := start(t, NewWatcher(api, nil, discard()))
	time.Sleep(20 * time.Millisecond)
	stop()

	api.mu.Lock()
	defer api.mu.Unlock()
	if len(api.eventOpts) == 0 || len(api.listOpts) == 0 {
		t.Fatal("Events or ContainerList was not called")
	}
	ef := api.eventOpts[0].Filters
	for term, value := range map[string]string{
		"label": "step.enable=true", "type": "container",
		"event": "create",
	} {
		if !ef[term][value] {
			t.Errorf("event filter %s=%s missing: %v", term, value, ef)
		}
	}
	if !ef["event"]["start"] || !ef["event"]["die"] || !ef["event"]["destroy"] || len(ef["event"]) != 4 {
		t.Errorf("event filter events = %v, want create, start, die, destroy", ef["event"])
	}
	lf := api.listOpts[0].Filters
	if !lf["label"]["step.enable=true"] || len(lf) != 1 {
		t.Errorf("list filter = %v, want only label=step.enable=true", lf)
	}
	if api.listOpts[0].All {
		t.Error("list includes stopped containers, want running only")
	}
}

func TestRunProjects(t *testing.T) {
	stream := newFakeStream()
	api := &fakeAPI{
		lists: []listResult{{items: []container.Summary{
			summary("id1", "web", "media"),
			summary("id2", "other", "games"),
			summary("id3", "plain", ""),
		}}},
		streams: []*fakeStream{stream},
	}
	got, _ := start(t, NewWatcher(api, []string{"media", "infra"}, discard()))

	if ev := next(t, got); ev.ID != "id1" {
		t.Errorf("got %s, want only id1 from project media", ev.ID)
	}
	none(t, got)

	stream.msgs <- message(events.ActionStart, "id4", "x", "games")
	stream.msgs <- message(events.ActionStart, "id5", "y", "infra")
	if ev := next(t, got); ev.ID != "id5" {
		t.Errorf("got %s, want id5 from project infra", ev.ID)
	}
	none(t, got)
}

func TestRunReconnects(t *testing.T) {
	first, second := newFakeStream(), newFakeStream()
	api := &fakeAPI{
		lists: []listResult{
			{items: []container.Summary{summary("id1", "web", "")}},
			{err: errors.New("docker is down")},
			{items: []container.Summary{summary("id1", "web", ""), summary("id2", "db", "")}},
		},
		streams: []*fakeStream{first, newFakeStream(), second},
	}
	w := NewWatcher(api, nil, discard())
	w.retryDelay = time.Millisecond
	if w.Connected() {
		t.Error("Connected() = true before Run")
	}
	got, stop := start(t, w)

	if ev := next(t, got); ev.ID != "id1" || ev.Action != ActionSync {
		t.Fatalf("first connection: got %+v", ev)
	}
	if !w.Connected() {
		t.Error("Connected() = false after the first sync")
	}

	// The stream ends; the next connection fails to list; the third works
	// and reports all running containers again.
	first.errs <- io.EOF
	for _, id := range []string{"id1", "id2"} {
		if ev := next(t, got); ev.ID != id || ev.Action != ActionSync {
			t.Errorf("after reconnect: got %s %s, want sync %s", ev.Action, ev.ID, id)
		}
	}

	second.msgs <- message(events.ActionDestroy, "id2", "db", "")
	if ev := next(t, got); ev.ID != "id2" || ev.Action != ActionDestroy {
		t.Errorf("got %+v, want destroy id2", ev)
	}

	stop()
	if w.Connected() {
		t.Error("Connected() = true after Run returned")
	}
}

func TestRunReportsMissedStops(t *testing.T) {
	first := newFakeStream()
	running := []container.Summary{
		summary("id1", "web", "media"), summary("id2", "db", "media"), summary("id3", "other", "games"),
	}
	api := &fakeAPI{
		lists:   []listResult{{items: running}, {items: []container.Summary{summary("id2", "db", "media")}}},
		streams: []*fakeStream{first},
	}
	w := NewWatcher(api, []string{"media"}, discard())
	w.retryDelay = time.Millisecond
	got, _ := start(t, w)
	next(t, got)
	next(t, got)

	// id4 stops while connected, so it is reported only then.
	first.msgs <- message(events.ActionStart, "id4", "job", "media")
	first.msgs <- message(events.ActionDie, "id4", "job", "media")
	next(t, got)
	next(t, got)

	// id1 and id3 are gone after the reconnect; id3 was never managed.
	first.errs <- io.EOF
	if ev := next(t, got); ev.Action != ActionDie || ev.ID != "id1" || ev.Name != "web" {
		t.Errorf("got %+v, want die of id1 web", ev)
	}
	if ev := next(t, got); ev.Action != ActionSync || ev.ID != "id2" {
		t.Errorf("got %+v, want sync of id2", ev)
	}
	none(t, got)
}

func TestRunClosedErrorChannel(t *testing.T) {
	first := newFakeStream()
	api := &fakeAPI{
		lists:   []listResult{{}, {items: []container.Summary{summary("id1", "web", "")}}},
		streams: []*fakeStream{first},
	}
	w := NewWatcher(api, nil, discard())
	w.retryDelay = time.Millisecond
	got, _ := start(t, w)

	close(first.errs) // a closed channel reads as nil
	if ev := next(t, got); ev.ID != "id1" {
		t.Errorf("got %+v, want sync of id1 after reconnect", ev)
	}
}

func TestRunStopsDuringRetryDelay(t *testing.T) {
	api := &fakeAPI{lists: []listResult{{err: errors.New("docker is down")}}}
	w := NewWatcher(api, nil, discard())
	w.retryDelay = time.Hour
	_, stop := start(t, w)
	time.Sleep(20 * time.Millisecond)
	stop() // fails the test if Run waits for the full hour
}

func TestContainerName(t *testing.T) {
	tests := []struct {
		names []string
		want  string
	}{
		{nil, ""},
		{[]string{"/web"}, "web"},
		{[]string{"/media-web-1", "/alias"}, "media-web-1"},
		{[]string{"plain"}, "plain"},
	}
	for _, tt := range tests {
		if got := containerName(tt.names); got != tt.want {
			t.Errorf("containerName(%v) = %q, want %q", tt.names, got, tt.want)
		}
	}
}

func TestRunEnableProjects(t *testing.T) {
	plain := func(id, name, project string, extra map[string]string) container.Summary {
		l := map[string]string{LabelProject: project}
		maps.Copy(l, extra)
		return container.Summary{ID: id, Names: []string{"/" + name}, Labels: l}
	}
	stream := newFakeStream()
	api := &fakeAPI{
		lists: []listResult{{items: []container.Summary{
			plain("id1", "media-web-1", "media", nil),
			plain("id2", "media-db-1", "media", map[string]string{"step.enable": "false"}),
			plain("id3", "games-x-1", "games", nil),
			summary("id4", "labeled", ""),
		}}},
		streams: []*fakeStream{stream},
	}
	w := NewWatcher(api, nil, discard())
	w.Labels = labels.Options{Domain: "example.internal", EnableProjects: []string{"media"}}
	got, _ := start(t, w)

	for _, want := range []string{"id1", "id4"} {
		if ev := next(t, got); ev.ID != want {
			t.Errorf("got %s, want %s", ev.ID, want)
		}
	}
	none(t, got)

	// Events of containers that are not managed are dropped by the watcher.
	other := message(events.ActionStart, "id5", "games-y-1", "games")
	delete(other.Actor.Attributes, "step.enable")
	stream.msgs <- other
	managed := message(events.ActionDie, "id1", "media-web-1", "media")
	delete(managed.Actor.Attributes, "step.enable")
	stream.msgs <- managed
	if ev := next(t, got); ev.ID != "id1" || ev.Action != ActionDie {
		t.Errorf("got %s %s, want die of id1", ev.Action, ev.ID)
	}
	none(t, got)

	// Docker cannot combine "step.enable=true or project" in one filter, so
	// the watcher asks for all containers.
	api.mu.Lock()
	defer api.mu.Unlock()
	if _, ok := api.eventOpts[0].Filters["label"]; ok {
		t.Errorf("event filter = %v, want no label filter", api.eventOpts[0].Filters)
	}
	if len(api.listOpts[0].Filters) != 0 {
		t.Errorf("list filter = %v, want none", api.listOpts[0].Filters)
	}
}
