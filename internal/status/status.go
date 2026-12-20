// Package status keeps the current state of each managed container, for
// "certdock status".
package status

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/certdock/certdock/internal/labels"
)

// State says how a container is doing.
type State string

// The states.
const (
	// StateOK: the container runs and its certificate is valid.
	StateOK State = "ok"
	// StateCreated: the certificate is ready, the container has not
	// started yet.
	StateCreated State = "created"
	// StateFailing: the certificate could not be checked, issued, written or
	// renewed. certdock tries again.
	StateFailing State = "failing"
	// StateSkipped: the labels are not valid, so certdock does nothing.
	StateSkipped State = "skipped"
	// StateStopped: the container is stopped. Its certificate is not
	// renewed until it starts again.
	StateStopped State = "stopped"
)

// Item is the state of one container.
type Item struct {
	ID          string    `json:"id"`
	Container   string    `json:"container"`
	Name        string    `json:"name,omitempty"`
	SANs        []string  `json:"sans,omitempty"`
	State       State     `json:"state"`
	Expires     time.Time `json:"expires,omitzero"`
	NextRenewal time.Time `json:"next_renewal,omitzero"`
	Renew       bool      `json:"renew"`
	Reload      string    `json:"reload,omitempty"`
	// Error is the last error, for example "renew: ...". A successful
	// issue or renewal clears it.
	Error string `json:"error,omitempty"`
	// Failures counts the failed attempts since the last success.
	Failures int       `json:"failures,omitempty"`
	Updated  time.Time `json:"updated"`
}

// Report is what the status endpoint returns.
type Report struct {
	Time       time.Time `json:"time"`
	Containers []Item    `json:"containers"`
}

// Board holds the state of the managed containers, by container ID. Its
// methods can be called from several goroutines. A nil *Board records
// nothing.
type Board struct {
	now func() time.Time

	mu    sync.Mutex
	items map[string]*Item
}

// New returns an empty board.
func New() *Board {
	return &Board{now: time.Now, items: map[string]*Item{}}
}

// Certificate records that container id has a valid certificate for cfg,
// which expires at notAfter. running is false for a created container.
func (b *Board) Certificate(id, container string, cfg labels.Config, notAfter time.Time, running bool) {
	b.update(id, container, true, func(it *Item) {
		it.setConfig(cfg)
		it.State = StateCreated
		if running {
			it.State = StateOK
		}
		it.Expires = notAfter
		it.Error, it.Failures = "", 0
	})
}

// Failed records that op failed for container id, while it had no usable
// certificate. certdock tries again.
func (b *Board) Failed(id, container string, cfg labels.Config, op string, err error) {
	b.update(id, container, true, func(it *Item) {
		it.setConfig(cfg)
		it.State = StateFailing
		it.fail(op, err)
	})
}

// Skipped records that the labels of container id are not valid. name is
// the step.name label as it is, for the report.
func (b *Board) Skipped(id, container, name string, err error) {
	b.update(id, container, true, func(it *Item) {
		*it = Item{ID: id, Container: container, Name: name, State: StateSkipped,
			Error: "labels: " + strings.TrimPrefix(oneLine(err), "labels: ")}
	})
}

// Stopped records that container id has stopped.
func (b *Board) Stopped(id string) {
	b.update(id, "", false, func(it *Item) {
		it.State = StateStopped
		it.NextRenewal = time.Time{}
	})
}

// Remove forgets container id.
func (b *Board) Remove(id string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.items, id)
}

// Scheduled records the time of the next renewal of container id. A zero
// time means that no renewal is scheduled.
func (b *Board) Scheduled(id string, at time.Time) {
	b.update(id, "", false, func(it *Item) { it.NextRenewal = at })
}

// Renewed records a new certificate of container id, which expires at
// notAfter.
func (b *Board) Renewed(id string, notAfter time.Time) {
	b.update(id, "", false, func(it *Item) {
		it.State = StateOK
		it.Expires = notAfter
		it.Error, it.Failures = "", 0
	})
}

// RenewFailed records a failed renewal of container id. The current
// certificate is kept until a renewal succeeds.
func (b *Board) RenewFailed(id string, err error) {
	b.update(id, "", false, func(it *Item) {
		it.State = StateFailing
		it.fail("renew", err)
	})
}

// ReloadFailed records that container id could not be reloaded or
// restarted. Reloads are not retried, so the state does not change.
func (b *Board) ReloadFailed(id, op string, err error) {
	b.update(id, "", false, func(it *Item) { it.Error = op + ": " + oneLine(err) })
}

// Snapshot returns a copy of all items, sorted by name, then container.
func (b *Board) Snapshot() []Item {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	items := make([]Item, 0, len(b.items))
	for _, it := range b.items {
		c := *it
		c.SANs = slices.Clone(it.SANs)
		items = append(items, c)
	}
	b.mu.Unlock()

	slices.SortFunc(items, func(x, y Item) int {
		return cmp.Or(cmp.Compare(x.Name, y.Name), cmp.Compare(x.Container, y.Container), cmp.Compare(x.ID, y.ID))
	})
	return items
}

// ServeHTTP answers with the Report as JSON.
func (b *Board) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	r := Report{Time: time.Now(), Containers: b.Snapshot()}
	if b != nil {
		r.Time = b.now()
	}
	if r.Containers == nil {
		r.Containers = []Item{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(r)
}

// update calls f with the item of container id. If there is none, it
// creates one when create is true, and does nothing when it is false. That
// way a renewal that ends after its container was removed does not bring the
// container back.
func (b *Board) update(id, container string, create bool, f func(*Item)) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	it := b.items[id]
	if it == nil {
		if !create {
			return
		}
		it = &Item{ID: id}
		b.items[id] = it
	}
	if container != "" {
		it.Container = container
	}
	f(it)
	it.Updated = b.now()
}

func (it *Item) setConfig(cfg labels.Config) {
	it.Name = cfg.Name
	it.SANs = slices.Clone(cfg.SANs)
	it.Renew = cfg.Renew
	it.Reload = cfg.Reload.String()
}

func (it *Item) fail(op string, err error) {
	it.Error = op + ": " + oneLine(err)
	it.Failures++
}

// oneLine joins the lines of a joined error with "; ".
func oneLine(err error) string {
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}
