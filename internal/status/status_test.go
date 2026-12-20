package status

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/certdock/certdock/internal/labels"
)

var t0 = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func testBoard() *Board {
	b := New()
	b.now = func() time.Time { return t0 }
	return b
}

func testConfig(name string) labels.Config {
	return labels.Config{Name: name, SANs: []string{name}, Renew: true, Reload: labels.Reload{Kind: labels.ReloadRestart}}
}

func one(t *testing.T, b *Board) Item {
	t.Helper()
	items := b.Snapshot()
	if len(items) != 1 {
		t.Fatalf("Snapshot() has %d items, want 1: %+v", len(items), items)
	}
	return items[0]
}

func TestLifecycle(t *testing.T) {
	b := testBoard()
	cfg := testConfig("a.example.internal")
	expires := t0.Add(24 * time.Hour)
	next := t0.Add(16 * time.Hour)

	// Renewal updates for an unknown container are ignored.
	b.Scheduled("id1", next)
	b.Renewed("id1", expires)
	b.RenewFailed("id1", errors.New("x"))
	b.ReloadFailed("id1", "reload", errors.New("x"))
	b.Stopped("id1")
	if items := b.Snapshot(); len(items) != 0 {
		t.Fatalf("updates for an unknown container created %+v", items)
	}

	b.Certificate("id1", "app-1", cfg, expires, false)
	if it := one(t, b); it.State != StateCreated || !it.Expires.Equal(expires) || it.Name != cfg.Name ||
		it.Reload != "restart" || !it.Renew || it.Container != "app-1" || !it.Updated.Equal(t0) {
		t.Errorf("after Certificate(created) = %+v", it)
	}

	b.Certificate("id1", "app-1", cfg, expires, true)
	b.Scheduled("id1", next)
	if it := one(t, b); it.State != StateOK || !it.NextRenewal.Equal(next) {
		t.Errorf("after Certificate(running) + Scheduled = %+v", it)
	}

	b.RenewFailed("id1", errors.New("CA down"))
	b.RenewFailed("id1", errors.New("CA still down"))
	if it := one(t, b); it.State != StateFailing || it.Error != "renew: CA still down" || it.Failures != 2 || !it.Expires.Equal(expires) {
		t.Errorf("after RenewFailed x2 = %+v", it)
	}

	renewed := expires.Add(time.Hour)
	b.Renewed("id1", renewed)
	if it := one(t, b); it.State != StateOK || it.Error != "" || it.Failures != 0 || !it.Expires.Equal(renewed) {
		t.Errorf("after Renewed = %+v", it)
	}

	b.ReloadFailed("id1", "restart", errors.New("timeout"))
	if it := one(t, b); it.State != StateOK || it.Error != "restart: timeout" || it.Failures != 0 {
		t.Errorf("after ReloadFailed = %+v", it)
	}

	b.Stopped("id1")
	if it := one(t, b); it.State != StateStopped || !it.NextRenewal.IsZero() {
		t.Errorf("after Stopped = %+v", it)
	}

	b.Remove("id1")
	if items := b.Snapshot(); len(items) != 0 {
		t.Errorf("after Remove = %+v", items)
	}
}

func TestFailedAndSkipped(t *testing.T) {
	b := testBoard()
	cfg := testConfig("a.example.internal")

	b.Failed("id1", "app-1", cfg, "issue", errors.New("refused"))
	b.Failed("id1", "app-1", cfg, "issue", errors.New("refused"))
	if it := one(t, b); it.State != StateFailing || it.Error != "issue: refused" || it.Failures != 2 || it.Name != cfg.Name {
		t.Errorf("after Failed x2 = %+v", it)
	}
	b.Certificate("id1", "app-1", cfg, t0.Add(time.Hour), true)
	if it := one(t, b); it.State != StateOK || it.Error != "" || it.Failures != 0 {
		t.Errorf("after Certificate = %+v", it)
	}
	b.Remove("id1")

	b.Skipped("id2", "bad-1", "Bad", errors.Join(errors.New("labels: step.name: not valid"), errors.New("step.mode: not valid")))
	want := Item{ID: "id2", Container: "bad-1", Name: "Bad", State: StateSkipped,
		Error: "labels: step.name: not valid; step.mode: not valid", Updated: t0}
	if it := one(t, b); !reflect.DeepEqual(it, want) {
		t.Errorf("after Skipped = %+v, want %+v", it, want)
	}
}

func TestSnapshotSortedAndCopied(t *testing.T) {
	b := testBoard()
	b.Certificate("id3", "b-2", testConfig("b.example.internal"), t0, true)
	b.Certificate("id2", "b-1", testConfig("b.example.internal"), t0, true)
	b.Certificate("id1", "z-1", testConfig("a.example.internal"), t0, true)

	items := b.Snapshot()
	var got []string
	for _, it := range items {
		got = append(got, it.Container)
	}
	if want := []string{"z-1", "b-1", "b-2"}; !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}

	items[0].SANs[0] = "changed"
	if b.Snapshot()[0].SANs[0] != "a.example.internal" {
		t.Error("Snapshot shares SANs with the board")
	}
}

func TestNilBoard(t *testing.T) {
	var b *Board
	cfg := testConfig("a.example.internal")
	b.Certificate("id", "c", cfg, t0, true)
	b.Failed("id", "c", cfg, "issue", errors.New("x"))
	b.Skipped("id", "c", "", errors.New("x"))
	b.Stopped("id")
	b.Remove("id")
	b.Scheduled("id", t0)
	b.Renewed("id", t0)
	b.RenewFailed("id", errors.New("x"))
	b.ReloadFailed("id", "reload", errors.New("x"))
	if b.Snapshot() != nil {
		t.Error("nil board has items")
	}
}

func TestServeHTTP(t *testing.T) {
	for _, b := range []*Board{testBoard(), nil} {
		rec := httptest.NewRecorder()
		b.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("empty board: %d %q", rec.Code, rec.Header().Get("Content-Type"))
		}
		if body := rec.Body.String(); b != nil && body != `{"time":"2026-12-20T12:00:00Z","containers":[]}`+"\n" {
			t.Errorf("empty board body = %s", body)
		}
	}

	b := testBoard()
	b.Certificate("id1", "app-1", testConfig("a.example.internal"), t0.Add(time.Hour), true)
	rec := httptest.NewRecorder()
	b.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/status", nil))
	var r Report
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if !r.Time.Equal(t0) || !reflect.DeepEqual(r.Containers, b.Snapshot()) {
		t.Errorf("report = %+v", r)
	}
	// Times that are not set are left out.
	var raw struct {
		Containers []map[string]any `json:"containers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw.Containers[0]["next_renewal"]; ok {
		t.Errorf("next_renewal is in the JSON although it is not set: %s", rec.Body)
	}
}
