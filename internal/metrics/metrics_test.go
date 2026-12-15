package metrics

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("status = %d, body %q", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func wantLines(t *testing.T, got string, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if !strings.Contains(got, line+"\n") {
			t.Errorf("metrics do not contain %q", line)
		}
	}
}

func TestExpiry(t *testing.T) {
	const series = `certdock_certificate_expiration_timestamp_seconds{name="app.example.internal"}`
	m := New()
	if got := scrape(t, m); strings.Contains(got, series) {
		t.Error("certificate reported before SetExpiry")
	}

	m.SetExpiry("old", "app.example.internal", time.Unix(1000, 0))
	wantLines(t, scrape(t, m), series+" 1000")

	// A second container with the same name, as when Compose replaces one.
	m.SetExpiry("new", "app.example.internal", time.Unix(2000, 0))
	m.Remove("old")
	wantLines(t, scrape(t, m), series+" 2000")

	m.Remove("unknown")
	wantLines(t, scrape(t, m), series+" 2000")

	m.Remove("new")
	if got := scrape(t, m); strings.Contains(got, series) {
		t.Error("certificate still reported after its last container was removed")
	}
}

func TestFailed(t *testing.T) {
	m := New()
	m.Failed(OpRenew)
	m.Failed(OpRenew)
	wantLines(t, scrape(t, m),
		`certdock_failures_total{operation="issue"} 0`,
		`certdock_failures_total{operation="reload"} 0`,
		`certdock_failures_total{operation="renew"} 2`,
	)
}

func TestNil(t *testing.T) {
	var m *Metrics
	m.SetExpiry("id", "app.example.internal", time.Unix(1000, 0))
	m.Remove("id")
	m.Failed(OpIssue)
}
