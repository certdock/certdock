// Package metrics holds the Prometheus metrics of certdock.
package metrics

import (
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Operation is a kind of work that can fail.
type Operation string

// The operations that are counted.
const (
	OpIssue  Operation = "issue"
	OpRenew  Operation = "renew"
	OpReload Operation = "reload"
)

// Metrics records the state of the managed certificates. Its methods can be
// called from several goroutines. A nil *Metrics records nothing.
type Metrics struct {
	registry *prometheus.Registry
	expiry   *prometheus.GaugeVec
	failures *prometheus.CounterVec

	// names holds the certificate name of each container, by container ID.
	// Several containers can use one name, for example while Compose
	// replaces a container, so a name is only removed with its last one.
	mu    sync.Mutex
	names map[string]string
}

// New returns metrics in their own registry, together with the standard Go
// runtime and process metrics.
func New() *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		expiry: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "certdock_certificate_expiration_timestamp_seconds",
			Help: "Time when the certificate expires, in seconds since the Unix epoch.",
		}, []string{"name"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "certdock_failures_total",
			Help: "Failed attempts to issue or renew a certificate, or to reload a container.",
		}, []string{"operation"}),
		names: map[string]string{},
	}
	m.registry.MustRegister(
		m.expiry, m.failures,
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	// Export each counter from the start, so that the first failure is an
	// increase from 0 and not a new series.
	for _, op := range []Operation{OpIssue, OpRenew, OpReload} {
		m.failures.WithLabelValues(string(op))
	}
	return m
}

// SetExpiry records that container id uses the certificate name, which
// expires at notAfter.
func (m *Metrics) SetExpiry(id, name string, notAfter time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.names[id] = name
	m.expiry.WithLabelValues(name).Set(float64(notAfter.Unix()))
}

// Remove forgets container id. The certificate is no longer reported when
// no other container uses it.
func (m *Metrics) Remove(id string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name, ok := m.names[id]
	if !ok {
		return
	}
	delete(m.names, id)
	for _, other := range m.names {
		if other == name {
			return
		}
	}
	m.expiry.DeleteLabelValues(name)
}

// Failed counts one failed operation.
func (m *Metrics) Failed(op Operation) {
	if m == nil {
		return
	}
	m.failures.WithLabelValues(string(op)).Inc()
}

// Handler returns the handler for Prometheus scrapes.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
