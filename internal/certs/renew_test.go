package certs

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smallstep/certificates/api"
	"github.com/smallstep/certificates/ca"
)

// renewServer is a fake step-ca /renew endpoint. It requires a client
// certificate that chains to the test root, like step-ca, and answers with
// a new certificate for the same key and SANs.
type renewServer struct {
	pki   *testPKI
	url   string
	calls atomic.Int32

	// otherKey makes the server sign a different key than the client's.
	otherKey bool
	// status makes the server fail with this HTTP status.
	status int
}

func newRenewServer(t *testing.T, pki *testPKI) *renewServer {
	t.Helper()
	rs := &renewServer{pki: pki}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(rs.handle))
	srvKey := newKey(t)
	now := time.Now()
	srvCert := newCert(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "ca"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, pki.inter, srvKey, pki.interKey)

	roots := x509.NewCertPool()
	roots.AddCert(pki.root)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvCert.Raw, pki.inter.Raw},
			PrivateKey:  srvKey,
		}},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  roots,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	rs.url = srv.URL
	return rs
}

func (rs *renewServer) handle(w http.ResponseWriter, r *http.Request) {
	rs.calls.Add(1)
	if r.URL.Path != "/renew" || r.Method != http.MethodPost {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if rs.status != 0 {
		w.WriteHeader(rs.status)
		json.NewEncoder(w).Encode(map[string]any{"status": rs.status, "message": "renew refused"})
		return
	}

	old := r.TLS.PeerCertificates[0]
	pub := old.PublicKey
	if rs.otherKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		pub = &key.PublicKey
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      old.Subject,
		DNSNames:     old.DNSNames,
		IPAddresses:  old.IPAddresses,
		NotBefore:    time.Now().Truncate(time.Second),
		NotAfter:     time.Now().Truncate(time.Second).Add(old.NotAfter.Sub(old.NotBefore)),
		KeyUsage:     old.KeyUsage,
		ExtKeyUsage:  old.ExtKeyUsage,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, rs.pki.inter, pub, rs.pki.interKey)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	leaf, _ := x509.ParseCertificate(der)
	json.NewEncoder(w).Encode(api.SignResponse{
		ServerPEM:    api.Certificate{Certificate: leaf},
		CaPEM:        api.Certificate{Certificate: rs.pki.inter},
		CertChainPEM: []api.Certificate{{Certificate: leaf}, {Certificate: rs.pki.inter}},
	})
}

// client returns a step-ca client for the fake server. Renew passes its own
// transport, so the client's transport is never used for /renew.
func (rs *renewServer) client(t *testing.T) *ca.Client {
	t.Helper()
	c, err := ca.NewClient(rs.url, ca.WithTransport(http.DefaultTransport))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRenew(t *testing.T) {
	pki := newTestPKI(t)
	rs := newRenewServer(t, pki)
	now := time.Now()
	current := pki.bundleFor(t, []string{"app.example.internal"}, []net.IP{net.IPv4(192, 0, 2, 10)},
		now.Add(-time.Hour), now.Add(2*time.Hour))

	got, err := renew(context.Background(), rs.client(t), current, pki.rootPEM, now)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(got.Key, current.Key) {
		t.Error("key changed, want the same key")
	}
	if !bytes.Equal(got.Root, pki.rootPEM) {
		t.Error("root is not the current root")
	}
	if bytes.Equal(got.Cert, current.Cert) {
		t.Error("certificate did not change")
	}
	if got.NotAfter.Sub(got.NotBefore) != 3*time.Hour {
		t.Errorf("lifetime = %v, want the old lifetime 3h", got.NotAfter.Sub(got.NotBefore))
	}
	if !got.NotAfter.After(current.NotAfter) {
		t.Errorf("NotAfter = %v, want after %v", got.NotAfter, current.NotAfter)
	}
	if n := len(decodeAll(t, got.Cert, "CERTIFICATE")); n != 2 {
		t.Errorf("certificate chain has %d certificates, want 2", n)
	}

	// The renewed files must pass the same check as newly issued ones.
	store := Store{Dir: t.TempDir()}
	if err := store.Write("app.example.internal", got, FileOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Check("app.example.internal", []string{"app.example.internal", "192.0.2.10"}, 3*time.Hour, nil, pki.rootPEM, time.Now())
	if err != nil || st.State != StateValid {
		t.Errorf("Check = %v %q, %v; want valid", st.State, st.Reason, err)
	}
}

func TestRenewErrors(t *testing.T) {
	pki := newTestPKI(t)
	other := newTestPKI(t)
	now := time.Now()
	valid := pki.bundleFor(t, []string{"app.example.internal"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	expired := pki.bundleFor(t, []string{"app.example.internal"}, nil, now.Add(-2*time.Hour), now.Add(-time.Second))
	fromOtherCA := other.bundleFor(t, []string{"app.example.internal"}, nil, now.Add(-time.Hour), now.Add(time.Hour))
	mismatched := &Bundle{Cert: valid.Cert, Key: fromOtherCA.Key}

	tests := []struct {
		name      string
		current   *Bundle
		root      []byte
		otherKey  bool
		status    int
		want      string
		wantCalls int32
	}{
		{name: "expired", current: expired, root: pki.rootPEM, want: "certificate has expired"},
		{name: "key does not match", current: mismatched, root: pki.rootPEM, want: "read current certificate"},
		{name: "root not PEM", current: valid, root: []byte("x"), want: "root CA is not a PEM certificate"},
		{name: "CA refuses", current: valid, root: pki.rootPEM, status: http.StatusUnauthorized, want: "renew certificate for test", wantCalls: 1},
		{name: "certificate from another CA", current: fromOtherCA, root: pki.rootPEM, want: "renew certificate for test"},
		{name: "CA has a different root", current: valid, root: other.rootPEM, want: "renew certificate for test"},
		{name: "renewed certificate for another key", current: valid, root: pki.rootPEM, otherKey: true, want: "does not match the key", wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := newRenewServer(t, pki)
			rs.otherKey, rs.status = tt.otherKey, tt.status

			_, err := renew(context.Background(), rs.client(t), tt.current, tt.root, now)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
			if got := rs.calls.Load(); got != tt.wantCalls {
				t.Errorf("CA handled %d requests, want %d", got, tt.wantCalls)
			}
		})
	}
}

func TestRenewExpiredIsErrExpired(t *testing.T) {
	pki := newTestPKI(t)
	now := time.Now()
	expired := pki.bundleFor(t, []string{"app.example.internal"}, nil, now.Add(-2*time.Hour), now)

	_, err := renew(context.Background(), nil, expired, pki.rootPEM, now)
	if !errors.Is(err, ErrExpired) {
		t.Errorf("error = %v, want ErrExpired", err)
	}
}
