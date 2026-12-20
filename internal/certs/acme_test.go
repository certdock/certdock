package certs

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smallstep/certificates/authority/provisioner"
	"golang.org/x/crypto/acme"
)

// fakeACME is a minimal RFC 8555 server. It does not check JWS signatures,
// but it validates http-01 challenges against certdock's Challenges handler
// and signs certificates with the test PKI.
type fakeACME struct {
	t          *testing.T
	pki        *testPKI
	srv        *httptest.Server
	challenges *Challenges
	thumbprint string // of the account key, for the expected key authorization

	// Behavior.
	accountExists bool // GetReg finds an account
	onlyDNS01     bool // offer only dns-01 challenges
	reject        bool // refuse the order (like a CA policy)
	wrongResponse bool // the CA sees another key authorization
	preValid      bool // identifiers were proved for an earlier order
	unreachable   bool // like step-ca when it cannot connect: pending, with an error
	async         bool // validate later: the reply to the challenge is still pending

	mu          sync.Mutex
	registered  bool // the account exists (looked up or created)
	created     bool // a new account was created
	identifiers []acme.AuthzID
	notAfter    time.Time
	authzValid  []bool
	authzError  []string
	finalized   bool
	chain       [][]byte
}

func newFakeACME(t *testing.T, pki *testPKI) *fakeACME {
	t.Helper()
	f := &fakeACME{t: t, pki: pki}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handle))

	// Serve TLS with a certificate from the test PKI, as step-ca does.
	b := pki.bundleFor(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	pair, err := tls.X509KeyPair(b.Cert, b.Key)
	if err != nil {
		t.Fatal(err)
	}
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeACME) directory() string { return f.srv.URL + "/directory" }

func (f *fakeACME) handle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", "nonce-"+rand.Text())
	if r.URL.Path == "/directory" {
		f.json(w, http.StatusOK, map[string]string{
			"newNonce":   f.srv.URL + "/new-nonce",
			"newAccount": f.srv.URL + "/new-account",
			"newOrder":   f.srv.URL + "/new-order",
			"revokeCert": f.srv.URL + "/revoke",
			"keyChange":  f.srv.URL + "/key-change",
		})
		return
	}
	if r.URL.Path == "/new-nonce" {
		w.WriteHeader(http.StatusOK)
		return
	}

	payload := f.payload(r)
	f.mu.Lock()
	defer f.mu.Unlock()

	switch path := r.URL.Path; {
	case path == "/new-account":
		var req struct {
			OnlyReturnExisting bool `json:"onlyReturnExisting"`
		}
		_ = json.Unmarshal(payload, &req)
		if req.OnlyReturnExisting && !f.accountExists && !f.registered {
			f.problem(w, http.StatusBadRequest, "accountDoesNotExist", "no account for this key")
			return
		}
		// 200 for an existing account, 201 for a new one, as step-ca does.
		code := http.StatusOK
		if !f.accountExists && !f.registered {
			code = http.StatusCreated
			f.created = true
		}
		f.registered = true
		w.Header().Set("Location", f.srv.URL+"/account/1")
		f.json(w, code, map[string]string{"status": "valid"})

	case path == "/new-order":
		if f.reject {
			f.problem(w, http.StatusForbidden, "rejectedIdentifier", "not allowed by policy")
			return
		}
		var req struct {
			Identifiers []acme.AuthzID `json:"identifiers"`
			NotAfter    time.Time      `json:"notAfter"`
		}
		if err := json.Unmarshal(payload, &req); err != nil {
			f.t.Errorf("new-order payload: %v", err)
		}
		f.identifiers, f.notAfter = req.Identifiers, req.NotAfter
		f.authzValid = make([]bool, len(req.Identifiers))
		for n := range f.authzValid {
			f.authzValid[n] = f.preValid
		}
		f.authzError = make([]string, len(req.Identifiers))
		w.Header().Set("Location", f.srv.URL+"/order/1")
		f.json(w, http.StatusCreated, f.order())

	case path == "/order/1":
		f.json(w, http.StatusOK, f.order())

	case strings.HasPrefix(path, "/authz/"):
		f.json(w, http.StatusOK, f.authz(f.index(path)))

	case strings.HasPrefix(path, "/chal/"):
		n := f.index(path)
		f.validate(n)
		chal := f.authz(n)["challenges"].([]map[string]any)[0]
		if f.async {
			delete(chal, "error")
			chal["status"] = "pending"
		}
		f.json(w, http.StatusOK, chal)

	case path == "/finalize/1":
		var req struct {
			CSR string `json:"csr"`
		}
		_ = json.Unmarshal(payload, &req)
		der, err := base64.RawURLEncoding.DecodeString(req.CSR)
		if err != nil {
			f.t.Errorf("finalize: %v", err)
		}
		if err := f.sign(der); err != nil {
			f.problem(w, http.StatusBadRequest, "badCSR", err.Error())
			return
		}
		f.finalized = true
		f.json(w, http.StatusOK, f.order())

	case path == "/cert/1":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		for _, der := range f.chain {
			_ = pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		}

	default:
		f.problem(w, http.StatusNotFound, "malformed", "unknown path "+path)
	}
}

// payload decodes the JWS payload of a POST. POST-as-GET has none.
func (f *fakeACME) payload(r *http.Request) []byte {
	var jws struct {
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&jws); err != nil {
		f.t.Errorf("%s: read JWS: %v", r.URL.Path, err)
		return nil
	}
	data, err := base64.RawURLEncoding.DecodeString(jws.Payload)
	if err != nil {
		f.t.Errorf("%s: decode payload: %v", r.URL.Path, err)
	}
	return data
}

func (f *fakeACME) index(path string) int {
	var n int
	_, _ = fmt.Sscanf(path[strings.LastIndex(path, "/")+1:], "%d", &n)
	return n
}

func (f *fakeACME) order() map[string]any {
	status := "ready"
	authzs := make([]string, len(f.identifiers))
	for n, valid := range f.authzValid {
		authzs[n] = fmt.Sprintf("%s/authz/%d", f.srv.URL, n)
		if f.authzError[n] != "" {
			status = "invalid"
		} else if !valid && status == "ready" {
			status = "pending"
		}
	}
	o := map[string]any{
		"status":         status,
		"identifiers":    f.identifiers,
		"authorizations": authzs,
		"finalize":       f.srv.URL + "/finalize/1",
	}
	if f.finalized {
		o["status"] = "valid"
		o["certificate"] = f.srv.URL + "/cert/1"
	}
	return o
}

func (f *fakeACME) authz(n int) map[string]any {
	chal := map[string]any{
		"type":   "http-01",
		"url":    fmt.Sprintf("%s/chal/%d", f.srv.URL, n),
		"token":  fmt.Sprintf("token-%d", n),
		"status": "pending",
	}
	if f.onlyDNS01 {
		chal["type"] = "dns-01"
	}
	status := "pending"
	switch {
	case f.unreachable:
		chal["error"] = map[string]string{"type": "urn:ietf:params:acme:error:connection", "detail": "connection refused"}
	case f.authzValid[n]:
		status, chal["status"] = "valid", "valid"
	case f.authzError[n] != "":
		status, chal["status"] = "invalid", "invalid"
		chal["error"] = map[string]string{"type": "urn:ietf:params:acme:error:incorrectResponse", "detail": f.authzError[n]}
	}
	return map[string]any{
		"identifier": f.identifiers[n],
		"status":     status,
		"challenges": []map[string]any{chal},
	}
}

// validate fetches the challenge response from certdock's handler, as
// step-ca does over HTTP.
func (f *fakeACME) validate(n int) {
	if f.unreachable {
		return
	}
	token := fmt.Sprintf("token-%d", n)
	rec := httptest.NewRecorder()
	f.challenges.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ChallengePath+token, nil))
	want := token + "." + f.thumbprint
	if f.wrongResponse {
		want = token + ".other"
	}
	if rec.Code != http.StatusOK || rec.Body.String() != want {
		f.authzError[n] = fmt.Sprintf("got %d %q, want %q", rec.Code, rec.Body.String(), want)
		return
	}
	f.authzValid[n] = true
}

// sign checks the CSR against the order and signs it like step-ca:
// notBefore backdated by one minute, notAfter from the order.
func (f *fakeACME) sign(der []byte) error {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return err
	}
	var want, got []string
	for _, id := range f.identifiers {
		want = append(want, id.Value)
	}
	got = append(got, csr.DNSNames...)
	for _, ip := range csr.IPAddresses {
		got = append(got, ip.String())
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		return fmt.Errorf("CSR names %v do not match the order %v", got, want)
	}

	notAfter := f.notAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(24 * time.Hour)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		IPAddresses:  csr.IPAddresses,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		ExtraExtensions: []pkix.Extension{
			provisionerExtension(f.t, &provisioner.Extension{Type: provisioner.TypeACME, Name: "acme"}),
		},
	}, f.pki.inter, csr.PublicKey, f.pki.interKey)
	if err != nil {
		return err
	}
	f.chain = [][]byte{leaf, f.pki.inter.Raw}
	return nil
}

func (f *fakeACME) json(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeACME) problem(w http.ResponseWriter, code int, typ, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"type": "urn:ietf:params:acme:error:" + typ, "detail": detail})
}

// testContext returns a context that ends after 10 seconds, so that a test
// with a polling bug fails instead of hanging.
func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// newTestACMEIssuer returns an issuer for f with a new account key.
func newTestACMEIssuer(t *testing.T, f *fakeACME) (*ACMEIssuer, error) {
	t.Helper()
	key := newKey(t)
	tp, err := acme.JWKThumbprint(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	f.thumbprint = tp
	f.challenges = NewChallenges("")
	return newACMEIssuer(testContext(t), f.directory(), f.pki.rootPEM, key, nil, f.challenges)
}

func TestACMEIssue(t *testing.T) {
	pki := newTestPKI(t)
	f := newFakeACME(t, pki)
	i, err := newTestACMEIssuer(t, f)
	if err != nil {
		t.Fatalf("newACMEIssuer() error = %v", err)
	}
	if !f.created {
		t.Error("the account was not created")
	}

	ctx := testContext(t)
	b, err := i.Issue(ctx, "app.example.internal", []string{"app.example.internal", "192.0.2.10"}, 10*time.Minute)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}

	wantIDs := []acme.AuthzID{{Type: "dns", Value: "app.example.internal"}, {Type: "ip", Value: "192.0.2.10"}}
	if !slices.Equal(f.identifiers, wantIDs) {
		t.Errorf("order identifiers = %v, want %v", f.identifiers, wantIDs)
	}
	if got := b.NotAfter.Sub(b.NotBefore); got < 10*time.Minute || got > 12*time.Minute {
		t.Errorf("lifetime = %v, want about 11m (10m plus the 1m backdate)", got)
	}

	s := Store{Dir: t.TempDir(), Provisioner: i.Provisioner()}
	if err := s.Write("app.example.internal", b, FileOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := s.Check("app.example.internal", []string{"app.example.internal", "192.0.2.10"}, 10*time.Minute, nil, i.Root(), time.Now())
	if err != nil || st.State != StateValid {
		t.Errorf("Check = %v %q, %v; want valid", st.State, st.Reason, err)
	}

	pair, err := tls.X509KeyPair(b.Cert, b.Key)
	if err != nil {
		t.Fatalf("certificate and key do not match: %v", err)
	}
	if pair.Leaf.Subject.CommonName != "app.example.internal" {
		t.Errorf("common name = %q", pair.Leaf.Subject.CommonName)
	}
	if n := len(decodeAll(t, b.Cert, "CERTIFICATE")); n != 2 {
		t.Errorf("site.crt has %d certificates, want leaf and intermediate", n)
	}
	if len(decodeAll(t, b.Key, "EC PRIVATE KEY")) != 1 {
		t.Error("site.key is not an EC PRIVATE KEY")
	}
	if string(b.Root) != string(pki.rootPEM) || string(i.Root()) != string(pki.rootPEM) {
		t.Error("root is not the configured root")
	}
	roots := x509.NewCertPool()
	roots.AddCert(pki.root)
	inters := x509.NewCertPool()
	inters.AddCert(pki.inter)
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters}); err != nil {
		t.Errorf("certificate does not chain to the root: %v", err)
	}

	// The challenge response is removed after the order.
	rec := httptest.NewRecorder()
	f.challenges.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ChallengePath+"token-0", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("challenge response still served after the order: %d", rec.Code)
	}
}

func TestACMEIssueDefaultDuration(t *testing.T) {
	f := newFakeACME(t, newTestPKI(t))
	i, err := newTestACMEIssuer(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Issue(testContext(t), "app.example.internal", []string{"app.example.internal"}, 0); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	if !f.notAfter.IsZero() {
		t.Errorf("order notAfter = %v, want none (the CA's default)", f.notAfter)
	}
}

func TestACMEExistingAccount(t *testing.T) {
	f := newFakeACME(t, newTestPKI(t))
	f.accountExists = true
	if _, err := newTestACMEIssuer(t, f); err != nil {
		t.Fatalf("newACMEIssuer() error = %v", err)
	}
	if f.created {
		t.Error("created a new account, want the existing one")
	}
}

func TestACMEIssueErrors(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*fakeACME)
		want  string
	}{
		{"rejected by policy", func(f *fakeACME) { f.reject = true }, "not allowed by policy"},
		{"no http-01", func(f *fakeACME) { f.onlyDNS01 = true }, "the CA offers no http-01 challenge for app.example.internal"},
		{"wrong response", func(f *fakeACME) { f.wrongResponse = true },
			"http-01 challenge failed: the CA's check of /.well-known/acme-challenge/token-0 on port 80 of app.example.internal failed: got 200"},
		{"wrong response, checked later", func(f *fakeACME) { f.wrongResponse, f.async = true, true },
			"http-01 challenge failed for app.example.internal: acme: authorization error for app.example.internal"},
		{"CA cannot connect", func(f *fakeACME) { f.unreachable = true },
			"http-01 challenge failed: the CA's check of /.well-known/acme-challenge/token-0 on port 80 of app.example.internal failed: connection refused"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFakeACME(t, newTestPKI(t))
			i, err := newTestACMEIssuer(t, f)
			if err != nil {
				t.Fatal(err)
			}
			tt.setup(f)
			ctx := testContext(t)
			start := time.Now()
			_, err = i.Issue(ctx, "app.example.internal", []string{"app.example.internal"}, 0)
			if time.Since(start) > 5*time.Second {
				t.Errorf("Issue() took %v, want an early error", time.Since(start))
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Issue() error = %v, want %q", err, tt.want)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "ACME order for app.example.internal") {
				t.Errorf("Issue() error = %v, want it to name the certificate", err)
			}
			if challenge := strings.Contains(tt.want, "challenge failed"); errors.Is(err, ErrChallenge) != challenge {
				t.Errorf("errors.Is(%v, ErrChallenge) = %v, want %v", err, !challenge, challenge)
			}
		})
	}
}

func TestNewACMEIssuerErrors(t *testing.T) {
	pki := newTestPKI(t)
	f := newFakeACME(t, pki)

	t.Run("root does not match the CA", func(t *testing.T) {
		other := newTestPKI(t)
		_, err := newACMEIssuer(testContext(t), f.directory(), other.rootPEM, newKey(t), nil, NewChallenges(""))
		if err == nil || !strings.Contains(err.Error(), "ACME account") {
			t.Errorf("newACMEIssuer() error = %v, want a TLS error", err)
		}
	})
	t.Run("root is not PEM", func(t *testing.T) {
		_, err := newACMEIssuer(testContext(t), f.directory(), []byte("x"), newKey(t), nil, NewChallenges(""))
		if err == nil || !strings.Contains(err.Error(), "not a PEM certificate") {
			t.Errorf("newACMEIssuer() error = %v", err)
		}
	})
}

func TestACMERenewExpired(t *testing.T) {
	pki := newTestPKI(t)
	f := newFakeACME(t, pki)
	i, err := newTestACMEIssuer(t, f)
	if err != nil {
		t.Fatal(err)
	}
	old := pki.bundleFor(t, []string{"app.example.internal"}, nil, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	if _, err := i.Renew(testContext(t), old); !errors.Is(err, ErrExpired) {
		t.Errorf("Renew() error = %v, want ErrExpired", err)
	}
}

func TestBundleFromDER(t *testing.T) {
	pki := newTestPKI(t)
	if _, err := bundleFromDER(nil, pki.leafKey, pki.rootPEM); err == nil {
		t.Error("empty chain: error = nil")
	}
	if _, err := bundleFromDER([][]byte{[]byte("x")}, pki.leafKey, pki.rootPEM); err == nil {
		t.Error("bad certificate: error = nil")
	}
	if _, err := bundleFromDER([][]byte{pki.leaf.Raw}, newKey(t), pki.rootPEM); err == nil || !strings.Contains(err.Error(), "does not match the key") {
		t.Errorf("other key: error = %v", err)
	}
	if _, err := bundleFromDER([][]byte{pki.leaf.Raw}, "not a key", pki.rootPEM); err == nil {
		t.Error("unsupported key: error = nil")
	}
}

func TestACMEIssueAlreadyAuthorized(t *testing.T) {
	f := newFakeACME(t, newTestPKI(t))
	f.preValid = true
	f.wrongResponse = true // would fail if a challenge were tried
	i, err := newTestACMEIssuer(t, f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Issue(testContext(t), "app.example.internal", []string{"app.example.internal"}, 0); err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
}

func TestNewACMEIssuer(t *testing.T) {
	pki := newTestPKI(t)
	f := newFakeACME(t, pki)
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root_ca.pem")
	if err := os.WriteFile(rootFile, pki.rootPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(dir, "certs")

	i, err := NewACMEIssuer(testContext(t), f.directory(), f.srv.URL, rootFile, certDir, NewChallenges(""))
	if err != nil {
		t.Fatalf("NewACMEIssuer() error = %v", err)
	}
	if !f.created || string(i.Root()) != string(pki.rootPEM) {
		t.Errorf("created = %v, root = %q", f.created, i.Root())
	}
	if _, err := os.Stat(filepath.Join(certDir, accountDir, accountKeyFile)); err != nil {
		t.Errorf("account key not saved: %v", err)
	}

	// The next start uses the same account.
	f.created = false
	if _, err := NewACMEIssuer(testContext(t), f.directory(), f.srv.URL, rootFile, certDir, NewChallenges("")); err != nil || f.created {
		t.Errorf("second NewACMEIssuer() error = %v, created = %v, want the existing account", err, f.created)
	}

	for name, args := range map[string][3]string{
		"missing root":    {f.srv.URL, filepath.Join(dir, "missing.pem"), certDir},
		"bad cert folder": {f.srv.URL, rootFile, rootFile},
		"bad CA URL":      {"https://[::1", rootFile, certDir},
	} {
		if _, err := NewACMEIssuer(testContext(t), f.directory(), args[0], args[1], args[2], NewChallenges("")); err == nil {
			t.Errorf("%s: NewACMEIssuer() error = nil", name)
		}
	}
}

func TestChallengeDir(t *testing.T) {
	if got, want := ChallengeDir("/certs"), filepath.Join("/certs", ".acme", "challenges"); got != want {
		t.Errorf("ChallengeDir() = %q, want %q", got, want)
	}
}
