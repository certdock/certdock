package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/config"
	"github.com/certdock/certdock/internal/docker"
	"github.com/certdock/certdock/internal/labels"
)

func TestDescribe(t *testing.T) {
	now := time.Date(2026, 12, 13, 16, 4, 5, 0, time.UTC)
	tests := []struct {
		name string
		ev   docker.Event
		opts labels.Options
		want string
	}{
		{
			name: "valid labels",
			ev: docker.Event{Action: docker.ActionSync, ID: "0123456789abcdef", Name: "web-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "web.example.internal", "step.duration": "1h", "step.reload": "signal:SIGHUP",
			}},
			want: "16:04:05 sync    web-1 (0123456789ab)  name=web.example.internal sans=web.example.internal duration=1h0m0s renew=true reload=signal:SIGHUP",
		},
		{
			name: "default duration",
			ev: docker.Event{Action: docker.ActionStart, ID: "abc", Name: "web-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "web.example.internal", "step.renew": "false",
			}},
			want: "16:04:05 start   web-1 (abc)  name=web.example.internal sans=web.example.internal duration=default renew=false reload=restart",
		},
		{
			name: "invalid labels on one line",
			ev: docker.Event{Action: docker.ActionCreate, ID: "abc", Name: "bad-1", Labels: map[string]string{
				"step.enable": "true", "step.name": "bad.example.internal", "step.duration": "48h", "step.mode": "999",
			}},
			want: "16:04:05 create  bad-1 (abc)  INVALID: step.duration: must be from 5m0s to 24h0m0s, got \"48h\"; step.mode: must be an octal mode from 0001 to 0777, got \"999\"",
		},
		{
			name: "default name",
			ev: docker.Event{Action: docker.ActionStart, ID: "abc", Name: "media-jellyfin-1", Labels: map[string]string{
				"step.enable": "true", "com.docker.compose.service": "jellyfin",
			}},
			opts: labels.Options{Domain: "example.internal"},
			want: "16:04:05 start   media-jellyfin-1 (abc)  name=jellyfin.example.internal sans=jellyfin.example.internal duration=default renew=true reload=restart",
		},
		{
			name: "destroy",
			ev:   docker.Event{Action: docker.ActionDestroy, ID: "abc", Name: "web-1"},
			want: "16:04:05 destroy web-1 (abc)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := describe(tt.ev, tt.opts, now)
			if got != tt.want {
				t.Errorf("describe() =\n  %s\nwant\n  %s", got, tt.want)
			}
			if strings.Contains(got, "\n") {
				t.Error("describe() returned more than one line")
			}
		})
	}
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	log := newLogger(&buf, "info", "json")
	log.Debug("hidden")
	log.Info("certificate written", "name", "app.example.internal", "in", 166*time.Second)

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("output %q is not one JSON object: %v", buf.String(), err)
	}
	for key, want := range map[string]string{"level": "INFO", "msg": "certificate written", "name": "app.example.internal", "in": "2m46s"} {
		if rec[key] != want {
			t.Errorf("%s = %v, want %q", key, rec[key], want)
		}
	}
	if _, ok := rec["time"]; !ok {
		t.Error("no time field")
	}

	buf.Reset()
	log = newLogger(&buf, "debug", "text")
	log.Debug("shown", "name", "app.example.internal")
	if got := buf.String(); !strings.Contains(got, `level=DEBUG msg=shown name=app.example.internal`) {
		t.Errorf("text output = %q", got)
	}

	buf.Reset()
	log = newLogger(&buf, "bogus", "json")
	log.Debug("hidden")
	log.Info("shown")
	if got := buf.String(); strings.Contains(got, "hidden") || !strings.Contains(got, "shown") {
		t.Errorf("invalid level should fall back to info, output = %q", got)
	}
}

func TestHealthcheck(t *testing.T) {
	var status atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	t.Setenv(config.EnvListen, srv.Listener.Addr().String())

	status.Store(http.StatusOK)
	if err := run([]string{"healthcheck"}, io.Discard); err != nil {
		t.Errorf("healthy: error = %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	if err := run([]string{"healthcheck"}, io.Discard); err == nil {
		t.Error("unhealthy: error = nil")
	}
	t.Setenv(config.EnvListen, config.ListenOff)
	if err := run([]string{"healthcheck"}, io.Discard); err == nil || !strings.Contains(err.Error(), "CERTDOCK_LISTEN is off") {
		t.Errorf("server off: error = %v", err)
	}
}

func TestExplainIssueError(t *testing.T) {
	challenge := fmt.Errorf("ACME order for a: %w: the CA's check failed", certs.ErrChallenge)
	other := errors.New("CA unreachable")
	acme := config.Config{ACMEDirectory: "https://ca.example.internal/acme/acme/directory"}

	if err := explainIssueError(acme, challenge); !errors.Is(err, certs.ErrChallenge) || !strings.Contains(err.Error(), `"certdock run" answers the challenge`) {
		t.Errorf("ACME challenge error = %v, want the hint", err)
	}
	if err := explainIssueError(acme, other); err.Error() != other.Error() {
		t.Errorf("other error = %v, want it unchanged", err)
	}
	if err := explainIssueError(config.Config{}, challenge); err.Error() != challenge.Error() {
		t.Errorf("JWK mode: error = %v, want it unchanged", err)
	}
}

// newIssuer must return a nil interface on errors, not a nil pointer in an
// interface, so that callers can compare it with nil.
func TestNewIssuerErrors(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "root_ca.pem")
	if err := os.WriteFile(root, testRootPEM(t), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := map[string]config.Config{
		"JWK, missing password file": {
			CAURL: "https://127.0.0.1:1", Root: root, Provisioner: "certdock",
			PasswordFile: filepath.Join(dir, "missing"), CertDir: dir,
		},
		"JWK, CA unreachable": {
			CAURL: "https://127.0.0.1:1", Root: root, Provisioner: "certdock",
			PasswordFile: root, CertDir: dir,
		},
		"ACME, CA unreachable": {
			CAURL: "https://127.0.0.1:1", Root: root, CertDir: dir,
			ACMEDirectory: "https://127.0.0.1:1/acme/acme/directory", ACMEListen: ":8080",
		},
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			iss, challenges, err := newIssuer(ctx, cfg)
			if err == nil {
				t.Fatal("newIssuer() error = nil")
			}
			if iss != nil || challenges != nil {
				t.Errorf("newIssuer() = %#v, %v, want nil values with the error", iss, challenges)
			}
			if got, want := unreachable(err), strings.HasSuffix(name, "CA unreachable"); got != want {
				t.Errorf("unreachable(%v) = %v, want %v", err, got, want)
			}
		})
	}
}

// testRootPEM returns a self-signed CA certificate.
func testRootPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestWaitForCA(t *testing.T) {
	refused := fmt.Errorf("load provisioner: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})
	badRoot := errors.New("root does not match the CA")
	delay := 5 * time.Second

	tests := []struct {
		name     string
		errs     []error // returned by the calls before the last one
		last     error
		wantErr  error
		wantWait time.Duration
	}{
		{"reachable", nil, nil, nil, 0},
		{"CA starts later", []error{refused, refused}, nil, nil, 2 * delay},
		{"configuration error", nil, badRoot, badRoot, 0},
		{"configuration error after a wait", []error{refused}, badRoot, badRoot, delay},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var logs bytes.Buffer
				log := slog.New(slog.NewTextHandler(&logs, nil))
				calls := 0
				start := time.Now()
				iss, _, err := waitForCA(t.Context(), log, delay, func(context.Context) (issuer, *certs.Challenges, error) {
					calls++
					if calls <= len(tt.errs) {
						return nil, nil, tt.errs[calls-1]
					}
					if tt.last != nil {
						return nil, nil, tt.last
					}
					return &certs.ACMEIssuer{}, nil, nil
				})
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("error = %v, want %v", err, tt.wantErr)
				}
				if (iss == nil) != (tt.wantErr != nil) {
					t.Errorf("issuer = %v with error %v", iss, err)
				}
				if calls != len(tt.errs)+1 {
					t.Errorf("calls = %d, want %d", calls, len(tt.errs)+1)
				}
				if got := time.Since(start); got != tt.wantWait {
					t.Errorf("waited %v, want %v", got, tt.wantWait)
				}
				if got := strings.Count(logs.String(), "cannot reach the CA, trying again"); got != len(tt.errs) {
					t.Errorf("%d warnings, want %d:\n%s", got, len(tt.errs), logs.String())
				}
			})
		})
	}
}

func TestWaitForCAStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		go func() {
			time.Sleep(12 * time.Second)
			cancel()
		}()
		iss, _, err := waitForCA(ctx, slog.New(slog.DiscardHandler), 5*time.Second, func(context.Context) (issuer, *certs.Challenges, error) {
			return nil, nil, refused
		})
		if !errors.Is(err, context.Canceled) || iss != nil {
			t.Errorf("waitForCA() = %v, %v, want context.Canceled", iss, err)
		}
	})
}
