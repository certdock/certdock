package certs

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/certificates/api"
	"github.com/smallstep/certificates/authority/provisioner"
)

func TestCheck(t *testing.T) {
	p := newTestPKI(t)
	other := newTestPKI(t) // a different CA
	now := time.Now()
	hour := time.Hour
	name := "app.example.internal"

	good := p.bundleFor(t, []string{name}, nil, now.Add(-hour), now.Add(hour))
	withIP := p.bundleFor(t, []string{name}, []net.IP{net.ParseIP("192.0.2.10")}, now.Add(-hour), now.Add(hour))
	withIPv6 := p.bundleFor(t, []string{name}, []net.IP{net.ParseIP("fd00::10")}, now.Add(-hour), now.Add(hour))
	expired := p.bundleFor(t, []string{name}, nil, now.Add(-2*hour), now.Add(-hour))
	notYet := p.bundleFor(t, []string{name}, nil, now.Add(hour), now.Add(2*hour))
	fromOther := other.bundleFor(t, []string{name}, nil, now.Add(-hour), now.Add(hour))

	// mixed has good's certificate with another key.
	mixed := *good
	mixed.Key = withIP.Key
	// otherRoot has good's files but the root.crt of another CA.
	otherRoot := *good
	otherRoot.Root = other.rootPEM

	tests := []struct {
		name       string
		bundle     *Bundle
		edit       func(dir string) // changes the files after writing
		sans       []string
		root       []byte
		want       State
		wantReason string
	}{
		{"valid", good, nil, []string{name}, p.rootPEM, StateValid, ""},
		{"valid with IP", withIP, nil, []string{name, "192.0.2.10"}, p.rootPEM, StateValid, ""},
		{"SAN order and case do not matter", withIP, nil, []string{"192.0.2.10", "App.example.internal"}, p.rootPEM, StateValid, ""},
		{"IPv6 in another form", withIPv6, nil, []string{name, "FD00:0:0::10"}, p.rootPEM, StateValid, ""},
		{"root file without final newline", good, func(dir string) {
			writeFile(t, filepath.Join(dir, RootFile), []byte(strings.TrimSpace(string(p.rootPEM))))
		}, []string{name}, p.rootPEM, StateValid, ""},

		{"no files", nil, nil, []string{name}, p.rootPEM, StateMissing, "site.crt does not exist"},
		{"key missing", good, func(dir string) { os.Remove(filepath.Join(dir, KeyFile)) }, []string{name}, p.rootPEM, StateMissing, "site.key does not exist"},
		{"root missing", good, func(dir string) { os.Remove(filepath.Join(dir, RootFile)) }, []string{name}, p.rootPEM, StateMissing, "root.crt does not exist"},

		{"key does not match", &mixed, nil, []string{name}, p.rootPEM, StateInvalid, "do not match"},
		{"certificate is garbage", good, func(dir string) { writeFile(t, filepath.Join(dir, CertFile), []byte("x")) }, []string{name}, p.rootPEM, StateInvalid, "cannot be read"},
		{"expired", expired, nil, []string{name}, p.rootPEM, StateInvalid, "certificate expired"},
		{"not valid yet", notYet, nil, []string{name}, p.rootPEM, StateInvalid, "does not chain"},
		{"SAN added in labels", good, nil, []string{name, "192.0.2.10"}, p.rootPEM, StateInvalid, "SANs are app.example.internal, labels want 192.0.2.10,app.example.internal"},
		{"SAN removed from labels", withIP, nil, []string{name}, p.rootPEM, StateInvalid, "SANs are"},
		{"root.crt from another CA", &otherRoot, nil, []string{name}, p.rootPEM, StateInvalid, "root.crt is not the current root CA"},
		{"CA was replaced", good, nil, []string{name}, other.rootPEM, StateInvalid, "root.crt is not the current root CA"},
		{"certificate from another CA", fromOther, func(dir string) {
			writeFile(t, filepath.Join(dir, RootFile), p.rootPEM)
		}, []string{name}, p.rootPEM, StateInvalid, "does not chain to the current root CA"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Store{Dir: t.TempDir()}
			if tt.bundle != nil {
				if err := s.Write(name, tt.bundle, FileOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if tt.edit != nil {
				tt.edit(s.Path(name))
			}

			got, err := s.Check(name, tt.sans, 0, nil, tt.root, now)
			if err != nil {
				t.Fatalf("Check() error = %v", err)
			}
			if got.State != tt.want {
				t.Errorf("State = %v (%s), want %v", got.State, got.Reason, tt.want)
			}
			if !strings.Contains(got.Reason, tt.wantReason) {
				t.Errorf("Reason = %q, want it to contain %q", got.Reason, tt.wantReason)
			}
			if tt.want == StateValid {
				if got.Reason != "" {
					t.Errorf("Reason = %q, want empty", got.Reason)
				}
				if !got.NotAfter.Equal(tt.bundle.NotAfter) {
					t.Errorf("NotAfter = %v, want %v", got.NotAfter, tt.bundle.NotAfter)
				}
				if time.Since(got.Modified) > time.Minute {
					t.Errorf("Modified = %v, want about now", got.Modified)
				}
			}
		})
	}
}

func TestCheckErrors(t *testing.T) {
	p := newTestPKI(t)
	b := p.bundle(t)

	t.Run("bad name", func(t *testing.T) {
		if _, err := (Store{Dir: t.TempDir()}).Check("../x", nil, 0, nil, p.rootPEM, time.Now()); err == nil {
			t.Error("Check() error = nil, want a name error")
		}
	})

	t.Run("unreadable file", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root can read any file")
		}
		s := Store{Dir: t.TempDir()}
		if err := s.Write("app.example.internal", b, FileOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(s.Path("app.example.internal"), KeyFile), 0); err != nil {
			t.Fatal(err)
		}
		_, err := s.Check("app.example.internal", []string{"app.example.internal"}, 0, nil, p.rootPEM, time.Now())
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Errorf("Check() error = %v, want permission denied", err)
		}
	})

	t.Run("current root is not PEM", func(t *testing.T) {
		s := Store{Dir: t.TempDir()}
		if err := s.Write("app.example.internal", b, FileOptions{}); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(s.Path("app.example.internal"), RootFile), []byte("x"))
		_, err := s.Check("app.example.internal", []string{"app.example.internal"}, 0, nil, []byte("x"), time.Now())
		if err == nil {
			t.Error("Check() error = nil, want an error")
		}
	})
}

func TestStateString(t *testing.T) {
	for s, want := range map[State]string{StateMissing: "missing", StateInvalid: "invalid", StateValid: "valid", State(9): "State(9)"} {
		if got := s.String(); got != want {
			t.Errorf("State(%d).String() = %q, want %q", int(s), got, want)
		}
	}
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckDuration(t *testing.T) {
	p := newTestPKI(t)
	now := time.Now().Truncate(time.Second)
	name := "app.example.internal"
	m := time.Minute

	tests := []struct {
		name     string
		lifetime time.Duration // of the certificate on disk
		duration time.Duration // step.duration; 0 = not set
		want     State
	}{
		{"not set", 24 * time.Hour, 0, StateValid},
		{"exact", 10 * m, 10 * m, StateValid},
		{"with step-ca's 1-minute backdate", 11 * m, 10 * m, StateValid},
		{"longest accepted", 12 * m, 10 * m, StateValid},
		{"label shortened", 24*time.Hour + m, 10 * m, StateInvalid},
		{"label lengthened", 11 * m, time.Hour, StateInvalid},
		{"a little too long", 12*m + time.Second, 10 * m, StateInvalid},
		{"a little too short", 10*m - time.Second, 10 * m, StateInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Store{Dir: t.TempDir()}
			notBefore := now.Add(-m)
			b := p.bundleFor(t, []string{name}, nil, notBefore, notBefore.Add(tt.lifetime))
			if err := s.Write(name, b, FileOptions{}); err != nil {
				t.Fatal(err)
			}

			got, err := s.Check(name, []string{name}, tt.duration, nil, p.rootPEM, now)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != tt.want {
				t.Errorf("State = %v (%s), want %v", got.State, got.Reason, tt.want)
			}
			if tt.want == StateInvalid && !strings.Contains(got.Reason, "certificate lifetime is "+tt.lifetime.String()+", labels want "+tt.duration.String()) {
				t.Errorf("Reason = %q", got.Reason)
			}
		})
	}
}

func provisionerExtension(t *testing.T, e *provisioner.Extension) pkix.Extension {
	t.Helper()
	ext, err := e.ToExtension()
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

// bundleWithExtensions returns a valid Bundle for name with extra
// certificate extensions.
func (p *testPKI) bundleWithExtensions(t *testing.T, name string, exts ...pkix.Extension) *Bundle {
	t.Helper()
	key := newKey(t)
	now := time.Now()
	leaf := newCert(t, &x509.Certificate{
		Subject:         pkix.Name{CommonName: name},
		DNSNames:        []string{name},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        now.Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: exts,
	}, p.inter, key, p.interKey)
	b, err := newBundle(&api.SignResponse{
		CertChainPEM: []api.Certificate{{Certificate: leaf}, {Certificate: p.inter}},
	}, key, p.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckProvisioner(t *testing.T) {
	p := newTestPKI(t)
	name := "app.example.internal"
	jwk := func(n string) pkix.Extension {
		return provisionerExtension(t, &provisioner.Extension{Type: provisioner.TypeJWK, Name: n, CredentialID: "kid"})
	}
	acme := func(n string) pkix.Extension {
		return provisionerExtension(t, &provisioner.Extension{Type: provisioner.TypeACME, Name: n})
	}
	broken := pkix.Extension{Id: provisioner.StepOIDProvisioner, Value: []byte("not ASN.1")}
	wantJWK := Provisioner{Type: provisioner.TypeJWK, Name: "certdock"}
	wantACME := Provisioner{Type: provisioner.TypeACME}

	tests := []struct {
		name   string
		want   Provisioner
		exts   []pkix.Extension
		reason string // "" = valid
	}{
		{"no check", Provisioner{}, nil, ""},
		{"no check, any provisioner", Provisioner{}, []pkix.Extension{acme("acme")}, ""},
		{"JWK", wantJWK, []pkix.Extension{jwk("certdock")}, ""},
		{"ACME, any name", wantACME, []pkix.Extension{acme("acme")}, ""},
		{"ACME, other name", wantACME, []pkix.Extension{acme("homelab")}, ""},
		{"JWK to ACME", wantACME, []pkix.Extension{jwk("certdock")},
			`certificate is from the JWK provisioner "certdock", certdock uses an ACME provisioner`},
		{"ACME to JWK", wantJWK, []pkix.Extension{acme("acme")},
			`certificate is from the ACME provisioner "acme", certdock uses the JWK provisioner "certdock"`},
		{"other JWK provisioner", wantJWK, []pkix.Extension{jwk("admin")},
			`certificate is from the JWK provisioner "admin", certdock uses the JWK provisioner "certdock"`},
		{"no extension", wantJWK, nil,
			`certificate is from an unknown provisioner, certdock uses the JWK provisioner "certdock"`},
		{"unreadable extension", wantACME, []pkix.Extension{broken},
			`certificate is from an unknown provisioner, certdock uses an ACME provisioner`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Store{Dir: t.TempDir(), Provisioner: tt.want}
			if err := s.Write(name, p.bundleWithExtensions(t, name, tt.exts...), FileOptions{}); err != nil {
				t.Fatal(err)
			}
			got, err := s.Check(name, []string{name}, 0, nil, p.rootPEM, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if tt.reason == "" {
				if got.State != StateValid {
					t.Errorf("State = %v (%s), want valid", got.State, got.Reason)
				}
				return
			}
			if got.State != StateInvalid || got.Reason != tt.reason {
				t.Errorf("Check = %v %q, want invalid %q", got.State, got.Reason, tt.reason)
			}
		})
	}
}
