package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/certificates/api"
)

// testPKI is a root, an intermediate and a leaf, made locally for tests.
type testPKI struct {
	root, inter, leaf *x509.Certificate
	leafKey, interKey *ecdsa.PrivateKey
	rootPEM           []byte
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	now := time.Now().Truncate(time.Second)

	rootKey := newKey(t)
	root := newCert(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Test Root CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, nil, rootKey, rootKey)

	interKey := newKey(t)
	inter := newCert(t, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "Test Intermediate CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}, root, interKey, rootKey)

	leafKey := newKey(t)
	leaf := newCert(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "app.example.internal"},
		DNSNames:    []string{"app.example.internal"},
		NotBefore:   now,
		NotAfter:    now.Add(12 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, inter, leafKey, interKey)

	return &testPKI{
		root: root, inter: inter, leaf: leaf, leafKey: leafKey, interKey: interKey,
		rootPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}),
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newCert signs tmpl with signerKey. If parent is nil, the certificate is
// self-signed.
func newCert(t *testing.T, tmpl, parent *x509.Certificate, key *ecdsa.PrivateKey, signerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = serial
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// bundle returns a Bundle for the test PKI, as Issue would.
func (p *testPKI) bundle(t *testing.T) *Bundle {
	t.Helper()
	b, err := newBundle(&api.SignResponse{
		CertChainPEM: []api.Certificate{{Certificate: p.leaf}, {Certificate: p.inter}},
	}, p.leafKey, p.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// bundleFor returns a Bundle with a new leaf certificate for the given SANs
// and validity, signed by the test intermediate.
func (p *testPKI) bundleFor(t *testing.T, dns []string, ips []net.IP, notBefore, notAfter time.Time) *Bundle {
	t.Helper()
	key := newKey(t)
	leaf := newCert(t, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "test"},
		DNSNames:    dns,
		IPAddresses: ips,
		NotBefore:   notBefore,
		NotAfter:    notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, p.inter, key, p.interKey)
	b, err := newBundle(&api.SignResponse{
		CertChainPEM: []api.Certificate{{Certificate: leaf}, {Certificate: p.inter}},
	}, key, p.rootPEM)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewBundle(t *testing.T) {
	p := newTestPKI(t)

	tests := []struct {
		name string
		resp *api.SignResponse
	}{
		{
			name: "chain",
			resp: &api.SignResponse{
				CertChainPEM: []api.Certificate{{Certificate: p.leaf}, {Certificate: p.inter}},
			},
		},
		{
			name: "no chain, leaf and CA only",
			resp: &api.SignResponse{
				ServerPEM: api.Certificate{Certificate: p.leaf},
				CaPEM:     api.Certificate{Certificate: p.inter},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := newBundle(tt.resp, p.leafKey, p.rootPEM)
			if err != nil {
				t.Fatalf("newBundle() error = %v", err)
			}

			// site.crt: leaf first, then the intermediate.
			certs := decodeAll(t, b.Cert, "CERTIFICATE")
			if len(certs) != 2 {
				t.Fatalf("got %d certificates, want 2", len(certs))
			}
			if string(certs[0]) != string(p.leaf.Raw) || string(certs[1]) != string(p.inter.Raw) {
				t.Error("certificate chain is not leaf, then intermediate")
			}

			// site.key: EC PRIVATE KEY that matches the leaf.
			if _, err := tls.X509KeyPair(b.Cert, b.Key); err != nil {
				t.Errorf("key does not match certificate: %v", err)
			}
			if !strings.HasPrefix(string(b.Key), "-----BEGIN EC PRIVATE KEY-----") {
				t.Errorf("key PEM type: got %q", strings.SplitN(string(b.Key), "\n", 2)[0])
			}

			if string(b.Root) != string(p.rootPEM) {
				t.Error("root does not match")
			}
			if !b.NotBefore.Equal(p.leaf.NotBefore) || !b.NotAfter.Equal(p.leaf.NotAfter) {
				t.Errorf("validity = %v to %v, want %v to %v", b.NotBefore, b.NotAfter, p.leaf.NotBefore, p.leaf.NotAfter)
			}
		})
	}
}

func TestNewBundleErrors(t *testing.T) {
	p := newTestPKI(t)

	t.Run("no certificate", func(t *testing.T) {
		if _, err := newBundle(&api.SignResponse{}, p.leafKey, p.rootPEM); err == nil {
			t.Error("newBundle() error = nil, want an error")
		}
	})

	t.Run("RSA key", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		resp := &api.SignResponse{CertChainPEM: []api.Certificate{{Certificate: p.leaf}}}
		_, err = newBundle(resp, rsaKey, p.rootPEM)
		if err == nil || !strings.Contains(err.Error(), "unsupported key type *rsa.PrivateKey") {
			t.Errorf("newBundle() error = %v, want unsupported key type", err)
		}
	})
}

func TestReadRoot(t *testing.T) {
	p := newTestPKI(t)
	dir := t.TempDir()

	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw})

	tests := []struct {
		name    string
		file    string
		wantErr string // empty means no error
	}{
		{"root", write("root.pem", p.rootPEM), ""},
		{"text before PEM", write("comment.pem", append([]byte("Test root\n"), p.rootPEM...)), ""},
		{"missing file", filepath.Join(dir, "missing.pem"), "no such file"},
		{"not PEM", write("text.pem", []byte("hello")), "has no PEM certificate"},
		{"key, not certificate", write("key.pem", []byte("-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n")), "has no PEM certificate"},
		{"bad DER", write("bad.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})), "read root certificate"},
		{"leaf, not CA", write("leaf.pem", leafPEM), "is not a CA certificate"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readRoot(tt.file)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("readRoot() error = %v", err)
				}
				if string(got) != string(p.rootPEM) {
					t.Error("readRoot() did not return the root PEM")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("readRoot() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// decodeAll returns the DER bytes of every PEM block of type typ.
func decodeAll(t *testing.T, data []byte, typ string) [][]byte {
	t.Helper()
	var out [][]byte
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out
		}
		if block.Type != typ {
			t.Fatalf("PEM block type %q, want %q", block.Type, typ)
		}
		out = append(out, block.Bytes)
	}
}
