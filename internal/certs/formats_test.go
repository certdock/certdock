package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/certdock/certdock/internal/labels"
)

func TestWriteFormats(t *testing.T) {
	p := newTestPKI(t)
	b := p.bundle(t)
	s := Store{Dir: t.TempDir()}
	name := "app.example.internal"
	dir := s.Path(name)
	both := []labels.Format{labels.FormatCombined, labels.FormatP12}

	if err := s.Write(name, b, FileOptions{Formats: both}); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(filepath.Join(dir, P12File))
	if err != nil {
		t.Fatal(err)
	}
	key, leaf, cas, err := pkcs12.DecodeChain(data, "")
	if err != nil {
		t.Fatalf("decode %s with an empty password: %v", P12File, err)
	}
	if !bytes.Equal(leaf.Raw, p.leaf.Raw) {
		t.Error("PKCS#12 certificate is not the leaf")
	}
	if len(cas) != 1 || !bytes.Equal(cas[0].Raw, p.inter.Raw) {
		t.Errorf("PKCS#12 CA certificates = %d, want the intermediate", len(cas))
	}
	if k, ok := key.(*ecdsa.PrivateKey); !ok || !k.Equal(p.leafKey) {
		t.Error("PKCS#12 key is not the leaf key")
	}

	checkContent(t, filepath.Join(dir, CombinedFile), append(append([]byte{}, b.Cert...), b.Key...))
	checkMode(t, filepath.Join(dir, P12File), DefaultKeyMode)
	checkMode(t, filepath.Join(dir, CombinedFile), DefaultKeyMode)
	checkNoTempFiles(t, dir)

	st, err := s.Check(name, []string{name}, 0, both, p.rootPEM, time.Now())
	if err != nil || st.State != StateValid {
		t.Errorf("Check = %v %q, %v; want valid", st.State, st.Reason, err)
	}

	// step.mode applies to the extra files too.
	if err := s.Write(name, b, FileOptions{Mode: 0o640, Formats: both}); err != nil {
		t.Fatal(err)
	}
	checkMode(t, filepath.Join(dir, P12File), 0o640)
	checkMode(t, filepath.Join(dir, CombinedFile), 0o640)

	// A format that is no longer wanted is removed.
	if err := s.Write(name, b, FileOptions{Formats: []labels.Format{labels.FormatCombined}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, P12File)); !os.IsNotExist(err) {
		t.Errorf("%s still exists: %v", P12File, err)
	}
	st, err = s.Check(name, []string{name}, 0, both, p.rootPEM, time.Now())
	if err != nil || st.State != StateMissing || st.Reason != P12File+" does not exist" {
		t.Errorf("Check = %v %q, %v; want missing %s", st.State, st.Reason, err, P12File)
	}
}

func TestWriteFormatsError(t *testing.T) {
	p := newTestPKI(t)
	s := Store{Dir: t.TempDir()}
	name := "app.example.internal"
	good := p.bundle(t)
	if err := s.Write(name, good, FileOptions{}); err != nil {
		t.Fatal(err)
	}

	bad := *good
	bad.Key = []byte("not a key")
	err := s.Write(name, &bad, FileOptions{Formats: []labels.Format{labels.FormatP12}})
	if err == nil || !strings.Contains(err.Error(), "PKCS#12") {
		t.Fatalf("Write() error = %v, want a PKCS#12 error", err)
	}
	// Nothing was replaced.
	checkContent(t, filepath.Join(s.Path(name), KeyFile), good.Key)
	checkNoTempFiles(t, s.Path(name))

	err = s.Write(name, good, FileOptions{Formats: []labels.Format{"pfx"}})
	if err == nil || !strings.Contains(err.Error(), `unknown format "pfx"`) {
		t.Errorf("Write() error = %v, want unknown format", err)
	}
}

func TestEncodeP12Errors(t *testing.T) {
	p := newTestPKI(t)
	good := p.bundle(t)

	pkcs8, err := x509.MarshalPKCS8PrivateKey(p.leafKey)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		key  []byte
		cert []byte
		want string
	}{
		{"key not PEM", []byte("x"), good.Cert, "the key is not PEM"},
		{"key not in EC form", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), good.Cert, "read key"},
		{"no certificate", good.Key, nil, "no certificate"},
		{"bad certificate", good.Key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}), "read certificate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := encodeP12(&Bundle{Key: tt.key, Cert: tt.cert})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("encodeP12() error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestFormatFile(t *testing.T) {
	for f, want := range map[labels.Format]string{
		labels.FormatP12:      P12File,
		labels.FormatCombined: CombinedFile,
		"pfx":                 "",
	} {
		if got := FormatFile(f); got != want {
			t.Errorf("FormatFile(%q) = %q, want %q", f, got, want)
		}
	}
}
