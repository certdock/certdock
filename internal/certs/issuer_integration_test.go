package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
	"testing"
	"time"
)

// TestIntegrationIssueRenew gets and renews a certificate from a real
// step-ca. It runs only with CERTDOCK_INTEGRATION=1 and the CERTDOCK_CA_URL,
// CERTDOCK_ROOT, CERTDOCK_PROVISIONER and CERTDOCK_PASSWORD_FILE variables.
// CERTDOCK_TEST_NAME sets the certificate name (default
// certdock-test.example.internal); the CA policy must allow it.
func TestIntegrationIssueRenew(t *testing.T) {
	if os.Getenv("CERTDOCK_INTEGRATION") != "1" {
		t.Skip("set CERTDOCK_INTEGRATION=1 to run")
	}
	if os.Getenv("CERTDOCK_PROVISIONER") == "" {
		t.Skip("set CERTDOCK_PROVISIONER to run against a JWK provisioner")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is not set", k)
		}
		return v
	}
	password, err := os.ReadFile(env("CERTDOCK_PASSWORD_FILE"))
	if err != nil {
		t.Fatal(err)
	}
	password = bytes.TrimRight(password, "\r\n")
	name := os.Getenv("CERTDOCK_TEST_NAME")
	if name == "" {
		name = "certdock-test.example.internal"
	}

	iss, err := NewIssuer(env("CERTDOCK_CA_URL"), env("CERTDOCK_ROOT"), env("CERTDOCK_PROVISIONER"), password)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	first, err := iss.Issue(ctx, name, []string{name}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// step-ca backdates certificates by one minute, so the lifetime is
	// slightly longer than requested.
	lifetime := first.NotAfter.Sub(first.NotBefore)

	renewed, err := iss.Renew(ctx, first)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(renewed.Key, first.Key) {
		t.Error("key changed, want the same key")
	}
	if a, b := leafOf(t, first.Cert), leafOf(t, renewed.Cert); a.SerialNumber.Cmp(b.SerialNumber) == 0 {
		t.Error("serial number did not change")
	} else if strings.Join(a.DNSNames, ",") != strings.Join(b.DNSNames, ",") {
		t.Errorf("SANs changed from %v to %v", a.DNSNames, b.DNSNames)
	}
	if got := renewed.NotAfter.Sub(renewed.NotBefore); got != lifetime {
		t.Errorf("renewed lifetime = %v, want %v", got, lifetime)
	}
	t.Logf("issued until %s, renewed until %s", first.NotAfter.Format(time.TimeOnly), renewed.NotAfter.Format(time.TimeOnly))

	store := Store{Dir: t.TempDir(), Provisioner: iss.Provisioner()}
	if err := store.Write(name, renewed, FileOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Check(name, []string{name}, 5*time.Minute, nil, iss.Root(), time.Now())
	if err != nil || st.State != StateValid {
		t.Errorf("Check = %v %q, %v; want valid", st.State, st.Reason, err)
	}
}

func leafOf(t *testing.T, chain []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(chain)
	if block == nil {
		t.Fatal("no PEM certificate")
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
