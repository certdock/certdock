package certs

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestIntegrationACME gets a certificate from a real step-ca with an ACME
// provisioner, then renews it over mutual TLS. It runs only with
// CERTDOCK_INTEGRATION=1 and CERTDOCK_ACME_DIRECTORY, CERTDOCK_CA_URL and
// CERTDOCK_ROOT.
//
// The CA must reach this test's challenge server: CERTDOCK_TEST_NAME
// (default acme-test.example.internal) must resolve, for the CA, to this
// machine, and the CA must send http-01 requests to the port of
// CERTDOCK_ACME_LISTEN (default :8080). A throwaway CA in Docker can do both:
//
//	docker run -d --name certdock-acme-ca -p 19443:9000 \
//	  -e DOCKER_STEPCA_INIT_NAME="certdock ACME test" \
//	  -e DOCKER_STEPCA_INIT_DNS_NAMES=localhost -e DOCKER_STEPCA_INIT_ACME=true \
//	  --add-host acme-test.example.internal:host-gateway \
//	  smallstep/step-ca:0.31.0 /usr/local/bin/step-ca --insecure \
//	  --acme-http-port 8080 --password-file /home/step/secrets/password \
//	  /home/step/config/ca.json
//	docker cp certdock-acme-ca:/home/step/certs/root_ca.crt root_ca.crt
//
// Then CERTDOCK_ACME_DIRECTORY=https://localhost:19443/acme/acme/directory,
// CERTDOCK_CA_URL=https://localhost:19443 and CERTDOCK_ROOT=root_ca.crt.
// --acme-http-port is for testing only; a real CA checks port 80.
func TestIntegrationACME(t *testing.T) {
	if os.Getenv("CERTDOCK_INTEGRATION") != "1" {
		t.Skip("set CERTDOCK_INTEGRATION=1 to run")
	}
	directory := os.Getenv("CERTDOCK_ACME_DIRECTORY")
	if directory == "" {
		t.Skip("set CERTDOCK_ACME_DIRECTORY to run against an ACME provisioner")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is not set", k)
		}
		return v
	}
	name := os.Getenv("CERTDOCK_TEST_NAME")
	if name == "" {
		name = "acme-test.example.internal"
	}
	listen := os.Getenv("CERTDOCK_ACME_LISTEN")
	if listen == "" {
		listen = ":8080"
	}

	challenges := NewChallenges("")
	l, err := new(net.ListenConfig).Listen(context.Background(), "tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: challenges, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	certDir := t.TempDir()
	iss, err := NewACMEIssuer(ctx, directory, env("CERTDOCK_CA_URL"), env("CERTDOCK_ROOT"), certDir, challenges)
	if err != nil {
		t.Fatal(err)
	}

	first, err := iss.Issue(ctx, name, []string{name}, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	lifetime := first.NotAfter.Sub(first.NotBefore)
	if lifetime < 5*time.Minute || lifetime > 7*time.Minute {
		t.Errorf("lifetime = %v, want about 6m (5m plus the CA's backdate)", lifetime)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(iss.Root())
	leaf := leafOf(t, first.Cert)
	inters := x509.NewCertPool()
	for _, der := range decodeAll(t, first.Cert, "CERTIFICATE")[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, DNSName: name}); err != nil {
		t.Errorf("certificate does not verify: %v", err)
	}

	// Certificates from the ACME provisioner renew over mTLS like any other.
	renewed, err := iss.Renew(ctx, first)
	if err != nil {
		t.Fatalf("Renew() error = %v", err)
	}
	if !bytes.Equal(renewed.Key, first.Key) {
		t.Error("key changed, want the same key")
	}
	if leafOf(t, renewed.Cert).SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		t.Error("serial number did not change")
	}
	if got := renewed.NotAfter.Sub(renewed.NotBefore); got != lifetime {
		t.Errorf("renewed lifetime = %v, want %v", got, lifetime)
	}

	store := Store{Dir: certDir, Provisioner: iss.Provisioner()}
	if err := store.Write(name, renewed, FileOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := store.Check(name, []string{name}, 5*time.Minute, nil, iss.Root(), time.Now())
	if err != nil || st.State != StateValid {
		t.Errorf("Check = %v %q, %v; want valid", st.State, st.Reason, err)
	}

	// A restart uses the saved account and can issue again.
	again, err := NewACMEIssuer(ctx, directory, env("CERTDOCK_CA_URL"), env("CERTDOCK_ROOT"), certDir, challenges)
	if err != nil {
		t.Fatalf("second NewACMEIssuer() error = %v", err)
	}
	if _, err := again.Issue(ctx, name, []string{name}, 0); err != nil {
		t.Fatalf("second Issue() error = %v", err)
	}

	t.Logf("issued until %s, renewed until %s", first.NotAfter.Format(time.TimeOnly), renewed.NotAfter.Format(time.TimeOnly))
}
