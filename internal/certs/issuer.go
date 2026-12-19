// Package certs gets certificates from step-ca and stores them on disk.
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/smallstep/certificates/api"
	"github.com/smallstep/certificates/authority/provisioner"
	"github.com/smallstep/certificates/ca"
)

// Bundle is a signed certificate with its private key, PEM-encoded and
// ready to write to disk.
type Bundle struct {
	Cert      []byte // leaf certificate, then the intermediates
	Key       []byte // private key of the leaf certificate
	Root      []byte // root CA certificate
	NotBefore time.Time
	NotAfter  time.Time
}

// Issuer gets certificates from step-ca with a JWK provisioner.
type Issuer struct {
	prov *ca.Provisioner
	root []byte
}

// NewIssuer connects to the CA and loads the provisioner key. It fails if
// the CA cannot be reached, the root does not match the CA, or the password
// does not decrypt the provisioner key.
func NewIssuer(caURL, rootFile, name string, password []byte) (*Issuer, error) {
	root, err := readRoot(rootFile)
	if err != nil {
		return nil, err
	}
	p, err := ca.NewProvisioner(name, "", caURL, password, ca.WithRootFile(rootFile))
	if err != nil {
		return nil, fmt.Errorf("load provisioner %q from %s: %w", name, caURL, err)
	}
	return &Issuer{prov: p, root: root}, nil
}

// Root returns the root CA certificate (PEM) that certificates must chain to.
func (i *Issuer) Root() []byte {
	return i.root
}

// Provisioner returns the JWK provisioner that issues the certificates.
func (i *Issuer) Provisioner() Provisioner {
	return Provisioner{Type: provisioner.TypeJWK, Name: i.prov.Name()}
}

// Issue gets a new certificate for name and sans. A new key is made for each
// call. If duration is 0, the CA uses the provisioner's default lifetime.
func (i *Issuer) Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*Bundle, error) {
	// The token is valid for 5 minutes and is used once, right away.
	// It must never be logged or stored.
	token, err := i.prov.Token(name, sans...)
	if err != nil {
		return nil, fmt.Errorf("make token for %s: %w", name, err)
	}

	req, key, err := ca.CreateSignRequest(token)
	if err != nil {
		return nil, fmt.Errorf("make signing request for %s: %w", name, err)
	}
	if duration > 0 {
		req.NotAfter.SetDuration(duration)
	}

	resp, err := i.prov.SignWithContext(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("sign certificate for %s: %w", name, err)
	}
	return newBundle(resp, key, i.root)
}

// ErrExpired is returned by Renew for a certificate that has expired.
// step-ca does not renew expired certificates; get a new one with Issue.
var ErrExpired = errors.New("certificate has expired")

// renewer is the part of the step-ca client that Renew uses.
type renewer interface {
	RenewWithContext(ctx context.Context, tr http.RoundTripper) (*api.SignResponse, error)
}

// Renew gets a new certificate with the same subject, SANs, key and
// lifetime as current. It authenticates to the CA with current itself
// (mutual TLS), so it needs no token. It returns an error wrapping
// ErrExpired if current has expired.
func (i *Issuer) Renew(ctx context.Context, current *Bundle) (*Bundle, error) {
	return renew(ctx, i.prov, current, i.root, time.Now())
}

func renew(ctx context.Context, client renewer, current *Bundle, root []byte, now time.Time) (*Bundle, error) {
	pair, err := tls.X509KeyPair(current.Cert, current.Key)
	if err != nil {
		return nil, fmt.Errorf("renew: read current certificate: %w", err)
	}
	name := pair.Leaf.Subject.CommonName
	if !now.Before(pair.Leaf.NotAfter) {
		return nil, fmt.Errorf("renew %s: %w", name, ErrExpired)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return nil, errors.New("renew: root CA is not a PEM certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}
	defer tr.CloseIdleConnections()

	resp, err := client.RenewWithContext(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("renew certificate for %s: %w", name, err)
	}
	b, err := bundleFromResponse(resp, current.Key, root)
	if err != nil {
		return nil, fmt.Errorf("renew certificate for %s: %w", name, err)
	}
	if _, err := tls.X509KeyPair(b.Cert, b.Key); err != nil {
		return nil, fmt.Errorf("renew certificate for %s: renewed certificate does not match the key: %w", name, err)
	}
	return b, nil
}

// newBundle encodes a sign response and its private key as PEM.
func newBundle(resp *api.SignResponse, key crypto.PrivateKey, root []byte) (*Bundle, error) {
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return bundleFromResponse(resp, keyPEM, root)
}

// bundleFromResponse encodes a sign response as PEM, with a key that is
// already PEM-encoded.
func bundleFromResponse(resp *api.SignResponse, keyPEM, root []byte) (*Bundle, error) {
	chain := resp.CertChainPEM
	if len(chain) == 0 {
		// Older CAs send only the leaf and the issuing CA.
		chain = []api.Certificate{resp.ServerPEM, resp.CaPEM}
	}
	if chain[0].Certificate == nil {
		return nil, errors.New("CA response has no certificate")
	}

	var certPEM []byte
	for _, c := range chain {
		if c.Certificate == nil {
			continue
		}
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}

	leaf := chain[0].Certificate
	return &Bundle{
		Cert:      certPEM,
		Key:       keyPEM,
		Root:      root,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}

// encodeKey writes an ECDSA key in the same "EC PRIVATE KEY" format as the
// step CLI, so that images built for autocert can read it.
func encodeKey(key crypto.PrivateKey) ([]byte, error) {
	k, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("encode private key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

// readRoot reads the root CA file and checks that it holds a CA certificate.
func readRoot(file string) ([]byte, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read root certificate: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("read root certificate: %s has no PEM certificate", file)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read root certificate %s: %w", file, err)
	}
	if !cert.IsCA {
		return nil, fmt.Errorf("read root certificate: %s is not a CA certificate", file)
	}
	return pem.EncodeToMemory(block), nil
}
