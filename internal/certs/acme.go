package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/smallstep/certificates/authority/provisioner"
	"github.com/smallstep/certificates/ca"
	"golang.org/x/crypto/acme"
)

// ACMEIssuer gets certificates from step-ca with an ACME provisioner and
// http-01 challenges. The CA fetches the challenge responses from
// Challenges, which must be served on port 80 of every name, usually through
// a reverse proxy.
//
// Renewals do not use ACME: like Issuer, ACMEIssuer renews over mutual TLS
// with the current certificate.
type ACMEIssuer struct {
	client     *acme.Client
	challenges *Challenges
	renewer    renewer
	root       []byte
}

// NewACMEIssuer loads or creates the ACME account key in certDir and
// registers the account with the CA if needed. It fails if the CA cannot be
// reached or its certificate does not chain to rootFile.
func NewACMEIssuer(ctx context.Context, directory, caURL, rootFile, certDir string, challenges *Challenges) (*ACMEIssuer, error) {
	root, err := readRoot(rootFile)
	if err != nil {
		return nil, err
	}
	key, err := loadAccountKey(certDir)
	if err != nil {
		return nil, err
	}
	client, err := ca.NewClient(caURL, ca.WithRootFile(rootFile))
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", caURL, err)
	}
	return newACMEIssuer(ctx, directory, root, key, client, challenges)
}

func newACMEIssuer(ctx context.Context, directory string, root []byte, key crypto.Signer, r renewer, challenges *Challenges) (*ACMEIssuer, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return nil, errors.New("ACME: root CA is not a PEM certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}

	i := &ACMEIssuer{
		client: &acme.Client{
			Key:          key,
			DirectoryURL: directory,
			HTTPClient:   &http.Client{Transport: tr},
			UserAgent:    "certdock",
		},
		challenges: challenges,
		renewer:    r,
		root:       root,
	}
	if err := i.register(ctx); err != nil {
		return nil, err
	}
	return i, nil
}

// register finds the account of the key at the CA, or creates it.
func (i *ACMEIssuer) register(ctx context.Context) error {
	_, err := i.client.GetReg(ctx, "")
	if errors.Is(err, acme.ErrNoAccount) {
		_, err = i.client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	}
	if err != nil {
		return fmt.Errorf("ACME account at %s: %w", i.client.DirectoryURL, err)
	}
	return nil
}

// Root returns the root CA certificate (PEM) that certificates must chain to.
func (i *ACMEIssuer) Root() []byte {
	return i.root
}

// Provisioner returns the provisioner type that issues the certificates. The
// name is not known: the directory URL is not required to contain it.
func (i *ACMEIssuer) Provisioner() Provisioner {
	return Provisioner{Type: provisioner.TypeACME}
}

// Issue gets a new certificate for name and sans. A new key is made for each
// call. If duration is 0, the CA uses the provisioner's default lifetime.
func (i *ACMEIssuer) Issue(ctx context.Context, name string, sans []string, duration time.Duration) (*Bundle, error) {
	var ids []acme.AuthzID
	var dnsNames []string
	var ips []net.IP
	for _, san := range sans {
		if ip := net.ParseIP(san); ip != nil {
			ids = append(ids, acme.AuthzID{Type: "ip", Value: ip.String()})
			ips = append(ips, ip)
		} else {
			ids = append(ids, acme.AuthzID{Type: "dns", Value: san})
			dnsNames = append(dnsNames, san)
		}
	}
	var opts []acme.OrderOption
	if duration > 0 {
		opts = append(opts, acme.WithOrderNotAfter(time.Now().Add(duration)))
	}

	order, err := i.client.AuthorizeOrder(ctx, ids, opts...)
	if err != nil {
		return nil, fmt.Errorf("ACME order for %s: %w", name, err)
	}
	for _, u := range order.AuthzURLs {
		if err := i.authorize(ctx, u); err != nil {
			return nil, fmt.Errorf("ACME order for %s: %w", name, err)
		}
	}
	order, err = i.client.WaitOrder(ctx, order.URI)
	if err != nil {
		return nil, fmt.Errorf("ACME order for %s: %w", name, err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("make key for %s: %w", name, err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: name},
		DNSNames:    dnsNames,
		IPAddresses: ips,
	}, key)
	if err != nil {
		return nil, fmt.Errorf("make signing request for %s: %w", name, err)
	}
	chain, _, err := i.client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return nil, fmt.Errorf("ACME certificate for %s: %w", name, err)
	}
	b, err := bundleFromDER(chain, key, i.root)
	if err != nil {
		return nil, fmt.Errorf("ACME certificate for %s: %w", name, err)
	}
	return b, nil
}

// authorize proves control of one identifier with an http-01 challenge.
func (i *ACMEIssuer) authorize(ctx context.Context, url string) error {
	z, err := i.client.GetAuthorization(ctx, url)
	if err != nil {
		return err
	}
	if z.Status == acme.StatusValid {
		return nil // proved recently, for an earlier order
	}
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == "http-01" {
			chal = c
			break
		}
	}
	if chal == nil {
		return fmt.Errorf("the CA offers no http-01 challenge for %s", z.Identifier.Value)
	}

	keyAuth, err := i.client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return err
	}
	remove, err := i.challenges.add(chal.Token, keyAuth)
	if err != nil {
		return err
	}
	defer remove()

	c, err := i.client.Accept(ctx, chal)
	if err != nil {
		return fmt.Errorf("accept http-01 challenge for %s: %w", z.Identifier.Value, err)
	}
	// step-ca checks the challenge while it answers. If it cannot fetch the
	// response (no DNS record, nothing on port 80, a proxy error), it records
	// the error but leaves the challenge pending, so waiting would only end
	// at the deadline. Report the CA's reason instead. A wrong response
	// makes the challenge invalid, with the reason, too.
	if c.Status != acme.StatusValid && c.Error != nil {
		reason := c.Error.Error()
		var ae *acme.Error
		if errors.As(c.Error, &ae) && ae.Detail != "" {
			reason = ae.Detail
		}
		return fmt.Errorf("%w: the CA's check of %s%s on port 80 of %s failed: %s",
			ErrChallenge, ChallengePath, chal.Token, z.Identifier.Value, reason)
	}
	if _, err := i.client.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("%w for %s: %w", ErrChallenge, z.Identifier.Value, err)
	}
	return nil
}

// ErrChallenge is wrapped by Issue errors when the CA could not validate an
// http-01 challenge, for example because the response is not reachable on
// port 80 of the name.
var ErrChallenge = errors.New("http-01 challenge failed")

// Renew gets a new certificate with the same subject, SANs, key and
// lifetime as current, over mutual TLS. It returns an error wrapping
// ErrExpired if current has expired.
func (i *ACMEIssuer) Renew(ctx context.Context, current *Bundle) (*Bundle, error) {
	return renew(ctx, i.renewer, current, i.root, time.Now())
}

// bundleFromDER encodes a certificate chain (leaf first) and its key as PEM.
func bundleFromDER(chain [][]byte, key crypto.PrivateKey, root []byte) (*Bundle, error) {
	if len(chain) == 0 {
		return nil, errors.New("CA response has no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	var certPEM []byte
	for _, der := range chain {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("certificate does not match the key: %w", err)
	}
	return &Bundle{
		Cert:      certPEM,
		Key:       keyPEM,
		Root:      root,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
	}, nil
}
