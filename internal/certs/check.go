package certs

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/smallstep/certificates/authority/provisioner"

	"github.com/certdock/certdock/internal/labels"
)

// State is the result of checking the files of one certificate.
type State int

// The states.
const (
	// StateMissing means at least one of the three files does not exist.
	StateMissing State = iota
	// StateInvalid means the files exist but must be replaced.
	StateInvalid
	// StateValid means the files can be used as they are.
	StateValid
)

func (s State) String() string {
	switch s {
	case StateMissing:
		return "missing"
	case StateInvalid:
		return "invalid"
	case StateValid:
		return "valid"
	}
	return fmt.Sprintf("State(%d)", int(s))
}

// Status describes the certificate files of one name.
type Status struct {
	State  State
	Reason string // why the state is not StateValid

	// Set when the certificate could be read.
	NotBefore time.Time
	NotAfter  time.Time
	Modified  time.Time // when site.crt was last written
}

// Provisioner is the step-ca provisioner that certificates must come from.
// The zero value accepts any provisioner.
type Provisioner struct {
	Type provisioner.Type
	Name string // empty: any provisioner of this type
}

func (p Provisioner) String() string {
	if p.Name == "" {
		return "an " + p.Type.String() + " provisioner"
	}
	return fmt.Sprintf("the %s provisioner %q", p.Type, p.Name)
}

// issuedBy reports whether c comes from p, and which provisioner it comes
// from.
func (p Provisioner) issuedBy(c *x509.Certificate) (bool, string) {
	ext, ok := provisioner.GetProvisionerExtension(c)
	if !ok {
		return false, "an unknown provisioner"
	}
	got := Provisioner{Type: ext.Type, Name: ext.Name}
	return got.Type == p.Type && (p.Name == "" || got.Name == p.Name), got.String()
}

// maxBackdate is how much longer than the requested duration a
// certificate may be. step-ca starts certificates one minute in the past by
// default, so a certificate for 10m is valid for 11m.
const maxBackdate = 2 * time.Minute

// Check reports whether the files in <Dir>/<name>/ can be used as they are:
// all three files and the extra files of formats exist, the key matches the
// certificate, the certificate
// chains to root and is valid at now, the SANs are exactly sans, root.crt
// is root, the certificate comes from s.Provisioner (if set), and, if
// duration is not 0, the certificate lifetime is duration (plus at most
// maxBackdate). step-ca renews a certificate only while the provisioner that
// issued it exists, so a certificate from another provisioner is replaced.
//
// Check returns an error only when the files cannot be read for another
// reason than not existing, for example a permission error.
func (s Store) Check(name string, sans []string, duration time.Duration, formats []labels.Format, root []byte, now time.Time) (Status, error) {
	if err := checkFolderName(name); err != nil {
		return Status{}, err
	}
	dir := s.Path(name)

	data := map[string][]byte{}
	for _, f := range []string{CertFile, KeyFile, RootFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if errors.Is(err, fs.ErrNotExist) {
			return Status{State: StateMissing, Reason: f + " does not exist"}, nil
		}
		if err != nil {
			return Status{}, fmt.Errorf("check %s: %w", name, err)
		}
		data[f] = b
	}
	for _, ff := range formatFiles {
		if !slices.Contains(formats, ff.format) {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, ff.name)); errors.Is(err, fs.ErrNotExist) {
			return Status{State: StateMissing, Reason: ff.name + " does not exist"}, nil
		} else if err != nil {
			return Status{}, fmt.Errorf("check %s: %w", name, err)
		}
	}
	info, err := os.Stat(filepath.Join(dir, CertFile))
	if err != nil {
		return Status{}, fmt.Errorf("check %s: %w", name, err)
	}

	invalid := func(format string, args ...any) (Status, error) {
		return Status{State: StateInvalid, Reason: fmt.Sprintf(format, args...)}, nil
	}

	pair, err := tls.X509KeyPair(data[CertFile], data[KeyFile])
	if err != nil {
		return invalid("certificate and key do not match or cannot be read: %v", err)
	}
	leaf := pair.Leaf
	st := Status{
		State:     StateInvalid,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		Modified:  info.ModTime(),
	}
	withReason := func(format string, args ...any) (Status, error) {
		st.Reason = fmt.Sprintf(format, args...)
		return st, nil
	}

	if !bytes.Equal(bytes.TrimSpace(data[RootFile]), bytes.TrimSpace(root)) {
		return withReason("%s is not the current root CA", RootFile)
	}
	if !now.Before(leaf.NotAfter) {
		return withReason("certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(root) {
		return Status{}, errors.New("check: current root CA is not a PEM certificate")
	}
	inters := x509.NewCertPool()
	for _, der := range pair.Certificate[1:] {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return withReason("intermediate certificate cannot be read: %v", err)
		}
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return withReason("certificate does not chain to the current root CA: %v", err)
	}

	if want := s.Provisioner; want.Type != 0 {
		if ok, got := want.issuedBy(leaf); !ok {
			return withReason("certificate is from %s, certdock uses %s", got, want)
		}
	}

	if got, want := certSANs(leaf), normalizeSANs(sans); !slices.Equal(got, want) {
		return withReason("SANs are %s, labels want %s", strings.Join(got, ","), strings.Join(want, ","))
	}

	if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); duration > 0 && (lifetime < duration || lifetime > duration+maxBackdate) {
		return withReason("certificate lifetime is %v, labels want %v", lifetime, duration)
	}

	st.State, st.Reason = StateValid, ""
	return st, nil
}

// certSANs returns the DNS and IP SANs of c, sorted.
func certSANs(c *x509.Certificate) []string {
	out := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap().String())
		}
	}
	return normalizeSANs(out)
}

// normalizeSANs returns sans in lower case with IP addresses in their
// standard form, sorted and without duplicates.
func normalizeSANs(sans []string) []string {
	out := make([]string, 0, len(sans))
	for _, s := range sans {
		if a, err := netip.ParseAddr(s); err == nil {
			s = a.Unmap().String()
		}
		out = append(out, strings.ToLower(s))
	}
	slices.Sort(out)
	return slices.Compact(out)
}
