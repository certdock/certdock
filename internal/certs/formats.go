package certs

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/certdock/certdock/internal/labels"
)

// Extra files, written next to the standard files when a container asks
// for them with step.format.
const (
	P12File      = "site.p12" // labels.FormatP12
	CombinedFile = "site.pem" // labels.FormatCombined
)

// formatFiles lists every extra file by format, in a fixed order.
var formatFiles = []struct {
	format labels.Format
	name   string
}{
	{labels.FormatP12, P12File},
	{labels.FormatCombined, CombinedFile},
}

// FormatFile returns the name of the extra file for format f, or "" for an
// unknown format.
func FormatFile(f labels.Format) string {
	for _, ff := range formatFiles {
		if ff.format == f {
			return ff.name
		}
	}
	return ""
}

// formatData returns the content of the extra file for format f.
func formatData(f labels.Format, b *Bundle) ([]byte, error) {
	switch f {
	case labels.FormatCombined:
		// The chain, then the key: the order that HAProxy and most other
		// tools document.
		out := append([]byte{}, b.Cert...)
		return append(out, b.Key...), nil
	default: // labels.FormatP12; Write rejects unknown formats
		return encodeP12(b)
	}
}

// encodeP12 returns the key, the leaf and the intermediates as PKCS#12 with
// an empty password. A password would add no protection: site.key holds the
// same key without one.
func encodeP12(b *Bundle) ([]byte, error) {
	block, _ := pem.Decode(b.Key)
	if block == nil {
		return nil, errors.New("PKCS#12: the key is not PEM")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("PKCS#12: read key: %w", err)
	}

	var chain []*x509.Certificate
	for rest := b.Cert; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("PKCS#12: read certificate: %w", err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, errors.New("PKCS#12: no certificate")
	}

	data, err := pkcs12.Modern.Encode(key, chain[0], chain[1:], "")
	if err != nil {
		return nil, fmt.Errorf("PKCS#12: %w", err)
	}
	return data, nil
}
