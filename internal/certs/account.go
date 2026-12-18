package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// The ACME account key is kept in a folder of the certificate folder. A
// step.name is a DNS name and cannot start with a dot, so this folder never
// clashes with a certificate folder.
const (
	accountDir     = ".acme"
	accountKeyFile = "account.key"
)

// loadAccountKey reads the ACME account key from certDir. If there is none,
// it creates an ECDSA P-256 key and saves it.
//
// The key only identifies certdock's account at the CA. Without external
// account binding, anyone who can reach the CA can create an account, so the
// key gives no extra rights. It is still kept private (0600).
func loadAccountKey(certDir string) (*ecdsa.PrivateKey, error) {
	dir := filepath.Join(certDir, accountDir)
	path := filepath.Join(dir, accountKeyFile)

	key, err := readAccountKey(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return key, err
	}
	return createAccountKey(dir, path)
}

// createAccountKey creates a key and saves it as path, unless path exists
// by then. It returns the key that is saved at path.
func createAccountKey(dir, path string) (*ecdsa.PrivateKey, error) {
	if err := prepareDir(dir, nil); err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("create ACME account key: %w", err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	tmp, err := writeTemp(dir, accountKeyFile, keyPEM, 0o600, nil)
	if err != nil {
		return nil, fmt.Errorf("ACME account key: %w", err)
	}
	defer os.Remove(tmp)

	// Unlike a rename, a link fails if the file exists. If another certdock
	// process (for example "certdock issue" next to the daemon) created a key
	// in the meantime, use that one, so that both use the same account.
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return readAccountKey(path)
		}
		return nil, fmt.Errorf("save ACME account key: %w", err)
	}
	return key, nil
}

// readAccountKey reads an "EC PRIVATE KEY" PEM file. The error wraps
// fs.ErrNotExist if the file does not exist.
func readAccountKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read ACME account key: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("read ACME account key: %s has no EC PRIVATE KEY block", path)
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("read ACME account key %s: %w", path, err)
	}
	return key, nil
}
