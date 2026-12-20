package certs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/certdock/certdock/internal/labels"
)

func TestLoadAccountKey(t *testing.T) {
	certDir := t.TempDir()
	key, err := loadAccountKey(certDir)
	if err != nil {
		t.Fatalf("loadAccountKey() error = %v", err)
	}

	dir := filepath.Join(certDir, accountDir)
	for path, want := range map[string]os.FileMode{
		dir:                                os.ModeDir | 0o700,
		filepath.Join(dir, accountKeyFile): 0o600,
	} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != want {
			t.Errorf("mode of %s = %v, want %v", path, fi.Mode(), want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("%s has %d entries, want only the key", dir, len(entries))
	}

	again, err := loadAccountKey(certDir)
	if err != nil {
		t.Fatalf("second loadAccountKey() error = %v", err)
	}
	if !again.Equal(key) {
		t.Error("second loadAccountKey() returned a different key")
	}
}

func TestLoadAccountKeyConcurrent(t *testing.T) {
	certDir := t.TempDir()
	const n = 8
	keys := make([]string, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			key, err := loadAccountKey(certDir)
			if err != nil {
				t.Errorf("loadAccountKey() error = %v", err)
				return
			}
			keys[i] = key.X.String()
		})
	}
	wg.Wait()
	for i := range keys {
		if keys[i] != keys[0] {
			t.Fatalf("goroutine %d got another key than goroutine 0", i)
		}
	}
}

// Another process saved a key after this one found none: use that key.
func TestCreateAccountKeyExists(t *testing.T) {
	certDir := t.TempDir()
	first, err := loadAccountKey(certDir)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(certDir, accountDir)
	got, err := createAccountKey(dir, filepath.Join(dir, accountKeyFile))
	if err != nil {
		t.Fatalf("createAccountKey() error = %v", err)
	}
	if !got.Equal(first) {
		t.Error("createAccountKey() replaced the saved key")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("%s has %d entries, want only the key (no temporary file left)", dir, len(entries))
	}
}

func TestLoadAccountKeyInvalid(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{"not PEM", "hello", "has no EC PRIVATE KEY block"},
		{"other PEM type", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "has no EC PRIVATE KEY block"},
		{"bad key", "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n", "read ACME account key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			certDir := t.TempDir()
			dir := filepath.Join(certDir, accountDir)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, accountKeyFile), []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := loadAccountKey(certDir)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("loadAccountKey() error = %v, want %q", err, tt.want)
			}
		})
	}

	t.Run("cannot create folder", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadAccountKey(file); err == nil {
			t.Error("loadAccountKey() error = nil, want an error")
		}
	})
}

// The account folder must never be a valid certificate folder name.
func TestAccountDirIsNotAName(t *testing.T) {
	_, err := labels.Parse(map[string]string{labels.KeyEnable: "true", labels.KeyName: accountDir}, labels.Options{})
	if err == nil {
		t.Errorf("labels.Parse accepted step.name=%q", accountDir)
	}
}
