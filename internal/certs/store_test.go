package certs

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/llewis1234/certdock/internal/labels"
)

func TestStoreWrite(t *testing.T) {
	b := newTestPKI(t).bundle(t)

	tests := []struct {
		name     string
		opts     FileOptions
		wantCert os.FileMode
		wantKey  os.FileMode
	}{
		{"default modes", FileOptions{}, 0o644, 0o600},
		{"custom mode for all files", FileOptions{Mode: 0o640}, 0o640, 0o640},
		{"owner", FileOptions{Owner: &labels.Owner{UID: os.Getuid(), GID: os.Getgid()}}, 0o644, 0o600},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := Store{Dir: t.TempDir()}
			if err := s.Write("app.example.internal", b, tt.opts); err != nil {
				t.Fatalf("Write() error = %v", err)
			}
			dir := s.Path("app.example.internal")

			checkMode(t, dir, dirMode|os.ModeDir)
			checkMode(t, filepath.Join(dir, CertFile), tt.wantCert)
			checkMode(t, filepath.Join(dir, RootFile), tt.wantCert)
			checkMode(t, filepath.Join(dir, KeyFile), tt.wantKey)

			checkContent(t, filepath.Join(dir, CertFile), b.Cert)
			checkContent(t, filepath.Join(dir, KeyFile), b.Key)
			checkContent(t, filepath.Join(dir, RootFile), b.Root)

			if tt.opts.Owner != nil {
				for _, f := range []string{dir, filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile), filepath.Join(dir, RootFile)} {
					checkOwner(t, f, *tt.opts.Owner)
				}
			}
			checkNoTempFiles(t, dir)
		})
	}
}

func TestStoreWriteReplaces(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	first := newTestPKI(t).bundle(t)
	second := newTestPKI(t).bundle(t)

	if err := s.Write("app.example.internal", first, FileOptions{}); err != nil {
		t.Fatal(err)
	}
	// A folder left with a looser mode is tightened again.
	dir := s.Path("app.example.internal")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := s.Write("app.example.internal", second, FileOptions{}); err != nil {
		t.Fatalf("second Write() error = %v", err)
	}

	checkMode(t, dir, dirMode|os.ModeDir)
	checkContent(t, filepath.Join(dir, CertFile), second.Cert)
	checkContent(t, filepath.Join(dir, KeyFile), second.Key)
	if _, err := tls.LoadX509KeyPair(filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)); err != nil {
		t.Errorf("key does not match certificate after replace: %v", err)
	}
	checkNoTempFiles(t, dir)
}

func TestStoreWriteBadName(t *testing.T) {
	b := newTestPKI(t).bundle(t)
	base := t.TempDir()
	s := Store{Dir: filepath.Join(base, "certs")}

	for _, name := range []string{"", ".", "..", "../x", "a/b", "/abs"} {
		t.Run(name, func(t *testing.T) {
			err := s.Write(name, b, FileOptions{})
			if err == nil || !strings.Contains(err.Error(), "single folder name") {
				t.Errorf("Write(%q) error = %v, want a folder name error", name, err)
			}
		})
	}
	// Nothing was created anywhere.
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("Write created %d entries in %s, want none", len(entries), base)
	}
}

func TestStoreWriteKeepsOldFilesOnError(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can change the owner to any user")
	}
	s := Store{Dir: t.TempDir()}
	first := newTestPKI(t).bundle(t)
	if err := s.Write("app.example.internal", first, FileOptions{}); err != nil {
		t.Fatal(err)
	}

	// Changing the owner to another user needs root, so this write fails
	// after the folder exists and before any file is replaced.
	other := &labels.Owner{UID: os.Getuid() + 1, GID: os.Getgid()}
	if err := s.Write("app.example.internal", newTestPKI(t).bundle(t), FileOptions{Owner: other}); err == nil {
		t.Fatal("Write() with another owner error = nil, want a permission error")
	}

	dir := s.Path("app.example.internal")
	checkContent(t, filepath.Join(dir, CertFile), first.Cert)
	checkContent(t, filepath.Join(dir, KeyFile), first.Key)
	checkNoTempFiles(t, dir)
}

func checkMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode(); got != want {
		t.Errorf("%s: mode = %v, want %v", filepath.Base(path), got, want)
	}
}

func checkContent(t *testing.T, path string, want []byte) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s: content does not match", filepath.Base(path))
	}
}

func checkOwner(t *testing.T, path string, want labels.Owner) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Skip("file owner not available on this system")
	}
	if int(st.Uid) != want.UID || int(st.Gid) != want.GID {
		t.Errorf("%s: owner = %d:%d, want %d:%d", filepath.Base(path), st.Uid, st.Gid, want.UID, want.GID)
	}
}

func checkNoTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestStoreLoad(t *testing.T) {
	pki := newTestPKI(t)
	b := pki.bundle(t)
	store := Store{Dir: t.TempDir()}
	if err := store.Write("app.example.internal", b, FileOptions{}); err != nil {
		t.Fatal(err)
	}

	got, err := store.Load("app.example.internal")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Cert, b.Cert) || !bytes.Equal(got.Key, b.Key) || !bytes.Equal(got.Root, b.Root) {
		t.Error("loaded files differ from the written bundle")
	}
	if !got.NotBefore.Equal(b.NotBefore) || !got.NotAfter.Equal(b.NotAfter) {
		t.Errorf("validity = %v to %v, want %v to %v", got.NotBefore, got.NotAfter, b.NotBefore, b.NotAfter)
	}
}

func TestStoreLoadErrors(t *testing.T) {
	pki := newTestPKI(t)
	store := Store{Dir: t.TempDir()}
	if err := store.Write("app.example.internal", pki.bundle(t), FileOptions{}); err != nil {
		t.Fatal(err)
	}
	other := newTestPKI(t).bundle(t)
	writeFile(t, filepath.Join(store.Path("app.example.internal"), KeyFile), other.Key)

	if _, err := store.Load("app.example.internal"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Errorf("mismatched key: error = %v, want a mismatch error", err)
	}
	if _, err := store.Load("missing.example.internal"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing folder: error = %v, want fs.ErrNotExist", err)
	}
	if _, err := store.Load("../x"); err == nil {
		t.Error("bad name: want an error")
	}
}
