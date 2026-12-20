package certs

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/certdock/certdock/internal/labels"
)

// File names inside each certificate folder. They match autocert, so that
// images built for autocert work without changes.
const (
	CertFile = "site.crt"
	KeyFile  = "site.key"
	RootFile = "root.crt"
)

// Default file modes, used when FileOptions.Mode is 0.
const (
	DefaultCertMode os.FileMode = 0o644
	DefaultKeyMode  os.FileMode = 0o600
	dirMode         os.FileMode = 0o700
)

// FileOptions sets the owner and mode of the written files.
type FileOptions struct {
	Mode  os.FileMode   // 0: DefaultCertMode for certificates, DefaultKeyMode for the key
	Owner *labels.Owner // nil: keep the owner of the certdock process
	// Formats lists the extra files to write. Extra files of other formats
	// are removed, so that no stale copy of an old key stays behind.
	Formats []labels.Format
}

// Store writes certificate bundles under one base folder, one subfolder per
// certificate name.
type Store struct {
	Dir string
	// Provisioner is the provisioner that Check expects. The zero value
	// accepts any provisioner.
	Provisioner Provisioner
}

// Path returns the folder for the certificate name.
func (s Store) Path(name string) string {
	return filepath.Join(s.Dir, name)
}

// Write stores b in <Dir>/<name>/. Each file is written to a temporary file
// in the same folder and then renamed, so a reader never sees a partial
// file. The key is renamed before the certificate, so a reader that sees the
// new certificate also sees its key.
//
// The folder has mode 0700. If opts.Owner is set, the folder and the files
// belong to that owner, so that a container running as that user can read
// them.
func (s Store) Write(name string, b *Bundle, opts FileOptions) error {
	if err := checkFolderName(name); err != nil {
		return err
	}
	dir := s.Path(name)
	if err := prepareDir(dir, opts.Owner); err != nil {
		return err
	}

	certMode, keyMode := DefaultCertMode, DefaultKeyMode
	if opts.Mode != 0 {
		certMode, keyMode = opts.Mode, opts.Mode
	}

	for _, f := range opts.Formats {
		if FormatFile(f) == "" {
			return fmt.Errorf("write %s: unknown format %q", name, f)
		}
	}

	type file struct {
		name string
		data []byte
		mode os.FileMode
	}
	files := []file{{RootFile, b.Root, certMode}, {KeyFile, b.Key, keyMode}}
	var unwanted []string
	for _, ff := range formatFiles {
		if !slices.Contains(opts.Formats, ff.format) {
			unwanted = append(unwanted, ff.name)
			continue
		}
		data, err := formatData(ff.format, b)
		if err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		// Every extra file contains the key.
		files = append(files, file{ff.name, data, keyMode})
	}
	files = append(files, file{CertFile, b.Cert, certMode})

	// Write all temporary files first. If any write fails, nothing is
	// replaced.
	temps := make([]string, 0, len(files))
	defer func() {
		for _, t := range temps {
			os.Remove(t) // fails harmlessly once the file was renamed
		}
	}()
	for _, f := range files {
		t, err := writeTemp(dir, f.name, f.data, f.mode, opts.Owner)
		if err != nil {
			return err
		}
		temps = append(temps, t)
	}

	// Rename in order: root, key, extra files, certificate.
	for i, f := range files {
		if err := os.Rename(temps[i], filepath.Join(dir, f.name)); err != nil {
			return fmt.Errorf("replace %s: %w", filepath.Join(dir, f.name), err)
		}
	}
	for _, n := range unwanted {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", filepath.Join(dir, n), err)
		}
	}
	return nil
}

// Load reads the certificate files in <Dir>/<name>/. It fails if a file is
// missing (the error wraps fs.ErrNotExist) or the key does not match the
// certificate. Use Check to decide whether the files are still usable.
func (s Store) Load(name string) (*Bundle, error) {
	if err := checkFolderName(name); err != nil {
		return nil, err
	}
	dir := s.Path(name)

	var data [3][]byte
	for i, f := range []string{CertFile, KeyFile, RootFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			return nil, fmt.Errorf("load %s: %w", name, err)
		}
		data[i] = b
	}
	pair, err := tls.X509KeyPair(data[0], data[1])
	if err != nil {
		return nil, fmt.Errorf("load %s: certificate and key do not match or cannot be read: %w", name, err)
	}
	return &Bundle{
		Cert:      data[0],
		Key:       data[1],
		Root:      data[2],
		NotBefore: pair.Leaf.NotBefore,
		NotAfter:  pair.Leaf.NotAfter,
	}, nil
}

// prepareDir creates dir if needed and sets its mode and owner.
func prepareDir(dir string, owner *labels.Owner) error {
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("create folder: %w", err)
	}
	// MkdirAll does not change a folder that already exists.
	if err := os.Chmod(dir, dirMode); err != nil { //nolint:gosec // a folder needs the execute bit
		return fmt.Errorf("set folder mode: %w", err)
	}
	if owner != nil {
		if err := os.Chown(dir, owner.UID, owner.GID); err != nil {
			return fmt.Errorf("set folder owner: %w", err)
		}
	}
	return nil
}

// writeTemp writes data to a new temporary file in dir and returns its path.
// The file is synced to disk before it is closed.
func writeTemp(dir, name string, data []byte, mode os.FileMode, owner *labels.Owner) (path string, err error) {
	f, err := os.CreateTemp(dir, "."+name+".tmp-*")
	if err != nil {
		return "", fmt.Errorf("create temporary file for %s: %w", name, err)
	}
	path = f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(path)
		}
	}()

	// Set the mode and owner before writing, so the key is never readable
	// by others, even briefly.
	if err := f.Chmod(mode); err != nil {
		return "", fmt.Errorf("set mode of %s: %w", name, err)
	}
	if owner != nil {
		if err := f.Chown(owner.UID, owner.GID); err != nil {
			return "", fmt.Errorf("set owner of %s: %w", name, err)
		}
	}
	if _, err := f.Write(data); err != nil {
		return "", fmt.Errorf("write %s: %w", name, err)
	}
	if err := f.Sync(); err != nil {
		return "", fmt.Errorf("sync %s: %w", name, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", name, err)
	}
	return path, nil
}

// checkFolderName rejects names that are not a single folder name.
// Labels are validated earlier; this is a second check before any write.
func checkFolderName(name string) error {
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
		return fmt.Errorf("certificate name must be a single folder name, got %q", name)
	}
	return nil
}
