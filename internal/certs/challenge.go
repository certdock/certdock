package certs

import (
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// ChallengePath is the URL path under which the CA fetches http-01
// challenge responses, followed by the challenge token.
const ChallengePath = "/.well-known/acme-challenge/"

// challengeDir is the folder for challenge responses, relative to the
// certificate folder.
const challengeDir = "challenges"

// maxResponseSize limits how much of a response file is read. A key
// authorization is about 90 bytes.
const maxResponseSize = 4 << 10

// tokenPattern matches ACME tokens, which are base64url (RFC 8555, section
// 8.1). Checking it first means that a token can never be a path such as
// ".." or "a/b".
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// ChallengeDir returns the folder for challenge responses in certDir. All
// certdock processes that use the same certificate folder share it, so that
// the daemon answers challenges for "certdock issue" too.
func ChallengeDir(certDir string) string {
	return filepath.Join(certDir, accountDir, challengeDir)
}

// Challenges answers ACME http-01 challenges. The ACME issuer adds a
// response before it asks the CA to validate, and removes it afterwards.
// Responses are kept in memory and, if Dir is set, in files in Dir, so that
// another process with the same Dir can serve them. It is safe for
// concurrent use.
type Challenges struct {
	dir string

	mu        sync.Mutex
	responses map[string]string // token -> key authorization
}

// NewChallenges returns an empty set of challenge responses. If dir is not
// empty, responses are also written to and read from files in dir.
func NewChallenges(dir string) *Challenges {
	return &Challenges{dir: dir, responses: make(map[string]string)}
}

// ServeHTTP serves the response for GET <ChallengePath><token>.
func (c *Challenges) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := strings.CutPrefix(r.URL.Path, ChallengePath)
	if !ok || !tokenPattern.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	resp, ok := c.lookup(token)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	fmt.Fprint(w, resp) //nolint:gosec // a plain-text key authorization, not HTML

}

// lookup returns the response for a valid token, from memory or from a
// file.
func (c *Challenges) lookup(token string) (string, bool) {
	c.mu.Lock()
	resp, ok := c.responses[token]
	c.mu.Unlock()
	if ok || c.dir == "" {
		return resp, ok
	}
	// The token comes from the network. tokenPattern already rules out
	// paths; os.Root also refuses any name that would leave the folder.
	root, err := os.OpenRoot(c.dir)
	if err != nil {
		return "", false
	}
	defer root.Close()
	f, err := root.Open(token)
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxResponseSize))
	if err != nil {
		return "", false
	}
	return string(data), true
}

// add makes the handler answer token with keyAuth until remove is called.
func (c *Challenges) add(token, keyAuth string) (remove func(), err error) {
	if !tokenPattern.MatchString(token) {
		return nil, fmt.Errorf("invalid challenge token %q", token)
	}
	if c.dir != "" {
		if err := c.save(token, keyAuth); err != nil {
			return nil, err
		}
	}

	c.mu.Lock()
	c.responses[token] = keyAuth
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.responses, token)
		c.mu.Unlock()
		if c.dir != "" {
			// If this fails, the file only answers a token that is never
			// used again.
			if root, err := os.OpenRoot(c.dir); err == nil {
				_ = root.Remove(token)
				root.Close()
			}
		}
	}, nil
}

// save writes the response to <dir>/<token>, atomically, so that another
// process never reads half a response. All file names are resolved inside
// the folder with os.Root.
func (c *Challenges) save(token, keyAuth string) (err error) {
	if err := os.MkdirAll(c.dir, dirMode); err != nil { //nolint:gosec // c.dir is in CERTDOCK_CERT_DIR, the operator's setting
		return fmt.Errorf("challenge folder: %w", err)
	}
	root, err := os.OpenRoot(c.dir)
	if err != nil {
		return fmt.Errorf("challenge folder: %w", err)
	}
	defer root.Close()

	tmp := ".tmp-" + rand.Text()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("save challenge response: %w", err)
	}
	defer func() {
		if err != nil {
			_ = root.Remove(tmp)
		}
	}()
	if _, err := f.WriteString(keyAuth); err != nil {
		f.Close()
		return fmt.Errorf("save challenge response: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("save challenge response: %w", err)
	}
	if err := root.Rename(tmp, token); err != nil {
		return fmt.Errorf("save challenge response: %w", err)
	}
	return nil
}
