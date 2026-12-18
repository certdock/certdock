package certs

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// ChallengePath is the URL path under which the CA fetches http-01
// challenge responses, followed by the challenge token.
const ChallengePath = "/.well-known/acme-challenge/"

// Challenges answers ACME http-01 challenges. The ACME issuer adds a
// response before it asks the CA to validate, and removes it afterwards.
// It is safe for concurrent use.
type Challenges struct {
	mu        sync.Mutex
	responses map[string]string // token -> key authorization
}

// NewChallenges returns an empty set of challenge responses.
func NewChallenges() *Challenges {
	return &Challenges{responses: make(map[string]string)}
}

// ServeHTTP serves the response for GET <ChallengePath><token>.
func (c *Challenges) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := strings.CutPrefix(r.URL.Path, ChallengePath)
	if !ok || token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	c.mu.Lock()
	resp, ok := c.responses[token]
	c.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprint(w, resp)
}

// add makes the handler answer token with keyAuth until remove is called.
func (c *Challenges) add(token, keyAuth string) (remove func()) {
	c.mu.Lock()
	c.responses[token] = keyAuth
	c.mu.Unlock()
	return func() {
		c.mu.Lock()
		delete(c.responses, token)
		c.mu.Unlock()
	}
}
