package certs

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func get(t *testing.T, c *Challenges, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestChallenges(t *testing.T) {
	c := NewChallenges("")
	remove, err := c.add("tok-1_A", "tok-1_A.thumbprint")
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		method   string
		path     string
		wantCode int
		wantBody string
	}{
		{"known token", http.MethodGet, ChallengePath + "tok-1_A", http.StatusOK, "tok-1_A.thumbprint"},
		{"head", http.MethodHead, ChallengePath + "tok-1_A", http.StatusOK, ""},
		{"unknown token", http.MethodGet, ChallengePath + "tok-2", http.StatusNotFound, ""},
		{"no token", http.MethodGet, ChallengePath, http.StatusNotFound, ""},
		{"token with slash", http.MethodGet, ChallengePath + "tok-1_A/x", http.StatusNotFound, ""},
		{"token with dot", http.MethodGet, ChallengePath + "tok-1_A.x", http.StatusNotFound, ""},
		{"other path", http.MethodGet, "/tok-1_A", http.StatusNotFound, ""},
		{"post", http.MethodPost, ChallengePath + "tok-1_A", http.StatusMethodNotAllowed, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := get(t, c, tt.method, tt.path)
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Errorf("body = %q, want %q", rec.Body.String(), tt.wantBody)
			}
		})
	}

	remove()
	if rec := get(t, c, http.MethodGet, ChallengePath+"tok-1_A"); rec.Code != http.StatusNotFound {
		t.Errorf("after remove: status = %d, want 404", rec.Code)
	}

	for _, token := range []string{"", "..", "a/b", "a.b", strings.Repeat("a", 257)} {
		if _, err := c.add(token, "x"); err == nil {
			t.Errorf("add(%q) error = nil, want an error", token)
		}
	}
}

// "certdock issue" writes a response; the daemon, another process with the
// same folder, serves it.
func TestChallengesSharedFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), accountDir, challengeDir)
	issue := NewChallenges(dir)
	daemon := NewChallenges(dir)

	remove, err := issue.add("tok-1", "tok-1.thumbprint")
	if err != nil {
		t.Fatal(err)
	}
	if rec := get(t, daemon, http.MethodGet, ChallengePath+"tok-1"); rec.Code != http.StatusOK || rec.Body.String() != "tok-1.thumbprint" {
		t.Errorf("daemon: %d %q, want the response from the file", rec.Code, rec.Body.String())
	}

	for path, want := range map[string]os.FileMode{dir: os.ModeDir | 0o700, filepath.Join(dir, "tok-1"): 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode() != want {
			t.Errorf("mode of %s = %v, want %v", path, fi.Mode(), want)
		}
	}

	remove()
	if rec := get(t, daemon, http.MethodGet, ChallengePath+"tok-1"); rec.Code != http.StatusNotFound {
		t.Errorf("after remove: status = %d, want 404", rec.Code)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("%s has %d entries after remove, want none", dir, len(entries))
	}
}

func TestChallengesFileLimits(t *testing.T) {
	dir := t.TempDir()
	c := NewChallenges(dir)

	// Only the first maxResponseSize bytes of a file are served.
	if err := os.WriteFile(filepath.Join(dir, "big"), []byte(strings.Repeat("a", maxResponseSize+10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := get(t, c, http.MethodGet, ChallengePath+"big"); rec.Body.Len() != maxResponseSize {
		t.Errorf("served %d bytes, want %d", rec.Body.Len(), maxResponseSize)
	}

	// A folder with a token's name is not a response.
	if err := os.Mkdir(filepath.Join(dir, "folder"), 0o700); err != nil {
		t.Fatal(err)
	}
	if rec := get(t, c, http.MethodGet, ChallengePath+"folder"); rec.Code != http.StatusNotFound {
		t.Errorf("folder: status = %d, want 404", rec.Code)
	}

	// A file next to the folder is never reached.
	if err := os.WriteFile(filepath.Join(filepath.Dir(dir), "secret"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{ChallengePath + "..%2Fsecret", ChallengePath + "../secret"} {
		if rec := get(t, c, http.MethodGet, path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", path, rec.Code)
		}
	}
}

func TestChallengesAddErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewChallenges(filepath.Join(file, "sub")).add("tok", "x"); err == nil {
		t.Error("add() with a folder under a file: error = nil")
	}
}
