package certs

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestChallenges(t *testing.T) {
	c := NewChallenges()
	remove := c.add("tok-1", "tok-1.thumbprint")

	tests := []struct {
		name     string
		method   string
		path     string
		wantCode int
		wantBody string
	}{
		{"known token", http.MethodGet, ChallengePath + "tok-1", http.StatusOK, "tok-1.thumbprint"},
		{"head", http.MethodHead, ChallengePath + "tok-1", http.StatusOK, ""},
		{"unknown token", http.MethodGet, ChallengePath + "tok-2", http.StatusNotFound, ""},
		{"no token", http.MethodGet, ChallengePath, http.StatusNotFound, ""},
		{"token with slash", http.MethodGet, ChallengePath + "tok-1/x", http.StatusNotFound, ""},
		{"other path", http.MethodGet, "/tok-1", http.StatusNotFound, ""},
		{"post", http.MethodPost, ChallengePath + "tok-1", http.StatusMethodNotAllowed, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tt.wantCode)
			}
			if tt.wantBody != "" && rec.Body.String() != tt.wantBody {
				t.Errorf("body = %q, want %q", rec.Body.String(), tt.wantBody)
			}
		})
	}

	remove()
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, ChallengePath+"tok-1", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("after remove: status = %d, want 404", rec.Code)
	}
}
