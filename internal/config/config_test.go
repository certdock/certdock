package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func validEnv() map[string]string {
	return map[string]string{
		EnvCAURL:        "https://ca.example.internal:9443",
		EnvRoot:         "/run/secrets/root_ca.pem",
		EnvProvisioner:  "certdock",
		EnvPasswordFile: "/run/secrets/certdock_password",
		EnvCertDir:      "/certs",
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name   string
		change map[string]string
		want   Config
	}{
		{
			name: "defaults",
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "json", Listen: ":9310",
			},
		},
		{
			name:   "projects and log level",
			change: map[string]string{EnvProjects: " media, ,infra ", EnvLogLevel: "DEBUG"},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", Projects: []string{"media", "infra"}, LogLevel: "debug", LogFormat: "json", Listen: ":9310",
			},
		},
		{
			name:   "text logs",
			change: map[string]string{EnvLogFormat: " Text "},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "text", Listen: ":9310",
			},
		},
		{
			name:   "exec allowed",
			change: map[string]string{EnvAllowExec: " true "},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "json", Listen: ":9310", AllowExec: true,
			},
		},
		{
			name:   "domain",
			change: map[string]string{EnvDomain: " Example.Internal "},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "json", Listen: ":9310", Domain: "example.internal",
			},
		},
		{
			name:   "enable projects",
			change: map[string]string{EnvDomain: "example.internal", EnvEnableProjects: "media, infra", EnvProjects: "media,infra,games"},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "json", Listen: ":9310", Domain: "example.internal",
				Projects: []string{"media", "infra", "games"}, EnableProjects: []string{"media", "infra"},
			},
		},
		{
			name:   "exec not allowed",
			change: map[string]string{EnvAllowExec: "false"},
			want: Config{
				CAURL: "https://ca.example.internal:9443", Root: "/run/secrets/root_ca.pem",
				Provisioner: "certdock", PasswordFile: "/run/secrets/certdock_password",
				CertDir: "/certs", LogLevel: "info", LogFormat: "json", Listen: ":9310",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEnv()
			for k, v := range tt.change {
				e[k] = v
			}
			got, err := load(env(e), true)
			if err != nil {
				t.Fatalf("load() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("load() =\n  %+v\nwant\n  %+v", got, tt.want)
			}
		})
	}
}

func TestLoadInvalid(t *testing.T) {
	tests := []struct {
		name   string
		change map[string]string
		want   []string
	}{
		{"nothing set", nil, []string{
			"CERTDOCK_CA_URL is required", "CERTDOCK_ROOT is required",
			"CERTDOCK_PROVISIONER is required (or set CERTDOCK_ACME_DIRECTORY to use ACME)",
			"CERTDOCK_PASSWORD_FILE is required (or set CERTDOCK_ACME_DIRECTORY to use ACME)",
			"CERTDOCK_CERT_DIR is required",
		}},
		{"http URL", map[string]string{EnvCAURL: "http://ca.example.internal"}, []string{"must be an https:// URL"}},
		{"URL without host", map[string]string{EnvCAURL: "https://"}, []string{"must be an https:// URL"}},
		{"bad log level", map[string]string{EnvLogLevel: "verbose"}, []string{"CERTDOCK_LOG_LEVEL must be one of"}},
		{"bad log format", map[string]string{EnvLogFormat: "yaml"}, []string{`CERTDOCK_LOG_FORMAT must be one of json, text, got "yaml"`}},
		{"listen without port", map[string]string{EnvListen: "127.0.0.1"}, []string{`CERTDOCK_LISTEN must be host:port, :port or off, got "127.0.0.1"`}},
		{"listen port too large", map[string]string{EnvListen: ":70000"}, []string{"CERTDOCK_LISTEN must be"}},
		{"listen port 0", map[string]string{EnvListen: ":0"}, []string{"CERTDOCK_LISTEN must be"}},
		{"domain with a leading dot", map[string]string{EnvDomain: ".example.internal"}, []string{`CERTDOCK_DOMAIN: ".example.internal" is not a valid DNS name`}},
		{"domain is an IP", map[string]string{EnvDomain: "192.0.2.10"}, []string{"CERTDOCK_DOMAIN: ", "is an IP address"}},
		{"enable projects without domain", map[string]string{EnvEnableProjects: "media"}, []string{"CERTDOCK_ENABLE_PROJECTS needs CERTDOCK_DOMAIN"}},
		{"enable project outside projects", map[string]string{EnvDomain: "example.internal", EnvEnableProjects: "media,games", EnvProjects: "media"},
			[]string{`CERTDOCK_ENABLE_PROJECTS: project "games" is not in CERTDOCK_PROJECTS`}},
		{"bad allow exec", map[string]string{EnvAllowExec: "yes"}, []string{`CERTDOCK_ALLOW_EXEC must be true or false, got "yes"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := validEnv()
			if tt.change == nil {
				e = map[string]string{}
			}
			for k, v := range tt.change {
				e[k] = v
			}
			_, err := load(env(e), true)
			if err == nil {
				t.Fatal("load() error = nil, want an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("load() error = %q, want it to contain %q", err, w)
				}
			}
		})
	}
}

func acmeEnv() map[string]string {
	e := validEnv()
	delete(e, EnvProvisioner)
	delete(e, EnvPasswordFile)
	e[EnvACMEDirectory] = "https://ca.example.internal:9443/acme/acme/directory"
	return e
}

func TestLoadACME(t *testing.T) {
	tests := []struct {
		name       string
		change     map[string]string
		wantListen string
	}{
		{"default listener", nil, ":8080"},
		{"own listener", map[string]string{EnvACMEListen: " 0.0.0.0:8081 "}, "0.0.0.0:8081"},
		{"metrics off, same port", map[string]string{EnvListen: ListenOff, EnvACMEListen: ":9310"}, ":9310"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := acmeEnv()
			for k, v := range tt.change {
				e[k] = v
			}
			cfg, err := load(env(e), true)
			if err != nil {
				t.Fatalf("load() error = %v", err)
			}
			if !cfg.UseACME() || cfg.ACMEDirectory != e[EnvACMEDirectory] || cfg.ACMEListen != tt.wantListen {
				t.Errorf("load() = %+v, want ACME with listener %q", cfg, tt.wantListen)
			}
			if cfg.Provisioner != "" || cfg.PasswordFile != "" {
				t.Errorf("load() = %+v, want no JWK settings", cfg)
			}
		})
	}

	if cfg, err := load(env(validEnv()), true); err != nil || cfg.UseACME() || cfg.ACMEListen != "" {
		t.Errorf("JWK: load() = %+v, %v, want no ACME settings", cfg, err)
	}
}

func TestLoadACMEInvalid(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"ACME and provisioner", map[string]string{EnvProvisioner: "certdock"},
			[]string{"CERTDOCK_PROVISIONER and CERTDOCK_ACME_DIRECTORY cannot both be set"}},
		{"ACME and password", map[string]string{EnvPasswordFile: "/run/secrets/p"},
			[]string{"CERTDOCK_PASSWORD_FILE and CERTDOCK_ACME_DIRECTORY cannot both be set"}},
		{"http directory", map[string]string{EnvACMEDirectory: "http://ca.example.internal/acme/acme/directory"},
			[]string{"CERTDOCK_ACME_DIRECTORY must be an https:// URL"}},
		{"listener without port", map[string]string{EnvACMEListen: "0.0.0.0"},
			[]string{`CERTDOCK_ACME_LISTEN must be host:port or :port, got "0.0.0.0"`}},
		{"listener off", map[string]string{EnvACMEListen: "off"},
			[]string{"CERTDOCK_ACME_LISTEN must be host:port or :port"}},
		{"same port as metrics", map[string]string{EnvACMEListen: "127.0.0.1:9310"},
			[]string{"CERTDOCK_ACME_LISTEN and CERTDOCK_LISTEN must use different ports, both use 9310"}},
		{"CA settings still needed", map[string]string{EnvCAURL: "", EnvRoot: ""},
			[]string{"CERTDOCK_CA_URL is required", "CERTDOCK_ROOT is required"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := acmeEnv()
			for k, v := range tt.env {
				e[k] = v
			}
			_, err := load(env(e), true)
			if err == nil {
				t.Fatal("load() error = nil, want an error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("load() error = %q, want it to contain %q", err, w)
				}
			}
		})
	}

	// A listener without ACME is a mistake, also for commands without a CA.
	_, err := load(env(map[string]string{EnvACMEListen: ":8080"}), false)
	if err == nil || !strings.Contains(err.Error(), "CERTDOCK_ACME_LISTEN needs CERTDOCK_ACME_DIRECTORY") {
		t.Errorf("load() error = %v, want the listener error", err)
	}
}

func TestLoadWithoutCA(t *testing.T) {
	got, err := load(env(map[string]string{EnvProjects: "media"}), false)
	if err != nil {
		t.Fatalf("load() error = %v", err)
	}
	want := Config{Projects: []string{"media"}, LogLevel: "info", LogFormat: "json", Listen: ":9310"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("load() = %+v, want %+v", got, want)
	}

	// Values that are set are still checked.
	_, err = load(env(map[string]string{EnvCAURL: "http://x", EnvLogLevel: "loud"}), false)
	if err == nil || !strings.Contains(err.Error(), "https://") || !strings.Contains(err.Error(), EnvLogLevel) {
		t.Errorf("load() error = %v, want URL and log level errors", err)
	}

	// The exported function reads the real environment.
	t.Setenv(EnvProjects, "a,b")
	t.Setenv(EnvLogLevel, "")
	if cfg, err := LoadWithoutCA(); err != nil || len(cfg.Projects) != 2 {
		t.Errorf("LoadWithoutCA() = %+v, %v", cfg, err)
	}
}

func TestLoadListen(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:9000", "[::1]:9000", ":9000", ListenOff} {
		cfg, err := load(env(map[string]string{EnvListen: " " + listen + " "}), false)
		if err != nil || cfg.Listen != listen {
			t.Errorf("load() with %q: Listen = %q, error = %v", listen, cfg.Listen, err)
		}
	}
}

func TestPassword(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name    string
		content string
		want    string
		wantErr string
	}{
		{"plain", "s3cret", "s3cret", ""},
		{"trailing newline", "s3cret\n", "s3cret", ""},
		{"trailing CRLF", "s3cret\r\n", "s3cret", ""},
		{"spaces are kept", " s3cret ", " s3cret ", ""},
		{"empty", "", "", "is empty"},
		{"only newline", "\n", "", "is empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(dir, strings.ReplaceAll(tt.name, " ", "_"))
			if err := os.WriteFile(file, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := Config{PasswordFile: file}.Password()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("Password() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Password() error = %v", err)
			}
			if string(got) != tt.want {
				t.Errorf("Password() = %q, want %q", got, tt.want)
			}
		})
	}

	t.Run("missing file", func(t *testing.T) {
		if _, err := (Config{PasswordFile: filepath.Join(dir, "missing")}).Password(); err == nil {
			t.Error("Password() error = nil, want an error")
		}
	})
}

func TestLabelOptions(t *testing.T) {
	got := (Config{Domain: "example.internal", EnableProjects: []string{"media"}}).LabelOptions()
	if got.Domain != "example.internal" || len(got.EnableProjects) != 1 || got.EnableProjects[0] != "media" {
		t.Errorf("LabelOptions() = %+v", got)
	}
}
