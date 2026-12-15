// Package config reads certdock's settings from environment variables.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Environment variable names.
const (
	EnvCAURL        = "CERTDOCK_CA_URL"
	EnvRoot         = "CERTDOCK_ROOT"
	EnvProvisioner  = "CERTDOCK_PROVISIONER"
	EnvPasswordFile = "CERTDOCK_PASSWORD_FILE" //nolint:gosec // the name of a variable, not a password
	EnvCertDir      = "CERTDOCK_CERT_DIR"
	EnvProjects     = "CERTDOCK_PROJECTS"
	EnvLogLevel     = "CERTDOCK_LOG_LEVEL"
	EnvLogFormat    = "CERTDOCK_LOG_FORMAT"
	EnvAllowExec    = "CERTDOCK_ALLOW_EXEC"
	EnvListen       = "CERTDOCK_LISTEN"
)

// ListenOff is the value of CERTDOCK_LISTEN that turns the HTTP server off.
const ListenOff = "off"

const defaultListen = ":9310"

var (
	logLevels  = []string{"debug", "info", "warn", "error"}
	logFormats = []string{"json", "text"}
)

// Config holds certdock's settings.
type Config struct {
	CAURL        string   // step-ca URL, for example https://ca.example.internal:9443
	Root         string   // path of the root CA certificate (PEM)
	Provisioner  string   // name of the JWK provisioner
	PasswordFile string   // path of the file that holds the provisioner password
	CertDir      string   // base folder for certificate folders
	Projects     []string // if set, manage only these Compose projects
	LogLevel     string   // debug, info, warn or error
	LogFormat    string   // json or text
	AllowExec    bool     // allow step.reload=exec:; off by default
	Listen       string   // host:port of the health check and metrics, or ListenOff
}

// Load reads the configuration from the environment. It returns one error
// that lists every missing or invalid setting.
func Load() (Config, error) {
	return load(os.Getenv, true)
}

// LoadWithoutCA does not require the step-ca settings. Commands that do not
// issue certificates use it.
func LoadWithoutCA() (Config, error) {
	return load(os.Getenv, false)
}

// load reads the configuration with getenv, so that tests can supply values.
// If requireCA is false, the step-ca settings may be empty.
func load(getenv func(string) string, requireCA bool) (Config, error) {
	cfg := Config{
		CAURL:        strings.TrimSpace(getenv(EnvCAURL)),
		Root:         strings.TrimSpace(getenv(EnvRoot)),
		Provisioner:  strings.TrimSpace(getenv(EnvProvisioner)),
		PasswordFile: strings.TrimSpace(getenv(EnvPasswordFile)),
		CertDir:      strings.TrimSpace(getenv(EnvCertDir)),
		Projects:     splitList(getenv(EnvProjects)),
		LogLevel:     strings.ToLower(strings.TrimSpace(getenv(EnvLogLevel))),
		LogFormat:    strings.ToLower(strings.TrimSpace(getenv(EnvLogFormat))),
		Listen:       strings.TrimSpace(getenv(EnvListen)),
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}
	if cfg.LogFormat == "" {
		cfg.LogFormat = "json"
	}
	if cfg.Listen == "" {
		cfg.Listen = defaultListen
	}

	var errs []error
	required := []struct{ name, value string }{
		{EnvCAURL, cfg.CAURL},
		{EnvRoot, cfg.Root},
		{EnvProvisioner, cfg.Provisioner},
		{EnvPasswordFile, cfg.PasswordFile},
		{EnvCertDir, cfg.CertDir},
	}
	for _, r := range required {
		if requireCA && r.value == "" {
			errs = append(errs, fmt.Errorf("%s is required", r.name))
		}
	}

	if cfg.CAURL != "" {
		u, err := url.Parse(cfg.CAURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, fmt.Errorf("%s must be an https:// URL, got %q", EnvCAURL, cfg.CAURL))
		}
	}
	if raw := strings.TrimSpace(getenv(EnvAllowExec)); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s must be true or false, got %q", EnvAllowExec, raw))
		}
		cfg.AllowExec = v
	}
	if cfg.Listen != ListenOff {
		_, port, err := net.SplitHostPort(cfg.Listen)
		if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 {
			errs = append(errs, fmt.Errorf("%s must be host:port, :port or %s, got %q", EnvListen, ListenOff, cfg.Listen))
		}
	}
	if !slices.Contains(logLevels, cfg.LogLevel) {
		errs = append(errs, fmt.Errorf("%s must be one of %s, got %q", EnvLogLevel, strings.Join(logLevels, ", "), cfg.LogLevel))
	}
	if !slices.Contains(logFormats, cfg.LogFormat) {
		errs = append(errs, fmt.Errorf("%s must be one of %s, got %q", EnvLogFormat, strings.Join(logFormats, ", "), cfg.LogFormat))
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

// Password reads the provisioner password from PasswordFile. A trailing
// newline is removed. The password must never be logged.
func (c Config) Password() ([]byte, error) {
	data, err := os.ReadFile(c.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return nil, fmt.Errorf("read password: %s is empty", c.PasswordFile)
	}
	return data, nil
}

// splitList splits a comma-separated list and drops empty items.
func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
