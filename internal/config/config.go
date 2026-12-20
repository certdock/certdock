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

	"github.com/certdock/certdock/internal/labels"
)

// Environment variable names.
const (
	EnvCAURL        = "CERTDOCK_CA_URL"
	EnvRoot         = "CERTDOCK_ROOT"
	EnvProvisioner  = "CERTDOCK_PROVISIONER"
	EnvPasswordFile = "CERTDOCK_PASSWORD_FILE" //nolint:gosec // the name of a variable, not a password
	EnvCertDir      = "CERTDOCK_CERT_DIR"
	EnvProjects     = "CERTDOCK_PROJECTS"
	EnvDomain       = "CERTDOCK_DOMAIN"

	EnvEnableProjects = "CERTDOCK_ENABLE_PROJECTS"
	EnvLogLevel       = "CERTDOCK_LOG_LEVEL"
	EnvLogFormat      = "CERTDOCK_LOG_FORMAT"
	EnvAllowExec      = "CERTDOCK_ALLOW_EXEC"
	EnvListen         = "CERTDOCK_LISTEN"

	EnvACMEDirectory = "CERTDOCK_ACME_DIRECTORY"
	EnvACMEListen    = "CERTDOCK_ACME_LISTEN"
)

// ListenOff is the value of CERTDOCK_LISTEN that turns the HTTP server off.
const ListenOff = "off"

const (
	defaultListen     = ":9310"
	defaultACMEListen = ":8080"
)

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
	Domain       string   // if set, the default name is <Compose service>.<Domain>

	EnableProjects []string // Compose projects whose containers are managed without step.enable
	LogLevel       string   // debug, info, warn or error
	LogFormat      string   // json or text
	AllowExec      bool     // allow step.reload=exec:; off by default
	Listen         string   // host:port of the health check and metrics, or ListenOff

	ACMEDirectory string // ACME directory URL; if set, certdock uses ACME, not JWK
	ACMEListen    string // host:port of the http-01 challenge server (ACME only)
}

// UseACME reports whether certificates are issued with ACME. Otherwise they
// are issued with the JWK provisioner.
func (c Config) UseACME() bool {
	return c.ACMEDirectory != ""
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
		Domain:       strings.ToLower(strings.TrimSpace(getenv(EnvDomain))),

		EnableProjects: splitList(getenv(EnvEnableProjects)),
		LogLevel:       strings.ToLower(strings.TrimSpace(getenv(EnvLogLevel))),
		LogFormat:      strings.ToLower(strings.TrimSpace(getenv(EnvLogFormat))),
		Listen:         strings.TrimSpace(getenv(EnvListen)),

		ACMEDirectory: strings.TrimSpace(getenv(EnvACMEDirectory)),
		ACMEListen:    strings.TrimSpace(getenv(EnvACMEListen)),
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
	if cfg.UseACME() && cfg.ACMEListen == "" {
		cfg.ACMEListen = defaultACMEListen
	}

	var errs []error
	if requireCA {
		// The CA URL and the root are also needed with ACME: renewals use
		// the CA's /renew endpoint.
		for _, r := range []struct{ name, value string }{
			{EnvCAURL, cfg.CAURL},
			{EnvRoot, cfg.Root},
			{EnvCertDir, cfg.CertDir},
		} {
			if r.value == "" {
				errs = append(errs, fmt.Errorf("%s is required", r.name))
			}
		}
	}
	for _, jwk := range []struct{ name, value string }{
		{EnvProvisioner, cfg.Provisioner},
		{EnvPasswordFile, cfg.PasswordFile},
	} {
		switch {
		case cfg.UseACME() && jwk.value != "":
			errs = append(errs, fmt.Errorf("%s and %s cannot both be set: use ACME or the JWK provisioner", jwk.name, EnvACMEDirectory))
		case requireCA && !cfg.UseACME() && jwk.value == "":
			errs = append(errs, fmt.Errorf("%s is required (or set %s to use ACME)", jwk.name, EnvACMEDirectory))
		}
	}
	if !cfg.UseACME() && cfg.ACMEListen != "" {
		errs = append(errs, fmt.Errorf("%s needs %s", EnvACMEListen, EnvACMEDirectory))
	}

	for _, u := range []struct{ name, value string }{
		{EnvCAURL, cfg.CAURL},
		{EnvACMEDirectory, cfg.ACMEDirectory},
	} {
		if u.value != "" && !isHTTPS(u.value) {
			errs = append(errs, fmt.Errorf("%s must be an https:// URL, got %q", u.name, u.value))
		}
	}
	if raw := strings.TrimSpace(getenv(EnvAllowExec)); raw != "" {
		v, err := strconv.ParseBool(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s must be true or false, got %q", EnvAllowExec, raw))
		}
		cfg.AllowExec = v
	}
	if cfg.Listen != ListenOff && port(cfg.Listen) == 0 {
		errs = append(errs, fmt.Errorf("%s must be host:port, :port or %s, got %q", EnvListen, ListenOff, cfg.Listen))
	}
	if cfg.ACMEListen != "" {
		switch p := port(cfg.ACMEListen); {
		case p == 0:
			errs = append(errs, fmt.Errorf("%s must be host:port or :port, got %q", EnvACMEListen, cfg.ACMEListen))
		case cfg.Listen != ListenOff && p == port(cfg.Listen):
			errs = append(errs, fmt.Errorf("%s and %s must use different ports, both use %d", EnvACMEListen, EnvListen, p))
		}
	}
	if cfg.Domain != "" {
		if err := labels.CheckDomain(cfg.Domain); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", EnvDomain, err))
		}
	}
	if len(cfg.EnableProjects) > 0 && cfg.Domain == "" {
		errs = append(errs, fmt.Errorf("%s needs %s: containers without step.name get their name from it", EnvEnableProjects, EnvDomain))
	}
	if len(cfg.Projects) > 0 {
		for _, p := range cfg.EnableProjects {
			if !slices.Contains(cfg.Projects, p) {
				errs = append(errs, fmt.Errorf("%s: project %q is not in %s", EnvEnableProjects, p, EnvProjects))
			}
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

// LabelOptions returns the settings that change how container labels are
// read.
func (c Config) LabelOptions() labels.Options {
	return labels.Options{Domain: c.Domain, EnableProjects: c.EnableProjects}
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

// isHTTPS reports whether raw is an https:// URL with a host.
func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// port returns the port of a host:port address, or 0 if addr is not one.
func port(addr string) uint64 {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		return 0
	}
	return n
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
