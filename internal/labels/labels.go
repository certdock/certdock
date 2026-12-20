// Package labels reads the step.* labels of a Docker container
// and turns them into a Config.
package labels

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Label keys.
const (
	KeyEnable   = "step.enable"
	KeyName     = "step.name"
	KeySANs     = "step.sans"
	KeyDuration = "step.duration"
	KeyOwner    = "step.owner"
	KeyMode     = "step.mode"
	KeyRenew    = "step.renew"
	KeyReload   = "step.reload"
	KeyFormat   = "step.format"

	KeyReloadUser = "step.reload.user"

	// Labels that Docker Compose sets: the project and service name, and
	// "True" on one-off containers of "docker compose run".
	KeyComposeProject = "com.docker.compose.project"
	KeyComposeService = "com.docker.compose.service"
	KeyComposeOneOff  = "com.docker.compose.oneoff"
)

// Format is an extra file format, written next to the three standard files.
type Format string

// The formats.
const (
	FormatP12      Format = "p12"      // site.p12: key and chain in PKCS#12, empty password
	FormatCombined Format = "combined" // site.pem: key, then the chain
)

// knownKeys is the set of labels certdock understands. Parse rejects any
// other step.* label, so a typo such as "step.sand" is reported instead of
// being ignored.
var knownKeys = map[string]bool{
	KeyEnable: true, KeyName: true, KeySANs: true, KeyDuration: true,
	KeyOwner: true, KeyMode: true, KeyRenew: true, KeyReload: true,
	KeyReloadUser: true, KeyFormat: true,
}

// Duration limits. These are the step-ca defaults for a provisioner.
// The CA still makes the final check; this catches mistakes before any call.
const (
	MinDuration = 5 * time.Minute
	MaxDuration = 24 * time.Hour
)

// ErrNotEnabled means certdock must not manage this container.
var ErrNotEnabled = errors.New("labels: step.enable is not true and the project is not enabled")

// Owner is the numeric owner of the certificate files.
type Owner struct {
	UID int
	GID int
}

// ReloadKind says how to tell a container that its certificate changed.
type ReloadKind int

// The reload kinds. ReloadRestart is the zero value, so it is the default.
const (
	ReloadRestart ReloadKind = iota // restart the container
	ReloadNone                      // do nothing; the app reloads by itself
	ReloadSignal                    // send Reload.Signal to the container
	ReloadExec                      // run Reload.Cmd inside the container
)

// Reload is the parsed value of step.reload.
type Reload struct {
	Kind   ReloadKind
	Signal string   // set only for ReloadSignal, for example "SIGHUP"
	Cmd    []string // set only for ReloadExec, for example ["pg_ctl", "reload"]
	User   string   // ReloadExec only: user that runs Cmd; empty means the container's default user
}

// String returns the label form of r, for example "restart",
// "signal:SIGHUP" or "exec:pg_ctl reload".
func (r Reload) String() string {
	switch r.Kind {
	case ReloadNone:
		return "none"
	case ReloadSignal:
		return "signal:" + r.Signal
	case ReloadExec:
		return "exec:" + strings.Join(r.Cmd, " ")
	default:
		return "restart"
	}
}

// allowedSignals are the signals step.reload=signal:NAME accepts.
// SIGKILL and SIGSTOP are left out on purpose: use restart instead.
var allowedSignals = map[string]bool{
	"SIGHUP": true, "SIGINT": true, "SIGQUIT": true, "SIGTERM": true,
	"SIGUSR1": true, "SIGUSR2": true, "SIGWINCH": true,
}

// Config holds the settings for one container.
type Config struct {
	Name     string        // common name, also the folder name
	SANs     []string      // subject alternative names; always includes Name
	Duration time.Duration // requested lifetime; 0 means the provisioner default
	Owner    *Owner        // nil means do not change the owner
	Mode     os.FileMode   // 0 means use the default modes
	Renew    bool          // renew the certificate before it expires
	Reload   Reload        // what to do after a new certificate is written
	Formats  []Format      // extra files, sorted; nil means none
}

// Options are the daemon settings that change how labels are read.
type Options struct {
	// Domain, if set, gives containers without step.name the name
	// <Compose service>.<Domain>. If it is empty, step.name is required.
	Domain string

	// EnableProjects lists Compose projects whose containers are managed
	// without step.enable. step.enable=false opts a container out.
	EnableProjects []string
}

// Enabled reports whether certdock manages a container with these labels:
// step.enable is "true", or the container belongs to one of
// opts.EnableProjects and has no step.enable label. One-off containers of
// "docker compose run" are only managed with step.enable=true.
func Enabled(labels map[string]string, opts Options) bool {
	switch labels[KeyEnable] {
	case "true":
		return true
	case "":
		project := labels[KeyComposeProject]
		return project != "" && slices.Contains(opts.EnableProjects, project) &&
			!strings.EqualFold(labels[KeyComposeOneOff], "true")
	default:
		return false
	}
}

// Parse reads the labels of one container. If any label is not valid,
// it returns one error that lists all the problems.
func Parse(labels map[string]string, opts Options) (Config, error) {
	if !Enabled(labels, opts) {
		return Config{}, ErrNotEnabled
	}

	cfg := Config{Renew: true}
	var errs []error

	// Sort the keys so that the error message is stable.
	for _, key := range slices.Sorted(maps.Keys(labels)) {
		if strings.HasPrefix(key, "step.") && !knownKeys[key] {
			errs = append(errs, fmt.Errorf("unknown label %s", key))
		}
	}

	cfg.Name = strings.TrimSpace(labels[KeyName])
	switch {
	case cfg.Name != "":
		if err := checkDNSName(cfg.Name); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyName, err))
		}
	case opts.Domain == "":
		errs = append(errs, fmt.Errorf("%s is required", KeyName))
	default:
		name, err := defaultName(labels[KeyComposeService], opts.Domain)
		if err != nil {
			errs = append(errs, err)
		}
		cfg.Name = name
	}

	if raw := labels[KeySANs]; raw != "" {
		sans, err := parseSANs(raw, cfg.Name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeySANs, err))
		} else {
			cfg.SANs = sans
		}
	} else if cfg.Name != "" {
		cfg.SANs = []string{cfg.Name}
	}

	if raw := labels[KeyDuration]; raw != "" {
		d, err := parseDuration(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyDuration, err))
		} else {
			cfg.Duration = d
		}
	}

	if raw := labels[KeyOwner]; raw != "" {
		o, err := parseOwner(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyOwner, err))
		} else {
			cfg.Owner = o
		}
	}

	if raw := labels[KeyMode]; raw != "" {
		m, err := parseMode(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyMode, err))
		} else {
			cfg.Mode = m
		}
	}

	switch raw := labels[KeyRenew]; raw {
	case "", "true":
		cfg.Renew = true
	case "false":
		cfg.Renew = false
	default:
		errs = append(errs, fmt.Errorf("%s must be true or false, got %q", KeyRenew, raw))
	}

	if raw := labels[KeyReload]; raw != "" {
		r, err := parseReload(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyReload, err))
		} else {
			cfg.Reload = r
		}
	}

	if raw, ok := labels[KeyReloadUser]; ok {
		switch {
		case !strings.HasPrefix(labels[KeyReload], "exec:"):
			errs = append(errs, fmt.Errorf("%s is only valid with %s=exec:COMMAND", KeyReloadUser, KeyReload))
		case !validExecUser(raw):
			errs = append(errs, fmt.Errorf("%s must be a user name or uid, optionally with :group or :gid, got %q", KeyReloadUser, raw))
		default:
			cfg.Reload.User = raw
		}
	}

	if raw := labels[KeyFormat]; raw != "" {
		f, err := parseFormats(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", KeyFormat, err))
		} else {
			cfg.Formats = f
		}
	}

	if err := errors.Join(errs...); err != nil {
		return Config{}, fmt.Errorf("labels: %w", err)
	}
	return cfg, nil
}

// parseFormats reads a comma-separated list of formats.
func parseFormats(raw string) ([]Format, error) {
	var out []Format
	for part := range strings.SplitSeq(raw, ",") {
		switch f := Format(strings.TrimSpace(part)); f {
		case FormatP12, FormatCombined:
			if !slices.Contains(out, f) {
				out = append(out, f)
			}
		default:
			return nil, fmt.Errorf("unknown format %q (want %s or %s)", f, FormatP12, FormatCombined)
		}
	}
	slices.Sort(out)
	return out, nil
}

func parseDuration(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if d < MinDuration || d > MaxDuration {
		return 0, fmt.Errorf("must be from %s to %s, got %q", MinDuration, MaxDuration, raw)
	}
	return d, nil
}

func parseOwner(raw string) (*Owner, error) {
	uidText, gidText, ok := strings.Cut(raw, ":")
	if !ok {
		return nil, fmt.Errorf("must be uid:gid, got %q", raw)
	}
	uid, err := strconv.ParseUint(uidText, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("uid must be a number, got %q", uidText)
	}
	gid, err := strconv.ParseUint(gidText, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("gid must be a number, got %q", gidText)
	}
	return &Owner{UID: int(uid), GID: int(gid)}, nil
}

func parseMode(raw string) (os.FileMode, error) {
	m, err := strconv.ParseUint(raw, 8, 32)
	if err != nil || m == 0 || m > 0o777 {
		return 0, fmt.Errorf("must be an octal mode from 0001 to 0777, got %q", raw)
	}
	return os.FileMode(m), nil
}

// parseReload reads step.reload. The forms are "restart", "none",
// "signal:NAME" and "exec:COMMAND ARGS...".
func parseReload(raw string) (Reload, error) {
	switch raw {
	case "restart":
		return Reload{Kind: ReloadRestart}, nil
	case "none":
		return Reload{Kind: ReloadNone}, nil
	}

	kind, rest, _ := strings.Cut(raw, ":")
	switch kind {
	case "signal":
		if !allowedSignals[rest] {
			names := slices.Sorted(maps.Keys(allowedSignals))
			return Reload{}, fmt.Errorf("signal must be one of %s, got %q", strings.Join(names, ", "), rest)
		}
		return Reload{Kind: ReloadSignal, Signal: rest}, nil
	case "exec":
		// The command runs without a shell: quotes and $VARS are not
		// interpreted.
		cmd := strings.Fields(rest)
		if len(cmd) == 0 {
			return Reload{}, errors.New("exec: needs a command, for example exec:pg_ctl reload")
		}
		return Reload{Kind: ReloadExec, Cmd: cmd}, nil
	}
	return Reload{}, fmt.Errorf("must be restart, none, signal:NAME or exec:COMMAND, got %q", raw)
}

// validExecUser reports whether s is a user for docker exec: "name",
// "uid", "name:group" or "uid:gid". Names are looked up inside the
// container, so they are allowed here, unlike in step.owner.
func validExecUser(s string) bool {
	user, group, hasGroup := strings.Cut(s, ":")
	if !validUserPart(user) {
		return false
	}
	return !hasGroup || validUserPart(group)
}

// validUserPart reports whether s is a plausible user or group name or ID:
// 1 to 32 characters from a-z, A-Z, 0-9, ".", "_" and "-", not starting
// with "-".
func validUserPart(s string) bool {
	if s == "" || len(s) > 32 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// parseSANs reads step.sans. Each item must be a DNS name or an IP address.
// The list must include name, because TLS clients check the SANs, not the
// common name. Duplicates are dropped.
func parseSANs(raw, name string) ([]string, error) {
	var out []string
	var errs []error
	for _, san := range splitList(raw) {
		if _, err := netip.ParseAddr(san); err != nil {
			// Not an IP address, so it must be a DNS name.
			if err := checkDNSName(san); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if !slices.Contains(out, san) {
			out = append(out, san)
		}
	}
	if name != "" && !slices.Contains(out, name) {
		errs = append(errs, fmt.Errorf("must include %s (%s)", KeyName, name))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return out, nil
}

// checkDNSName reports an error if s is not a lower-case DNS host name.
// step.name is also a folder name, so this check also blocks "/", "..",
// and other path tricks: only a-z, 0-9, "-" and "." can pass.
// Lower case is required so that one host cannot get two folders.
// defaultName returns <service>.<domain>, the name of a container without
// step.name. DNS names are not case-sensitive, so the service name is
// lowercased.
func defaultName(service, domain string) (string, error) {
	service = strings.ToLower(strings.TrimSpace(service))
	if service == "" {
		return "", fmt.Errorf("%s is required: the container is not a Compose service, so it has no default name", KeyName)
	}
	name := service + "." + domain
	if err := checkDNSName(name); err != nil {
		return "", fmt.Errorf("%s is required: the default name from the Compose service %q is not valid: %w", KeyName, service, err)
	}
	return name, nil
}

// CheckDomain returns an error if domain cannot be the end of a DNS name,
// with the same rules as step.name.
func CheckDomain(domain string) error {
	return checkDNSName(domain)
}

func checkDNSName(s string) error {
	if len(s) > 253 {
		return fmt.Errorf("%q is longer than 253 characters", s)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return fmt.Errorf("%q is an IP address, not a DNS name", s)
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" || len(part) > 63 {
			return fmt.Errorf("%q is not a valid DNS name (each part must be 1 to 63 characters)", s)
		}
		if part[0] == '-' || part[len(part)-1] == '-' {
			return fmt.Errorf("%q is not a valid DNS name (a part cannot start or end with -)", s)
		}
		for _, r := range part {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("%q is not a valid DNS name (use only a-z, 0-9, - and .)", s)
			}
		}
	}
	return nil
}

// splitList splits a comma-separated list and drops empty items.
func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
