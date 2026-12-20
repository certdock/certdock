package labels

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// base returns the smallest valid label set. Each test case adds or
// overrides labels on top of it.
func base(extra map[string]string) map[string]string {
	l := map[string]string{
		KeyEnable: "true",
		KeyName:   "app.example.internal",
	}
	for k, v := range extra {
		l[k] = v
	}
	return l
}

func TestParseValid(t *testing.T) {
	tests := []struct {
		name   string
		labels map[string]string
		want   Config
	}{
		{
			name:   "defaults",
			labels: base(nil),
			want: Config{
				Name:  "app.example.internal",
				SANs:  []string{"app.example.internal"},
				Renew: true,
			},
		},
		{
			name: "all labels",
			labels: base(map[string]string{
				KeySANs:     "app.example.internal, app2.example.internal ,192.0.2.10",
				KeyDuration: "12h",
				KeyOwner:    "999:998",
				KeyMode:     "0640",
				KeyRenew:    "false",
				KeyReload:   "signal:SIGHUP",
				KeyFormat:   "p12, combined,p12",
			}),
			want: Config{
				Name:     "app.example.internal",
				SANs:     []string{"app.example.internal", "app2.example.internal", "192.0.2.10"},
				Duration: 12 * time.Hour,
				Owner:    &Owner{UID: 999, GID: 998},
				Mode:     0o640,
				Renew:    false,
				Reload:   Reload{Kind: ReloadSignal, Signal: "SIGHUP"},
				Formats:  []Format{FormatCombined, FormatP12},
			},
		},
		{
			name:   "duplicate SANs are dropped",
			labels: base(map[string]string{KeySANs: "app.example.internal,app.example.internal,10.0.0.1,10.0.0.1"}),
			want: Config{
				Name:  "app.example.internal",
				SANs:  []string{"app.example.internal", "10.0.0.1"},
				Renew: true,
			},
		},
		{
			name:   "IPv6 SAN",
			labels: base(map[string]string{KeySANs: "app.example.internal,fd00::10"}),
			want: Config{
				Name:  "app.example.internal",
				SANs:  []string{"app.example.internal", "fd00::10"},
				Renew: true,
			},
		},
		{
			name:   "duration at minimum",
			labels: base(map[string]string{KeyDuration: "5m"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Duration: 5 * time.Minute, Renew: true,
			},
		},
		{
			name:   "duration at maximum",
			labels: base(map[string]string{KeyDuration: "24h"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Duration: 24 * time.Hour, Renew: true,
			},
		},
		{
			name:   "owner root",
			labels: base(map[string]string{KeyOwner: "0:0"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Owner: &Owner{UID: 0, GID: 0}, Renew: true,
			},
		},
		{
			name:   "mode without leading zero",
			labels: base(map[string]string{KeyMode: "600"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Mode: 0o600, Renew: true,
			},
		},
		{
			name:   "renew true",
			labels: base(map[string]string{KeyRenew: "true"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true,
			},
		},
		{
			name:   "reload restart",
			labels: base(map[string]string{KeyReload: "restart"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadRestart},
			},
		},
		{
			name:   "reload none",
			labels: base(map[string]string{KeyReload: "none"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadNone},
			},
		},
		{
			name:   "reload exec with extra spaces",
			labels: base(map[string]string{KeyReload: "exec:  pg_ctl   reload "}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadExec, Cmd: []string{"pg_ctl", "reload"}},
			},
		},
		{
			name:   "reload exec keeps colons in arguments",
			labels: base(map[string]string{KeyReload: "exec:app --listen=:8443"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadExec, Cmd: []string{"app", "--listen=:8443"}},
			},
		},
		{
			name:   "reload exec with user",
			labels: base(map[string]string{KeyReload: "exec:pg_ctl reload", KeyReloadUser: "postgres"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadExec, Cmd: []string{"pg_ctl", "reload"}, User: "postgres"},
			},
		},
		{
			name:   "reload exec with uid:gid",
			labels: base(map[string]string{KeyReload: "exec:nginx -s reload", KeyReloadUser: "101:101"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadExec, Cmd: []string{"nginx", "-s", "reload"}, User: "101:101"},
			},
		},
		{
			name:   "reload exec with name:group",
			labels: base(map[string]string{KeyReload: "exec:x", KeyReloadUser: "www-data:www-data"}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true, Reload: Reload{Kind: ReloadExec, Cmd: []string{"x"}, User: "www-data:www-data"},
			},
		},
		{
			name: "labels outside step.* are ignored",
			labels: base(map[string]string{
				"com.docker.compose.project": "media",
				"stepper":                    "x",
			}),
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true,
			},
		},
		{
			name:   "name with surrounding spaces",
			labels: map[string]string{KeyEnable: "true", KeyName: " app.example.internal "},
			want: Config{
				Name: "app.example.internal", SANs: []string{"app.example.internal"},
				Renew: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.labels, Options{})
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Parse() =\n  %+v\nwant\n  %+v", got, tt.want)
			}
		})
	}
}

func TestParseNotEnabled(t *testing.T) {
	tests := []struct {
		name   string
		labels map[string]string
	}{
		{"no labels", nil},
		{"enable missing", map[string]string{KeyName: "app.example.internal"}},
		{"enable false", map[string]string{KeyEnable: "false", KeyName: "app.example.internal"}},
		{"enable not lower case", map[string]string{KeyEnable: "True", KeyName: "app.example.internal"}},
		{"other labels are not checked", map[string]string{KeyEnable: "no", KeyDuration: "bad"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.labels, Options{})
			if !errors.Is(err, ErrNotEnabled) {
				t.Errorf("Parse() error = %v, want ErrNotEnabled", err)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name   string
		labels map[string]string
		want   []string // each string must appear in the error
	}{
		// step.name
		{"name missing", map[string]string{KeyEnable: "true"}, []string{"step.name is required"}},
		{"name blank", map[string]string{KeyEnable: "true", KeyName: "  "}, []string{"step.name is required"}},
		{"name with slash", base(map[string]string{KeyName: "a/b"}), []string{"step.name", "not a valid DNS name"}},
		{"name is dot dot", base(map[string]string{KeyName: ".."}), []string{"step.name", "not a valid DNS name"}},
		{"name upper case", base(map[string]string{KeyName: "App.example.internal"}), []string{"step.name", "use only a-z"}},
		{"name trailing dot", base(map[string]string{KeyName: "app.example.internal."}), []string{"step.name", "1 to 63"}},
		{"name leading hyphen", base(map[string]string{KeyName: "-app.example.internal"}), []string{"step.name", "start or end with -"}},
		{"name wildcard", base(map[string]string{KeyName: "*.example.internal"}), []string{"step.name", "use only a-z"}},
		{"name is IP", base(map[string]string{KeyName: "192.0.2.10"}), []string{"step.name", "is an IP address"}},
		{"name part too long", base(map[string]string{KeyName: strings.Repeat("a", 64) + ".example.internal"}), []string{"step.name", "1 to 63"}},
		{"name too long", base(map[string]string{KeyName: strings.Repeat("a.", 127) + "aa"}), []string{"step.name", "longer than 253"}},

		// step.format
		{"format unknown", base(map[string]string{KeyFormat: "pfx"}), []string{"step.format", `unknown format "pfx"`, "p12 or combined"}},
		{"format empty item", base(map[string]string{KeyFormat: "p12,,combined"}), []string{"step.format", `unknown format ""`}},

		// step.sans
		{"sans without name", base(map[string]string{KeySANs: "other.example.internal"}), []string{"step.sans", "must include step.name"}},
		{"sans bad DNS name", base(map[string]string{KeySANs: "app.example.internal,bad_name"}), []string{"step.sans", `"bad_name"`}},
		{"sans only commas", base(map[string]string{KeySANs: ",,"}), []string{"step.sans", "must include step.name"}},

		// step.duration
		{"duration not a duration", base(map[string]string{KeyDuration: "1day"}), []string{"step.duration"}},
		{"duration too short", base(map[string]string{KeyDuration: "4m59s"}), []string{"step.duration", "must be from 5m0s to 24h0m0s"}},
		{"duration too long", base(map[string]string{KeyDuration: "25h"}), []string{"step.duration", "must be from 5m0s to 24h0m0s"}},
		{"duration negative", base(map[string]string{KeyDuration: "-1h"}), []string{"step.duration"}},

		// step.owner
		{"owner names", base(map[string]string{KeyOwner: "postgres:postgres"}), []string{"step.owner", "uid must be a number"}},
		{"owner no colon", base(map[string]string{KeyOwner: "999"}), []string{"step.owner", "must be uid:gid"}},
		{"owner bad gid", base(map[string]string{KeyOwner: "999:x"}), []string{"step.owner", "gid must be a number"}},
		{"owner negative", base(map[string]string{KeyOwner: "-1:0"}), []string{"step.owner", "uid must be a number"}},

		// step.mode
		{"mode not octal", base(map[string]string{KeyMode: "0688"}), []string{"step.mode", "octal"}},
		{"mode zero", base(map[string]string{KeyMode: "0000"}), []string{"step.mode", "octal"}},
		{"mode too large", base(map[string]string{KeyMode: "1777"}), []string{"step.mode", "octal"}},

		// step.renew
		{"renew yes", base(map[string]string{KeyRenew: "yes"}), []string{"step.renew must be true or false"}},

		// step.reload
		{"reload unknown", base(map[string]string{KeyReload: "reboot"}), []string{"step.reload", "must be restart, none"}},
		{"reload signal without SIG", base(map[string]string{KeyReload: "signal:HUP"}), []string{"step.reload", "signal must be one of"}},
		{"reload signal kill", base(map[string]string{KeyReload: "signal:SIGKILL"}), []string{"step.reload", "signal must be one of"}},
		{"reload signal empty", base(map[string]string{KeyReload: "signal:"}), []string{"step.reload", "signal must be one of"}},
		{"reload exec empty", base(map[string]string{KeyReload: "exec:"}), []string{"step.reload", "needs a command"}},
		{"reload exec blank", base(map[string]string{KeyReload: "exec:   "}), []string{"step.reload", "needs a command"}},

		// step.reload.user
		{"reload user without exec", base(map[string]string{KeyReloadUser: "postgres"}), []string{"step.reload.user is only valid with step.reload=exec:COMMAND"}},
		{"reload user with signal", base(map[string]string{KeyReload: "signal:SIGHUP", KeyReloadUser: "postgres"}), []string{"step.reload.user is only valid with"}},
		{"reload user empty", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: ""}), []string{"step.reload.user must be a user name or uid"}},
		{"reload user with space", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: "post gres"}), []string{"step.reload.user must be"}},
		{"reload user empty group", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: "postgres:"}), []string{"step.reload.user must be"}},
		{"reload user leading hyphen", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: "-u"}), []string{"step.reload.user must be"}},
		{"reload user two colons", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: "a:b:c"}), []string{"step.reload.user must be"}},
		{"reload user too long", base(map[string]string{KeyReload: "exec:x", KeyReloadUser: strings.Repeat("a", 33)}), []string{"step.reload.user must be"}},

		// unknown labels
		{"unknown label", base(map[string]string{"step.sand": "x"}), []string{"unknown label step.sand"}},

		// several problems are reported together
		{
			"several errors",
			base(map[string]string{KeyDuration: "48h", KeyMode: "999", "step.foo": "x"}),
			[]string{"unknown label step.foo", "step.duration", "step.mode"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.labels, Options{})
			if err == nil {
				t.Fatalf("Parse() = %+v, want an error", got)
			}
			if errors.Is(err, ErrNotEnabled) {
				t.Fatalf("Parse() error = ErrNotEnabled, want a validation error")
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Parse() error = %q, want it to contain %q", err, w)
				}
			}
			if !reflect.DeepEqual(got, Config{}) {
				t.Errorf("Parse() returned %+v with an error, want an empty Config", got)
			}
		})
	}
}

func TestParseErrorIsStable(t *testing.T) {
	labels := base(map[string]string{"step.b": "x", "step.a": "x", "step.c": "x"})
	_, first := Parse(labels, Options{})
	for range 20 {
		_, err := Parse(labels, Options{})
		if err.Error() != first.Error() {
			t.Fatalf("error changed between calls:\n%v\n---\n%v", first, err)
		}
	}
	want := "unknown label step.a\nunknown label step.b\nunknown label step.c"
	if !strings.Contains(first.Error(), want) {
		t.Errorf("error = %q, want keys in sorted order", first)
	}
}

func TestReloadString(t *testing.T) {
	tests := []struct {
		r    Reload
		want string
	}{
		{Reload{}, "restart"},
		{Reload{Kind: ReloadRestart}, "restart"},
		{Reload{Kind: ReloadNone}, "none"},
		{Reload{Kind: ReloadSignal, Signal: "SIGHUP"}, "signal:SIGHUP"},
		{Reload{Kind: ReloadExec, Cmd: []string{"pg_ctl", "reload"}}, "exec:pg_ctl reload"},
	}
	for _, tt := range tests {
		if got := tt.r.String(); got != tt.want {
			t.Errorf("%+v.String() = %q, want %q", tt.r, got, tt.want)
		}
		// The string form parses back to the same value.
		if back, err := parseReload(tt.want); err != nil || back.String() != tt.want {
			t.Errorf("parseReload(%q) = %+v, %v", tt.want, back, err)
		}
	}
}

func TestParseDefaultName(t *testing.T) {
	opts := Options{Domain: "example.internal"}
	tests := []struct {
		name    string
		labels  map[string]string
		want    string   // Name; "" means an error
		sans    []string // SANs, if Name is set
		wantErr string
	}{
		{name: "from the service", labels: map[string]string{KeyEnable: "true", KeyComposeService: "jellyfin"},
			want: "jellyfin.example.internal", sans: []string{"jellyfin.example.internal"}},
		{name: "service is lowercased", labels: map[string]string{KeyEnable: "true", KeyComposeService: " Web "},
			want: "web.example.internal", sans: []string{"web.example.internal"}},
		{name: "step.name wins", labels: map[string]string{KeyEnable: "true", KeyName: "tv.example.internal", KeyComposeService: "jellyfin"},
			want: "tv.example.internal", sans: []string{"tv.example.internal"}},
		{name: "sans with the default name", labels: map[string]string{
			KeyEnable: "true", KeyComposeService: "web", KeySANs: "web.example.internal,192.0.2.10"},
			want: "web.example.internal", sans: []string{"web.example.internal", "192.0.2.10"}},
		{name: "sans without the default name", labels: map[string]string{
			KeyEnable: "true", KeyComposeService: "web", KeySANs: "www.example.internal"},
			wantErr: "must include"},
		{name: "not from Compose", labels: map[string]string{KeyEnable: "true"},
			wantErr: "step.name is required: the container is not a Compose service"},
		{name: "service with an underscore", labels: map[string]string{KeyEnable: "true", KeyComposeService: "my_app"},
			wantErr: `step.name is required: the default name from the Compose service "my_app" is not valid: "my_app.example.internal" is not a valid DNS name`},
		{name: "invalid step.name is not replaced", labels: map[string]string{KeyEnable: "true", KeyName: "Bad", KeyComposeService: "web"},
			wantErr: `step.name: "Bad"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Parse(tt.labels, opts)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Parse() = %+v, %v, want an error with %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if got.Name != tt.want || !reflect.DeepEqual(got.SANs, tt.sans) {
				t.Errorf("Parse() name = %q, SANs = %v, want %q, %v", got.Name, got.SANs, tt.want, tt.sans)
			}
		})
	}

	// Without a domain, the service name is not used.
	if _, err := Parse(map[string]string{KeyEnable: "true", KeyComposeService: "web"}, Options{}); err == nil ||
		err.Error() != "labels: step.name is required" {
		t.Errorf("Parse() without a domain = %v, want step.name is required", err)
	}
}

func TestCheckDomain(t *testing.T) {
	for _, ok := range []string{"example.internal", "lab", "a-b.example"} {
		if err := CheckDomain(ok); err != nil {
			t.Errorf("CheckDomain(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{".example.internal", "example.internal.", "Example.internal", "192.0.2.10", "a_b.internal"} {
		if err := CheckDomain(bad); err == nil {
			t.Errorf("CheckDomain(%q) = nil, want an error", bad)
		}
	}
}

func TestEnabled(t *testing.T) {
	opts := Options{Domain: "example.internal", EnableProjects: []string{"media"}}
	tests := []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"step.enable=true", map[string]string{KeyEnable: "true"}, true},
		{"step.enable=true in another project", map[string]string{KeyEnable: "true", KeyComposeProject: "infra"}, true},
		{"enabled project", map[string]string{KeyComposeProject: "media"}, true},
		{"opted out", map[string]string{KeyEnable: "false", KeyComposeProject: "media"}, false},
		{"other value opts out", map[string]string{KeyEnable: "no", KeyComposeProject: "media"}, false},
		{"other project", map[string]string{KeyComposeProject: "infra"}, false},
		{"not from Compose", map[string]string{}, false},
		{"one-off container", map[string]string{KeyComposeProject: "media", KeyComposeOneOff: "True"}, false},
		{"one-off container with step.enable", map[string]string{KeyEnable: "true", KeyComposeProject: "media", KeyComposeOneOff: "True"}, true},
		{"not a one-off container", map[string]string{KeyComposeProject: "media", KeyComposeOneOff: "False"}, true},
	}
	for _, tt := range tests {
		if got := Enabled(tt.labels, opts); got != tt.want {
			t.Errorf("%s: Enabled() = %v, want %v", tt.name, got, tt.want)
		}
	}
	if Enabled(map[string]string{KeyComposeProject: "media"}, Options{}) {
		t.Error("Enabled() without EnableProjects = true for a project container")
	}
}

func TestParseEnabledProject(t *testing.T) {
	opts := Options{Domain: "example.internal", EnableProjects: []string{"media"}}
	got, err := Parse(map[string]string{KeyComposeProject: "media", KeyComposeService: "jellyfin", KeyFormat: "p12"}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "jellyfin.example.internal" || !got.Renew || len(got.Formats) != 1 {
		t.Errorf("Parse() = %+v", got)
	}
	if _, err := Parse(map[string]string{KeyEnable: "false", KeyComposeProject: "media", KeyComposeService: "db"}, opts); !errors.Is(err, ErrNotEnabled) {
		t.Errorf("Parse() of an opted-out container = %v, want ErrNotEnabled", err)
	}
}
