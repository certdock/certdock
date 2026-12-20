// Command certdock gets X.509 certificates from step-ca for Docker containers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/moby/moby/client"

	"github.com/certdock/certdock/internal/certs"
	"github.com/certdock/certdock/internal/config"
	"github.com/certdock/certdock/internal/daemon"
	"github.com/certdock/certdock/internal/docker"
	"github.com/certdock/certdock/internal/labels"
	"github.com/certdock/certdock/internal/metrics"
	"github.com/certdock/certdock/internal/renew"
	"github.com/certdock/certdock/internal/server"
	"github.com/certdock/certdock/internal/status"
)

// issueTimeout limits one issue command, from connecting to the CA to
// writing the files.
const issueTimeout = time.Minute

// pingTimeout limits the first check that Docker can be reached.
const pingTimeout = 5 * time.Second

// healthTimeout limits one healthcheck command.
const healthTimeout = 3 * time.Second

// caTimeout limits connecting to the CA at startup. The ACME client retries
// some failures until its context ends, so it must have a deadline.
const caTimeout = time.Minute

// issuer is what the daemon and the renewal manager need. Both the JWK and
// the ACME issuer have it.
type issuer interface {
	daemon.Issuer
	renew.Issuer
	Provisioner() certs.Provisioner
}

// explainIssueError adds a hint to an ACME challenge failure of "certdock
// issue". It opens no port of its own: the running daemon answers the CA.
func explainIssueError(cfg config.Config, err error) error {
	if cfg.UseACME() && errors.Is(err, certs.ErrChallenge) {
		return fmt.Errorf("%w (in ACME mode, \"certdock run\" answers the challenge for this command: "+
			"check that it is running with the same %s, and that port 80 of the name reaches its %s)",
			err, config.EnvCertDir, config.EnvACMEListen)
	}
	return err
}

// newIssuer returns the ACME issuer if cfg.UseACME, else the JWK issuer.
// In ACME mode it also returns the challenge responses to serve.
func newIssuer(ctx context.Context, cfg config.Config) (issuer, *certs.Challenges, error) {
	if cfg.UseACME() {
		ctx, cancel := context.WithTimeout(ctx, caTimeout)
		defer cancel()
		// The challenge folder is shared with other certdock processes, so
		// that the daemon also answers challenges for "certdock issue".
		challenges := certs.NewChallenges(certs.ChallengeDir(cfg.CertDir))
		iss, err := certs.NewACMEIssuer(ctx, cfg.ACMEDirectory, cfg.CAURL, cfg.Root, cfg.CertDir, challenges)
		if err != nil {
			return nil, nil, err
		}
		return iss, challenges, nil
	}

	password, err := cfg.Password()
	if err != nil {
		return nil, nil, err
	}
	iss, err := certs.NewIssuer(cfg.CAURL, cfg.Root, cfg.Provisioner, password)
	clear(password) // the provisioner key is decrypted; the password is no longer needed
	if err != nil {
		return nil, nil, err
	}
	return iss, nil, nil
}

// caRetryDelay is how long run waits before it tries again to reach the CA.
const caRetryDelay = 5 * time.Second

// waitForCA calls connect until it succeeds, fails for another reason than
// an unreachable CA, or ctx is done. At boot the CA may start after certdock.
func waitForCA(ctx context.Context, log *slog.Logger, delay time.Duration,
	connect func(context.Context) (issuer, *certs.Challenges, error),
) (issuer, *certs.Challenges, error) {
	for {
		iss, challenges, err := connect(ctx)
		if err == nil || !unreachable(err) {
			return iss, challenges, err
		}
		log.Warn("cannot reach the CA, trying again", "in", delay, "error", err)
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(delay):
		}
	}
}

// unreachable reports whether err means that no connection could be made,
// for example because a name does not resolve or a port is closed.
func unreachable(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr)
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "certdock:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		usage(os.Stderr)
		return errors.New("no command given")
	}
	switch args[0] {
	case "run":
		return runDaemon(args[1:])
	case "issue":
		return issue(args[1:], out)
	case "watch":
		return watch(args[1:], out)
	case "status":
		return showStatus(args[1:], out)
	case "healthcheck":
		return healthcheck(args[1:])
	case "version":
		fmt.Fprintln(out, buildVersion())
		return nil
	case "help", "-h", "--help":
		usage(out)
		return nil
	default:
		usage(os.Stderr)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: certdock <command> [options]

Commands:
  run     Run the daemon: get certificates for labeled containers, write
          them to $CERTDOCK_CERT_DIR/<step.name>/ and reload the containers.
  issue   Get one certificate from step-ca and write site.crt, site.key
          and root.crt to $CERTDOCK_CERT_DIR/<name>/.
  watch   Print the containers that certdock manages, then follow their
          create, start, die and destroy events. Press Ctrl-C to stop.
  status  Show the containers that the daemon on this host manages: the
          state, expiry and next renewal of each certificate, and errors.
  healthcheck
          Exit with 0 if the daemon on this host is connected to Docker,
          and with 1 if not. For container health checks.
  version Print the version of certdock.

Run "certdock <command> -h" for the options of a command.

Settings (environment variables):
  CERTDOCK_CA_URL, CERTDOCK_ROOT, CERTDOCK_PROVISIONER,
  CERTDOCK_PASSWORD_FILE, CERTDOCK_CERT_DIR (run, issue)
  CERTDOCK_ACME_DIRECTORY (run, issue; use ACME instead of CERTDOCK_PROVISIONER
  and CERTDOCK_PASSWORD_FILE), CERTDOCK_ACME_LISTEN (default :8080)
  CERTDOCK_DOMAIN (run, watch; default step.name = <Compose service>.<domain>)
  CERTDOCK_ENABLE_PROJECTS (run, watch; manage all containers of these Compose
  projects without step.enable; needs CERTDOCK_DOMAIN)
  CERTDOCK_PROJECTS, CERTDOCK_LOG_LEVEL, CERTDOCK_LOG_FORMAT (json or text)
  CERTDOCK_LISTEN (address of /healthz, /metrics and /status, default :9310,
  or off)
  CERTDOCK_ALLOW_EXEC (run; allow step.reload=exec:, default false)
  DOCKER_HOST (default unix:///var/run/docker.sock)
`)
}

// runDaemon runs "certdock run" until SIGINT or SIGTERM.
func runDaemon(args []string) error {
	fs := flag.NewFlagSet("certdock run", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := newLogger(os.Stderr, cfg.LogLevel, cfg.LogFormat)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cli, err := connectDocker(ctx)
	if err != nil {
		return err
	}
	defer cli.Close()

	// Open the ports before starting, so that a port in use is an error.
	var listener, challengeListener net.Listener
	if cfg.Listen != config.ListenOff {
		listener, err = new(net.ListenConfig).Listen(ctx, "tcp", cfg.Listen)
		if err != nil {
			return fmt.Errorf("%s: %w", config.EnvListen, err)
		}
	}
	if cfg.UseACME() {
		challengeListener, err = new(net.ListenConfig).Listen(ctx, "tcp", cfg.ACMEListen)
		if err != nil {
			return fmt.Errorf("%s: %w", config.EnvACMEListen, err)
		}
	}

	issuer, challenges, err := waitForCA(ctx, log, caRetryDelay, func(ctx context.Context) (issuer, *certs.Challenges, error) {
		return newIssuer(ctx, cfg)
	})
	if ctx.Err() != nil {
		log.Info("certdock stopped")
		return nil
	}
	if err != nil {
		return err
	}

	attrs := []any{"version", buildVersion(), "ca", cfg.CAURL}
	if cfg.UseACME() {
		attrs = append(attrs, "acme_directory", cfg.ACMEDirectory, "acme_listen", cfg.ACMEListen)
	} else {
		attrs = append(attrs, "provisioner", cfg.Provisioner)
	}
	attrs = append(attrs, "cert_dir", cfg.CertDir, "docker", cli.DaemonHost(), "projects", cfg.Projects, "domain", cfg.Domain,
		"enable_projects", cfg.EnableProjects,
		"allow_exec", cfg.AllowExec, "listen", cfg.Listen)
	log.Info("certdock started", attrs...)
	if cfg.AllowExec {
		log.Warn("exec reloads are on (CERTDOCK_ALLOW_EXEC=true): certdock can run commands in containers, which gives it root access to the host")
	}

	store := certs.Store{Dir: cfg.CertDir, Provisioner: issuer.Provisioner()}
	reloader := docker.NewReloader(cli)
	locks := &certs.Locks{}
	m := metrics.New()
	board := status.New()
	renewals := renew.NewManager(issuer, store, reloader, locks, log)
	renewals.Metrics = m
	renewals.Status = board
	d := daemon.New(issuer, store, reloader, renewals, locks, log)
	d.AllowExec = cfg.AllowExec
	d.Labels = cfg.LabelOptions()
	d.Metrics = m
	d.Status = board
	watcher := docker.NewWatcher(cli, cfg.Projects, log)
	watcher.Labels = cfg.LabelOptions()

	var httpServer sync.WaitGroup
	if listener != nil {
		httpServer.Go(func() {
			if err := server.Serve(ctx, listener, server.Handler(watcher.Connected, m.Handler(), board)); err != nil {
				log.Error("health check, metrics and status stopped", "error", err)
			}
		})
	}
	if challengeListener != nil {
		httpServer.Go(func() {
			if err := server.Serve(ctx, challengeListener, challenges); err != nil {
				log.Error("ACME challenge server stopped", "error", err)
			}
		})
	}

	watcher.Run(ctx, func(ev docker.Event) {
		d.Dispatch(ctx, ev)
	})

	// The watcher returns when ctx is canceled. Wait for the work in
	// progress to stop before exiting.
	d.Wait()
	renewals.Wait()
	httpServer.Wait()
	log.Info("certdock stopped")
	return nil
}

// connectDocker returns a Docker client for DOCKER_HOST and checks that
// Docker can be reached. Later failures are retried by the watcher.
func connectDocker(ctx context.Context) (*client.Client, error) {
	cli, err := client.New(client.FromEnv)
	if err != nil {
		return nil, fmt.Errorf("docker client: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, pingTimeout)
	defer cancel()
	if _, err := cli.Ping(pingCtx, client.PingOptions{}); err != nil {
		cli.Close()
		return nil, fmt.Errorf("cannot reach Docker at %s (set DOCKER_HOST): %w", cli.DaemonHost(), err)
	}
	return cli, nil
}

// issue runs "certdock issue". The options are checked with the same rules
// as the step.* container labels.
func issue(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("certdock issue", flag.ContinueOnError)
	name := fs.String("name", "", "common name and folder name (required), like step.name")
	sans := fs.String("sans", "", "comma-separated SANs; must include the name, like step.sans")
	duration := fs.String("duration", "", "certificate lifetime, for example 1h (5m to 24h), like step.duration")
	owner := fs.String("owner", "", "numeric uid:gid of the files, like step.owner")
	mode := fs.String("mode", "", "octal file mode of all files, like step.mode")
	format := fs.String("format", "", "extra files: p12, combined or both (comma-separated), like step.format")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	l := map[string]string{labels.KeyEnable: "true", labels.KeyName: *name}
	for key, value := range map[string]string{
		labels.KeySANs:     *sans,
		labels.KeyDuration: *duration,
		labels.KeyOwner:    *owner,
		labels.KeyMode:     *mode,
		labels.KeyFormat:   *format,
	} {
		if value != "" {
			l[key] = value
		}
	}
	lc, err := labels.Parse(l, labels.Options{})
	if err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	// Ctrl-C or SIGTERM cancels the request.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()

	issuer, _, err := newIssuer(ctx, cfg)
	if err != nil {
		return err
	}

	b, err := issuer.Issue(ctx, lc.Name, lc.SANs, lc.Duration)
	if err != nil {
		return explainIssueError(cfg, err)
	}

	store := certs.Store{Dir: cfg.CertDir}
	if err := store.Write(lc.Name, b, certs.FileOptions{Mode: lc.Mode, Owner: lc.Owner, Formats: lc.Formats}); err != nil {
		return err
	}

	dir, err := filepath.Abs(store.Path(lc.Name))
	if err != nil {
		dir = store.Path(lc.Name)
	}
	written := []string{certs.CertFile, certs.KeyFile, certs.RootFile}
	for _, f := range lc.Formats {
		written = append(written, certs.FormatFile(f))
	}
	fmt.Fprintf(out, "Wrote %s and %s to %s\n", strings.Join(written[:len(written)-1], ", "), written[len(written)-1], dir)
	fmt.Fprintf(out, "  Name:        %s\n", lc.Name)
	fmt.Fprintf(out, "  SANs:        %s\n", strings.Join(lc.SANs, ", "))
	fmt.Fprintf(out, "  Valid until: %s (%s)\n",
		b.NotAfter.Local().Format(time.RFC1123), time.Until(b.NotAfter).Round(time.Minute))
	return nil
}

// watch runs "certdock watch". It only reads from Docker.
func watch(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("certdock watch", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg, err := config.LoadWithoutCA()
	if err != nil {
		return err
	}
	log := newLogger(os.Stderr, cfg.LogLevel, cfg.LogFormat)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cli, err := connectDocker(ctx)
	if err != nil {
		return err
	}
	defer cli.Close()
	log.Info("watching docker", "host", cli.DaemonHost(), "projects", cfg.Projects, "enable_projects", cfg.EnableProjects)

	watcher := docker.NewWatcher(cli, cfg.Projects, log)
	watcher.Labels = cfg.LabelOptions()
	watcher.Run(ctx, func(ev docker.Event) {
		fmt.Fprintln(out, describe(ev, cfg.LabelOptions(), time.Now()))
	})
	return nil
}

// healthcheck runs "certdock healthcheck".
func healthcheck(args []string) error {
	fs := flag.NewFlagSet("certdock healthcheck", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	cfg, err := config.LoadWithoutCA()
	if err != nil {
		return err
	}
	if cfg.Listen == config.ListenOff {
		return fmt.Errorf("no health check: %s is %s", config.EnvListen, config.ListenOff)
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	return server.Check(ctx, cfg.Listen)
}

// describe returns one line for a watch event: the time, the action, the
// container and either its parsed settings or why its labels are invalid.
func describe(ev docker.Event, opts labels.Options, now time.Time) string {
	id := ev.ID
	if len(id) > 12 {
		id = id[:12]
	}
	head := fmt.Sprintf("%s %-7s %s (%s)", now.Format("15:04:05"), ev.Action, ev.Name, id)

	if ev.Action == docker.ActionDie || ev.Action == docker.ActionDestroy {
		return head
	}
	c, err := labels.Parse(ev.Labels, opts)
	if err != nil {
		msg := strings.TrimPrefix(err.Error(), "labels: ")
		return head + "  INVALID: " + strings.ReplaceAll(msg, "\n", "; ")
	}
	duration := "default"
	if c.Duration > 0 {
		duration = c.Duration.String()
	}
	return fmt.Sprintf("%s  name=%s sans=%s duration=%s renew=%t reload=%s",
		head, c.Name, strings.Join(c.SANs, ","), duration, c.Renew, c.Reload)
}

// newLogger returns a logger that writes to w. level is one of debug, info,
// warn or error, and format is json or text; config.Load has already
// checked both.
func newLogger(w io.Writer, level, format string) *slog.Logger {
	var l slog.Level
	if err := l.UnmarshalText([]byte(level)); err != nil {
		l = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: l}
	if format == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	// The JSON handler writes durations as nanoseconds. Write "2m46s".
	opts.ReplaceAttr = func(_ []string, a slog.Attr) slog.Attr {
		if a.Value.Kind() == slog.KindDuration {
			a.Value = slog.StringValue(a.Value.Duration().String())
		}
		return a
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
