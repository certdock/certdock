// Command certdock gets X.509 certificates from step-ca for Docker containers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/llewis1234/certdock/internal/certs"
	"github.com/llewis1234/certdock/internal/config"
	"github.com/llewis1234/certdock/internal/labels"
)

// issueTimeout limits one issue command, from connecting to the CA to
// writing the files.
const issueTimeout = time.Minute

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
	case "issue":
		return issue(args[1:], out)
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
  issue   Get one certificate from step-ca and write site.crt, site.key
          and root.crt to $CERTDOCK_CERT_DIR/<name>/.

Run "certdock <command> -h" for the options of a command.

Settings (environment variables):
  CERTDOCK_CA_URL, CERTDOCK_ROOT, CERTDOCK_PROVISIONER,
  CERTDOCK_PASSWORD_FILE, CERTDOCK_CERT_DIR
`)
}

// issue runs "certdock issue". The options are checked with the same rules
// as the step.* container labels.
func issue(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("certdock issue", flag.ContinueOnError)
	name := fs.String("name", "", "common name and folder name (required), like step.name")
	sans := fs.String("sans", "", "comma-separated SANs; must include the name, like step.sans")
	duration := fs.String("duration", "", "certificate lifetime, for example 1h (5m to 24h), like step.duration")
	owner := fs.String("owner", "", "numeric uid:gid of the files, like step.owner")
	mode := fs.String("mode", "", "octal file mode of all three files, like step.mode")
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
	} {
		if value != "" {
			l[key] = value
		}
	}
	lc, err := labels.Parse(l)
	if err != nil {
		return err
	}

	cfg, err := config.Load()
	if err != nil {
		return err
	}
	password, err := cfg.Password()
	if err != nil {
		return err
	}

	// Ctrl-C or SIGTERM cancels the request.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, issueTimeout)
	defer cancel()

	issuer, err := certs.NewIssuer(cfg.CAURL, cfg.Root, cfg.Provisioner, password)
	clear(password) // the provisioner key is decrypted; the password is no longer needed
	if err != nil {
		return err
	}

	b, err := issuer.Issue(ctx, lc.Name, lc.SANs, lc.Duration)
	if err != nil {
		return err
	}

	store := certs.Store{Dir: cfg.CertDir}
	if err := store.Write(lc.Name, b, certs.FileOptions{Mode: lc.Mode, Owner: lc.Owner}); err != nil {
		return err
	}

	dir, err := filepath.Abs(store.Path(lc.Name))
	if err != nil {
		dir = store.Path(lc.Name)
	}
	fmt.Fprintf(out, "Wrote %s, %s and %s to %s\n", certs.CertFile, certs.KeyFile, certs.RootFile, dir)
	fmt.Fprintf(out, "  Name:        %s\n", lc.Name)
	fmt.Fprintf(out, "  SANs:        %s\n", strings.Join(lc.SANs, ", "))
	fmt.Fprintf(out, "  Valid until: %s (%s)\n",
		b.NotAfter.Local().Format(time.RFC1123), time.Until(b.NotAfter).Round(time.Minute))
	return nil
}
