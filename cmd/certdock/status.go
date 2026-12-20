package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/certdock/certdock/internal/config"
	"github.com/certdock/certdock/internal/server"
	"github.com/certdock/certdock/internal/status"
)

// showStatus runs "certdock status". It asks the daemon on this host.
func showStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("certdock status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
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
		return fmt.Errorf("no status: %s is %s", config.EnvListen, config.ListenOff)
	}
	ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
	defer cancel()
	body, err := server.Get(ctx, cfg.Listen, server.StatusPath)
	if err != nil {
		return fmt.Errorf("cannot get the status from the daemon (is \"certdock run\" running with the same %s?): %w", config.EnvListen, err)
	}
	if *asJSON {
		_, err := out.Write(body)
		return err
	}
	var r status.Report
	if err := json.Unmarshal(body, &r); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	return printStatus(out, r)
}

// printStatus writes r as a table, followed by the errors.
func printStatus(out io.Writer, r status.Report) error {
	if len(r.Containers) == 0 {
		_, err := fmt.Fprintln(out, "No managed containers.")
		return err
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tCONTAINER\tSTATE\tEXPIRES\tNEXT RENEWAL\tRELOAD")
	for _, it := range r.Containers {
		next := "-"
		switch {
		case !it.Renew && it.State != status.StateSkipped:
			next = "off"
		case !it.NextRenewal.IsZero():
			next = when(it.NextRenewal, r.Time)
		}
		expires := "-"
		if !it.Expires.IsZero() {
			expires = when(it.Expires, r.Time)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			orDash(it.Name), it.Container, it.State, expires, next, orDash(it.Reload))
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	first := true
	for _, it := range r.Containers {
		if it.Error == "" {
			continue
		}
		if first {
			fmt.Fprintln(out, "\nErrors:")
			first = false
		}
		failures := ""
		if it.Failures > 1 {
			failures = fmt.Sprintf(" (%d attempts)", it.Failures)
		}
		fmt.Fprintf(out, "  %s%s: %s\n", it.Container, failures, it.Error)
	}
	return nil
}

// when returns t in local time, and how far it is from now.
func when(t, now time.Time) string {
	d := t.Sub(now)
	rel := "in " + shortDuration(d)
	if d < 0 {
		rel = shortDuration(-d) + " ago"
	}
	return t.Local().Format("2006-01-02 15:04") + " (" + rel + ")"
}

// shortDuration returns d rounded to minutes, or to seconds below one
// minute, for example "5h3m" or "42s".
func shortDuration(d time.Duration) string {
	if d < time.Minute {
		return d.Round(time.Second).String()
	}
	s := strings.TrimSuffix(d.Round(time.Minute).String(), "0s") // "5h3m0s" -> "5h3m"
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m") // "5h0m" -> "5h"
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
