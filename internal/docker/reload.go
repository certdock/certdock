package docker

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/llewis1234/certdock/internal/labels"
)

// DefaultReloadTimeout limits one reload, including a restart or the full
// run of an exec command.
const DefaultReloadTimeout = 2 * time.Minute

// maxExecOutput is how much exec output is kept for error messages.
const maxExecOutput = 2048

// ReloadAPI is the part of the Docker client that the reloader uses.
// *client.Client implements it.
type ReloadAPI interface {
	ContainerRestart(ctx context.Context, id string, options client.ContainerRestartOptions) (client.ContainerRestartResult, error)
	ContainerKill(ctx context.Context, id string, options client.ContainerKillOptions) (client.ContainerKillResult, error)
	ExecCreate(ctx context.Context, id string, options client.ExecCreateOptions) (client.ExecCreateResult, error)
	ExecAttach(ctx context.Context, execID string, options client.ExecAttachOptions) (client.ExecAttachResult, error)
	ExecInspect(ctx context.Context, execID string, options client.ExecInspectOptions) (client.ExecInspectResult, error)
}

// Reloader tells containers that their certificate files changed.
type Reloader struct {
	api     ReloadAPI
	timeout time.Duration
	poll    time.Duration // wait between exec status checks
}

// NewReloader returns a reloader that uses api.
func NewReloader(api ReloadAPI) *Reloader {
	return &Reloader{api: api, timeout: DefaultReloadTimeout, poll: 100 * time.Millisecond}
}

// Reload applies r to the container id: restart it, send it a signal, run a
// command in it, or do nothing. For an exec command, a non-zero exit code is
// an error that includes the start of the command's output.
func (rl *Reloader) Reload(ctx context.Context, id string, r labels.Reload) error {
	ctx, cancel := context.WithTimeout(ctx, rl.timeout)
	defer cancel()

	switch r.Kind {
	case labels.ReloadNone:
		return nil
	case labels.ReloadRestart:
		return rl.Restart(ctx, id)
	case labels.ReloadSignal:
		if _, err := rl.api.ContainerKill(ctx, id, client.ContainerKillOptions{Signal: r.Signal}); err != nil {
			return fmt.Errorf("send %s: %w", r.Signal, err)
		}
		return nil
	case labels.ReloadExec:
		return rl.exec(ctx, id, r.Cmd, r.User)
	}
	return fmt.Errorf("unknown reload kind %d", r.Kind)
}

// Restart restarts the container id. Docker stops it with its configured
// stop signal and timeout, then starts it again.
func (rl *Reloader) Restart(ctx context.Context, id string) error {
	if _, err := rl.api.ContainerRestart(ctx, id, client.ContainerRestartOptions{}); err != nil {
		return fmt.Errorf("restart: %w", err)
	}
	return nil
}

// exec runs cmd in the container, waits for it to finish and checks its
// exit code. cmd comes only from the step.reload label and runs without a
// shell. user is empty for the container's default user.
func (rl *Reloader) exec(ctx context.Context, id string, cmd []string, user string) error {
	name := strings.Join(cmd, " ")

	created, err := rl.api.ExecCreate(ctx, id, client.ExecCreateOptions{
		Cmd:          cmd,
		User:         user,
		AttachStdout: true,
		AttachStderr: true,
	})
	if err != nil {
		return fmt.Errorf("exec %q: create: %w", name, err)
	}

	// ExecAttach starts the command and streams its output.
	att, err := rl.api.ExecAttach(ctx, created.ID, client.ExecAttachOptions{})
	if err != nil {
		return fmt.Errorf("exec %q: start: %w", name, err)
	}
	defer att.Close()
	// Reading the stream does not watch ctx, so close the connection when
	// ctx ends. That makes the read below return.
	stopClose := context.AfterFunc(ctx, att.Close)
	defer stopClose()

	var out headBuffer
	if _, err := stdcopy.StdCopy(&out, &out, att.Reader); err != nil && ctx.Err() == nil {
		return fmt.Errorf("exec %q: read output: %w", name, err)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("exec %q: %w", name, ctx.Err())
	}

	code, err := rl.exitCode(ctx, created.ID)
	if err != nil {
		return fmt.Errorf("exec %q: %w", name, err)
	}
	if code != 0 {
		msg := fmt.Sprintf("exec %q: exit code %d", name, code)
		if o := strings.TrimSpace(out.String()); o != "" {
			msg += ": " + o
		}
		return errors.New(msg)
	}
	return nil
}

// exitCode waits until the exec process has finished and returns its exit
// code. The output stream can end a moment before Docker marks the process
// as finished.
func (rl *Reloader) exitCode(ctx context.Context, execID string) (int, error) {
	ticker := time.NewTicker(rl.poll)
	defer ticker.Stop()
	for {
		res, err := rl.api.ExecInspect(ctx, execID, client.ExecInspectOptions{})
		if err != nil {
			return 0, fmt.Errorf("inspect: %w", err)
		}
		if !res.Running {
			return res.ExitCode, nil
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-ticker.C:
		}
	}
}

// headBuffer keeps the first maxExecOutput bytes written to it and drops
// the rest. It never returns an error, so the stream is read to the end.
type headBuffer struct {
	b         []byte
	truncated bool
}

func (h *headBuffer) Write(p []byte) (int, error) {
	n := min(max(maxExecOutput-len(h.b), 0), len(p))
	h.b = append(h.b, p[:n]...)
	if n < len(p) {
		h.truncated = true
	}
	return len(p), nil
}

func (h *headBuffer) String() string {
	if h.truncated {
		return string(h.b) + " [output truncated]"
	}
	return string(h.b)
}
