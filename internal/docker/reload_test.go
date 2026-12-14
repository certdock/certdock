package docker

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/client"

	"github.com/llewis1234/certdock/internal/labels"
)

// fakeReloadAPI records calls and plays back an exec result.
type fakeReloadAPI struct {
	mu    sync.Mutex
	calls []string

	err error // returned by every call when set

	execOpts    client.ExecCreateOptions
	output      []frame // written to the exec output stream
	hang        bool    // keep the exec output stream open
	runningFor  int     // ExecInspect reports Running this many times
	exitCode    int
	inspectErr  error
	attachedErr error
}

type frame struct {
	stream stdcopy.StdType
	data   string
}

func (f *fakeReloadAPI) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeReloadAPI) ContainerRestart(ctx context.Context, id string, _ client.ContainerRestartOptions) (client.ContainerRestartResult, error) {
	f.record("restart " + id)
	return client.ContainerRestartResult{}, f.err
}

func (f *fakeReloadAPI) ContainerKill(ctx context.Context, id string, o client.ContainerKillOptions) (client.ContainerKillResult, error) {
	f.record("kill " + id + " " + o.Signal)
	return client.ContainerKillResult{}, f.err
}

func (f *fakeReloadAPI) ExecCreate(ctx context.Context, id string, o client.ExecCreateOptions) (client.ExecCreateResult, error) {
	f.record("exec-create " + id + " " + strings.Join(o.Cmd, " "))
	f.execOpts = o
	return client.ExecCreateResult{ID: "exec1"}, f.err
}

func (f *fakeReloadAPI) ExecAttach(ctx context.Context, execID string, _ client.ExecAttachOptions) (client.ExecAttachResult, error) {
	f.record("exec-attach " + execID)
	if f.attachedErr != nil {
		return client.ExecAttachResult{}, f.attachedErr
	}
	ours, theirs := net.Pipe()
	go func() {
		for _, fr := range f.output {
			header := make([]byte, 8)
			header[0] = byte(fr.stream)
			binary.BigEndian.PutUint32(header[4:], uint32(len(fr.data)))
			if _, err := theirs.Write(append(header, fr.data...)); err != nil {
				return
			}
		}
		if !f.hang {
			theirs.Close()
		}
	}()
	return client.ExecAttachResult{HijackedResponse: client.HijackedResponse{Conn: ours, Reader: bufio.NewReader(ours)}}, nil
}

func (f *fakeReloadAPI) ExecInspect(ctx context.Context, execID string, _ client.ExecInspectOptions) (client.ExecInspectResult, error) {
	f.record("exec-inspect " + execID)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.inspectErr != nil {
		return client.ExecInspectResult{}, f.inspectErr
	}
	if f.runningFor > 0 {
		f.runningFor--
		return client.ExecInspectResult{Running: true}, nil
	}
	return client.ExecInspectResult{ExitCode: f.exitCode}, nil
}

func newTestReloader(api ReloadAPI) *Reloader {
	r := NewReloader(api)
	r.poll = time.Millisecond
	return r
}

func TestReload(t *testing.T) {
	tests := []struct {
		name      string
		reload    labels.Reload
		api       *fakeReloadAPI
		wantCalls []string
		wantErr   string // empty means no error
	}{
		{
			name:      "none",
			reload:    labels.Reload{Kind: labels.ReloadNone},
			api:       &fakeReloadAPI{},
			wantCalls: nil,
		},
		{
			name:      "restart",
			reload:    labels.Reload{Kind: labels.ReloadRestart},
			api:       &fakeReloadAPI{},
			wantCalls: []string{"restart c1"},
		},
		{
			name:      "restart fails",
			reload:    labels.Reload{},
			api:       &fakeReloadAPI{err: errors.New("no such container")},
			wantCalls: []string{"restart c1"},
			wantErr:   "restart: no such container",
		},
		{
			name:      "signal",
			reload:    labels.Reload{Kind: labels.ReloadSignal, Signal: "SIGHUP"},
			api:       &fakeReloadAPI{},
			wantCalls: []string{"kill c1 SIGHUP"},
		},
		{
			name:      "signal fails",
			reload:    labels.Reload{Kind: labels.ReloadSignal, Signal: "SIGHUP"},
			api:       &fakeReloadAPI{err: errors.New("container is not running")},
			wantCalls: []string{"kill c1 SIGHUP"},
			wantErr:   "send SIGHUP: container is not running",
		},
		{
			name:   "exec succeeds",
			reload: labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"nginx", "-s", "reload"}},
			api:    &fakeReloadAPI{output: []frame{{stdcopy.Stdout, "signal process started\n"}}},
			wantCalls: []string{
				"exec-create c1 nginx -s reload", "exec-attach exec1", "exec-inspect exec1",
			},
		},
		{
			name:   "exec waits until the process has finished",
			reload: labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"true"}},
			api:    &fakeReloadAPI{runningFor: 2},
			wantCalls: []string{
				"exec-create c1 true", "exec-attach exec1",
				"exec-inspect exec1", "exec-inspect exec1", "exec-inspect exec1",
			},
		},
		{
			name:   "exec exit code with output",
			reload: labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"pg_ctl", "reload"}},
			api: &fakeReloadAPI{exitCode: 1, output: []frame{
				{stdcopy.Stderr, "pg_ctl: cannot be run as root\n"},
				{stdcopy.Stdout, "Please log in as the postgres user.\n"},
			}},
			wantCalls: []string{"exec-create c1 pg_ctl reload", "exec-attach exec1", "exec-inspect exec1"},
			wantErr:   `exec "pg_ctl reload": exit code 1: pg_ctl: cannot be run as root` + "\nPlease log in as the postgres user.",
		},
		{
			name:      "exec exit code without output",
			reload:    labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"false"}},
			api:       &fakeReloadAPI{exitCode: 1},
			wantCalls: []string{"exec-create c1 false", "exec-attach exec1", "exec-inspect exec1"},
			wantErr:   `exec "false": exit code 1`,
		},
		{
			name:      "exec create fails",
			reload:    labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"x"}},
			api:       &fakeReloadAPI{err: errors.New("container is not running")},
			wantCalls: []string{"exec-create c1 x"},
			wantErr:   `exec "x": create: container is not running`,
		},
		{
			name:      "exec start fails",
			reload:    labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"x"}},
			api:       &fakeReloadAPI{attachedErr: errors.New("executable file not found")},
			wantCalls: []string{"exec-create c1 x", "exec-attach exec1"},
			wantErr:   `exec "x": start: executable file not found`,
		},
		{
			name:      "exec inspect fails",
			reload:    labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"x"}},
			api:       &fakeReloadAPI{inspectErr: errors.New("no such exec")},
			wantCalls: []string{"exec-create c1 x", "exec-attach exec1", "exec-inspect exec1"},
			wantErr:   `exec "x": inspect: no such exec`,
		},
		{
			name:    "unknown kind",
			reload:  labels.Reload{Kind: labels.ReloadKind(9)},
			api:     &fakeReloadAPI{},
			wantErr: "unknown reload kind 9",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := newTestReloader(tt.api).Reload(context.Background(), "c1", tt.reload)
			if tt.wantErr == "" && err != nil {
				t.Fatalf("Reload() error = %v", err)
			}
			if tt.wantErr != "" && (err == nil || err.Error() != tt.wantErr) {
				t.Fatalf("Reload() error = %v, want %q", err, tt.wantErr)
			}
			if !reflect.DeepEqual(tt.api.calls, tt.wantCalls) {
				t.Errorf("calls = %q, want %q", tt.api.calls, tt.wantCalls)
			}
		})
	}
}

func TestReloadExecOptions(t *testing.T) {
	api := &fakeReloadAPI{}
	cmd := []string{"sh", "-c", "echo $HOME; rm -rf /"}
	if err := newTestReloader(api).Reload(context.Background(), "c1", labels.Reload{Kind: labels.ReloadExec, Cmd: cmd}); err != nil {
		t.Fatal(err)
	}
	// The command is passed as given, never through a shell added by
	// certdock, and output is captured.
	if !reflect.DeepEqual(api.execOpts.Cmd, cmd) {
		t.Errorf("Cmd = %q, want %q", api.execOpts.Cmd, cmd)
	}
	if !api.execOpts.AttachStdout || !api.execOpts.AttachStderr || api.execOpts.AttachStdin || api.execOpts.TTY {
		t.Errorf("exec options = %+v, want stdout and stderr attached only", api.execOpts)
	}
	if api.execOpts.User != "" || api.execOpts.Privileged {
		t.Errorf("exec options = %+v, want default user, not privileged", api.execOpts)
	}
}

func TestReloadExecUser(t *testing.T) {
	api := &fakeReloadAPI{}
	r := labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"pg_ctl", "reload"}, User: "postgres"}
	if err := newTestReloader(api).Reload(context.Background(), "c1", r); err != nil {
		t.Fatal(err)
	}
	if api.execOpts.User != "postgres" {
		t.Errorf("User = %q, want postgres", api.execOpts.User)
	}
}

func TestReloadExecTimeout(t *testing.T) {
	api := &fakeReloadAPI{hang: true, output: []frame{{stdcopy.Stdout, "working..."}}}
	r := newTestReloader(api)
	r.timeout = 50 * time.Millisecond

	start := time.Now()
	err := r.Reload(context.Background(), "c1", labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"sleep", "999"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Reload() error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Error("Reload() did not stop at the timeout")
	}
}

func TestReloadExecStillRunningAtTimeout(t *testing.T) {
	api := &fakeReloadAPI{runningFor: 1 << 30}
	r := newTestReloader(api)
	r.timeout = 50 * time.Millisecond
	err := r.Reload(context.Background(), "c1", labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"x"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Reload() error = %v, want deadline exceeded", err)
	}
}

func TestHeadBuffer(t *testing.T) {
	var h headBuffer
	h.Write([]byte(strings.Repeat("a", maxExecOutput-1)))
	if h.truncated {
		t.Fatal("truncated before the limit")
	}
	n, err := h.Write([]byte("bcd"))
	if n != 3 || err != nil {
		t.Errorf("Write() = %d, %v, want 3, nil", n, err)
	}
	h.Write([]byte("more"))
	got := h.String()
	if !strings.HasSuffix(got, "ab [output truncated]") || len(got) != maxExecOutput+len(" [output truncated]") {
		t.Errorf("String() ends %q (len %d)", got[len(got)-30:], len(got))
	}

	var exact headBuffer
	exact.Write([]byte(strings.Repeat("a", maxExecOutput)))
	if exact.truncated || strings.Contains(exact.String(), "truncated") {
		t.Error("output of exactly the limit is marked as truncated")
	}
}
