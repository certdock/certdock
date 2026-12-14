package docker

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/llewis1234/certdock/internal/labels"
)

// TestReloadIntegration runs against a real Docker engine. It is skipped
// unless CERTDOCK_INTEGRATION=1 is set. It needs the alpine:3.22 image.
func TestReloadIntegration(t *testing.T) {
	if os.Getenv("CERTDOCK_INTEGRATION") != "1" || testing.Short() {
		t.Skip("set CERTDOCK_INTEGRATION=1 to run against a real Docker engine")
	}
	ctx := context.Background()
	cli, err := client.New(client.FromEnv)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	created, err := cli.ContainerCreate(ctx, client.ContainerCreateOptions{
		Config: &container.Config{Image: "alpine:3.22", Cmd: []string{"sleep", "300"}},
		Name:   fmt.Sprintf("certdock-reload-test-%d", time.Now().UnixNano()),
	})
	if err != nil {
		t.Fatal(err)
	}
	id := created.ID
	t.Cleanup(func() {
		cli.ContainerRemove(context.Background(), id, client.ContainerRemoveOptions{Force: true})
	})
	if _, err := cli.ContainerStart(ctx, id, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}

	r := NewReloader(cli)

	t.Run("exec succeeds", func(t *testing.T) {
		if err := r.Reload(ctx, id, labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"true"}}); err != nil {
			t.Errorf("Reload() error = %v", err)
		}
	})
	t.Run("exec fails with output", func(t *testing.T) {
		err := r.Reload(ctx, id, labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"ls", "/does-not-exist"}})
		if err == nil || !strings.Contains(err.Error(), "exit code 1") || !strings.Contains(err.Error(), "No such file or directory") {
			t.Errorf("Reload() error = %v, want exit code 1 with ls output", err)
		}
	})
	t.Run("exec missing command", func(t *testing.T) {
		if err := r.Reload(ctx, id, labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"no-such-command"}}); err == nil {
			t.Error("Reload() error = nil, want an error")
		}
	})
	t.Run("exec as another user", func(t *testing.T) {
		// "nobody" exists in alpine; id -un prints the user name, and the
		// command fails unless it is nobody.
		r := labels.Reload{Kind: labels.ReloadExec, Cmd: []string{"sh", "-c", `test "$(id -un)" = nobody`}, User: "nobody"}
		if err := NewReloader(cli).Reload(ctx, id, r); err != nil {
			t.Errorf("Reload() as nobody error = %v", err)
		}
		r.User = "no-such-user"
		if err := NewReloader(cli).Reload(ctx, id, r); err == nil {
			t.Error("Reload() as a missing user error = nil, want an error")
		}
	})
	t.Run("signal", func(t *testing.T) {
		// sleep ignores SIGWINCH, so the container keeps running.
		if err := r.Reload(ctx, id, labels.Reload{Kind: labels.ReloadSignal, Signal: "SIGWINCH"}); err != nil {
			t.Errorf("Reload() error = %v", err)
		}
	})
	t.Run("restart", func(t *testing.T) {
		before, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		r.timeout = time.Minute
		if err := r.Reload(ctx, id, labels.Reload{Kind: labels.ReloadRestart}); err != nil {
			t.Fatalf("Reload() error = %v", err)
		}
		after, err := cli.ContainerInspect(ctx, id, client.ContainerInspectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !after.Container.State.Running || after.Container.State.StartedAt == before.Container.State.StartedAt {
			t.Errorf("container was not restarted: started %s, then %s", before.Container.State.StartedAt, after.Container.State.StartedAt)
		}
	})
}
