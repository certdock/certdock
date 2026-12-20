# Guidance for coding agents

certdock is a Go daemon that gets certificates from step-ca for labeled
Docker containers. Read [README.md](README.md) for its behavior.

## Commands

```sh
make build    # bin/certdock
make test     # all tests, with the race detector
make lint     # golangci-lint and govulncheck
make fmt      # format the code and sort the imports
make image    # container image certdock:dev
```

Run `make fmt lint test` before you finish a change. The tools are installed
into `bin/tools` on first use.

Integration tests are skipped unless `CERTDOCK_INTEGRATION=1` is set:

- `go test -run Integration ./internal/docker/` needs a Docker engine and the
  image `alpine:3.22`.
- `go test -run Integration ./internal/certs/` needs a step-ca. The comment at
  the top of the test lists its variables.

## Layout

| Path | Purpose |
|---|---|
| `cmd/certdock` | Commands, signal handling, wiring. |
| `internal/config` | Environment variables. |
| `internal/labels` | Parses and checks the `step.*` labels. |
| `internal/docker` | Finds containers, follows events, reloads containers. |
| `internal/certs` | Issues and renews certificates, checks and writes files. |
| `internal/renew` | Renewal schedule, one goroutine per container. |
| `internal/daemon` | Decides what to do for each container event. |
| `internal/status` | Live state of each container, for `certdock status`. |
| `internal/metrics`, `internal/server` | Prometheus metrics, `/healthz`, `/status`. |

## Rules

Security:

- Never log the provisioner password, tokens or private keys. Keep tokens in
  memory only.
- Use only these Docker API requests: ping, events, container list, restart
  and kill, and the exec requests when `CERTDOCK_ALLOW_EXEC=true`. The socket
  proxy in `compose.yaml` blocks all others. Do not add one without asking.
- Never inspect a container outside of tests: the answer contains its
  environment variables. Labels come from the container list and from events.
- Pass the full 64-character container ID to restart and kill. The proxy does
  not accept names or short IDs.
- Never set `Privileged` on an exec request.
- Check all labels before any request to the CA. Commands for `exec:` come
  only from labels and never run through a shell.

Behavior:

- A problem with one container must not stop the others. Log it and go on.
- Never start a container that the user stopped.
- Hold the lock of the certificate name (`certs.Locks`) while you check or
  write its files.
- Write each file to a temporary file and rename it. Rename the key before the
  certificate.
- All waiting must end when the context is canceled.

Code:

- Comments explain why, not what. Write them for a reader who knows Go.
- Test timers and goroutines with `testing/synctest`, not with real sleeps.
- Use `example.internal` and `192.0.2.0/24` in examples and tests.
- A new setting or label also needs a test and an entry in the README.
- Add an entry to `.vulnignore` only with a reason, and only if there is no
  fixed version.
- Pin images in the Dockerfile by tag and digest, and GitHub Actions by commit
  SHA with the version in a comment. Dependabot keeps them up to date.

Releases: a `v*` tag runs CI, then publishes and signs the image
`ghcr.io/certdock/certdock` and creates a GitHub release with notes from
`scripts/release-notes.sh` (one line per commit subject, so write subjects
that make sense in a changelog). Do not create or push tags; the maintainer
does. After a release, update the image version in `compose.yaml`.
