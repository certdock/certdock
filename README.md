# certdock

[![CI](https://github.com/certdock/certdock/actions/workflows/ci.yml/badge.svg)](https://github.com/certdock/certdock/actions/workflows/ci.yml)

**Automatic TLS certificates from your own
[step-ca](https://github.com/smallstep/certificates) for Docker containers.**

Add two labels and a volume to a service. certdock gets a certificate for it,
renews it before it expires, and tells the container to reload.

```yaml
services:
  app:
    image: nginx:alpine
    labels:
      step.enable: "true"
      step.name: app.example.internal
      step.reload: signal:SIGHUP   # optional; the default is a restart
    volumes:
      - /srv/certdock/certs/app.example.internal:/var/run/autocert.step.sm:ro
```

It does for plain Docker what
[autocert](https://github.com/smallstep/autocert) does for Kubernetes, and it
uses the same file names and paths:

- One daemon for the whole host. No sidecars and no changes to your images.
- Short-lived certificates (5 minutes to 24 hours), renewed after about two
  thirds of their lifetime.
- No password with an ACME provisioner: the CA checks that each name points
  to this host.
- No direct access to the Docker socket. A filtering proxy lets certdock list,
  restart and signal containers, and nothing else.

> [!NOTE]
> certdock is new. It is not affiliated with Smallstep.

## Quickstart

You need:

- Docker with Compose on a Linux host.
- A running step-ca that the host's containers can reach, for example
  `https://ca.example.internal:9443`. Do not put a proxy that ends TLS in front of
  it: renewals use mutual TLS.
- The [`step` CLI](https://smallstep.com/docs/step-cli/installation/), set up
  for your CA with `step ca bootstrap`.

The examples use the domain `example.internal`. If your CA policy does not allow
that domain, change `hello.example.internal` in `examples/compose.yaml` and
`client.example.internal` below.

**1. Get certdock and create its credentials.** certdock gets its own
provisioner, so that you can limit or remove it later.

```sh
git clone https://github.com/certdock/certdock.git
cd certdock

install -d -m 700 secrets
step ca root > secrets/root_ca.pem
openssl rand -hex 32 > secrets/certdock_password
chmod 600 secrets/*

step ca provisioner add certdock --type JWK --create \
  --x509-default-dur 24h --password-file secrets/certdock_password
```

If your CA does not use remote management, run the last command on the CA host
and restart step-ca.

**2. Start certdock.**

```sh
cat > .env <<END
DOCKER_GID=$(getent group docker | cut -d: -f3)
CERTDOCK_CA_URL=https://ca.example.internal:9443
END

docker compose up -d
docker compose logs certdock   # must show "certdock started"
```

`compose.yaml` uses a fixed version of the image
`ghcr.io/certdock/certdock`, for amd64 and arm64. To update, change the
version there, or set `CERTDOCK_IMAGE` in `.env`, and run `docker compose up -d`
again. `docker compose run --rm certdock version` shows the version.

**3. Start a service.** The example is nginx, which accepts only clients with
a certificate from your CA.

```sh
docker compose --env-file .env -f examples/compose.yaml up -d
```

`--env-file .env` makes Compose read the `.env` next to `compose.yaml`, so
that the example uses the same `CERT_DIR` as certdock.

**4. Connect to it.** Get a certificate for the client, then use it:

```sh
docker compose run --rm certdock issue --name client.example.internal --duration 1h

certs=/srv/certdock/certs/client.example.internal
sudo curl --resolve hello.example.internal:8443:127.0.0.1 \
  --cacert $certs/root.crt --cert $certs/site.crt --key $certs/site.key \
  https://hello.example.internal:8443/
```

```
Hello, client.example.internal!
```

Before you use certdock for real services, [switch to ACME](#use-acme) and
[limit the names](#limit-the-names) it can get certificates for.

## Use ACME

With the JWK provisioner of the quickstart, the password in
`secrets/certdock_password` gets a certificate for every name that your CA
allows, including the names of other hosts. With an ACME provisioner there is
no password. For each new certificate, the CA checks that the name points to
this host (the http-01 challenge). We recommend ACME.

You need:

- certdock 0.2.0 or later.
- For each DNS name in `step.name` and `step.sans`, a DNS record that points
  to this host, as the CA sees it. For an IP address in `step.sans`, the CA
  connects to that address.
- A reverse proxy on port 80 of the host, in a container. It forwards
  `/.well-known/acme-challenge/` to `certdock:8080` over a Docker network that
  both share. Do not redirect this path to HTTPS.

Renewals still use mutual TLS with the current certificate. certdock needs
the challenge only for a new certificate: the first one, after a label
change, or after a certificate has expired.

**1. Add an ACME provisioner to step-ca.**

```sh
step ca provisioner add acme --type ACME --x509-default-dur 24h
```

Its directory URL ends with the provisioner name:
`https://ca.example.internal:9443/acme/acme/directory`.

**2. Forward the challenge path.** For Caddy, add the site block from
[`examples/caddy/Caddyfile`](examples/caddy/Caddyfile), with your domain:

```
http://*.example.internal {
	handle /.well-known/acme-challenge/* {
		reverse_proxy certdock:8080
	}
	handle {
		respond 404
	}
}
```

**3. Switch certdock.** Add these lines to `.env`. `CERTDOCK_PROXY_NETWORK`
is the Docker network of the reverse proxy (see `docker network ls`):

```sh
COMPOSE_FILE=compose.yaml:compose.acme.yaml
CERTDOCK_ACME_DIRECTORY=https://ca.example.internal:9443/acme/acme/directory
CERTDOCK_PROXY_NETWORK=proxy
```

```sh
docker compose up -d
docker compose logs certdock   # must show "certdock started" with acme_directory
```

Test it with a certificate that no container uses:

```sh
docker compose run --rm certdock issue --name acme-test.example.internal --duration 5m
```

When it starts, certdock replaces every certificate that came from another
provisioner, because step-ca renews a certificate only while the provisioner
that issued it exists. Each of these containers then gets its `step.reload`.

**4. Remove the password.** When the log shows a new certificate for each
container, remove the JWK provisioner and its password:

```sh
step ca provisioner remove certdock
rm secrets/certdock_password
```

## Keep the keys in memory

By default the certificates and keys are in `/srv/certdock/certs`, on the
host disk. To keep them in memory, use a folder on a tmpfs, such as `/run` on
most Linux systems (`findmnt /run` shows `tmpfs`). Add to `.env`:

```sh
CERT_DIR=/run/certdock/certs
```

Use the same folder in the `volumes` of your services, for example
`/run/certdock/certs/app.example.internal:/var/run/autocert.step.sm:ro`.

The folder is empty after each reboot of the host:

- Docker creates an empty certificate folder for each service when it starts
  it. An app that needs its certificate fails to start, so give your services
  a restart policy such as `restart: unless-stopped`.
- certdock waits for the CA, and with ACME for the reverse proxy, gets a new
  certificate for each container and restarts it once. With ACME, it also
  creates a new ACME account.
- Until then, your services have no certificates. If the CA is on the same
  host, this takes a few seconds after it starts.

The kernel can move tmpfs memory to swap. If the host has swap, keys can still
reach the disk, unless the swap is encrypted or turned off (`swapon --show`).

## Use it with your services

Every managed service needs `step.enable`, a name (`step.name`, or a
[default name](#default-names)) and the volume. Mount the folder with the
name of the certificate, read-only:

```yaml
volumes:
  - /srv/certdock/certs/<step.name>:/var/run/autocert.step.sm:ro
```

The folder holds three files:

| File | Content |
|---|---|
| `site.crt` | The certificate, followed by the intermediate certificate. |
| `site.key` | The private key (ECDSA P-256). |
| `root.crt` | The root certificate of your CA. |

Mount the folder, not the single files. certdock replaces the files on each
renewal, and a container that mounts a single file keeps the old one.

### Labels

| Label | Default | Meaning |
|---|---|---|
| `step.enable` | | `"true"` to manage the container. Required. |
| `step.name` | `<service>.<CERTDOCK_DOMAIN>` | Common name of the certificate and name of its folder. A DNS name in lower case. Required, unless `CERTDOCK_DOMAIN` is set. See below. |
| `step.sans` | the name | All names of the certificate, separated by commas: DNS names or IP addresses. Must include `step.name`. |
| `step.duration` | set by the CA | Lifetime, from `5m` to `24h`. |
| `step.owner` | `0:0` | Owner of the files as `uid:gid`. Numbers only. |
| `step.mode` | `0644`, key `0600` | Mode of all files, for example `0640`. |
| `step.renew` | `"true"` | `"false"` to get a certificate once and not renew it. |
| `step.reload` | `restart` | What to do after a renewal. See below. |
| `step.reload.user` | user of the container | User that runs an `exec:` command. |
| `step.format` | | Extra files for apps that need another format: `p12`, `combined`, or both separated by a comma. See below. |

If a label is not valid, certdock logs one error that lists every problem and
skips the container. Docker cannot change the labels of an existing container:
run `docker compose up -d` after you edit them.

**Does the app run as a user other than root?** Then set `step.owner` to its
numeric IDs. Otherwise it cannot read the files: the folder has mode `0700`
and the key `0600`. To find the IDs, run
`docker run --rm --entrypoint id <image>`.

### Default names

Needs certdock 0.3.0 or later. Set `CERTDOCK_DOMAIN` in `.env`, for example
to `example.internal`. Then a Compose service without `step.name` gets the
name `<service>.example.internal`:

```yaml
services:
  jellyfin:
    labels:
      step.enable: "true"   # name: jellyfin.example.internal
    volumes:
      - /srv/certdock/certs/jellyfin.example.internal:/var/run/autocert.step.sm:ro
```

`step.name` still wins when it is set. The service name is used in lower case.
A service name that is not a valid DNS name, such as `my_app`, is an invalid
label: set `step.name` for it. Containers started without Compose have no
service name and still need `step.name`. If you set `step.sans`, include the
default name. The CA policy must allow the names (see
[Limit the names](#limit-the-names)).

### Whole projects

Needs certdock 0.3.0 or later. To manage every service of a Compose project
without `step.enable`, list the project in `CERTDOCK_ENABLE_PROJECTS` (for
example `media`), together with `CERTDOCK_DOMAIN`. The project name is the folder name of its `compose.yaml`,
or its `name:`.

Each service still needs the volume: Docker cannot add a mount to a running
container. A YAML anchor keeps shared labels in one place:

```yaml
name: media

x-certdock: &certdock
  step.reload: none

services:
  jellyfin:
    image: jellyfin/jellyfin
    labels:
      <<: *certdock         # name: jellyfin.example.internal
      step.format: p12
    volumes:
      - /srv/certdock/certs/jellyfin.example.internal:/var/run/autocert.step.sm:ro
  web:
    image: nginx:alpine
    labels:
      <<: *certdock         # name: web.example.internal
    volumes:
      - /srv/certdock/certs/web.example.internal:/var/run/autocert.step.sm:ro
  redis:
    image: redis:8
    labels:
      step.enable: "false"  # no certificate
```

Every service gets a certificate and one restart after the first one, so opt
out the services that do not use TLS with `step.enable: "false"`. Containers
of `docker compose run` are not managed unless they have `step.enable:
"true"`. Do not list the project of certdock itself.

### Other file formats

certdock always writes `site.crt`, `site.key` and `root.crt`. Some apps want
the certificate in another form (certdock 0.3.0 or later):

| `step.format` | File | Content |
|---|---|---|
| `p12` | `site.p12` | Key, certificate and intermediate as PKCS#12 with an empty password, for example for Jellyfin. |
| `combined` | `site.pem` | Certificate and intermediate, then the key, in one file, for example for HAProxy. |

Both files contain the key, so they get the mode of `site.key`. When you
remove a format, certdock deletes its file.

**Jellyfin** reads its certificate only at start, so keep the default reload,
`restart`:

```yaml
services:
  jellyfin:
    image: jellyfin/jellyfin
    labels:
      step.enable: "true"
      step.name: jellyfin.example.internal
      step.format: p12
    volumes:
      - /srv/certdock/certs/jellyfin.example.internal:/var/run/autocert.step.sm:ro
```

Then, in Jellyfin's Dashboard under Networking, turn on HTTPS and set the
certificate path to `/var/run/autocert.step.sm/site.p12`, with no password.
If you run Jellyfin with `user:`, set `step.owner` to the same IDs.

### Reload after a renewal

| `step.reload` | Use it for |
|---|---|
| `restart` | Apps that read their certificate only when they start. |
| `signal:SIGHUP` | Apps that reload on a signal, such as nginx and PostgreSQL. Also `SIGINT`, `SIGQUIT`, `SIGTERM`, `SIGUSR1`, `SIGUSR2` and `SIGWINCH`. |
| `none` | Apps that notice new files themselves. |
| `exec:COMMAND` | Apps that need a command. Off by default, see [Exec reloads](#exec-reloads). |

A container that you stopped stays stopped. Its certificate is checked when
you start it again.

### The first start

certdock gets the certificate when Docker creates the container. The container
may start before the files exist, so certdock restarts it once after its first
start. This happens only when there was no valid certificate yet, for example
for a new service, or for all services after a reboot when the keys are kept
in memory.

certdock waits 2 seconds after the start before it restarts the container.
Right after the start, many images still run a setup script that ignores the
stop signal, so Docker would wait 10 seconds and then kill the container. If
the container stops during the wait, certdock does not restart it.

**Databases: get the certificate before the first start.** A database that
sets up its files on its first start can take longer than 2 seconds and
ignores the stop signal meanwhile; a restart then kills it and can damage the
files. With a valid certificate in place,
there is no restart. Use the same values as in the labels:

```sh
docker compose run --rm certdock issue --name db.example.internal --owner 999:999
```

### Example: PostgreSQL

Run the command above first.

```yaml
services:
  db:
    image: postgres:18
    restart: unless-stopped
    environment:
      POSTGRES_PASSWORD: change-me
    command:
      - -cssl=on
      - -cssl_cert_file=/var/run/autocert.step.sm/site.crt
      - -cssl_key_file=/var/run/autocert.step.sm/site.key
    labels:
      step.enable: "true"
      step.name: db.example.internal
      step.owner: "999:999"          # the postgres user in this image
      step.reload: signal:SIGHUP
    volumes:
      - data:/var/lib/postgresql
      - /srv/certdock/certs/db.example.internal:/var/run/autocert.step.sm:ro

volumes:
  data:
```

## Settings

Set these in `.env`, next to `compose.yaml`:

| Variable | Default | Meaning |
|---|---|---|
| `DOCKER_GID` | | Group ID of the Docker socket. Required. |
| `CERTDOCK_CA_URL` | | URL of step-ca. Required. |
| `CERTDOCK_PROVISIONER` | `certdock` | Name of the JWK provisioner. |
| `CERTDOCK_ACME_DIRECTORY` | | ACME directory URL of step-ca. Only with `compose.acme.yaml`. See [Use ACME](#use-acme). |
| `CERTDOCK_PROXY_NETWORK` | | Docker network of the reverse proxy that forwards challenges. Only with `compose.acme.yaml`. |
| `CERTDOCK_PROJECTS` | all | Manage only these Compose projects, separated by commas. |
| `CERTDOCK_DOMAIN` | | Domain for default names: a service without `step.name` gets `<service>.<domain>`. See [Default names](#default-names). |
| `CERTDOCK_ENABLE_PROJECTS` | | Manage every container of these Compose projects without `step.enable`, separated by commas. Needs `CERTDOCK_DOMAIN`. See [Whole projects](#whole-projects). |
| `CERT_DIR` | `/srv/certdock/certs` | Host folder for the certificates. See [Keep the keys in memory](#keep-the-keys-in-memory). |
| `SECRETS_DIR` | `./secrets` | Host folder with `root_ca.pem` and, for JWK, `certdock_password`. |
| `CERTDOCK_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `CERTDOCK_LOG_FORMAT` | `json` | `json` or `text`. |

To run the binary without Compose, see `certdock help` for all its variables.

## Monitoring

`certdock status` (0.3.0 or later) shows each managed container, the expiry
and next renewal of its certificate, and the last error:

```console
$ docker compose exec certdock certdock status
NAME                    CONTAINER   STATE    EXPIRES                    NEXT RENEWAL               RELOAD
db.example.internal     db-1        failing  2026-12-21 09:12 (in 21h)  2026-12-20 12:14 (in 2m)   signal:SIGHUP
hello.example.internal  hello-1     ok       2026-12-21 10:40 (in 22h)  2026-12-21 02:31 (in 14h)  signal:SIGHUP

Errors:
  db-1 (3 attempts): renew: … connection refused
```

| State | Meaning |
|---|---|
| `ok` | The container runs and has a valid certificate. |
| `created` | The certificate is ready; the container has not started yet. |
| `failing` | The certificate could not be issued or renewed. certdock tries again. |
| `skipped` | The labels are not valid. The error says why. |
| `stopped` | The container is stopped. Its certificate is renewed again when it starts. |

A failed reload is shown as an error, but does not change the state: reloads
are not retried. `certdock status --json` prints the same report as JSON.

The command asks the running daemon, on `/status`. The daemon also serves
`/healthz` and `/metrics`, all on port 9310. The port is not published. To
scrape the metrics, attach Prometheus to the network `certdock_default` and
use the target `certdock:9310`. Anything that can reach the port can read the
container names, certificate names and errors.

| Metric | Meaning |
|---|---|
| `certdock_certificate_expiration_timestamp_seconds{name}` | When the certificate of a running container expires, as a Unix time. |
| `certdock_failures_total{operation}` | Failed attempts to `issue`, `renew` or `reload`. |

These alerts suit certificates with a lifetime of 24 hours, which are normally
renewed about 8 hours before they expire:

```yaml
groups:
  - name: certdock
    rules:
      - alert: CertificateNotRenewed
        expr: certdock_certificate_expiration_timestamp_seconds - time() < 6 * 3600
        annotations:
          summary: "{{ $labels.name }} expires in {{ $value | humanizeDuration }}"
      - alert: CertdockFailures
        expr: increase(certdock_failures_total[1h]) > 0
        annotations:
          summary: "certdock failed to {{ $labels.operation }}"
```

`/healthz` reports whether certdock is connected to Docker. It stays healthy
when the CA is down; use the alerts for that.

**When the CA is down,** certdock tries again after 30 seconds, then waits
longer each time, up to 10 minutes. Running services keep their certificates
until these expire. When certdock starts, it waits for the CA and tries again
every 5 seconds.

## Security

- **Docker access.** certdock does not mount the Docker socket. The proxy
  allows only ping, events, the container list, restart and kill.
- **If certdock is compromised,** an attacker can restart or stop every
  container on the host, and read container names, images and labels. They can
  read and replace the certificates and keys in the certificate folder. With
  JWK, they can get certificates for every name that your CA allows. With
  ACME, only for names that point to this host. They cannot create
  containers, run commands in them, mount host folders through Docker, or read
  environment variables.
- **Keys are on the host.** certdock creates each key on the host, not in the
  container. Keys never cross the network, but root on the host can read
  them. By default they are on the host disk; you can
  [keep them in memory](#keep-the-keys-in-memory).
- **Labels are trusted.** Anyone who can start containers on the host can
  request certificates.
- **Rootless Docker** is a stronger option: access to its socket gives only the
  rights of one user. Mount `$XDG_RUNTIME_DIR/docker.sock` into the proxy
  instead of `/var/run/docker.sock`.

### Verify the image

Release images are signed with [cosign](https://docs.sigstore.dev/) in the
GitHub Actions workflow that builds them, with no long-lived key. To check
that an image was built by this repository's workflow from a release tag:

```sh
cosign verify ghcr.io/certdock/certdock:0.3.0 \
  --certificate-identity-regexp '^https://github\.com/certdock/certdock/\.github/workflows/ci\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Releases up to 0.2.0 were published as `ghcr.io/llewis1234/certdock`. To
verify one of them, use that image name, and `llewis1234` instead of the first
`certdock` in the identity. Releases before 0.1.1 are not signed.

Each image also has an SBOM (the list of the packages in it) and build
provenance:

```sh
docker buildx imagetools inspect ghcr.io/certdock/certdock:0.3.0 \
  --format '{{ json .SBOM }}'
```

### Limit the names

The JWK provisioner password lets certdock get a certificate for any name
that your CA allows. With ACME, the CA also checks that each name points to
this host. By default, step-ca allows all names. Limit them with a policy:

```sh
step ca policy authority x509 allow dns step
step ca policy authority x509 allow dns "*.example.internal"
```

The policy applies to **all** provisioners of the CA, not only to certdock, so
include every name that you use. The first rule is for the default CA
administrator, `step`; without it you could lock yourself out. IP addresses in
`step.sans` need a rule too, for example `allow ip 192.0.2.10`. These
commands need remote management. Without it, set the
[policy](https://smallstep.com/docs/step-ca/policies/) in `ca.json`.

### Exec reloads

`step.reload: exec:nginx -s reload` runs a command in the container. The
command is split on spaces and runs without a shell.

This is off by default, because **it gives certdock root access to the host**:
the proxy cannot see whether an exec request asks for extra privileges. Use it
only if `signal:` and `restart` do not work for your app. To turn it on, create
`compose.override.yaml` next to `compose.yaml`:

```yaml
services:
  socket-proxy:
    command:
      - -listenip=0.0.0.0
      - -allowfrom=certdock
      - -allowHEAD=/_ping
      - -allowGET=/_ping
      - -allowGET=/v1\.[0-9]+/(events|containers/json)
      - -allowPOST=/v1\.[0-9]+/containers/[0-9a-f]{64}/(restart|kill)
      - -allowPOST=/v1\.[0-9]+/containers/[0-9a-f]{64}/exec
      - -allowPOST=/v1\.[0-9]+/exec/[0-9a-f]{64}/start
      - -allowGET=/v1\.[0-9]+/exec/[0-9a-f]{64}/json
  certdock:
    environment:
      CERTDOCK_ALLOW_EXEC: "true"
```

## Limitations

- One Docker host and one step-ca. No Docker Swarm.
- Only JWK and ACME provisioners. ACME uses only the http-01 challenge.
- `step.duration` cannot be longer than 24 hours, even if your CA allows it.
- If you remove `step.duration`, the current certificate keeps its old
  lifetime. To get a new one, delete the files in its folder, but not the
  folder, and restart certdock.
- certdock keeps the certificate files when you remove a container.

## Troubleshooting

`docker compose exec certdock certdock status` shows the state and last error
of each container. `docker compose logs certdock` shows what certdock does for
each container.

| Problem | Cause |
|---|---|
| `dns name "…" not allowed` | The CA policy does not allow the name. See [Limit the names](#limit-the-names). |
| `invalid labels, skipping container` | The error lists each problem. |
| `cannot reach the CA, trying again` | The CA is not running yet, or `CERTDOCK_CA_URL` (or `CERTDOCK_ACME_DIRECTORY`) has a wrong name or port. certdock tries again every 5 seconds. |
| `http-01 challenge failed` | The CA could not get the challenge from port 80 of the name. Check the DNS record, the reverse proxy and `CERTDOCK_PROXY_NETWORK`. The error includes the CA's reason. |
| The log does not mention the container | `step.enable` is not `"true"` and its project is not in `CERTDOCK_ENABLE_PROJECTS`, or `CERTDOCK_PROJECTS` excludes its project. |
| `cannot reach Docker` | Usually `DOCKER_GID` is wrong. Compare it with `stat -c %g /var/run/docker.sock`, and see `docker compose logs socket-proxy`. |
| The app cannot read the key | It does not run as root. Set `step.owner`. |
| `openssl s_client -cert site.crt` is rejected | It sends only the first certificate of the file. Add `-cert_chain site.crt`. |

## Development

You need Go and Docker. The Makefile installs the other tools into
`bin/tools`.

```sh
make         # lint, test and build
make help    # all targets
```

To run your own build, build the image and point Compose at it:

```sh
make image
CERTDOCK_IMAGE=certdock:dev docker compose up -d
```

Pushing a tag such as `v1.2.3` publishes the image after all checks pass.

## License

[Apache 2.0](LICENSE)
