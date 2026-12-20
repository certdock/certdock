# Security policy

## Report a vulnerability

Please do not open a public issue. Report it privately on GitHub: go to the
[Security tab](https://github.com/certdock/certdock/security) and click
**Report a vulnerability**.

Include:

- the certdock version (`certdock version`) and how you run it (Compose file,
  JWK or ACME, socket proxy rules);
- what an attacker can do, and what they need first (for example access to the
  Docker socket, a container on the host, or the LAN);
- steps to reproduce, if you have them.

certdock is maintained by one person. You can expect a first reply within
about a week. Once a fix is released, the advisory is published with credit
to you, unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes.

## Scope

In scope: the certdock code, the release images at `ghcr.io/certdock/certdock`,
and the files in this repository, such as `compose.yaml` and the socket proxy
rules in it.

Not in scope: step-ca, Docker and the socket proxy themselves. Report problems
in those to their projects, for example to Smallstep for step-ca.

The [Security section of the README](README.md#security) describes what
certdock trusts and what an attacker can do if certdock is compromised.
Reports that show certdock doing more than described there are especially
welcome.
