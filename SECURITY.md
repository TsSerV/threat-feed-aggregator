# Security policy

## Supported versions

There is no release yet. Until 1.0, security fixes go into `main` and the latest release only.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through GitHub instead:
[Report a vulnerability](https://github.com/TsSerV/threat-feed-aggregator/security/advisories/new)
(the Security tab of this repository).

Include what you found, how to reproduce it, and the impact you expect.

## What to expect

- An acknowledgement within 7 days.
- An assessment and, if the report is confirmed, a plan for a fix within 30 days.
- Coordinated disclosure: the advisory is published when a fix is available, or after 90 days,
  whichever comes first, unless we agree otherwise.
- Credit in the advisory, unless you prefer not to be named.

This is a personal project maintained in spare time, so these are commitments of intent rather
than a service level.

## Scope

In scope: the code in this repository and the container images it publishes. The parts that
matter most are listed in the [threat model](docs/architecture.md#9-security): fetching and
parsing untrusted feeds, rendering their content in the dashboard, authentication and sessions,
and the container's restrictions.

Out of scope:

- The content of third-party feeds themselves.
- Deployments exposed to a network without authentication, contrary to
  [the deployment guidance](docs/architecture.md#7-deployment).
- Findings that need an attacker who already controls the host or the configuration files.
