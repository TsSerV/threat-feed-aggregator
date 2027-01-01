# Security policy

## Supported versions

Until 1.0 the latest release is the one that is supported. A security fix goes into `main`
and comes out with the next release, and an older release gets no fix of its own: the way
to a fix is an upgrade, which the [deployment guide](docs/deployment.md#upgrade) describes.
A candidate, such as `0.1.0-rc.1`, is for trying a release and is not supported once the
release is out.

A release is an image on `ghcr.io`. It is scanned for known vulnerabilities before it is
published, and one of high or critical severity that has a fix stops the release. Nothing
scans it again afterwards, so a vulnerability that is found later in its base system or in
a dependency is fixed as one in the code is: by a new release.

The image is signed by the workflow that builds it. The
[README](README.md#verifying-the-image) says how to check that an image is a released one.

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
