# Deployment

For an operator who wants more than the quick start of the [README](../README.md): how to reach the dashboard from other devices, and how to keep an install running.

Every step here was followed as it is written, on Docker Desktop for Mac (Docker 29, Compose 5) with Caddy 2.11 and Authelia 4.39. Where something was not followed, the text says so. Three things differ from what you will do: the proxy was published on `127.0.0.1` and not on every address, the checks that are meant for another device were made on the same machine, by its address in the network and by the names of the examples, and the two ways with a proxy were followed with an image that was built from the repository, before there was a released one. The quick start, the backup, the restore and the upgrade were followed again with the released image, on `linux/arm64`. What each setting takes is in [Configuration](configuration.md), and why it is what it is in [Architecture and decisions](architecture.md), sections 6, 7 and 9.

## What the quick start gives

`docker compose up -d` starts three containers from one image, which it pulls from `ghcr.io`: `compose.yaml` names a release by its version and by the digest of the image, and builds nothing. Only `web`, the dashboard, publishes a port, and it publishes it on this machine alone: `127.0.0.1:8000`. The copy of `.env.example` that the quick start makes switches the login off:

```dotenv
TFA_AUTH_MODE=none
```

That is a dashboard without a login which only its own machine reaches. To see that it is so:

```sh
docker compose port web 8000                      # 127.0.0.1:8000
curl http://127.0.0.1:8000/health                 # ok
curl http://<this machine's address in your network>:8000/   # no connection
```

### `none` is for this machine alone

Without a login the dashboard answers whoever reaches its port and asks for it by the name `localhost`. It does check the name a request is for, and that stops a page of another site in your browser from reading the dashboard. It does not stop a program on the network, which writes whatever name it likes. Followed for this guide: a container on the Compose network asked the dashboard's port with `Host: localhost` and was given the dashboard.

So the `127.0.0.1:` in the `ports` line of `compose.yaml` is all that keeps such a dashboard private. Published on every address, or behind a Service in Kubernetes, the same dashboard is open to everyone who reaches the machine. Leave that line as it is. To read the dashboard from another device, switch a login on and take one of the ways below. The dashboard holds you to part of this itself: with `TFA_AUTH_MODE=none` it does not start under a name that is not of its own machine.

## Verifying the image

`compose.yaml` names the image by the digest of its index, so what you verify is what Compose pulls. There are three things to check, and [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) does each of them without an account anywhere. The last two need `jq` to show what was verified. All of it was followed with the release `0.1.0` on `linux/arm64`, with cosign 3.1.7 run from its own image and not installed.

In your copy of the repository:

```sh
image=$(docker compose config --images | sort -u)
signer='^https://github\.com/TsSerV/threat-feed-aggregator/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$'
issuer=https://token.actions.githubusercontent.com
```

**Who signed it.** The release workflow of this repository, while it ran for a version tag, and nobody else:

```sh
cosign verify "$image" --certificate-identity-regexp "$signer" --certificate-oidc-issuer "$issuer"
```

The signer is a pattern, so that the same line holds for every release. Asked for another signer, the same image is refused. That was tried with another repository, with another workflow of this one, and with the release workflow run for a branch. The signature is on the index, which is what `compose.yaml` names. The image of one platform has no signature of its own.

**How it was built.** The same signer states which tag and which commit the image was built from:

```sh
cosign verify-attestation "$image" --type slsaprovenance1 \
  --certificate-identity-regexp "$signer" --certificate-oidc-issuer "$issuer" |
  jq -r '.payload' | base64 --decode | jq '.predicate.buildDefinition'
```

**What it holds.** The list of packages is stated for the image of each platform and not for the index, so the digest of your platform comes first:

```sh
platform=$(docker buildx imagetools inspect "$image" --format '{{json .Manifest}}' |
  jq -r --arg arch "$(docker version --format '{{.Server.Arch}}')" \
    '.manifests[] | select(.platform.architecture == $arch) | .digest')
cosign verify-attestation "${image%%:*}@$platform" --type https://spdx.dev/Document/v2.3 \
  --certificate-identity-regexp "$signer" --certificate-oidc-issuer "$issuer" |
  jq -r '.payload' | base64 --decode | jq -r '.predicate.packages[] | .name + " " + .versionInfo'
```

For `0.1.0` that is 120 lines: the image, its base system, and 118 packages of Debian and of Python. The type is written in full: the short name `spdxjson` finds nothing.

The GitHub CLI reads the same two statements, for whoever is signed in to it: `gh attestation verify "oci://$image" -R TsSerV/threat-feed-aggregator` ends without an error when how the image was built is verified.

## Reaching it from other devices

Two ways were followed for this guide, and both put a proxy in front of the dashboard. A private network that only your devices are in, such as Tailscale or WireGuard, is the safer choice where you have one. It is not described here, and neither are Tailscale Serve, oauth2-proxy or a tunnel, because they were not followed. The dashboard needs the same from each of them: its address, in `TFA_BASE_URL`, and a login.

Both ways have this in common:

- `compose.yaml` stays as it is. What you add goes into `compose.override.yaml` next to it, which Compose reads by itself, and the files of the proxy go into a folder `proxy/`. Git ignores both.
- The proxy is the only thing that is published. The dashboard keeps its port on `127.0.0.1`.
- The proxy has a fixed address in the network of Compose, `172.30.0.2` here, and the dashboard believes that one address and no other. Take another subnet if `172.30.0.0/24` is in use on your machine.
- `tfa.example.net` stands for the name of your dashboard. It has to lead to the machine.

Opening ports 443 and 80 to the internet is at your own risk. Everyone can then reach the page that asks for the password. The dashboard limits how often a password can be tried, but a long password is what protects it.

### A reverse proxy with TLS in front of the login

Caddy ends TLS and hands every request on to the dashboard, which asks for its own password.

Make the hash of a password and keep the line that the command prints:

```sh
docker compose run --rm web tfa hash-password
```

In `.env`:

```dotenv
TFA_AUTH_MODE=password
TFA_PASSWORD_HASH='$argon2id$v=19$m=65536,t=3,p=4$...'
TFA_BASE_URL=https://tfa.example.net
TFA_TRUSTED_PROXIES=172.30.0.2
```

`TFA_BASE_URL` is the address as your browser has it. The dashboard then answers to that name, takes a form only from a page at that address, marks its cookie so that it travels with TLS alone, and tells the browser to keep to TLS for that name for a year, on every port of it. Give the dashboard a name that serves nothing over plain HTTP. `TFA_TRUSTED_PROXIES` lets Caddy say where an attempt to sign in comes from, so that one client that keeps failing does not make the others wait.

In `proxy/Caddyfile`:

```caddyfile
tfa.example.net {
	reverse_proxy web:8000
}
```

In `compose.override.yaml`:

```yaml
services:
  proxy:
    image: caddy:2
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs:
      - /config
    ports:
      - "443:443"
      - "80:80"
    volumes:
      - ./proxy/Caddyfile:/etc/caddy/Caddyfile:ro
      - proxy:/data
    networks:
      default:
        ipv4_address: 172.30.0.2
    depends_on:
      - web

volumes:
  proxy:

networks:
  default:
    ipam:
      config:
        - subnet: 172.30.0.0/24
          ip_range: 172.30.0.128/25
```

`ip_range` is the part of the network from which Compose hands out addresses by itself. The proxy's address lies outside it, so no other container is given that address first.

Then `docker compose up -d`.

**The certificate.** For a name that the internet can resolve, Caddy obtains a certificate by itself, and for that ports 80 and 443 have to be reachable from the internet. That part was not followed. What was followed is Caddy's own certificate authority, which is also what a name inside a home network needs: put `tls internal` on a line of its own before `reverse_proxy`. Each device then has to be given the root certificate of that authority, which Caddy keeps in its volume as `/data/caddy/pki/authorities/local/root.crt`.

**To check, from another device:**

```sh
# 200, with a line strict-transport-security
curl --silent --output /dev/null --dump-header - https://tfa.example.net/login
# 308, to https://tfa.example.net/
curl --silent --output /dev/null --dump-header - http://tfa.example.net/
# no connection: the dashboard's own port is not published there
curl http://<the machine's address>:8000/
# no TLS: Caddy has no site by that address
curl https://<the machine's address>/
```

Sign in, and the browser holds a cookie named `__Host-tfa_session` that is marked `Secure`. The log of `web` names the address that each sign-in came from, as Caddy saw it. On Docker Desktop, where this was followed, that was an address of Docker's own and not the one of the machine that asked.

### A proxy that asks who you are, with the proxy mode

Authelia asks for a name and a password, and Caddy lets a request through only when Authelia knows who sent it. The dashboard has no login of its own in this mode: it reads the name from a header that Caddy sets, and lets in the names that you list.

Two names lead to the machine: `tfa.example.net` for the dashboard and `auth.example.net` for the page where Authelia asks. Authelia wants both under one domain with a dot in it, and with TLS.

In `.env`:

```dotenv
TFA_AUTH_MODE=proxy
TFA_BASE_URL=https://tfa.example.net
TFA_TRUSTED_PROXIES=172.30.0.2
TFA_PROXY_USER_HEADER=Remote-User
TFA_PROXY_USERS=alice
```

`TFA_PROXY_USERS` lists who reads the dashboard, by the names that Authelia gives them. Someone whom Authelia lets through and who is not on the list is turned away, by a page that says which name the proxy gave.

Authelia keeps its files in `proxy/authelia/`. Three secrets, each a file:

```sh
mkdir -p proxy/authelia/secrets
for name in session storage jwt; do
  openssl rand -hex 32 | tr -d '\n' > "proxy/authelia/secrets/$name"
done
```

The hash of each user's password, which Authelia prints after `Digest:`. The command asks for the password. This guide followed it with the option `--password`, which leaves the password in the history of the shell:

```sh
docker run --rm -it authelia/authelia:4 authelia crypto hash generate argon2
```

In `proxy/authelia/users.yml`:

```yaml
users:
  alice:
    displayname: 'Alice'
    password: '$argon2id$v=19$m=65536,t=3,p=4$...'
    email: 'alice@example.net'
    groups: []
```

In `proxy/authelia/configuration.yml`, the least that Authelia starts with:

```yaml
server:
  address: 'tcp://:9091/'

authentication_backend:
  file:
    path: '/config/users.yml'

access_control:
  default_policy: 'deny'
  rules:
    - domain: 'tfa.example.net'
      policy: 'one_factor'

session:
  cookies:
    - domain: 'example.net'
      authelia_url: 'https://auth.example.net'

storage:
  local:
    path: '/config/db.sqlite3'

notifier:
  filesystem:
    filename: '/config/notification.txt'
```

Authelia's own documentation calls the notifier that writes to a file one for testing. This guide followed a password alone, with no second factor.

In `proxy/Caddyfile`:

```caddyfile
auth.example.net {
	reverse_proxy authelia:9091
}

tfa.example.net {
	forward_auth authelia:9091 {
		uri /api/authz/forward-auth
		copy_headers Remote-User Remote-Groups Remote-Email Remote-Name
	}
	reverse_proxy web:8000
}
```

In `compose.override.yaml`:

```yaml
services:
  proxy:
    image: caddy:2
    restart: unless-stopped
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    tmpfs:
      - /config
    ports:
      - "443:443"
      - "80:80"
    volumes:
      - ./proxy/Caddyfile:/etc/caddy/Caddyfile:ro
      - proxy:/data
    networks:
      default:
        ipv4_address: 172.30.0.2
    depends_on:
      - web
      - authelia

  authelia:
    image: authelia/authelia:4
    restart: unless-stopped
    environment:
      AUTHELIA_SESSION_SECRET_FILE: /config/secrets/session
      AUTHELIA_STORAGE_ENCRYPTION_KEY_FILE: /config/secrets/storage
      AUTHELIA_IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET_FILE: /config/secrets/jwt
    volumes:
      - ./proxy/authelia:/config

volumes:
  proxy:

networks:
  default:
    ipam:
      config:
        - subnet: 172.30.0.0/24
          ip_range: 172.30.0.128/25
```

Authelia publishes no port: it is reached through Caddy. Then `docker compose up -d`. What the section above says of the certificate holds here for both names.

**What was seen when this was followed:**

- Without a session at Authelia, the dashboard's address leads to `auth.example.net`, also for a request that carries the name of a reader in `Remote-User`.
- After signing in there as `alice`, the dashboard opens. It shows no button that signs out: the session is Authelia's, and it ends there.
- A second user of Authelia who is not in `TFA_PROXY_USERS` is answered 403 and told the name the proxy gave. So is the same user with `alice` written into `Remote-User`: Caddy writes over what a client sends.
- A container on the network of Compose that asks the dashboard with the name of a reader is refused, and so is a request by the port on `127.0.0.1`. That is why the dashboard is told the one address of the proxy and not the network.

**To check, from another device:** the requests of the section above. The first of them, asked for `https://tfa.example.net/`, is now answered 302 and leads to `auth.example.net`.

## Keeping it running

### Backup and restore

Everything the dashboard stores is one SQLite file on the volume `data`. Stop what writes to it, copy the volume into a file on your machine, and start again:

```sh
docker compose stop worker web
docker compose run --rm --no-deps -T web tar -C /data -cf - . > tfa-backup.tar
docker compose start worker web
```

To restore. The second line deletes the database that is there and puts the one of the backup in its place:

```sh
docker compose down
docker compose run --rm --no-deps -T web sh -c 'rm -f /data/tfa.db /data/tfa.db-wal /data/tfa.db-shm && tar -C /data -xf -' < tfa-backup.tar
docker compose up -d
```

Followed with one item bookmarked before the backup and another after it: once restored, the first was bookmarked and the second was not. The same file was also restored into a volume that had been deleted. No volume is deleted by these lines, so a proxy keeps its certificates. Your `config/`, `.env`, `compose.override.yaml` and `proxy/` are not on the volume. Keep copies of them as well.

### Upgrade

Back up first, then:

```sh
git pull
docker compose up -d
```

`git pull` brings the `compose.yaml` that names the image of the newer release. Compose pulls that image and starts the roles anew with it, and nothing is built. Your `.env`, `config/` and `compose.override.yaml` stay as they are.

The new version brings the database up to date before anything else starts. There is no way back from that except the backup: an older version does not start on a database that a newer one has changed. To go back, take the older files, restore the backup as above, and start.

Followed twice. From a copy of the repository of an earlier day, which still built its image, to the release candidate `0.1.0-rc.1`: the database was brought up to date, and the articles and a bookmark were there afterwards. The way back was followed as well: on the database of the newer version the older one stopped at its start, and it ran again once the backup was restored. And from the candidate to the release `0.1.0`, one pulled image to the next: the roles were started anew with the new image within seconds, and the articles and the bookmark were there. That release changes nothing in the database, so the candidate started on it again without the backup.

The image of the older version stays on the disk until you remove it.

If the dashboard says that it is locked after an upgrade, your `.env` is from before the login. The page names the line to add.

### From no login to a login

```sh
docker compose run --rm web tfa hash-password
```

Put the line that it prints into `.env`, change `TFA_AUTH_MODE=none` there to `TFA_AUTH_MODE=password`, and run `docker compose up -d`. Every page then leads to the login.

### A lost password

The dashboard keeps the hash of the password and nothing else of it, so a lost password cannot be read anywhere. Set a new one: run `tfa hash-password` as above, put the new line in place of the old `TFA_PASSWORD_HASH` line in `.env`, and run `docker compose up -d`. Every browser that was signed in has to sign in again.
