# Configuration

Everything an operator can set, and what cannot be set. There are three files, and each says one thing:

| File | Says | Read by |
|---|---|---|
| `.env` | how the program runs: the login, the address of the dashboard, the log, the key of NVD | Compose, which hands each role its own settings |
| `config/sources.yaml` | what to collect | `worker` |
| `config/profile.yaml` | what you run, and how loud the dashboard should be | `worker` |

Git ignores all three. The quick start of the [README](../README.md) makes them from `.env.example` and `config.example/`, which carry the same descriptions in short, as comments. The [deployment guide](deployment.md) shows the settings at work for a dashboard that is reached from other devices, and [Architecture and decisions](architecture.md) says why each is what it is.

Nothing is used of a file that has a mistake in it: each is checked whole first. The answer to a mistake names the setting, or the place in the file, and repeats no value. A value can be a secret, the address of a feed can carry a token, and the profile is the list of what you run.

## Settings

A setting is an environment variable whose name starts with `TFA_`. The program reads no `.env` file itself. Compose does: `compose.yaml` takes each setting of the first table below from `.env`, or from the shell that runs `docker compose`, and hands it to the roles that the table names and to no other. So the key of NVD never reaches the dashboard, and the hash of the password never reaches the worker.

- A setting that is left out, or left empty, keeps its default.
- The words of `TFA_AUTH_MODE`, `TFA_LOG_LEVEL` and `TFA_LOG_FORMAT` are read whatever their case.
- A role reads its settings once, when it starts. After a change to `.env`, `docker compose up -d` starts anew the roles whose settings changed.

### In `.env`

| Setting | Default | Given to | What it sets |
|---|---|---|---|
| `TFA_AUTH_MODE` | `password` | `web` | How the dashboard is guarded: `password`, `proxy` or `none`. `.env.example` sets `none`. |
| `TFA_PASSWORD_HASH` | not set | `web` | For `password`: the hash of the password, as `tfa hash-password` prints it. |
| `TFA_PASSWORD_HASH_FILE` | not set | `web` | The same hash in a file: see [A secret in a file](#a-secret-in-a-file). |
| `TFA_BASE_URL` | not set | `web` | The address by which a browser reaches the dashboard, when that is not this machine. |
| `TFA_TRUSTED_PROXIES` | not set | `web` | The addresses of the proxy in front of the dashboard. What a proxy says is believed from them alone. |
| `TFA_PROXY_USER_HEADER` | not set | `web` | For `proxy`: the header in which the proxy names the reader. |
| `TFA_PROXY_USERS` | not set | `web` | For `proxy`: the readers that are let in. |
| `TFA_NVD_API_KEY` | not set | `worker` | A key of the NVD API, with which NVD answers ten times as many requests. |
| `TFA_NVD_API_KEY_FILE` | not set | `worker` | The same key in a file: see [A secret in a file](#a-secret-in-a-file). |
| `TFA_LOG_LEVEL` | `info` | every role | How much is logged: `debug`, `info`, `warning` or `error`. |
| `TFA_LOG_FORMAT` | `json` | every role | `json`, one object per line, or `console`, which is easier for a person to read. |

### How the dashboard is guarded

`TFA_AUTH_MODE` takes one of three words:

- `password`, the default: a login. It needs `TFA_PASSWORD_HASH` or its file. Without a hash the dashboard is locked, and every page says which line to put into `.env`. An image that is run with nothing set is therefore closed, not open.
- `none`: no login. For a dashboard that only its own machine reaches, which is how `compose.yaml` publishes it: on `127.0.0.1` and on nothing else. `.env.example` sets this word, so that the quick start is one command. With it no role starts under a `TFA_BASE_URL` whose host is not a name of this machine.
- `proxy`: no login of its own. A proxy in front of the dashboard has asked who the reader is and says so in a header. It needs `TFA_TRUSTED_PROXIES`, `TFA_PROXY_USER_HEADER` and `TFA_PROXY_USERS`, all three, and no role starts without one of them.

**The password.** `docker compose run --rm web tfa hash-password` asks for the password twice and prints the line for `.env`:

```sh
docker compose run --rm web tfa hash-password
```

The line has single quotes around the hash, and they belong there: outside them Compose reads a `$` of the hash as the start of a variable. A password has from 12 to 1,024 characters. There is one password and no user name. Only an Argon2id hash is taken, and only with costs in a range around those the command uses: one that asks for far less work, or for far more, is refused. A new hash ends every login that began with the old one.

**The address.** `TFA_BASE_URL` is the address of the dashboard as a browser has it, such as `https://tfa.example.net` or `https://tfa.example.net:8443`: a scheme, a host and, where it is not the usual one, a port. No path, since the dashboard cannot live under one, and no user name, `?` or `#`. With it:

- The dashboard answers requests for that host as well as for the names of this machine (`localhost`, `127.0.0.1`, `[::1]`), and for no other.
- With `https`, the cookie of the login is one that only TLS carries, and a browser is told to keep to TLS for that host for a year, on every port of it. Give the dashboard a host name that serves nothing over plain HTTP.
- It goes with a login only: see `none` above.

`compose.yaml` publishes the port on `127.0.0.1` whatever the address is. What leads from the name to that port is yours to set up, and the [deployment guide](deployment.md#reaching-it-from-other-devices) describes two ways.

**The proxy.** `TFA_TRUSTED_PROXIES` is a list of addresses or networks as the dashboard sees them, such as `172.30.0.2` or `172.30.0.0/24`, with commas or spaces between them. A host name is not taken, and neither is a network of every address. Whoever can reach the port from one of these addresses can say what the proxy says, so name the address of the proxy and not a whole network where you can.

- With `password` the list is optional. The proxy then says in `X-Forwarded-For` where an attempt to sign in comes from, so that the clients behind it do not wait for each other after wrong passwords.
- With `proxy` it is needed: the header that names the reader is believed from these addresses alone.

From any other address no header changes who is let in or how long an attempt waits.

`TFA_PROXY_USER_HEADER` is the name of the header as the documentation of the proxy gives it, of letters, digits and hyphens: `Remote-User` (Authelia), `X-Forwarded-User` or `X-Forwarded-Email` (oauth2-proxy), `Tailscale-User-Login` (Tailscale Serve). There is no default, because a wrong one is a header that anyone may write. The proxy has to take that header out of a request that already carries it.

`TFA_PROXY_USERS` lists the readers that are let in, by the names the proxy gives them in that header, with commas or spaces between them. At least one: who the proxy lets through is not by itself who may read the dashboard.

### The key of NVD

`TFA_NVD_API_KEY` is optional. Without a key NVD answers 5 requests in 30 seconds and with one 50, so the severity scores of a first start are there ten times sooner. A key is free: <https://nvd.nist.gov/developers/request-an-api-key>. It is sent to NVD in a request header and nowhere else, and never logged.

### A secret in a file

The hash and the key each have a second form, for a secret that Docker or Kubernetes hands over as a file: `TFA_PASSWORD_HASH_FILE` and `TFA_NVD_API_KEY_FILE` name the path of a file, as the container sees it, such as `/run/secrets/password_hash`.

- The file holds the secret and nothing else. Space around it, and the line break at its end, are dropped. It is text of at most 4,096 bytes.
- In a file the hash stands without quotes: `tfa hash-password --bare` prints it that way.
- The role reads the file once, when it starts, as the user it runs as, which is 999 in the image.
- Setting both forms of one secret is an error.

### Outside Compose

`compose.yaml` hands none of the next four on, so a line for one of them in `.env` changes nothing. They are for an image that is run another way, and for a run outside a container, where a setting is a variable in the environment of the process. Compose is the supported way to run the program ([Architecture and decisions](architecture.md), section 7).

| Setting | Default | Used by | What it sets |
|---|---|---|---|
| `TFA_DATA_DIR` | `/data` | every role | The folder of the database, `tfa.db`. It has to exist: a role does not make it, which would hide a volume that is missing. |
| `TFA_CONFIG_DIR` | `/config` | `worker` | The folder with `sources.yaml` and `profile.yaml`. |
| `TFA_WEB_HOST` | `127.0.0.1` | `web` | The address on which the dashboard listens. The image sets `0.0.0.0`, which inside a container is the container's own network: what reaches it from outside is decided by whatever publishes the port. |
| `TFA_WEB_PORT` | `8000` | `web` | The port on which the dashboard listens, from 1 to 65535. |

A role reads every `TFA_` variable of its environment and checks them all, also those it has no use for. So give each role its own, as Compose does.

### A setting that cannot be used

A role that finds one does not start. It names each such setting with the reason and ends with exit code 2. These three lines of `.env`:

```dotenv
TFA_AUTH_MODE=open
TFA_BASE_URL=tfa.example.net
TFA_LOG_LEVEL=loud
```

are answered with:

```text
tfa: invalid settings
TFA_LOG_LEVEL: Input should be 'debug', 'info', 'warning' or 'error'
TFA_AUTH_MODE: Input should be 'password', 'proxy' or 'none'
TFA_BASE_URL: an address of the dashboard starts with http:// or https://
```

Under Compose the message is in the log of the role, and what `docker compose up -d` itself says depends on who reads the setting. Both were followed with the release `0.1.0`.

- **A setting that every role reads**, such as `TFA_LOG_LEVEL`: `migrate` is the first to find it. `docker compose up -d` ends with an error, `service "migrate" didn't complete successfully: exit 2`, and starts neither `worker` nor `web`, so a dashboard that was running is down until the line is put right. `docker compose logs migrate` shows the message.
- **A setting that one role reads**, such as `TFA_AUTH_MODE`, which goes to `web` alone: `docker compose up -d` reports nothing. The role ends, Compose starts it again, and it ends again. `docker compose ps` shows it as `Restarting (2)`, and `docker compose logs web` repeats the message with each attempt. The other role keeps running: with a wrong setting of `web` the worker goes on collecting, and the dashboard does not answer.

Once the line in `.env` is right, `docker compose up -d` starts what was down.

## `sources.yaml`

A list of sources. While it runs, the worker reads the file again within a minute or so of a change, and no restart is needed. Each source is a set of these keys:

| Key | Default | What it is |
|---|---|---|
| `id` | required | Your name for the source: lower-case letters, digits and single hyphens, at most 64 characters, used once in the file. The log, the Sources view and the source filter of the Feed view call the source by it. |
| `adapter` | required | How the source is read: one of the [adapters](#adapters) below. |
| `url` | required | An `https` address, without a user name or a password in it. It is never logged and never shown on a page. |
| `category` | required | What kind of source it is: one of the [categories](#categories) below. |
| `tier` | `2` | `1` for a feed that speaks officially: a CERT, or a vendor about its own products. Its articles get the weight `tier_1` of the profile. A source that gives signals has no tier. |
| `enabled` | `true` | `false` keeps the entry and stops polling it. |
| `poll_minutes` | `60` | Minutes between polls, from 5 to 1440, which is a day. |

A value is written as YAML types it: `30` and `false`, not `"30"` and `"no"`.

### Adapters

A source gives one of two things. A feed gives articles, which the pages list. A catalog of vulnerability data gives signals: what is known of a CVE that an article names, which the pages show with the CVE and the score counts.

| Adapter | Gives | Reads |
|---|---|---|
| `rss` | articles | An RSS or Atom feed. |
| `kev_json` | signals | The CISA catalog of Known Exploited Vulnerabilities: whether a CVE is known to be exploited. |
| `epss_csv` | signals | The daily file of EPSS scores from FIRST: how likely a CVE is to be exploited in the next 30 days. |
| `nvd_api` | signals | The NVD API, which is asked about one CVE at a time: the CVSS score, the description and the products a CVE affects. One source at most. Its `poll_minutes` is how soon NVD is asked about the same CVE again, at the earliest. |

Each of the three adapters that give signals reads the one format of one publisher, so the three entries of `config.example/sources.yaml` are the ones there are: what is left to choose is `enabled` and `poll_minutes`. Any feed with an `https` address can be added with `rss`.

### Categories

| Category | For | Shown whatever its score |
|---|---|---|
| `news` | News sites. | yes |
| `analysis` | Blogs of research teams. Its articles get the weight `postmortem_or_analysis`. | yes |
| `postmortem` | Post-mortems. Its articles get the same weight. | yes |
| `gov` | CERTs and agencies. | yes |
| `vendor` | What a vendor says of its own products. Most of it is about products you do not run, so an article has to reach `thresholds.feed` to be shown. | no |
| `vuln-data` | The sources that give signals. It goes with the three adapters above and with no feed. | gives no articles |

### A mistake in the sources file

A worker that starts with a file it cannot use logs `sources file rejected`, with the problems, and ends with exit code 2. A worker that is running goes on with the file it read last, says the same once in the log, and takes the file again when it is right. A file that is missing is a mistake too.

A problem names the source by its place in the file, and by its id where the id is a usable one, and then the key. This file:

```yaml
- id: first-feed
  adapter: rss
  url: https://feeds.example/one.xml
  category: news
  poll_minutes: 2
- id: second-feed
  adapter: rss
  url: http://feeds.example/two.xml
  category: news
  enabld: false
- id: third-feed
  adapter: kev_json
  url: https://feeds.example/three.json
  category: news
```

has these problems:

```text
source 1 (first-feed) poll_minutes: Input should be greater than or equal to 5
source 2 (second-feed) url: URL scheme should be 'https'
source 2 (second-feed) enabld: unknown key
source 3 (third-feed) category: should be vuln-data for the kev_json adapter
```

Also refused: an id that two sources share, a second source with the adapter `nvd_api`, a key that is given twice in one source, a `tier` on a source that gives signals, and a file that is no list.

## `profile.yaml`

What you run, and how loud the dashboard should be. Without the file nothing matches and the dashboard is a plain reader. While it runs, the worker reads the file again within a minute or so of a change and ranks every stored article anew. The file has four keys, all optional:

| Key | Default | What it is |
|---|---|---|
| `products` | none | What you run: a list of [products](#a-product), at most 500 products. |
| `muted_keywords` | none | Words that push an article down, such as `webinar`: a list of at most 200 muted keywords. An article with one has to reach `thresholds.feed` to be shown, whatever its category. |
| `thresholds` | the defaults below | The two scores that decide where an article stands: see [Thresholds](#thresholds). |
| `weights` | the defaults below | What each signal adds to the score: see [Weights](#weights). |

The file is private. The log says how many products and muted keywords it holds and never which, and a message about a mistake repeats neither a value nor a key of it.

### A product

| Key | Default | What it is |
|---|---|---|
| `name` | required | What the dashboard calls the product, and the first of the names it is matched by. Two products cannot share a name, whatever its case. |
| `aliases` | none | The other names it goes by, such as `k8s`: at most 50 aliases. |
| `cpe` | none | The names NVD files it under, as `vendor:product` in lower case, such as `hashicorp:terraform`: at most 20 names of NVD. A list, because vendors change: nginx is `f5:nginx` and, in older records, `nginx:nginx`. Look a product up at <https://nvd.nist.gov/products/cpe/search>. |

A name, an alias and a muted keyword are each one line of plain text of at most 100 characters, without a space at either end. One that YAML would read as a number, a date, yes or no goes in quotes: `'1.10'`, `'no'`.

- A name or an alias is looked for in titles and excerpts as a whole word, whatever its case: `Java` is not found in "JavaScript". A hyphen counts as a space, so `Argo CD` also finds "argo-cd". No sign in a name is read as a pattern.
- A bare common word matches widely: `Vault` also finds "Azure Key Vault", where `HashiCorp Vault` does not. A vendor as a name, such as `Fortinet`, finds every CVE of that vendor.
- Where the record of a CVE has names of NVD and the product has a `cpe`, those decide alone, which is exact. Most new records have none yet, and are matched by name and alias.

[Architecture and decisions](architecture.md), section 5, has the rules in full.

### Thresholds

| Key | Default | What it is |
|---|---|---|
| `priority` | `70` | An article with at least this score is pinned in the Priority group. |
| `feed` | `20` | An article with at least this score is shown. Below it an article is stored and left out, unless its source is of a category that is shown whatever its score. The Feed view lists what was left out when it is asked to. |

Each is a whole number from 0 to 1000, and `feed` is not above `priority`.

### Weights

| Key | Default | Added when |
|---|---|---|
| `alias_in_title` | `40` | a name or an alias of a product is in the title |
| `alias_in_excerpt` | `20` | ... or in the excerpt |
| `affected_product` | `40` | a CVE that the article names affects one of your products |
| `kev` | `30` | ... or is known to be exploited (CISA KEV) |
| `epss` | `15` | ... or has an EPSS score of 0.5 or more |
| `cvss` | `10` | ... or has a CVSS score of 9.0 or more |
| `tier_1` | `10` | the source is a feed of tier 1 |
| `postmortem_or_analysis` | `10` | the article is a post-mortem, or its source is of the category `analysis` |
| `muted` | `-100` | a muted keyword is in the title or in the excerpt |

A weight is a whole number from 0 to 1000. `muted`, the one that takes away, is from -1000 to 0. A key that the file leaves out keeps its default. A signal counts once, however often it is met, and the article shows each as a reason. With a weight of 0 a signal adds nothing and is still shown as a reason.

### A mistake in the profile

The worker treats it as it treats a mistake in the sources file: it does not start with such a profile, and while it runs it goes on with the profile it read last. The log says `profile rejected`. A problem names the place by counting, such as `product 3 aliases 2`, so nothing of your stack reaches the log. This file:

```yaml
products:
  - name: Terraform
    alias: [tf]
  - name: 1.10
  - name: Kubernetes
    aliases: [k8s, "kube "]
    cpe: [cpe:2.3:a:kubernetes:kubernetes]
thresholds:
  priority: 10
  feed: 20
weights:
  kev: 7000
```

has these problems:

```text
product 1: unknown key; a product has name, aliases and cpe
product 2 name: should be text; put it in quotes if YAML reads it as a number, a date, yes or no
product 3 aliases 2: should be one line of plain text, without a space at either end
product 3 cpe 1: should be vendor:product as NVD writes them, in lower case, such as hashicorp:terraform
thresholds: feed should not be above priority
weights kev: should be 1000 or less
```

## What cannot be set

These numbers are constants of the program, each under the name that the last column gives. None has a setting in this release. A setting is added when a use shows that one number does not fit everyone: if you have such a use, open an issue.

| What | Fixed at | Constant |
|---|---|---|
| How long an article is kept, counted from the day it was published. A bookmarked one is kept for as long as it is bookmarked. | 180 days | `retention.KEPT` |
| What Today shows: the articles of the last | 24 hours | `web.TODAY` |
| ... and of those at most | 200 items | `web.MAX_ITEMS` |
| A page of the Feed view | 50 items | `web.PAGE_SIZE` |
| A login ends when it was not used for | 7 days | `sessions.IDLE` |
| ... and, however much it is used, after | 30 days | `sessions.MAX_AGE` |
| The shortest password that `tfa hash-password` takes | 12 characters | `passwords.MIN_LENGTH` |
| What one address may send before its next attempt to sign in has to wait | 5 wrong passwords | `attempts.FREE` |
| That wait doubles with every further wrong password, from a second up to | 15 minutes | `attempts.LONGEST` |
| The same for all addresses together: before the first wait | 20 wrong passwords | `attempts.FREE_FOR_ALL` |
| ... and the longest wait | 1 minute | `attempts.LONGEST_FOR_ALL` |
| Wrong passwords are forgotten when none has come for | 1 hour | `attempts.FORGOTTEN_AFTER` |
| The largest answer of a source that is read, also after it was unpacked | 5 MB | `fetcher.Limits.max_bytes` |
| The longest that one fetch may take as a whole | 20 seconds | `fetcher.Limits.total_seconds` |
| What a poll takes from the top of a feed, where feeds put the newest | 200 entries | `rss.MAX_ENTRIES` |
| How many are fetched at the same time | 4 sources | `worker.MAX_CONCURRENT` |
| A source that fails is tried again after its interval (NVD: after 5 minutes), and after twice as long with every further failure, up to | 24 hours | `worker.MAX_RETRY_MINUTES` |

And these have no setting at all:

- **A feed over plain HTTP, or one that asks for a user name, a password or a header of its own.** The worker reads `https` addresses that need nothing but the address.
- **A proxy for what the worker fetches.** It asks each source directly and reads no `HTTP_PROXY` or `HTTPS_PROXY`.
- **A second password, or readers with accounts.** The login has one password. Where each reader is to be let in by name, a proxy asks who they are, and `TFA_AUTH_MODE=proxy` takes its word.
- **A path for the dashboard**, such as `https://example.net/tfa/`. It lives at the root of its host.
- **Another database.** It is one SQLite file in the data folder.
