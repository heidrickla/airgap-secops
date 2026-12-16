# Deception

Decoy services and honeytokens in the manner of Thinkst Canary: things no legitimate person or program uses, so every touch is a real alert. Decoys run on hosts that already have the agent; honeytokens are fake credential files the agent plants and watches, canary DNS names and canary URLs. Nothing phones home: the server makes and matches everything itself.

## Pieces

| Piece | Where | Does |
|---|---|---|
| Decoy listeners | `crates/secops-agent/src/deceive/` | SSH, web admin login, telnet, FTP, SMB, MySQL, Redis and plain TCP services that answer like the real thing and record each interaction |
| Honeytoken files | `crates/secops-agent/src/deceive/files.rs`, the fanotify collector | plants the policy's token files, takes back withdrawn ones, reports any open, read, copy or change |
| Inventory and matching | `crates/secops-deceive` | listeners per agent, tokens and their generation, the touch history, canary DNS and URL matching, each agent's policy section |
| Server wiring | `crates/secops-server/src/deception.rs`, `api/deception.rs` | serves the policy through the fleet, records touches in the ingest pipeline, the API of `docs/API.md` "Deception" |
| Rules | `rules/deception-*.yml` | turn every `deception.*` event into a high-severity alert |
| UI | `ui/pages/deception.js`, `ui/deception-lib.js` | the Deception page, and a `deception` tag on alerts |

## Policy

The agent policy (`secops_core::agent::Policy`) carries a `deception` section that the server fills in per agent and never stores: `{"enabled","listeners":[{"id","name","protocol","bind","port","banner"?,"hostname"?}],"files":[{"id","path","content_b64","mode"}],"max_connections","max_bytes","idle_secs","events_per_minute"}`. It is off (empty) until an admin gives the agent a decoy or plants a token on it. The policy version is a hash of what the server serves, so when an admin adds or removes a decoy or token the version moves and the agent fetches the new policy with its next heartbeat. A policy saved through `PUT /api/fleet/policy` has its `deception` section cleared.

## Decoy listeners

The agent starts one child process, `airgap-agent deception-child`, whenever the policy has listeners, and restarts it when the set changes (`Policy.deception.listener_key()`). The child:

- reads its configuration (the section, the host name, the password hash key and the SSH host key) as one JSON line on stdin;
- binds every listener, reporting each as a status line (bound port, or the error) so one bad port does not stop the others;
- drops to `nobody` (supplementary groups, then gid, then uid, then checks root cannot be regained) and sets no-new-privileges before it accepts a connection; with the agent's capabilities this is why the unit has `CAP_NET_BIND_SERVICE`, `CAP_SETUID` and `CAP_SETGID`;
- writes one JSON line per interaction to stdout, and exits when stdin closes or its parent dies.

The agent forwards only `deception.<protocol>` events from the child, so a child that is somehow subverted cannot make the agent report anything else. Listener errors reach the heartbeat as collector errors `deception:<listener id>`, which the Deception page shows as the listener's status.

Limits, from the policy section: at most `max_connections` (32) at once per listener, extra connections are dropped and counted on the next event; at most `max_bytes` (16 KiB) read per connection; `idle_secs` (20) without input ends a session, as does 60 seconds in all; at most `events_per_minute` (60) per listener, the rest counted in `deception.suppressed` on the next event. Input is parsed, never executed or stored on disk.

| Protocol | Default port | What it says and records |
|---|---|---|
| `ssh` | 22 | a real SSH-2 server (curve25519-sha256, ssh-ed25519 host key kept in the state directory, AES-GCM): the client version and key exchange offer, each user name and password attempt (refused), offered public key fingerprints; up to 6 attempts |
| `http` | 80 | a storage login page named after the host; form posts and Basic authorization count as login attempts; method, path, query, user agent |
| `telnet` | 23 | option negotiation, a login and password prompt, three tries |
| `ftp` | 21 | a vsFTPd banner, USER and PASS (refused), a few harmless commands |
| `smb` | 445 | the SMB1 or SMB2 negotiate answer, the dialects offered, a session setup counts as a login attempt |
| `mysql` | 3306 | a MySQL 8 handshake, the user, database, auth plugin and client attributes; access denied |
| `redis` | 6379 | `PING` gets `PONG`, `AUTH` is refused, anything else needs authentication; the commands sent |
| `tcp` | 9000 | an optional banner, then the first bytes received and their sha256 |

Passwords never leave the host in clear: an attempt is recorded as `deception.password_hashes` (HMAC-SHA256 under a per-agent key from `deception-hash.key` in the state directory, first 16 bytes as hex, so the same password tried on two decoys of one agent matches) and `deception.password_lengths`. Commands that carry a password (`PASS`, `AUTH`) are recorded with it masked. Raw bytes are kept as `deception.payload` only for the plain TCP decoy and for clients that did not speak the protocol at all.

Each interaction is one event: kind `deception.<protocol>`, action `login_attempt` when credentials were offered and `probe` otherwise, severity high, `src_ip` and `dst_ip`, `source.port`, `destination.port`, `network.transport`, `network.direction` and `network.community_id`, plus `deception.listener_id`, `deception.listener`, `deception.protocol`, `deception.usernames`, `deception.attempts`, `deception.bytes_in` and `deception.duration_ms`.

## Honeytokens

| Kind | What it is | What alerts |
|---|---|---|
| `aws` | an `~/.aws/credentials` file with a random `AKIA...` key id and secret | the agent sees the file touched |
| `env` | a `.env` with a `DATABASE_URL`; with `dns_zone` set its host is a canary name | the file touched, or the host looked up |
| `ssh_key` | an OpenSSH private key header over random bytes; it loads as no key | the file touched |
| `kubeconfig` | a kubeconfig with a bearer token; with `dns_zone` set its API server is a canary name | the file touched, or the server looked up |
| `dns` | a name under `dns_zone` | any sensor's DNS record asking for it or a name under it |
| `url` | a URL under `url_base` | a fetch of it, seen by this server or by a sensor's HTTP record |
| `document` | an HTML page or Word document with a picture linked from a canary URL; it can also be planted | opening it (when the reader loads the picture), or the file touched |

File tokens are planted by the agent at the policy's paths, mode 0600, owned like the directory they land in, with any missing directories made 0700. The agent keeps a record (`deception-tokens.json` in its state directory) and never overwrites a file it did not plant: such a path is reported as an error and not watched. A withdrawn token is deleted only when its content is still what the agent wrote. The fanotify collector marks each planted file for open, access, modify and close-write; a touch is `deception.file` with action `file_open`, `file_read`, `file_copy` (when the process is a copying or archiving program) or `file_modify`, `deception.token_id`, `file.path` and the process, rate-limited to one per process and file a minute.

The server matches canary DNS names against `dns.question.name` and canary URL slugs against `url.path` in every event the pipeline takes (the NDR sensor, Zeek and Suricata records), and answers `GET /api/deception/t/{slug}` itself with a pixel. Each match becomes a `deception.dns` or `deception.url` event (`source=deception`) carrying the observing record's addresses and community id; one token and source address count once a minute, so the server's own answer and a sensor seeing the same fetch are one touch. Agents may not report these two kinds.

## Alerts and incidents

The shipped rules `deception-decoy-service-touched`, `deception-honeytoken-file-touched` and `deception-canary-name-or-url` raise a high-severity alert for every `deception.*` event, with the source address, host and user as entities. Incident grouping joins it to an open incident that already names the same address (or host) within a day, so a scan that hit a decoy and a brute force seen in the logs end up together. The touch timeline lists, for each touch, the open incidents naming its source address.

## Settings

`[deception]` in the server configuration: `enabled` (true; nothing reaches outside, decoys run only where an admin puts them), `dns_zone` and `url_base` (empty: no DNS or URL tokens), `touch_days` (365). Pick a `dns_zone` the local resolvers answer for (or that nothing resolves) and that sensors see queries for; `url_base` must be how hosts reach this server.
