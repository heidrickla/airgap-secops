# Crown-jewel sources

The systems an attacker on the estate would actually go for, and what airgap-secops needs from each: the vault broker and the password store behind it, the forge, vCenter and the ESXi hosts, Home Assistant, Cloudflare and the Linux servers. For each there is a parser (or a pull connector), detection rules with ATT&CK techniques, a dashboard, and a silence monitor on the Sources page.

Most of these logs arrive the way everything else does: syslog into Graylog, which the server pulls (`[graylog]`), or straight to the server's own syslog, GELF or HTTP listeners. The parsers recognize them by the syslog program name (`application_name` in Graylog) and, where the line is distinctive, by its content. vCenter's event history and Cloudflare's logs are only reachable through their APIs, so they have pull connectors; both are off until `[crown.vcenter]` or `[crown.cloudflare]` says `enabled = true`, and nothing is called while they are off.

## How it fits together

- Parsers, in `crates/secops-ingest/src/parsers/`: `vault.rs` (broker audit log and Vaultwarden), `forge.rs`, `vcenter.rs`, `esxi_audit.rs` (beside the existing `esxi.rs`), `hass_audit.rs` (beside `homeassistant.rs`), `cloudflare.rs` and `linux_auth.rs` (PAM, faillock and systemd beside the existing sshd, sudo and account parsers).
- Pull connectors: `crates/secops-ingest/src/vcenter.rs` and `cloudflare.rs`, on the Graylog puller's pattern: a cursor (newest timestamp plus the ids seen at it) kept in SQLite, so a restart resumes without duplicates, and a status the Sources page shows.
- `crates/secops-crown`: which events belong to which source, the silence monitor, the first-seen baselines and context the rules key on, and the dashboards. The server adds this context to every event before the rules run:
  - `crown.source`: the source id below.
  - `crown.new_cert`, `crown.new_op`: a broker client certificate, or an operation for that client, not seen before (after `learning_days`).
  - `crown.new_address`: a user of the forge, vCenter, ESXi, Vaultwarden or Cloudflare Access seen from an address they have not used before.
  - `crown.off_hours`, `crown.local_hour`: access outside `work_hours`.
  - `vault.via_broker`: whether a Vaultwarden login was the broker's own (a `broker_accounts` account from the vault VM itself or one of `broker_addresses`).
  - `vcenter.sensitive`: the VM is in `sensitive_vms`.
  - the tag `crown:host`: the event's host is in `crown_hosts`.
- Rules: `rules/vault-*`, `forge-*`, `vcenter-*`, `esxi-*`, `ha-*`, `cloudflare-*`, `linux-*` and `crown-*`. Each has tests; the fixture lines in `tests/fixtures/crown/` run through the parsers, the baselines and the shipped rules in `crates/secops-crown/tests/end_to_end.rs`.
- Dashboards `crown-vault`, `crown-forge`, `crown-vsphere`, `crown-homeassistant`, `crown-cloudflare` and `crown-linux` are installed at start when missing; an edited one is kept.
- `GET /api/crown/sources` (docs/API.md) feeds the Crown-jewel sources card on the Sources page.

## Configuration

`[crown]` in config.toml; every key has a default.

| Key | Default | Meaning |
|---|---|---|
| `learning_days` | 7 | Days each baseline only learns before reporting anything new. |
| `work_hours` | unset | `HH-HH` in local time, e.g. `07-23`; unset marks nothing off-hours. |
| `utc_offset_minutes` | 0 | Local time's offset from UTC, for `work_hours`. |
| `broker_accounts` | `[]` | Vaultwarden accounts the broker signs in as. |
| `broker_addresses` | `[]` | Addresses besides loopback that the broker's login comes from. |
| `sensitive_vms` | `[]` | VM names, as vCenter shows them, whose power, snapshot and console events alert. |
| `crown_hosts` | `[]` | Host names, as events carry them, of the machines that hold crown jewels. |
| `expected_seconds` | see below | Per source id, the longest normal quiet spell, at least 60. |
| `ignore` | `[]` | Source ids not watched for silence. |

Default expected intervals: vault-broker 6 h, vaultwarden 6 h, forge 1 h, vcenter 1 h, esxi 30 min, homeassistant 6 h, cloudflare 24 h, linux 1 h. A source is `waiting` until its first event after the server starts, `ok` while it keeps to its interval, and `silent` past it: the monitor then sends one `kind=secops.source action=source_silent` event, which the rule `crown-source-silent` turns into a high alert, and one `source_resumed` event when it returns. The state survives restarts.

## Vault broker audit log

Source id `vault-broker`. The broker on the vault VM writes one JSON object per line to `/var/log/vault-broker/audit.log`: `t`, `tier` (read, agent, elevated), `event` (run, done, refused, late-registration), `op`, `params` (names only, never values), `exit`, `code` (the refusal reason), `cert` (the session certificate's serial) and `claimed_session`.

Ship the file with the program name `vault-broker`. On the vault VM, with `deploy/logship/setup.sh` already run, add a file source to syslog-ng:

```
source s_broker { file("/var/log/vault-broker/audit.log" program-override("vault-broker") flags(no-parse) follow-freq(1)); };
log { source(s_broker); destination(d_graylog); };
```

The parser also recognizes the line without a program name by its keys. Fields: `vault.event`, `vault.tier`, `vault.op`, `vault.params`, `vault.cert`, `vault.session`, `vault.client` (`cert:<serial>` or `key:<tier>`), `vault.exit`, `vault.failed`, `vault.code`; `user` is the claimed session or the client; `action` is `operation_start`, `operation_done`, `operation_refused` or `late_registration`.

Rules: `vault-broker-refused-burst` (5 refusals from one client in 10 minutes), `vault-broker-tier-refused` (a call above the key's tier, or a forbidden argument), `vault-broker-new-certificate`, `vault-broker-new-operation`, `vault-broker-off-hours` (elevated or certificate calls outside `work_hours`).

## Vaultwarden

Source id `vaultwarden`. The store behind the broker; a login to it that is not the broker's is someone reading secrets directly (`vault-read-outside-broker`, critical).

- Run Vaultwarden with `LOG_LEVEL=info` (the default), at which level it logs successful logins, and with the container's journald tag set to `vaultwarden` (`--log-driver journald --log-opt tag=vaultwarden`, or `SyslogIdentifier=vaultwarden` for a systemd unit).
- Set `broker_accounts` to the account the broker uses. A login by that account, by password or API key, from a loopback address (or with no address) is the broker; any other login, or that account from elsewhere, alerts.
- With Vaultwarden in a container published on loopback, its log shows the container bridge's gateway instead of 127.0.0.1. Name that address in `broker_addresses`, e.g. `["172.17.0.1"]`.
- Failed logins and wrong admin tokens are also parsed (`vault-store-login-failures`: 3 in 10 minutes on one host).
- While `broker_accounts` is empty, every store login alerts.

## Forge

Source id `forge`: Gitea or Forgejo.

1. Turn on the access and router logs in `app.ini` and keep the default access log template:
   ```
   [log]
   MODE = console
   LEVEL = Info
   logger.access.MODE = console
   logger.router.MODE = console
   ```
   If a reverse proxy sits in front, set `REVERSE_PROXY_TRUSTED_PROXIES` so the access log carries the client's address.
2. Ship the journal with the program name `gitea` (the systemd unit's identifier, or the container tag).
3. Install `deploy/forge/post-receive` as a global hook (`<gitea data>/git/hooks/post-receive.d/forge-audit`, mode 0755). Gitea does not log pushes; the hook writes one `forge-audit` syslog line per ref update with `forced=true` when the old tip is not in the new history and `deleted=true` for a deleted branch. It never refuses a push.
4. A visibility change made in the web form shows as `repo_settings_change`. A line `forge-audit event=visibility repo=<owner/name> private=false actor=<user>` from any other tool is read as `visibility_change`.

What the parser reads from the access log, by method, path and status: sign-ins (`POST /user/login`, 303 is success), SSH, GPG and deploy keys, access tokens and OAuth applications, site administration (`/-/admin`, `/api/v1/admin`), webhooks (repository, organization and system hooks), branch protection, collaborators and repository settings. Every other request is `forge.event=access`.

Rules: `forge-key-added`, `forge-token-created`, `forge-admin-change`, `forge-repo-exposure` (visibility, settings, collaborators), `forge-force-push-protected` (force push or deletion of main or master, or a branch protection change), `forge-webhook-change`, `forge-login-failure-burst` (5 in 5 minutes from one address), and `crown-login-new-address`.

## vCenter events

Source id `vcenter`. vCenter's event history (logins, permission changes, VM power, snapshots and consoles, host service changes) is read through the vSphere SOAP API at `<url>/sdk`: `RetrieveServiceContent`, `Login`, then `QueryEvents` for each window since the last pull. A window that comes back full (1000 events) is split in half until it fits; an expired session logs in again once.

1. Create a vCenter account with the built-in Read-only role on the root, propagated. It needs nothing else.
2. Write `user:password` on one line to a root-only file (mode 0600), e.g. `/etc/airgap-secops/vcenter.credentials`. The SOAP API has no API token, so this file holds a password; it is read once at start and never logged.
3. Put vCenter's CA (the VMCA root from `https://<vcenter>/certs/download.zip`) in `ca_file`, unless a local CA already signs vCenter's certificate and the system trusts it.
4. Configure and enable:
   ```
   [crown.vcenter]
   enabled = true
   url = "https://vcsa.example"
   token_file = "/etc/airgap-secops/vcenter.credentials"
   ca_file = "/etc/airgap-secops/vcenter-ca.pem"
   poll_seconds = 60
   ```
5. Set `sensitive_vms` (the vault VM, the airgap-secops server, the forge, Home Assistant).

The parser also reads vpxd's own `Event [..] [vim.event.Type] ..` syslog lines, so vCenter can push its events instead, with no account and no password file: `PUT /api/appliance/logging/forwarding` with `{"cfg_list":[{"hostname":"10.0.10.20","port":5140,"protocol":"TCP"}]}`, or Syslog in the appliance's management page. vCenter then sends every log it has, and starts with the history on its disk. Receive it with a syslog-ng that passes on the event lines alone:

```
source s_vcenter { network(transport("tcp") port(5140) flags(syslog-protocol)); };
filter f_vcenter_event { program("^vpxd") and message("Event \\[[0-9]+\\]"); };
log { source(s_vcenter); filter(f_vcenter_event); destination(d_graylog); };
```

Rules: `vcenter-login-failure-burst`, `vcenter-permission-change`, `vcenter-sensitive-vm-power`, `vcenter-sensitive-vm-snapshot` (a snapshot copies the VM's memory and disks, credentials included), `vcenter-sensitive-vm-console`, `vcenter-host-ssh-enabled` (SSH or the ESXi Shell switched on, or lockdown lifted, through vCenter), and `crown-login-new-address`.

## ESXi syslog

Source id `esxi`. Point each ESXi host at Graylog's syslog input: `esxcli system syslog config set --loghost=udp://graylog.example:514`. Shell commands are logged under the program `shell`; SSH sessions, password failures, lockdown and service changes come from `hostd`, `vobd` and `sshd`.

Rules: `esxi-shell-activity` (an ESXi Shell or SSH session), `esxi-shell-vm-kill` (shell commands that list or stop VMs or open the firewall, the ransomware sequence), `esxi-login-failure-burst`, `esxi-lockdown-disabled`, and the existing `esxi-ssh-enabled`.

## Home Assistant

Source id `homeassistant`.

1. Ship the core log with the program name `homeassistant`. The existing parser reads failed logins (`homeassistant.components.http.ban`); this one adds the ban itself (`ha-ip-banned`).
2. Home Assistant writes nothing to its log when a user is added or an integration loads, but it fires bus events. Add this automation to report them as `ha-audit` lines:
   ```yaml
   alias: ha_audit
   mode: queued
   trigger:
     - platform: event
       event_type: [user_added, user_removed, component_loaded]
   action:
     - service: system_log.write
       data:
         logger: ha_audit
         level: warning
         message: >-
           ha-audit event={{ trigger.event.event_type }}
           user_id={{ trigger.event.data.user_id | default('') }}
           component={{ trigger.event.data.component | default('') }}
           started={{ 'true' if (now() - states.automation.ha_audit.last_changed).total_seconds() > 300 else 'false' }}
   ```
   `started=false` marks the integrations loading while Home Assistant starts, which are not new.
   Without a shipped log, let the same automation send its line with a `shell_command`, and add a `persistent_notification` trigger for the ids `http-login` and `ip-ban`: the notifications carry the address of a failed login or a ban, without the request URL that the log line holds. A `time_pattern` trigger that sends `ha-audit event=alive` every hour keeps the source from looking silent.
3. Home Assistant fires no event when a long-lived access token is created. A forwarder that sees it (for example one that compares the `refresh_token` entries of `.storage/auth` between runs) can report `ha-audit event=token_created name=<user> client_name="<token name>"`; without one, `ha-user-or-token-added` sees new users only.

Rules: `ha-user-or-token-added`, `ha-integration-added`, `ha-ip-banned`, and the existing `ha-login-failure-burst`.

## Cloudflare

Source id `cloudflare`. Two streams through the Cloudflare API, each with its own cursor: Access authentication requests (`/accounts/{id}/access/logs/access_requests`, up to 1000 a pull, the rest on the next) and the account audit log (`/accounts/{id}/audit_logs`, 100 a page, up to 20 pages a pull).

1. Create an API token scoped to the one account with read permissions only: Access: Audit Logs Read for the Access requests, and Account Settings Read for the account audit log. Nothing with Edit.
2. Write it to a root-only file, e.g. `/etc/airgap-secops/cloudflare.token`.
3. Configure and enable:
   ```
   [crown.cloudflare]
   enabled = true
   account_id = "<32 hex characters>"
   token_file = "/etc/airgap-secops/cloudflare.token"
   poll_seconds = 300
   ```
   This is the one connector that leaves the estate: it calls `api.cloudflare.com` over HTTPS and nothing else. It waits two minutes behind real time so late records are not skipped.

Audit records are classed by resource and action: `tunnel_change`, `dns_change`, `access_policy_change` (Access applications, policies, groups, identity providers, service tokens), `firewall_change` (WAF and firewall rules), `account_change` (members, roles, tokens, logins) and `other_change`.

Rules: `cloudflare-access-denied-burst` (5 denials from one address in 15 minutes), `cloudflare-access-policy-change`, `cloudflare-tunnel-change`, `cloudflare-dns-change`, and `crown-login-new-address` for Access logins.

## Linux hosts

Source id `linux`, made of the `sshd`, `sudo`, `pam`, `account` and `edr.auth` kinds. Every server ships its journal with `deploy/logship/setup.sh`; the endpoint agent (`deploy/agent/`) reports file changes.

The existing rules cover sshd and sudo. This adds:

- PAM failures and sessions for services other than sshd, sudo and su (console logins, cockpit, FTP): `linux-pam-failure-burst`.
- pam_faillock lockouts: `linux-account-locked`.
- `systemctl enable` (its "Created symlink" line) as `action=service_enabled`.
- `linux-crown-host-key-or-unit` (critical): an `authorized_keys` write, a new unit file, or an enabled service on a host in `crown_hosts`. The key and unit-file events come from the endpoint agent, so its policy's `fim.paths` must include `/root/.ssh`, `/home/*/.ssh` and `/etc/systemd/system`.
