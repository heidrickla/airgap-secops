# Automated patching

Patching covers three things: the Arch OS on every appliance (the secops server, the Graylog server and the sensors), the airgap-secops application (server, sensor, UI, rules, playbooks), and the endpoint agents. Everything moves through rollout rings on the Updates page, in this order: a canary sensor, the other sensors, Graylog, the endpoint agents, and the server last.

The server never patches anything as root. Each appliance runs a root-owned helper, `airgap-update`, from a systemd timer. It checks in with the server, learns the target its ring is released to, applies it, checks the box, and reports every step back. On the server's own box the helper also takes request files (patch now, self-update) through a systemd path unit; a request is a small JSON file of a fixed shape, owned by the server's user, and nothing in it is ever run as a command.

Rollback never depends on VM snapshots: OS rollbacks move the archive pin back and downgrade with `pacman -Suu` from the package cache, a new kernel that does not come up is undone by systemd-boot's boot counting, and the server's self-update restores its own binary, UI and database backup.

## 1. The release key

Bundles are signed with one Ed25519 key. Each box pins the public half and refuses any bundle the key did not sign. No certificate authority is involved: a CA would let anyone it issues a code-signing certificate to push code to every box.

The private key can live on a separate signing host that signs only an airgap-secops bundle manifest naming this key, so no person or build host sees it. `build-bundle.sh --broker` sends the manifest there over SSH (see step 3). The public half is [`release.pub`](release.pub); replace it with your own before you build bundles.

Without a signing host, make a key pair on a machine you trust and keep the private key off the network and outside the repository:

```sh
airgap-bundle keygen --private /media/release-key/release.key --public release.pub
```

The private key is written with mode 0600; `build-bundle.sh` refuses a key path inside the repository. The key id (the first 8 bytes of the public key's sha256, in hex) is printed and shown on the Updates page.

To check a release, people need the public key, not the private one. Publish `release.pub` and its key id in more than one place you control (this repository, the release notes) so a changed copy stands out, and check `airgap-bundle verify --public release.pub <bundle>`. The installer pins the key at install time; from then on each box trusts that key alone.

If the private key is lost or leaks, make a new pair and pin the new public key on every box again (step 2). Every box keeps refusing bundles signed by any key but the one pinned on it.

## 2. Pin the public key on every box

The public key is pinned at install and checked on every bundle; there is no setting that turns the check off, and a config file that tries (`verify = false`) does not load.

- Server: `updates.public_key_file` in `/etc/airgap-secops/config.toml` (`/etc/airgap-secops/release.pub`).
- Every appliance: `release.public_key_file` in `/etc/airgap-update/config.toml`, installed by `deploy/update/install.sh`.
- Endpoint agents: `update.public_key_file` in `/etc/airgap-agent/agent.toml` (`/etc/airgap-agent/release.pub`). An agent without a key ignores update offers.

## 3. Install the helper on each appliance

Make one appliance token (any long random value, for example `head -c 32 /dev/urandom | base64`) and keep it in a root-only file. The server reads it from `updates.appliance_token_file`; every helper presents it.

```sh
# from a checkout on the box, as root
deploy/update/install.sh target/release/airgap-update my-config.toml release.pub appliance.token ca.pem
```

Start from `deploy/update/config.toml`: set `role` (`server`, `graylog` or `sensor`), the server URL and the CA. OS patching is off until `os.enabled = true`; it needs the Arch Linux Archive (`os.archive_url`, which can point at an internal copy) and the Arch news feed (`os.news_url`, which can be a `file:` path to a copy dropped on the box). Those are the helper's only outside calls.

New boxes from `deploy/arch/install.sh` start pinned to a dated snapshot (`--snapshot YYYY-MM-DD`, yesterday by default) and with boot counting ready (the `arch-hardened*` loader default, entry sort keys and `panic=10`). On boxes installed before this, the helper rewrites the loader default and the entry's sort key the first time it keeps a fallback kernel.

## 4. Choose the canary and the windows

The canary is one sensor that takes every update first. By default it is the first sensor by name; choose it under Ring settings on the Updates page. Pick a sensor whose loss for a day would hurt least, and that sees typical traffic, so a broken update shows up as a drop in its event rate.

Each ring runs `automatic`, waits for an `approve`, or is `paused`. The defaults are automatic for the canary, the sensors and the agents, and approve for Graylog and the server. A ring is released only after the ring before it has soaked (24 hours for OS updates, 2 hours for application updates by default) with no failed or rolled-back member, no crash, no missing check-in, no drop in a sensor's event rate, no rise in error-level events, and no new alert on its members. Any failure halts the whole rollout and raises an alert with a `patching-` rule id; it stays halted until someone retries or cancels it.

Reboots happen only inside each box's window, 03:00 to 05:00 local time by default (`[window]`), and only when the kernel, systemd or glibc changed. `stagger_minutes` spreads boxes across the first half of the window by name, so they do not all reboot at once. Patch now, with the box's name typed back, skips the window and the ring for one box.

## 5. Build and load a release

On the build host, signing on a signing host over SSH:

```sh
deploy/update/build-bundle.sh --broker --out dist/ --min-server 0.1.0
```

`--broker` runs `airgap-bundle build --signer ssh ... "$SIGN_SSH_HOST" "$SIGN_COMMAND" --public deploy/update/release.pub` (defaults `signer` and `release.sign {}`, where `{}` stands for the manifest): only the manifest goes to the signing host, and its signature must verify with `release.pub` before the bundle is written. With a key file instead, use `--key /media/release-key/release.key`.

This builds the release binaries and writes `dist/airgap-secops-<version>.agb`: a manifest (version, every file's sha256, the oldest versions it may update from, the schema migrations it runs) signed with Ed25519, then the files. Check one with `airgap-bundle verify --public release.pub <file>`.

Load it on the server in one of three ways; each is verified (signature, then every file's sha256) before anything else happens:

- upload it on the Updates page;
- drop it in the inbox folder (`updates.inbox`, `/srv/airgap-secops/updates/inbox`), from USB or scp; refused files move to `inbox/refused/`;
- optionally, set `updates.fetch_url` to an internal HTTPS mirror. This is off by default; it is the only way the server itself reaches out for releases.

Then start an application rollout from the bundle. A version older than the one installed is refused unless the rollout is marked as a rollback.

## What happens on a box

OS update: check the Arch news for items needing manual intervention published between the current and the target snapshot (any found holds the box, raises an alert with the title and link, and waits for someone to acknowledge it on the Updates page; nothing past it is applied automatically); pre-flight (free space on `/` and `/var`, the pacman lock, `pacman -Qkk` on the core packages, the keyring updated first); pin the new snapshot and `pacman -Syu`; keep three package versions with `paccache`; post-flight (SSH, nftables, AppArmor, the hardening sysctls, time sync, and per role the server's health endpoint and store, Graylog's API and ingest, or the sensor still sending). If anything fails, the pin moves back and `pacman -Suu` downgrades. When a reboot is needed, the previous kernel is kept as a fallback boot entry and the new entry gets two tries; the boot health gate (`airgap-boot-health.service`, required by `boot-complete.target`) blesses the boot only when post-flight passes again, so systemd-boot falls back to the previous kernel otherwise, and the helper then rolls the packages back. The helper adds `panic=10` to the kept fallback entry's kernel options when they set no `panic=`, so a kernel panic reboots and spends a try, and `airgap-boot-health.service` is also wanted by `multi-user.target`, so the gate runs on the fallback entry, which has no boot counter.

Server self-update: checkpoint, a dated SQLite backup (`VACUUM INTO`, checked with `quick_check`), stop, swap the binary, UI, rules and playbooks with the old ones kept, run the schema migrations, start, health check; on any failure the old binary, trees and database come back and the old version starts.

Sensors and agents: fetch the signed manifest from the server over the existing TLS connection, check it against the pinned key and the downgrade rule, fetch the one binary they need and check its sha256, run it with `--version`, swap it in with the previous binary kept, restart, and report. A new binary that does not prove healthy within `health_minutes` (10 by default), or keeps crashing, is put back by itself.
