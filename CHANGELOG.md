# Changelog

## Unreleased

### Added

- A beacon alert names the server it goes to when a DNS answer to the same computer confirms the TLS server name, and a suppression can match that name with `server_name`. A cloud service that keeps changing its addresses needs one suppression instead of a list. A name a client merely claims is shown as unconfirmed and never matches.

### Changed

- Unrelated alerts no longer pile up in one incident. A shared process name or a built-in account such as root no longer joins two alerts, and `shared_entities` under `[noise]` in config.toml names the systems everything talks to, which no longer do either.

### Fixed

- A sign-in to Vaultwarden with an API key now counts as a sign-in, so one outside the broker alerts. `broker_addresses` under `[crown]` in config.toml names the address the broker comes from when Vaultwarden runs in a container.
- A computer starting up no longer raises "Audit logging stopped or logs cleared". Turning auditing off on a running system still does.
- The Overview and Sources pages no longer fail now and then while the event store merges its files.
- "Regular connections look like a beacon" now measures the real interval of a client that keeps its source port. Such traffic, however irregular, was reported as a steady beacon about every 31 to 36 minutes. A connection open for hours no longer looks like one either.
- Broadcasts and multicast no longer count as external destinations.
- A process name or a built-in account such as root no longer gathers risk from every host into one "Risk threshold exceeded" alert. The hosts still do.
- One rule that keeps firing on one system no longer adds up to a "Risk threshold exceeded" alert by itself: each repeat counts half as much. Different findings on one system still add up in full.
- Closing an incident as benign or as a false positive now takes its findings out of the risk scores, and reopening it puts them back. The entity page lists the findings behind a score and marks the explained ones. Findings of a true positive keep counting.

## 0.3.0 (2026-12-22)

Add Windows and Linux computers and network sensors to the console with one command each.

To install for the first time, download the package for your system with its `.sha256` file and follow the [setup guide](https://github.com/heidrickla/airgap-secops/blob/v0.3.0/docs/SETUP.md). `Airgap-SecOps-setup.pdf` has the same steps on one page.

### Before you upgrade

- Install the new package, then restart the service and check it with the [upgrade instructions](https://github.com/heidrickla/airgap-secops/blob/v0.3.0/docs/SETUP.md#upgrades-and-recovery). Accounts, settings, keys and events are kept.
- When you renew a certificate that Airgap SecOps made itself, the new one has a new CA, and the computers you have added stop trusting the server. Paste a new install command from Endpoints on every one of them. They keep their identity and need no token.
- `deploy/agent/install.sh`, `deploy/sensor/install.sh` and `deploy/agent-windows/install.ps1` and `uninstall.ps1` are replaced by the commands below, and the `AIRGAP_ENROLL_TOKEN` environment variable is no longer read.

### Added

- Endpoints has an Add a computer card with a command for Windows, Linux or a network sensor. The command downloads the program from your server and checks its SHA-256 before running it. The server's package carries the programs for x86-64 and arm64 Linux and x86-64 Windows.
- `airgap-agent install` tests the server's address and certificate, asks for the enrollment token at a hidden prompt, says in one sentence what is wrong, and puts everything back when a step fails. `airgap-agent uninstall` leaves nothing running.
- `airgap-sensor setup` lists the interfaces to listen on and enrolls the sensor with its own identity in place of the shared ingest token. The sensor appears under Endpoints. A sensor configured with the ingest token keeps working.
- Every connection prefers the post-quantum key exchange X25519MLKEM768 and falls back to classical key exchange with systems that lack it.
- `deploy/logship/setup.sh` ships the journal of Debian and Ubuntu hosts through rsyslog.

### Fixed

- The hardened Arch appliances no longer fill their firewall log with broadcast packets, or a sensor's log with martian packets from its mirror port.
- Wasmtime is updated to 48.0.12, which fixes RUSTSEC-2026-0691, RUSTSEC-2026-0692 and RUSTSEC-2026-0693 in YARA scanning.
