# Airgap SecOps

Airgap SecOps is a self-hosted security console that brings logs, endpoint activity and network traffic together so you can trace an alert from its first event to the response.

[Download the installers](https://github.com/heidrickla/airgap-secops/releases/tag/v0.3.0) · [Setup guide](docs/SETUP.md) · [Console tour](docs/SCREENSHOTS.md)

![Overview with open incidents, incoming events, recent alerts and the accounts and hosts at highest risk](docs/shots/overview.png)

## Install on one Linux server

Start with an x86-64 server running systemd and glibc 2.35 or newer. The package includes the server, web console, detection rules, playbooks and the agent and sensor programs for your other computers. You can sign in locally and search events without a cloud account, identity provider or Graylog.

Download the package and checksum for your system into the same folder. Run the command in that folder. It verifies the download before installing.

| System | Package | Checksum |
| --- | --- | --- |
| Arch Linux | [Download .pkg.tar.zst](https://github.com/heidrickla/airgap-secops/releases/download/v0.3.0/airgap-secops-0.3.0-1-x86_64.pkg.tar.zst) | [SHA-256](https://github.com/heidrickla/airgap-secops/releases/download/v0.3.0/airgap-secops-0.3.0-1-x86_64.pkg.tar.zst.sha256) |
| Debian 13 or Ubuntu 24.04 | [Download .deb](https://github.com/heidrickla/airgap-secops/releases/download/v0.3.0/airgap-secops_0.3.0-1_amd64.deb) | [SHA-256](https://github.com/heidrickla/airgap-secops/releases/download/v0.3.0/airgap-secops_0.3.0-1_amd64.deb.sha256) |

### Arch Linux

```bash
pkg=airgap-secops-0.3.0-1-x86_64.pkg.tar.zst
sha256sum -c "$pkg.sha256" && sudo pacman -U "./$pkg"
```

### Debian or Ubuntu

```bash
pkg=airgap-secops_0.3.0-1_amd64.deb
sha256sum -c "$pkg.sha256" && sudo apt install "./$pkg"
```

### First sign-in

```bash
sudo airgap-secops setup
```

Enter the address you use to reach the server and choose a local administrator. Setup can generate an HTTPS certificate or use yours. It creates the service account and folders, sets permissions and checks the running console. The defaults keep 30 days of events and accept logs only from the server itself.

Open the printed URL. If you generated a certificate, compare its SHA-256 fingerprint in your browser with the one in the terminal before signing in. Run `sudo airgap-secops setup --check` to see the URL, fingerprint and service status again.

Already running SecOps? Follow the [upgrade instructions](docs/SETUP.md#upgrades-and-recovery) for your installation method.

## Find your first event

In Sources, choose Copy command under Test a log source. Run it in the server terminal, wait a few seconds and choose View syslog events. Search should show `First SecOps event`. If the test command is missing, use `sudo airgap-secops setup --inputs` to enable local syslog over TCP on a free port such as `127.0.0.1:1514`.

![Sources on a new Ubuntu server with four local listeners and one received syslog event](docs/shots/setup-sources.png)

[Download the one-page guide](https://github.com/heidrickla/airgap-secops/releases/download/v0.3.0/Airgap-SecOps-setup.pdf) for the installation commands and first sign-in check.

## Add a computer

1. In the console, open Endpoints and choose Windows, Linux or Network sensor under Add a computer.
2. Copy the command and paste it on that computer: into PowerShell opened as administrator on Windows, into a terminal on Linux.
3. Choose Create a token in the console and paste the token when the computer asks for it.

![The Add a computer card with the command for Linux and the button that creates a token](docs/shots/add-computer.png)

The command checks the program's SHA-256 before running it. The installer tests the connection to the server, lists its changes and asks before making them. The computer then appears under Agents. A network sensor runs on a Linux computer connected to a mirror port of your switch, and also asks which interface to listen on.

To remove it, run `sudo airgap-agent uninstall` or `sudo airgap-sensor uninstall`. On Windows, run `& "C:\Program Files\airgap-agent\airgap-agent.exe" uninstall` in PowerShell as administrator. The [setup guide](docs/SETUP.md#4-add-computers) covers changes, upgrades and unattended installs.

## Investigate failed sign-ins

Once you collect authentication logs, run this query in Search. Each row shows a source address, its failed attempts and the number of distinct users involved.

```text
action=login_failure | stats count, dc(user) as users by src_ip | sort -count
```

Save a search as a dashboard panel to follow changes over time. The sample dashboard shows when failures rose and which addresses contributed most. To explore the sample data without installing the server, run `node tests/ui/mock-server.mjs` from a checkout with Node.js 24. Open `http://127.0.0.1:8099` and sign in as `analyst` with the demo password `mock`.

![SSH activity dashboard with failed logins over time, source addresses and event types](docs/shots/dashboards.png)

## From detection to response

- Collect syslog, GELF and HTTP events or pull from Graylog. Use the Windows and Linux agents to follow process trees. Search Windows event logs and Sysmon records or hunt across Linux hosts.
- Review alerts from 98 built-in detection rules, import Sigma rules and validate MITRE ATT&CK coverage. Test rules against stored events. Use learned baselines and filters to reduce repeated alerts.
- Follow related accounts and machines through an incident timeline. Inspect DNS, network flows and the [traffic map](docs/SCREENSHOTS.md#network) with local IP geolocation. Check indicators against optional threat feeds, search past events for a new match or exchange data through TAXII and MISP.
- Use six built-in playbooks or build your own with approval steps. Review a proposed action before isolating an endpoint or blocking traffic through UniFi. Send email or [Home Assistant notifications](docs/API.md#home-assistant-notifications).
- Get alerts when someone touches a decoy or uses a honeytoken. Verify sealed event history and signed audit checkpoints. Optional components include a local AI analyst and staged, signed appliance updates.

## Documentation

[Feature guide](docs/FEATURES.md) · [Deployment](deploy/README.md) · [API](docs/API.md) · [Architecture](docs/DESIGN.md) · [Data integrity](docs/INTEGRITY.md)

[Build from source](docs/SETUP.md#building-from-source) · [Development and contributing](docs/development.md) · [MIT license](LICENSE)
