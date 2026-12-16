# airgap-agent for Windows

The airgap-secops endpoint agent, built for Windows (`airgap-agent.exe`). It speaks the same protocol as the Linux agent (docs/DESIGN-XDR.md): it enrolls with an enrollment token, sends a heartbeat every 30 seconds, ships events in batches and takes response actions from the server. It runs as the `airgap-agent` service under LocalSystem.

The binary is not code-signed. SmartScreen may say it is from an unknown publisher, and Microsoft Defender or another antivirus may flag or quarantine it, because it reads event logs, kills processes and changes firewall rules the way malware does. Check its SHA-256 against the one on the Endpoints page, then allow it by path or hash in your antivirus if it is blocked. Sign it with your own code-signing certificate if your policy requires signed binaries.

## Files

| File | What it is |
|---|---|
| `install.ps1` | Copies the agent to `C:\Program Files\airgap-agent`, writes the configuration and installs the service. |
| `uninstall.ps1` | Removes the service and any isolation rules; `-Purge` also deletes the data folder. |
| `prepare-host.ps1` | Turns on the audit policy, command-line capture, PowerShell logging and log sizes the agent relies on, and installs or updates Sysmon when you give it Sysmon and a configuration. Run by an administrator; the agent never runs it. |
| `agent.toml` | A sample configuration with every setting explained. |

## Build

From Linux, with cargo-zigbuild and the `x86_64-pc-windows-gnu` target:

    cargo zigbuild --release --target x86_64-pc-windows-gnu -p secops-agent

On Windows with the MSVC toolchain: `cargo build --release -p secops-agent`. The result is `target\...\release\airgap-agent.exe`. All Windows code is behind `cfg(windows)`; the Linux build is unchanged.

## Install

1. Prepare the host once: `.\prepare-host.ps1 -WhatIf` lists the changes, then run it without `-WhatIf`. Add `-SysmonExe .\Sysmon64.exe -SysmonConfig <file> -AcceptSysmonEula` to install Sysmon. Sysmon comes from Microsoft Sysinternals under its own license; for a configuration, SwiftOnSecurity's `sysmon-config` or Olaf Hartong's `sysmon-modular` (both MIT) are good starting points. Neither is included here. Group Policy can apply the same settings; the script names each GPO path.
2. On the airgap-secops server, put `airgap-agent.exe` (and the server's CA as `ca.pem`, when its certificate is from a private CA) in `<data_dir>/agent-installers/`. They then appear under Endpoints, Install an agent, with their SHA-256.
3. An admin creates an enrollment token under Endpoints.
4. On the host, in PowerShell run as Administrator, either:
   - paste the command from Install an agent (with the token filled in). It downloads the agent and CA, refuses them unless each SHA-256 matches the page, copies them to `C:\Program Files\airgap-agent`, and runs `airgap-agent.exe install`; or
   - copy the files over yourself and run `.\install.ps1 -Exe .\airgap-agent.exe -ServerUrl https://secops.example:8443 -CaFile .\ca.pem`. It prompts for the token without echoing it.

When the server uses a private CA that Windows does not trust yet, the pasted command turns certificate checks off for its two downloads only and relies on the SHA-256 checks instead. The agent itself trusts only `ca.pem` for its connection to the server.

The token never appears on a command line: Security 4688 and Sysmon 1 record command lines, and the agent sends them to the server. It is passed in the `AIRGAP_ENROLL_TOKEN` environment variable or typed at a prompt, written to `C:\ProgramData\airgap-agent\enroll.token` after that folder is limited to SYSTEM and Administrators, and deleted once the agent has enrolled. PowerShell script block logging does record a pasted command, token included, so give tokens one use and a short lifetime.

`airgap-agent.exe check` prints the channels the agent will collect on this host and which are missing.

## Where things are

| Path | Contents |
|---|---|
| `C:\Program Files\airgap-agent\airgap-agent.exe` | The agent. |
| `C:\ProgramData\airgap-agent\agent.toml` | Configuration. |
| `C:\ProgramData\airgap-agent\ca.pem`, `enroll.token` | Server CA; the token until enrollment. |
| `C:\ProgramData\airgap-agent\state\` | Identity, event buffer, bookmarks per channel, quarantine, isolation state, the process ledger, `agent.log`. |

The whole `C:\ProgramData\airgap-agent` tree is limited to SYSTEM and Administrators (protected DACL, inheritance cut), set by `install` before anything secret is written.

## What it collects

Each channel is read with `EvtSubscribe` and a bookmark saved after the server (or the on-disk buffer) has the batch, so a restart neither loses nor repeats events. A first start begins with new events; set `backfill = true` in `[windows]` to read what the log already holds.

| Channel | Events |
|---|---|
| Security | Logon, logoff and failures, 4648, 4672, 4688 (process creation with command line), 4689, 4697, 4698-4702, account and group changes, 1102, 4719 |
| System | 7045, 7040, 7036, 104 |
| Microsoft-Windows-Sysmon/Operational | All |
| Microsoft-Windows-PowerShell/Operational, Windows PowerShell | 4103, 4104; 400, 600, 800 |
| Microsoft-Windows-Windows Defender/Operational | All |
| Microsoft-Windows-TaskScheduler/Operational, WMI-Activity/Operational, Bits-Client/Operational | All |
| Microsoft-Windows-TerminalServices-* | All |
| Microsoft-Windows-DNS-Client/Operational | All, when enabled |
| Microsoft-Windows-CodeIntegrity/Operational, Microsoft-Windows-AppLocker/* | All |

Sysmon, DNS client and AppLocker may be missing on a host without an error. `channels`, `extra_channels` and `disabled_channels` in `[windows]` change the list, and the policy's `windows` section can add or remove channels for a group of hosts. The heartbeat reports each channel's count as `winlog:<channel>`, which the Endpoints page shows as a rate.

The agent sends each record raw (`edr.winlog`); the server maps it onto the platform's event kinds (`edr.process`, `edr.network`, `edr.auth`, ...) with secops-winlog and keeps the record under `winlog.*`. Winlogbeat and NXLog output reaches the same mapping through HTTP ingest, GELF or syslog.

Inventory reports installed programs (the Uninstall keys, 64- and 32-bit, per machine and per user), the Windows build and the installed updates, for search and investigation. Vulnerability matching uses the CISA KEV catalog and the Arch Linux and Debian trackers, which cover Linux packages.

Canary files are planted in the folders the policy names (`ransomware_paths`, `canary_paths`; `C:\Users` by default), and `ReadDirectoryChangesW` watches them: a canary touched, or a burst of writes and renames under them, raises a detection.

## Response actions

| Action | On Windows |
|---|---|
| kill | `TerminateProcess` on the pid, after checking it is still the process the server meant (start time). Refuses System, Registry, Secure System, Memory Compression, smss, csrss, wininit, winlogon, services, lsass, LsaIso and the agent itself. |
| isolate / release | Windows Firewall rules named `airgap-agent isolation <n>` (one group) that block everything except the airgap-secops server's addresses and port, DNS, DHCP and IPv6 neighbor discovery. The release time is kept in the state folder: the agent lifts the rules on time without the server, and puts them back after a reboot or a manual removal until then. |
| quarantine / restore | Moves the file into `state\quarantine` with its SHA-256; restore puts it back only if the hash still matches and nothing is in the way. |
| collect_file | Uploads one file, up to the policy's limit. |
| triage | A zip of `wevtutil epl` exports of the main logs, persistence (Run keys, services, scheduled tasks, startup folders, WMI subscriptions), processes with command lines, network connections and a summary, shrunk to the size limit by dropping the largest logs. |
| yara_scan | yara-x over the given paths with the policy's rules; no links followed. |
| live | The policy's allowlist, mapped to Windows commands: `ps` is `tasklist /v`, `sockets` is `netstat -ano`, `who` is `query user`, `ip-addr` is `ipconfig /all`, and so on. Commands run from System32 with a cleared environment and a time limit. |
| pcap, emulate, hunt | Answered as failed: the network sensor module, the detection tests and the hunt tables are on the Linux agent. |

## Uninstall

`.\uninstall.ps1` stops and deletes the service, lifts isolation and removes `C:\Program Files\airgap-agent`. `C:\ProgramData\airgap-agent` is kept; `-Purge` deletes it, including quarantined files, for good. Revoke the agent under Endpoints if the host will not come back.

## Scope

- Telemetry comes from the event logs and Sysmon; the agent loads no kernel driver.
- Isolation uses Windows Firewall rules (`netsh advfirewall`).
- Install is by `install.ps1` or the pasted command; there is no MSI.
