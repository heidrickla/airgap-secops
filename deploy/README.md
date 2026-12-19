# Deploying airgap-secops

For a single server, use [Install Airgap SecOps](../docs/SETUP.md). The optional appliance procedure below repartitions its target disk and installs a new operating system. Use it only on a machine you intend to erase.

The appliances are hardened Arch Linux VMs: the airgap-secops server (`secops.example`, role `soc`) keeps 30 days of events; the Graylog server (`graylog.example`) keeps 90 days; sensors watch a mirror port. Every Arch host ships its journal to Graylog, and airgap-secops pulls from Graylog as well as taking syslog, GELF and HTTP directly. Endpoint agents run on the Linux and Windows hosts. The examples use documentation addresses (192.0.2.0/24).

## 1. Install hardened Arch (each appliance)

Boot the Arch ISO with a cloud-init NoCloud seed (volume label `CIDATA`) that puts your SSH key in `/root/.ssh/authorized_keys`, then from the live system:

```bash
./install.sh --host secops --ip 192.0.2.61/24 --gw 192.0.2.1 --dns 192.0.2.1 --disk /dev/sda --user ops --password-file pass --ssh-key-file keys.pub --role soc
```

`--role` is `soc`, `graylog` or `sensor`; `graylog` adds podman. `--snapshot YYYY-MM-DD` picks the Arch Linux Archive date the box is pinned to (yesterday by default); `airgap-update` moves the pin later (step 7). `arch/install.sh` partitions (EFI 1 GiB, root 40 GiB, `/var/log` 20 GiB, `/srv` the rest), installs `linux-hardened`, and runs `arch/harden.sh` in the chroot:

| Area | Set |
|---|---|
| Boot | systemd-boot with lockdown and AppArmor on the command line, boot counting ready |
| System | sysctl hardening, auditd rules, faillock, sudo with a password and I/O logging, a locked root, unused filesystems and buses blacklisted |
| Firewall | nftables, default drop; SSH and the role's ports from private ranges only |
| SSH | keys and the one user, post-quantum key exchange first |

Role ports: `soc` TCP 22, 443, 8443, 1514, 12201 and UDP 514, 12201, 2055 (NetFlow); `graylog` TCP 22, 443, 9000, 1514, 12201, 5044 and UDP 514, 12201; `sensor` TCP 22 only.

Detach the ISOs and reboot.

## 2. Graylog (graylog server)

1. Copy `graylog/` to the server and run `graylog/setup.sh <admin-password-file>` as root. It starts MongoDB 7.0, the Graylog data node and Graylog as podman quadlets, with data under `/srv/graylog`. Stay on MongoDB 7.0: MongoDB 8 refuses kernels 6.19 and newer (SERVER-121912).
2. For HTTPS, put the certificate chain in `/srv/graylog/tls/graylog.crt` and the PKCS#8 key in `/srv/graylog/tls/graylog.key`, both owned by uid 1100, then restart `graylog-server`. It then answers on 443 and 9000.
3. From any machine that trusts the CA, run `graylog/configure.py --url https://graylog.example --admin-pass-file F --token-out T`. It creates the inputs, sets 90-day retention on the default index set, and creates the read-only `airgap-secops` user with a search role. It writes that user's access token to T. The inputs are syslog UDP 514 and TCP 1514, GELF 12201 on UDP and TCP, and Beats 5044.

## 3. Ship journals (every Arch host)

`logship/setup.sh <graylog-host>` as root forwards the journal to Graylog over TCP 1514: through syslog-ng on Arch, where it also adds what the stock AppArmor profile is missing, and through rsyslog on Debian and Ubuntu.

## 4. airgap-secops (secops server)

The systemd unit limits glibc to four allocation arenas for this service and sets the mmap threshold to 1 MiB. This reduces memory retained after indexing bursts and large queries. When upgrading an existing installation, apply the same `Environment` line from `secops/airgap-secops.service`, reload systemd and restart the service. A signed server and UI update leaves the systemd unit in place.

For the usual installation, follow [the setup guide](../docs/SETUP.md). After setup you can add Graylog and integrations to the generated configuration in `/etc/airgap-secops/config.toml`.

For a preconfigured appliance, build with `cargo build --locked --release -p secops-server`. Prepare your own configuration using `secops/config.toml` as a reference. Set the HTTPS chain and private key, the Graylog access token and the HTTP ingest token for the services you use. Store these files in `/etc/airgap-secops` with access restricted to root and the service group. From the checkout root, run `sudo deploy/secops/install.sh target/release/airgap-secops ui /path/to/your/config.toml`. Supplying a third argument replaces the installed configuration and starts the service. Run `sudo /usr/local/bin/airgap-secops setup` to create the first administrator.

Optional sections, each off until set: `[intel] feeds_enabled`, `[sigma]`, `[unifi]`, `[analyst]`, `[notify]`, `[geo]`, `[crown.vcenter]`, `[crown.cloudflare]`, `[deception]`. Their setup is in `docs/API.md` and the feature docs linked from the top-level README.

## 5. Endpoint agents

Create an enrollment token under Endpoints.

- Linux: `agent/install.sh <airgap-agent binary> [agent.toml] [ca.pem] [token file]` as root. Set `server_url` in `agent.toml` (`https://secops.example:8443` in the sample) and give the server's CA. The token is used once and removed after enrollment; on an upgrade, give only the binary.
- Windows: [agent-windows/README.md](agent-windows/README.md).

Binaries put in `<data_dir>/agent-installers/` appear on the Endpoints page with their SHA-256 and an install command.

## 6. Network sensors

`sensor/install.sh <airgap-sensor binary> [config.toml] [ca.pem] [ingest.token]` as root on a `sensor` box. Set `interface` to the SPAN or mirror port (or a bridge leg) and `url` under `[soc]` to the server; the token is the server's ingest token. The service runs as `airgap-sensor` with `CAP_NET_RAW` and `CAP_NET_ADMIN` only.

## 7. Automated patching

The `airgap-update` helper on each appliance, the release key and building bundles: [update/README.md](update/README.md).

## Other log sources

- ESXi: `esxcli system syslog config set --loghost=udp://<graylog>:514`, then `esxcli network firewall ruleset set -r syslog -e true` and `esxcli system syslog reload`.
- UniFi: set the remote syslog server to `<graylog>`, port 514.
- Forge (Gitea or Forgejo): install `forge/post-receive` as a global `post-receive.d` hook so pushes, force pushes and branch deletions reach syslog (docs/CROWN.md, "Forge").
- Crown-jewel sources (vault broker, Vaultwarden, vCenter, Home Assistant, Cloudflare): docs/CROWN.md.
