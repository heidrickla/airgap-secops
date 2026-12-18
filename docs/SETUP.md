# Install Airgap SecOps

Use a terminal on the Linux server or connect to it over SSH. You need administrator access and an x86-64 system with systemd. The package includes the console, rules and playbooks. You can sign in locally and search your first event without Graylog, a cloud account or any other server.

## 1. Install one package

Put the package and its matching `.sha256` file from a trusted source in the same folder. Open that folder in the terminal. Use the command for your system. If the checksum fails, get a fresh copy before continuing.

### Arch Linux

```bash
pkg=airgap-secops-0.2.0-1-x86_64.pkg.tar.zst
sha256sum -c "$pkg.sha256" && sudo pacman -U "./$pkg"
```

### Debian or Ubuntu

```bash
pkg=airgap-secops_0.2.0-1_amd64.deb
sha256sum -c "$pkg.sha256" && sudo apt install "./$pkg"
```

The packages need glibc 2.35 or newer. If this server is offline, have your distribution's dependencies available locally. Existing installations under `/usr/local` should use the source upgrade instructions below.

## 2. Set up the server

```bash
sudo airgap-secops setup
```

Press Enter to accept a suggestion. You can cancel at the review without applying anything.

1. Enter the name or IP address you will use in your browser. A stable server address such as `192.0.2.10` is the easiest choice. For a name like `secops.example.org`, make sure your computer can resolve it to the server. Use `localhost` only for access from the server itself. Leave the port at 443 if available. Setup suggests 8443 if 443 is busy.
2. Let setup create the HTTPS certificate, which identifies your server to the browser. If you already have one, supply the full paths to its certificate chain and unencrypted private key in PEM format. Setup copies both files. It checks the address, dates and key match.
3. Choose a local administrator name and enter a unique passphrase of at least 15 characters twice. Nothing appears as you type. This is the account you use in the browser.
4. Choose how many days to keep events. The default is 30. Leave remote logging off for your first test. Syslog and GELF are ways to receive log messages from other programs. The default accepts them only on this server.
5. Check the browser address, account, retention period and log ports. Enter `yes` to save. Setup creates the service account, data folders and integrity signing key. It checks the running console and enables it at boot.

## 3. Sign in and see an event

Open the exact URL printed by setup. For a generated certificate, compare its SHA-256 fingerprint in the browser's certificate details with the value in the terminal before signing in. Stop if they differ. Use your own trusted certificate if your browser requires it.

Open Sources, select Copy command under Test a log source, and run that command in the server terminal. It sends one sample message. Wait a few seconds and select View syslog events. Look for `First SecOps event`. If the test is missing, enable the local Syslog TCP input with `sudo airgap-secops setup --inputs`, for example `127.0.0.1:1514`.

## Check or change the installation

| What you want to do | Run on the server |
|---|---|
| Check the service, storage, sign-in page and administrator, or find the URL and fingerprint | `sudo airgap-secops setup --check` |
| Finish interrupted setup or start a stopped service | `sudo airgap-secops setup` |
| Change the address or port, import a replacement certificate or renew a generated one | `sudo airgap-secops setup --https` |
| Change a log address or port, or type `off` to disable an input | `sudo airgap-secops setup --inputs` |
| Reset an administrator's password and end their sessions | `sudo airgap-secops setup --reset-password admin` (replace `admin` with their account name) |
| Read the last 30 service messages | `sudo journalctl -u airgap-secops -n 30 --no-pager` |

The HTTPS and log input commands save the old settings before restarting. If the new service fails verification, setup restores the previous settings. Generated certificates last one year. Run the HTTPS command before expiry and verify the new fingerprint.

When you allow other computers to send logs, SecOps listens on all IPv4 interfaces by default. Restrict access to trusted senders. These inputs have no authentication. The usual ports are TCP 1514 and UDP 514 for syslog, and TCP and UDP 12201 for GELF. Busy inputs are listed as off at first setup. You can choose another port later. Setup leaves the firewall alone. The local check cannot test your browser's name resolution or network access.

## Upgrades and recovery

Keep a protected backup of `/etc/airgap-secops` and `/srv/airgap-secops`, including the original integrity key and event database. For a consistent file copy, stop the service first. Keep private keys out of chat, screenshots and support logs.

For a packaged upgrade, install the new package using its matching checksum, then run these commands when you can briefly interrupt collection.

```bash
sudo systemctl daemon-reload
sudo systemctl restart airgap-secops
sudo airgap-secops setup --check
```

Setup keeps existing accounts and customized settings. It can replace the unchanged deployment example on an unused installation after saving a copy. If configuration is missing but data exists, restore the original configuration and keys before proceeding.

## Building from source

For a source installation, use the Rust toolchain pinned in the checkout and a C compiler. From the repository root run

```bash
cargo build --locked --release -p secops-server
sudo deploy/secops/install.sh target/release/airgap-secops ui
sudo /usr/local/bin/airgap-secops setup
```

This uses `/usr/local`. Repeat the same steps to upgrade a source installation. The install script restarts an already configured service. Keep one installation method per server. For advanced appliance builds and optional integrations, see `deploy/README.md` in the repository.
