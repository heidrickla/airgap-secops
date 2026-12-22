# Development

Building, testing and changing airgap-secops.

## Build

```bash
cargo build --release
```

The toolchain is Rust 1.100.1 with the 2024 edition, pinned in `rust-toolchain.toml`. SQLite (bundled), zstd, ring and AWS-LC are compiled from source, so a C compiler is the only system requirement. The repository is a Cargo workspace; each crate in `crates/` has one job, described in [DESIGN.md](DESIGN.md#modules-and-their-contracts).

| Crate | Holds |
|---|---|
| `secops-core` | Shared types: events, entities, alerts, incidents, the agent wire types |
| `secops-store`, `secops-query` | Day-partitioned event storage and the pipe query language |
| `secops-ingest`, `secops-winlog` | Listeners, parsers and the pipeline; Windows event mapping |
| `secops-detect`, `secops-sigma` | YAML rules, risk, baselines; the Sigma importer |
| `secops-case`, `secops-playbook`, `secops-filter`, `secops-notify` | Incidents, playbooks, noise filters, email alerting |
| `secops-edr`, `secops-ndr`, `secops-hunt`, `secops-emulate`, `secops-validate` | Endpoint and network telemetry, fleet hunting, detection validation |
| `secops-intel`, `secops-geo`, `secops-crown`, `secops-deceive` | Threat intelligence, geolocation, high-value log sources, decoys |
| `secops-contain`, `secops-analyst`, `secops-integrity`, `secops-update` | UniFi containment, the local AI analyst, tamper evidence, patching |
| `secops-tls` | The TLS provider every connection shares: AWS-LC, preferring X25519MLKEM768 |
| `secops-enroll` | How a computer joins a server and stays signed in: the transport, the identity and the guided install that `airgap-agent` and `airgap-sensor` share |
| `secops-server`, `secops-agent` | The `airgap-secops` server with its HTTP API; the `airgap-agent` binary |
| `vendor/guided-setup` | A copy of the setup library for systemd hosts; `vendor.sh check` in it proves the copy unchanged |

The `airgap-sensor` binary is built from `secops-ndr`, and `airgap-update` and `airgap-bundle` from `secops-update` with its `helper` feature. The web UI is static files in `ui/` with no build step.

## Build the Linux packages

Build from the root of a clean Git checkout. The server's package carries the agent and sensor for every kind of computer it can add, so `packaging/build.sh` builds six programs. It needs cargo-zigbuild with Zig, nasm and the `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-gnu` targets. It maps the home, checkout and target directories to neutral paths, which `packaging/debian.sh` checks along with each program's version, processor and glibc. The packager uses `git ls-files` to include only versioned UI, rules and playbooks, and needs binutils and dpkg.

```bash
rustup target add aarch64-unknown-linux-gnu x86_64-pc-windows-gnu
packaging/build.sh dist/programs
packaging/debian.sh dist/programs dist
```

To build the Arch package, bring the Debian package, its adjacent checksum and the packaging script to an Arch environment with base-devel. Run as an ordinary user.

```bash
bash packaging/arch.sh dist/airgap-secops_0.3.0-1_amd64.deb dist
(cd dist && sha256sum -c ./*.sha256)
```

`packaging/guide.sh dist` prints the one-page setup guide from `packaging/guide.html` with Chrome, and `packaging/notices.sh dist` lists the crates in the programs with their license texts.

The Arch build checks the Debian package and reuses its server, service and static files. Both installers leave setup to the person at the terminal. Before distribution, follow [SETUP.md](SETUP.md) on clean hosts. Cancel once and check there is no configuration. Then finish setup, sign in, send the Sources test event, look it up in Search, reboot and run `sudo airgap-secops setup --check`. Repeat setup and verify the certificate, integrity key, settings and event survive.

## Release

1. Set the version in `Cargo.toml` and run `cargo update --workspace`. Set it in the package names and download links in `README.md`, `docs/SETUP.md` and this page.
2. Give the version a dated section in `CHANGELOG.md`. The release notes are that section.
3. Push the tag `v<version>` to GitHub. `.github/workflows/release.yml` builds the packages, the guide and the notices, checks that every file the README links to is among them, and drafts the release.
4. Read the draft and publish it.

## Gates

These four commands are the gates in `gates.toml`:

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
node --test tests/ui/
```

`gates.toml` also lowers their priority and limits clippy and test to two build jobs with `nice -n 19` and `-j 2`. The CI workflow in `.github/workflows/ci.yml` runs the same four over the whole workspace.

## UI tests

`tests/ui/` holds Node tests that need no packages. Most run in Node without a browser. A few drive a real browser: they find `google-chrome`, `chromium` or `chromium-browser` on the path (`which`), start it headless and control it over the DevTools protocol. Without one of those they skip with the message "no chrome installed" and the rest still run.

Node 24 reads `node --test tests/ui/` as a single module, so `tests/ui/index.js` imports every `*.test.mjs` beside it. Running the files by glob (`node --test tests/ui/*.test.mjs`) works too.

## The mock server

`tests/ui/mock-server.mjs` serves `ui/` and answers every route in [API.md](API.md) from in-memory sample data:

```bash
node tests/ui/mock-server.mjs 8099
```

Open http://127.0.0.1:8099 and sign in as `admin`, `analyst` or `viewer` with the password `mock`. The browser tests run against it, and `tests/ui/mock.test.mjs` tests its routes.

## Screenshots

```bash
node tests/ui/shots.mjs docs/shots
```

The script uses Chrome or Chromium to capture the dark theme at 1400 px and checks the same pages at 390 px. It exits with status 1 on a console error or horizontal overflow at either width. The sample email mute appears only on Notifications. If no browser is available, the script prints a message and leaves the existing images alone. The [screenshot gallery](SCREENSHOTS.md) explains how to capture the separate first-run view on a disposable server.

## Detection rules and their tests

Each file in `rules/` is one detection rule. A rule carries its own `tests`: lists of sample events (or, for scheduled rules, query rows) and how many alerts they must raise.

```yaml
tests:
  - name: ten failures from one address
    events:
      - {kind: sshd, action: login_failure, user: bob, src_ip: 203.0.113.9, _repeat: 10}
  - name: failures from many addresses stay quiet
    fires: 0
    events:
      - {kind: sshd, action: login_failure, user: bob, src_ip: 203.0.113.9, _repeat: 5}
```

`fires` defaults to 1. In an event, `_repeat` repeats it, `_step` sets the seconds between repeats and `_after` the seconds since the previous event. Every test runs against a fresh engine holding only that rule.

`crates/secops-detect/tests/shipped_rules.rs` loads every file in `rules/` and checks that rule ids are unique, that each rule has a description of at least 15 words, a risk, and ATT&CK techniques that match the table in `secops-detect`, and that each rule has a positive sample and passes all its tests. Run it alone with:

```bash
cargo test --locked -p secops-detect --test shipped_rules
```

## Commit messages

Commits follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): description`, for example `feat(panel): show the arm state` or `fix(update): reboot on a kernel panic`. The type is `feat`, `fix`, `docs`, `refactor`, `test`, `perf`, `build`, `ci` or `chore`; the scope is the crate or area.
