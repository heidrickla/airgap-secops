# Changelog

## Unreleased

- Add a Windows or Linux computer with one command copied from Endpoints. The server's package carries the agent and sensor programs for x86-64 and arm64 Linux and x86-64 Windows, and offers its own CA certificate.
- `airgap-agent install` tests the server's address and certificate and asks for the enrollment token at a hidden prompt, says in one sentence what is wrong, and puts everything back when a step fails. `airgap-agent uninstall` leaves nothing running.
- `airgap-sensor setup` lists the interfaces to listen on, enrolls the sensor with its own identity in place of the shared ingest token, and shows it under Endpoints. A sensor configured with the ingest token keeps working.
- The scripts `deploy/agent/install.sh`, `deploy/sensor/install.sh` and `deploy/agent-windows/install.ps1` and `uninstall.ps1` are replaced by these commands. The `AIRGAP_ENROLL_TOKEN` environment variable is no longer read.
