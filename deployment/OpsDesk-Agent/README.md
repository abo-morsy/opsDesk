# OpsDesk Remote Agent — Standalone Windows Package

Version: `1.0.0`

## Package Contents

- `lib/opsdesk-agent.jar` — Compiled Java 21 Remote Agent (`RemoteAgentMain`)
- `config/agent.properties` — Server host (`192.168.1.3`), HTTPS port (`8080`), WSS port (`8443`), TrustStore path, `devInsecure=false`
- `certs/README.md` — Instructions for generating and placing `certs/opsdesk-truststore.p12`
- `start-agent.bat` — Validated Windows launcher (checks Java 21+, config, TrustStore, and prompts securely for TrustStore password)
- `VERSION` — Package version

No `install-agent.bat` is required: the agent runs directly from this folder without installing Windows services, registry entries, or background autostart.

## Java Requirements

- **OpenJDK / Java 21 LTS** (64-bit) or newer on Windows (`java` on `PATH`).
- Windows PowerShell (built-in) for DPAPI credential protection (`AgentCredentialStore`).

## Transferring to the Employee PC (192.168.1.6)

1. Copy the entire `OpsDesk-Agent` folder to the employee's PC (e.g., `C:\OpsDesk-Agent`).
2. Generate `opsdesk-truststore.p12` from the server's **public** certificate on the IT Support PC (`192.168.1.3`) — see `certs/README.md`.
3. Copy `opsdesk-truststore.p12` into `C:\OpsDesk-Agent\certs\opsdesk-truststore.p12`.
   - **Never** copy `opsdesk.p12` (the server's private keystore) to the employee PC.

## Configuring TrustStore Path and Password

- Default TrustStore path in `config/agent.properties`: `certs/opsdesk-truststore.p12` (override via `OPSDESK_TRUSTSTORE_PATH` if stored elsewhere).
- **Do not** put `truststorePass` in `agent.properties`.
- Either set `$env:OPSDESK_TRUSTSTORE_PASS` in your terminal session or let `start-agent.bat` prompt you securely without echoing characters.

## Enrollment (Single-Use 5-Minute Token)

1. Log in to the OpsDesk web portal (`https://192.168.1.3:8080`) as an authenticated **Employee** or **IT_Support** user.
2. Open **Remote Support** and click **Generate Enrollment Token** (valid for 5 minutes, single-use).
3. Run on the employee PC:
   ```bat
   start-agent.bat --enroll <ENROLLMENT_TOKEN>
   ```
   (Or run `start-agent.bat` and paste the token when prompted.)
4. Once enrolled, the agent stores its device credential encrypted with Windows DPAPI (`data/agent.cred`) and connects over `wss://192.168.1.3:8443`.

## Starting and Stopping the Agent

- **Start:** Double-click `start-agent.bat` or run `start-agent.bat` in Command Prompt / PowerShell.
- **Stop:** Press `Ctrl+C` in the agent console window (triggers graceful disconnect and releases any held input keys).

## Revoking an Enrolled Device

- In the OpsDesk web portal (**Remote Support → Registered Devices**), click **Revoke** next to the device.
- The server immediately terminates active sessions for that device and halts reconnection (`REVOKED`).

## Troubleshooting HTTPS/WSS Connections

- **`Configured TrustStore not found`:** Ensure `certs\opsdesk-truststore.p12` exists.
- **`PKIX path building failed` / certificate error:** Verify `opsdesk-truststore.p12` contains the public certificate matching `192.168.1.3` (including SAN `IP:192.168.1.3` or `DNS` matching `serverHost`).
- **Connection timed out:** Confirm IT Support PC (`192.168.1.3`) Windows Firewall allows inbound TCP `8080` (HTTPS) and `8443` (WSS) from `192.168.1.6`.
- **`Enrollment failed`:** Enrollment tokens expire after 5 minutes and are single-use; generate a fresh token in the portal.
