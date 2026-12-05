# OpsDesk — Deployment & Security Configuration Guide

## 1. Configuring HTTPS & WSS on the Server (IT Support PC)

Generate a PKCS12 keystore containing a Subject Alternative Name (SAN) matching the server's LAN IP (for example `192.168.1.3`):

```bat
keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 ^
  -storetype PKCS12 -keystore opsdesk.p12 ^
  -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" ^
  -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.3" -validity 365
```

Start the OpsDesk server with TLS enabled (never commit `opsdesk.p12` or its password to Git):

```bat
set OPSDESK_KEYSTORE_PATH=opsdesk.p12
set OPSDESK_KEYSTORE_PASS=<YOUR_KEYSTORE_PASSWORD>
java -cp ".;h2.jar;remote-agent" EnterpriseWebServer
```

Ensure Windows Firewall allows inbound TCP `8080` (HTTPS) and `8443` (WSS) from the LAN subnet.

---

## 2. Creating the Employee TrustStore (Public Certificate Only)

On the IT Support PC, export **only** the public X.509 certificate and import it into a client TrustStore:

```bat
keytool -exportcert -alias opsdesk -keystore opsdesk.p12 -rfc -file opsdesk-server.cer
keytool -importcert -noprompt -alias opsdesk-server -file opsdesk-server.cer ^
  -keystore opsdesk-truststore.p12 -storetype PKCS12
```

Copy `opsdesk-truststore.p12` to `deployment\OpsDesk-Agent\certs\opsdesk-truststore.p12` on the employee PC.
**Never** copy `opsdesk.p12` to any employee workstation.

---

## 3. Building the Standalone Remote Agent Package

```powershell
$buildDir = Join-Path $env:TEMP "opsdesk_agent_build"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
javac --release 21 -d $buildDir remote-agent\*.java
jar --create --file "deployment\OpsDesk-Agent\lib\opsdesk-agent.jar" --main-class=RemoteAgentMain -C $buildDir .
Remove-Item -Recurse -Force $buildDir
```

---

## 4. Security Controls Summary

- **Authentication & Sessions:** Cookie-only `OPSDESK_SESSION` (`HttpOnly`, `SameSite=Lax`), `30`-minute TTL, `X-CSRF-Token` required on all state-changing API requests.
- **RBAC:** Public `/api/register` always creates `Employee` accounts; `IT_Support` privileges are restricted server-side.
- **Remote Support Consent:** Screen viewing and mouse/keyboard control use separate, explicit employee consent workflows; control expires automatically and releases all held keys on disconnect/revocation.
- **Agent Credential Storage:** Enrollment tokens are single-use (`5`-minute TTL). Resulting `agentToken` credentials are protected at rest with Windows DPAPI (`CurrentUser`).
