# OpsDesk Agent TrustStore Directory

Place **only** the public server certificate TrustStore here (default path: `certs/opsdesk-truststore.p12`).

**SECURITY WARNING:**
- NEVER copy `opsdesk.p12` (the server's private keystore) to this directory or to an employee PC.
- NEVER store the TrustStore password inside `config/agent.properties` or any file in this package.

## Creating `opsdesk-truststore.p12` on the IT Support Server (192.168.1.3)

Export only the public X.509 certificate from the server keystore, then import it into a new TrustStore:

```bat
keytool -exportcert -alias opsdesk -keystore opsdesk.p12 -rfc -file opsdesk-server.cer
keytool -importcert -noprompt -alias opsdesk-server -file opsdesk-server.cer -keystore opsdesk-truststore.p12 -storetype PKCS12
```

Copy `opsdesk-truststore.p12` to `deployment\OpsDesk-Agent\certs\opsdesk-truststore.p12` on the employee PC.
Set the TrustStore password locally on the employee PC using the `OPSDESK_TRUSTSTORE_PASS` environment variable (or enter it when prompted by `start-agent.bat`).
