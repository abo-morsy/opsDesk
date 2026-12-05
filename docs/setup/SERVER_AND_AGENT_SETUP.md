# Server & Standalone Remote Agent Setup

## 1. Server Setup (IT Support PC)

### Prerequisites
- **OpenJDK / Java 21 LTS** (64-bit)
- `h2.jar` (included in repository root)

### Option A: Local Development Mode (HTTP)
```bat
run_project.bat
```
Or manually:
```bat
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java
java -Dopsdesk.dev.insecureHttp=true -cp ".;h2.jar;remote-agent" EnterpriseWebServer
```

### Option B: LAN / Production Mode (HTTPS + WSS)
1. Generate a PKCS12 server keystore (`opsdesk.p12`) with a SAN matching your server LAN IP (e.g., `192.168.1.3`):
   ```bat
   keytool -genkeypair -alias opsdesk -keyalg RSA -keysize 2048 ^
     -storetype PKCS12 -keystore opsdesk.p12 ^
     -dname "CN=OpsDesk-Server, OU=IT, O=OpsDesk, C=EG" ^
     -ext "SAN=dns:localhost,ip:127.0.0.1,ip:192.168.1.3" -validity 365
   ```
2. Export **only** the public X.509 certificate and build an employee TrustStore:
   ```bat
   keytool -exportcert -alias opsdesk -keystore opsdesk.p12 -rfc -file opsdesk-server.cer
   keytool -importcert -noprompt -alias opsdesk-server -file opsdesk-server.cer ^
     -keystore opsdesk-truststore.p12 -storetype PKCS12
   ```
3. Start the server with TLS configured:
   ```bat
   set OPSDESK_KEYSTORE_PATH=opsdesk.p12
   set OPSDESK_KEYSTORE_PASS=<YOUR_KEYSTORE_PASSWORD>
   java -cp ".;h2.jar;remote-agent" EnterpriseWebServer
   ```
4. Allow inbound TCP `8080` (HTTPS) and `8443` (WSS) in Windows Firewall.

---

## 2. Standalone Remote Agent Deployment (`deployment/OpsDesk-Agent/`)

### Building the Agent JAR
```powershell
$buildDir = Join-Path $env:TEMP "opsdesk_agent_build"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
javac --release 21 -d $buildDir remote-agent\*.java
jar --create --file "deployment\OpsDesk-Agent\lib\opsdesk-agent.jar" --main-class=RemoteAgentMain -C $buildDir .
Remove-Item -Recurse -Force $buildDir
```

### Deploying to an Employee PC
1. Copy `deployment/OpsDesk-Agent/` to the employee PC (e.g., `C:\OpsDesk-Agent`).
2. Copy `opsdesk-truststore.p12` (public certificate only — **never** `opsdesk.p12`) to `C:\OpsDesk-Agent\certs\opsdesk-truststore.p12`.
3. Verify `config/agent.properties` (`serverHost=192.168.1.3`, `httpsPort=8080`, `wsPort=8443`, `devInsecure=false`).
4. Generate a single-use 5-minute enrollment token in the OpsDesk web portal under **Remote Support**.
5. Enroll and start:
   ```bat
   start-agent.bat --enroll <ENROLLMENT_TOKEN>
   ```
   Enter the TrustStore password when prompted (or set `OPSDESK_TRUSTSTORE_PASS` in your local session).
