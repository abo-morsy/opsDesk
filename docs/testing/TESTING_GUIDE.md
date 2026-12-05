# OpsDesk Testing Guide

## Prerequisites
- **Java 21 LTS** (`javac` and `java` on `PATH`)
- Port `8082` free when running `Phase13SecurityHardeningTest` (stops any dev server on `8082` first)

## Compiling into a Clean Temporary Directory

```powershell
$buildDir = Join-Path $env:TEMP "opsdesk_test_build"
if (Test-Path $buildDir) { Remove-Item -Recurse -Force $buildDir }
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
javac --release 21 -cp ".;h2.jar;remote-agent" -d $buildDir *.java remote-agent\*.java tests\*.java
```

## Running All Test Suites

```powershell
$suites = @(
  "Phase1AuthTest",
  "Phase121ApiAuthTest",
  "Phase122RbacTest",
  "Phase13SecurityHardeningTest",
  "Phase2RemoteCommunicationTest",
  "Phase3ScreenStreamingTest",
  "Phase4RemoteInputTest",
  "Phase5IntegrationTest",
  "StandaloneAgentPackageTest"
)
foreach ($s in $suites) {
  Write-Host "=== Running $s ==="
  java -cp "$buildDir;h2.jar" $s
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
```

## Test Suite Coverage
- **Phase 1 (`Phase1AuthTest`, `Phase121ApiAuthTest`, `Phase122RbacTest`, `Phase13SecurityHardeningTest`):** Password hashing, session cookies, API auth enforcement, RBAC, path traversal, CSRF, and localhost-only H2 console.
- **Phase 2 (`Phase2RemoteCommunicationTest`):** Enrollment, DPAPI/encrypted credential storage, `wss://` relay auth, consent lifecycle, revocation, and audit logging.
- **Phase 3 (`Phase3ScreenStreamingTest`):** Multi-monitor capture, downscaling, frame rate/payload limits, and consent-gated streaming.
- **Phase 4 (`Phase4RemoteInputTest`):** Separate control consent, bounded mouse/keyboard execution, rate limiting, and held-key release on disconnect/revocation.
- **Phase 5 (`Phase5IntegrationTest`):** Ticket-linked remote sessions, ticket resolution auto-disconnect, duplicate-connection race fix, server restart cleanup, and CORS hardening.
- **Standalone Package (`StandaloneAgentPackageTest`):** JAR/config/launcher completeness, missing TrustStore rejection, untrusted cert rejection, `devInsecure=true` rejection, and end-to-end HTTPS/WSS enrollment.
