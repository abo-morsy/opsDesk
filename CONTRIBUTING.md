# Contributing to OpsDesk

Thank you for your interest in contributing to OpsDesk!

## Development Prerequisites

- **Java 21 LTS** (OpenJDK 21 or Eclipse Temurin 21)
- **H2 Database JAR** (`h2.jar` included in repository root)
- Windows 10/11 (required for Windows DPAPI credential store tests in `AgentCredentialStore`)

## Local Build & Test Workflow

1. Compile all sources and tests into a temporary build directory:
   ```powershell
   $buildDir = Join-Path $env:TEMP "opsdesk_build"
   New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
   javac --release 21 -cp ".;h2.jar;remote-agent" -d $buildDir *.java remote-agent\*.java tests\*.java
   ```
2. Run the automated verification suites before submitting a pull request:
   - `Phase1AuthTest`, `Phase121ApiAuthTest`, `Phase122RbacTest`, `Phase13SecurityHardeningTest`
   - `Phase2RemoteCommunicationTest`, `Phase3ScreenStreamingTest`, `Phase4RemoteInputTest`, `Phase5IntegrationTest`
   - `StandaloneAgentPackageTest`

## Coding & Security Guidelines

- Keep all server and agent code dependency-free beyond standard **Java 21 SE** and `h2.jar`.
- Never weaken authentication, RBAC, CSRF, TLS validation, or employee consent checks.
- Never commit keystores (`*.p12`, `*.jks`), private keys, `.env` files, database files (`*.mv.db`), or compiled `.class` files.
- Preserve existing API contracts unless explicitly coordinated with tests and documentation.

## Pull Request Process

1. Create a feature or fix branch from `main`.
2. Ensure all relevant test suites pass locally.
3. Update documentation in `README.md` or `docs/` if behavior or configuration changes.
4. Open a Pull Request using the repository template.
