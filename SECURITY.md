# Security Policy

## Supported Versions

| Component | Version | Supported |
|---|---|---|
| OpsDesk Server | `main` (Java 21) | Yes |
| Standalone Remote Agent | `1.0.0` (Java 21) | Yes |

## Security Architecture Highlights

- **Authentication & Sessions:** Salted `PBKDF2WithHmacSHA256` (`120,000` iterations), `HttpOnly` / `SameSite=Lax` session cookies (`OPSDESK_SESSION`), and per-session `X-CSRF-Token` validation on state-changing requests.
- **Role-Based Access Control (RBAC):** Server-enforced `Employee` and `IT_Support` roles; public registration always creates `Employee` accounts.
- **Transport Security:** `HTTPS` (`8080`) and `WSS` (`8443`, `TLSv1.3` / `TLSv1.2`) with explicit TrustStore verification in the Remote Agent (`devInsecure=true` is rejected by `RemoteAgentMain`).
- **Consent & Input Control:** Screen viewing and remote mouse/keyboard input require separate, explicit employee approvals; held keys are released automatically on disconnect, revocation, or ticket resolution.
- **Credential Protection:** Single-use `5`-minute enrollment tokens; agent tokens are encrypted at rest via Windows DPAPI (`CurrentUser`).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately to the repository maintainer via GitHub Security Advisories or private contact, including:
- Affected component and file path
- Steps to reproduce
- Potential security impact

We will acknowledge reports and work on a fix before public disclosure.
