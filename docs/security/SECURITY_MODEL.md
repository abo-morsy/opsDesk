# OpsDesk Security Model

## 1. Authentication, Sessions & RBAC
- Passwords are hashed using **PBKDF2WithHmacSHA256** (`120,000` iterations, `16`-byte random salt).
- Sessions use `32`-byte `SecureRandom` tokens stored in `OPSDESK_SESSION` cookies (`HttpOnly`, `SameSite=Lax`, `30`-minute TTL).
- All state-changing HTTP requests (`POST`, `PUT`, `PATCH`, `DELETE`) require a valid per-session `X-CSRF-Token`.
- Public registration (`/api/register`) always assigns the `Employee` role; `IT_Support` privileges are strictly enforced server-side via `ApiAuthenticationGuard.protectRoles(...)`.

## 2. Filesystem & Network Hardening
- `StaticFileHandler`, `FileDownloadHandler`, and `FileUploadHandler` canonicalize paths and enforce containment inside their root directories (blocking `../`, encoded traversal, null bytes, and absolute paths).
- H2 Web Console binds to `localhost` only (`8082`, `-properties null`).
- Unconditional wildcard CORS (`*`) is disabled; `Access-Control-Allow-Origin` is emitted only when `opsdesk.cors.origin` explicitly matches the request `Origin`.
- UDP telemetry (`8081`) enforces per-IP rate limiting (`30` packets/sec), `64`-byte payload limit, and strict `PING:<id>` validation.

## 3. Remote Support TLS, Enrollment & Consent
- **Transport:** `HTTPS` (`8080`) and `WSS` (`8443`, `TLSv1.3`/`TLSv1.2`) with RFC 6455 frame/masking/payload-size validation (`1,500,000` bytes max, `30` FPS cap).
- **TrustStore Enforcement:** `ServerConnectionManager` fails fast if a configured TrustStore is missing and rejects untrusted certificates; `RemoteAgentMain` exits with status `1` if `devInsecure=true`.
- **Credential Storage:** Enrollment tokens are single-use (`5`-minute TTL). Enrolled `agentToken` credentials are encrypted at rest using Windows DPAPI (`CurrentUser`) in `AgentCredentialStore`.
- **Dual Consent:** Screen viewing consent and remote mouse/keyboard control consent are separate lifecycles. Disconnecting, revoking a device, or resolving the linked ticket immediately stops streaming, stops control, and releases all held keys (`releaseAllPressedKeys()`).
