# OpsDesk — Phase 4 Report
## Remote Mouse & Keyboard Control

**Repository:** `C:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Real-Device Two-Machine Validation:** Not performed (`LAN VALIDATION PENDING`)  
**Final Status:** `COMPLETE — REMOTE INPUT CONTROL VERIFIED`

---

## 1. Implementation Details

### Separate Control-Consent Lifecycle (`RemoteSupportManager.ControlState`)
Screen viewing consent (`SessionState.ACTIVE`) **never** grants mouse or keyboard control. `RemoteSupportManager` enforces an independent `ControlState` state machine bound to each `RemoteSession`:
- States: `CONTROL_NONE` -> `CONTROL_REQUESTED` -> `CONTROL_AWAITING_CONSENT` -> `CONTROL_APPROVED` -> `CONTROL_ACTIVE` -> terminal (`CONTROL_STOPPED`, `CONTROL_REJECTED`, `CONTROL_EXPIRED`, `CONTROL_REVOKED`).
- Only the assigned `IT_Support` engineer on an `ACTIVE` session can request control (`POST /api/remote/control/request`).
- Only the **owning employee** (`ownerUsername`) can approve or reject control (`POST /api/remote/control/consent`). Cross-user approvals and `IT_Support` self-approvals are rejected with HTTP `403`.
- Control permission expires automatically (`controlExpiresAt`, default 60s consent TTL / 15m active TTL).
- Employee revocation, session disconnect, session expiration, or device revocation immediately transitions control to a terminal state, sends `CONTROL_STOP` over `wss://`, and releases all held keys.

### Bounded Mouse & Keyboard Control (`remote-agent/RemoteInputController.java`)
- **Mouse Operations:** `MOUSE_MOVE`, `MOUSE_CLICK` (`LEFT`, `RIGHT`, `DOUBLE_LEFT`), and `MOUSE_SCROLL` (`wheelAmount` bounded to `[-20, 20]`). Normalized coordinates `[0.0, 1.0]` are validated on both server and agent (`NaN`, `Infinity`, and out-of-range values rejected with `400`) and mapped to the target `GraphicsDevice` monitor bounds.
- **Keyboard Operations:** `KEY_DOWN`, `KEY_UP`, and `TEXT_INPUT` (printable ASCII `0x20..0x7E`, max 64 chars, typed via safe `KeyEvent` actions).
- **Key Whitelisting & Anti-Stuck-Key Protection:** Both `RemoteSupportManager` and `RemoteInputController` enforce `ALLOWED_KEY_CODES` (`A–Z`, `0–9`, `F1–F12`, navigation, modifiers, and basic punctuation). `RemoteInputController` tracks held keys in `pressedKeys` and immediately calls `robot.keyRelease(...)` on every held key when `CONTROL_STOP`, `SESSION_DISCONNECT`, `REVOKED`, WebSocket close/error, or agent shutdown occurs.
- **No Arbitrary Execution:** Zero `Runtime.exec`, `ProcessBuilder`, reflection, shell, or PowerShell execution exists in `RemoteInputController` or the WebSocket protocol.

### Server Rate Limiting & Protocol Extensions
- Extended `wss://` protocol with `CONTROL_REQUEST`, `CONTROL_CONSENT`, `CONTROL_START`, `CONTROL_STOP`, `MOUSE_MOVE`, `MOUSE_CLICK`, `MOUSE_SCROLL`, `KEY_DOWN`, `KEY_UP`, and `TEXT_INPUT`.
- Enforced `MAX_INPUT_EVENTS_PER_SEC = 60` per session (`429 Too Many Requests` on excess).

---

## 2. Exact Files Created & Modified

### Created
1. `remote-agent/RemoteInputController.java` — Bounded `java.awt.Robot` mouse/keyboard executor with `ALLOWED_KEY_CODES` whitelist, monitor coordinate clamping, and `releaseAllPressedKeys()`.
2. `tests/Phase4RemoteInputTest.java` — Automated verification suite covering all 15 Phase 4 requirements.
3. `research/remote-support/phase4-remote-input-control.md` — This report.

### Modified
1. `remote-agent/ServerConnectionManager.java` — Integrated `RemoteInputController`, `CONTROL_REQUEST`/`CONTROL_START`/`CONTROL_STOP` and input frame handling, and immediate `disableControlAndReleaseKeys()` on disconnect/revocation/close/error.
2. `RemoteSupportManager.java` — Added `ControlState`, `requestControl`, `handleControlConsent`, `stopControl`, `dispatchRemoteInput`, control expiration in `purgeExpiredSessions()`, and `controlState` exposure in session/frame responses.
3. `EnterpriseWebServer.java` — Registered `/api/remote/control/request`, `/api/remote/control/consent`, `/api/remote/control/stop`, and `/api/remote/control/input` with `ApiAuthenticationGuard`, RBAC, and CSRF validation.
4. `web/index.html` — Added viewer control toolbar (`Request Control`, `Waiting Approval`, `CONTROL ACTIVE`, `Stop Control`), normalized mouse/wheel/keyboard event forwarding when `CONTROL_ACTIVE`, and employee-side control permission prompt & persistent active banner with `Stop Control Immediately`.

---

## 3. Authorization Rules

| Endpoint | Role / Ownership Rule | Unauth / Unauthorized |
| :--- | :--- | :--- |
| `POST /api/remote/control/request` | Assigned `IT_Support` on `ACTIVE` session only | `401` / `403` |
| `POST /api/remote/control/consent` | Owning `Employee` (`ownerUsername`) only | `401` / `403` |
| `POST /api/remote/control/stop` | Owning `Employee` OR assigned `IT_Support` | `401` / `403` |
| `POST /api/remote/control/input` | Assigned `IT_Support` AND `controlState == CONTROL_ACTIVE` | `401` / `403` / `400` / `429` |

---

## 4. Audit Events
Recorded in `remote_audit_events` (strictly excluding typed text, passwords, tokens, and session cookies):
- `CONTROL_REQUESTED`, `CONTROL_AWAITING_CONSENT`
- `CONTROL_APPROVED`, `CONTROL_ACTIVE`, `CONTROL_REJECTED`
- `CONTROL_STOPPED`, `CONTROL_REVOKED`, `CONTROL_EXPIRED`
- `CONTROL_CONSENT_FORBIDDEN`, `CONTROL_INPUT_REJECTED`

---

## 5. Test Commands & Actual Results

```powershell
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java tests\*.java
java -cp ".;h2.jar;remote-agent;tests" Phase4RemoteInputTest
java -cp ".;h2.jar;remote-agent;tests" Phase3ScreenStreamingTest
java -cp ".;h2.jar;remote-agent;tests" Phase2RemoteCommunicationTest
java -cp ".;h2.jar;remote-agent;tests" Phase13SecurityHardeningTest
java -cp ".;h2.jar;remote-agent;tests" Phase122RbacTest
java -cp ".;h2.jar;remote-agent;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;remote-agent;tests" Phase1AuthTest
```

| Suite | Passed | Failed | Exit Code |
| :--- | :---: | :---: | :---: |
| `Phase4RemoteInputTest` | `33` | `0` | `0` |
| `Phase3ScreenStreamingTest` | `28` | `0` | `0` |
| `Phase2RemoteCommunicationTest` | `39` | `0` | `0` |
| `Phase13SecurityHardeningTest` | `42` | `0` | `0` |
| `Phase122RbacTest` | `23` | `0` | `0` |
| `Phase121ApiAuthTest` | `40` | `0` | `0` |
| `Phase1AuthTest` | `39` | `0` | `0` |
| **Total** | **`244`** | **`0`** | **`0`** |

---

## 6. Limitations
1. Physical two-device LAN testing was not performed in this session (`LAN VALIDATION PENDING`); all tests ran automated on a single Windows host.
2. Windows UAC prompts and Secure Desktop (`Win+L`) cannot be controlled by non-SYSTEM `java.awt.Robot`.
3. Browser keyboard capture uses `KeyboardEvent.keyCode`; specialized non-ASCII/IME layouts are outside the printable ASCII `TEXT_INPUT` / `ALLOWED_KEY_CODES` whitelist.
