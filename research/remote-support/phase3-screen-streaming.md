# OpsDesk — Phase 3 Report
## Screen Capture & Live Streaming

**Repository:** `C:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project`  
**Date:** 2026-12-05  
**Real-Device LAN Validation Status:** `LAN VALIDATION PENDING`  
**Final Status:** `COMPLETE — SCREEN STREAMING VERIFIED`

---

## 1. Stage 1 — Security Preflight Findings & Fixes
1. **RFC 6455 Handshake Validation (`RemoteRelayServer.java`):**
   - *Finding:* Initial handshake only checked `GET` and `Sec-WebSocket-Key`.
   - *Fix:* Enforced `Upgrade: websocket`, `Connection: Upgrade`, `Sec-WebSocket-Version: 13`, and non-empty `Sec-WebSocket-Key`, returning `HTTP/1.1 400 Bad Request` on invalid upgrades.
2. **Client Masking, Fragmentation, Size & Rate Limits (`RemoteRelayServer.java`):**
   - *Finding:* Unmasked client frames were accepted and `FIN`/continuation frames were ignored.
   - *Fix:* Enforced mandatory RFC 6455 client masking (closes with `1002` on unmasked frames), added `FIN`/continuation (`0x0`) reassembly, enforced `MAX_STREAM_FRAME_BYTES` (`1,500,000` bytes) and `MAX_FRAMES_PER_SECOND` (`30` FPS), and strictly whitelisted post-auth frame types (`HEARTBEAT`, `STREAM_STATUS`, `STREAM_ERROR`, `SCREEN_FRAME`, `SESSION_DISCONNECT`).
3. **Windows DPAPI Credential Storage (`remote-agent/AgentCredentialStore.java`):**
   - *Finding:* Phase 2 used deterministic local key derivation for `agent.cred`.
   - *Fix:* Replaced deterministic key derivation with native Windows DPAPI (`System.Security.Cryptography.ProtectedData` with `DataProtectionScope.CurrentUser` + owner-only Windows ACLs). Fails closed if DPAPI is unavailable; never falls back to deterministic encryption.

---

## 2. Exact Files Created & Modified

### Created
1. `remote-agent/ScreenCaptureService.java` — Multi-monitor `Robot` screen capture + JPEG encoder (`ImageIO` + `ImageWriteParam`), resolution scaling (`1280x720`), duplicate-frame CRC skip, headless/unavailable-display guards, and single-slot `AtomicReference` stale-frame dropper.
2. `tests/Phase3ScreenStreamingTest.java` — Automated verification suite for Stage 1–6 requirements.
3. `research/remote-support/phase3-screen-streaming.md` — This report.

### Modified
1. `remote-agent/AgentCredentialStore.java` — Upgraded to Windows DPAPI (`DPAPI:...`) fail-closed protection.
2. `remote-agent/ServerConnectionManager.java` — Integrated `ScreenCaptureService`, `STREAM_START`/`STREAM_STOP` handling strictly gated on `approvedActiveSessionId`, `SCREEN_FRAME`/`STREAM_STATUS`/`STREAM_ERROR` transmission, and immediate capture stop on disconnect/revocation.
3. `RemoteRelayServer.java` — Hardened RFC 6455 handshake, masking, fragmentation, rate/size limits, and streaming message routing.
4. `RemoteSupportManager.java` — Added `startStream`, `stopStream`, `acceptScreenFrame`, `updateStreamStatus`, `recordStreamError`, `getLatestFrame`, single-slot `latestFrames` map, and strict requester-only viewer isolation.
5. `EnterpriseWebServer.java` — Registered `/api/remote/stream/start`, `/api/remote/stream/stop`, and `/api/remote/stream/frame` with `ApiAuthenticationGuard`, RBAC (`IT_Support`), and CSRF protection.
6. `web/index.html` — Added View-Only `Live Screen Viewer` panel inside the `Remote Support` view with monitor selector, FPS/resolution display, Start/Stop buttons, and disconnected/error handling.

*(No mouse control, keyboard control, remote shell, arbitrary command execution, unattended access, or external dependencies were added.)*

---

## 3. Capture, Encoding & Streaming Architecture
- **Capture & Encoding (`ScreenCaptureService.java`):**
  - Captures **only** when an explicitly consented session is `ACTIVE` and stops immediately on `STREAM_STOP`, `SESSION_DISCONNECT`, `EXPIRED`, or `REVOKED`.
  - Scales frames to max `1280x720`, encodes JPEG at `0.55` quality (configurable), caps capture rate (`8` FPS default, max `15`), skips identical frames via fast sampled CRC32 (with 3-second keyframe refresh), and never saves screenshots to disk.
  - Uses a single-slot `AtomicReference<EncodedFrame>` between capture and sender threads so slow connections drop stale frames without blocking or growing memory.
- **Streaming Protocol (`wss://` + HTTPS Viewer):**
  - Server -> Agent: `STREAM_START`, `STREAM_STOP`.
  - Agent -> Server: `SCREEN_FRAME`, `STREAM_STATUS`, `STREAM_ERROR`.
  - Server stores only the latest `ScreenFrame` per active session (`MAX_BASE64_FRAME_LEN = 1,200,000` chars) and serves `GET /api/remote/stream/frame?sessionId=...` exclusively to the assigned `IT_Support` engineer.

---

## 4. Test Commands & Actual Results

```powershell
cd "c:\Users\hp\Desktop\Lab-Tasks and Their Answers\Helpdesk_Chat_Project"
javac -cp ".;h2.jar;remote-agent" *.java remote-agent\*.java tests\*.java
java -cp ".;h2.jar;remote-agent;tests" Phase3ScreenStreamingTest
java -cp ".;h2.jar;remote-agent;tests" Phase2RemoteCommunicationTest
java -cp ".;h2.jar;remote-agent;tests" Phase13SecurityHardeningTest
java -cp ".;h2.jar;remote-agent;tests" Phase122RbacTest
java -cp ".;h2.jar;remote-agent;tests" Phase121ApiAuthTest
java -cp ".;h2.jar;remote-agent;tests" Phase1AuthTest
```

| Suite | Passed | Failed | Exit Code |
| :--- | :---: | :---: | :---: |
| `Phase3ScreenStreamingTest` | `28` | `0` | `0` |
| `Phase2RemoteCommunicationTest` | `39` | `0` | `0` |
| `Phase13SecurityHardeningTest` | `42` | `0` | `0` |
| `Phase122RbacTest` | `23` | `0` | `0` |
| `Phase121ApiAuthTest` | `40` | `0` | `0` |
| `Phase1AuthTest` | `39` | `0` | `0` |
| **Total** | **`211`** | **`0`** | **`0`** |

---

## 5. Real-Device Validation & Remaining Limitations
- **Real-Device Validation:** `LAN VALIDATION PENDING` (all automated tests ran against live `HttpsServer`, `RemoteRelayServer` `wss://`, Windows DPAPI, and `Robot` screen capture on a single Windows host; two-machine LAN testing was not executed).
- **Remaining Limitations:**
  1. Browser viewer polls `GET /api/remote/stream/frame` over HTTPS at ~150ms intervals rather than opening a second browser-facing WebSocket (suitable for 8–10 FPS support viewing; Phase 4/optimization could add MJPEG/WSS browser push if higher FPS is needed).
  2. DPAPI protection invokes `powershell.exe` on enrollment/startup (`~200ms` once per agent lifecycle, cached in memory afterward).
  3. Windows UAC / secure desktop prompts cannot be captured by non-SYSTEM `java.awt.Robot`.
