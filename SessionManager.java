import com.sun.net.httpserver.HttpExchange;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-side session management for authenticated OpsDesk users.
 *
 * Security notes:
 * - Generates 256-bit (32-byte) cryptographically random tokens via SecureRandom.
 * - Associates each token exclusively with server-verified username and role.
 * - Enforces expiration and immediate invalidation on logout or re-authentication
 *   (session fixation protection).
 * - Sets HttpOnly and SameSite=Lax on cookies. Because EnterpriseWebServer currently
 *   serves over plaintext HTTP, the Secure attribute is omitted over HTTP and
 *   session cookies/credentials are NOT encrypted in transit until TLS is enabled.
 */
public class SessionManager {
    public static final String COOKIE_NAME = "OPSDESK_SESSION";
    public static final long DEFAULT_TTL_MILLIS = 30L * 60L * 1000L; // 30 minutes
    private static final int TOKEN_BYTE_LENGTH = 32; // 256 bits of entropy

    private final SecureRandom secureRandom = new SecureRandom();
    private final ConcurrentHashMap<String, Session> sessions = new ConcurrentHashMap<>();
    private final long ttlMillis;

    public static final class Session {
        private final String token;
        private final String csrfToken;
        private final String username;
        private final String role;
        private final long createdAt;
        private final long expiresAt;
        private volatile long lastAccessedAt;

        Session(String token, String csrfToken, String username, String role, long createdAt, long expiresAt) {
            this.token = token;
            this.csrfToken = csrfToken;
            this.username = username;
            this.role = role;
            this.createdAt = createdAt;
            this.expiresAt = expiresAt;
            this.lastAccessedAt = createdAt;
        }

        public String getToken() { return token; }
        public String getCsrfToken() { return csrfToken; }
        public String getUsername() { return username; }
        public String getRole() { return role; }
        public long getCreatedAt() { return createdAt; }
        public long getExpiresAt() { return expiresAt; }
        public long getLastAccessedAt() { return lastAccessedAt; }
    }

    public SessionManager() {
        this(DEFAULT_TTL_MILLIS);
    }

    public SessionManager(long ttlMillis) {
        if (ttlMillis <= 0) {
            throw new IllegalArgumentException("Session TTL must be positive");
        }
        this.ttlMillis = ttlMillis;
    }

    public long getTtlMillis() {
        return ttlMillis;
    }

    /**
     * Issues a new unpredictable session token for a server-verified identity.
     * Any existing token presented on login is invalidated first to prevent session fixation.
     */
    public Session createSession(String username, String role, String previousToken) {
        if (previousToken != null && !previousToken.isEmpty()) {
            sessions.remove(previousToken);
        }
        purgeExpiredSessions();

        byte[] tokenBytes = new byte[TOKEN_BYTE_LENGTH];
        String token;
        do {
            secureRandom.nextBytes(tokenBytes);
            token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
        } while (sessions.containsKey(token));

        byte[] csrfBytes = new byte[TOKEN_BYTE_LENGTH];
        secureRandom.nextBytes(csrfBytes);
        String csrfToken = Base64.getUrlEncoder().withoutPadding().encodeToString(csrfBytes);

        long now = System.currentTimeMillis();
        Session session = new Session(token, csrfToken, username, role, now, now + ttlMillis);
        sessions.put(token, session);
        return session;
    }

    /**
     * Validates a session token and returns the associated server-side Session,
     * or null if the token is missing, unknown, revoked, or expired.
     */
    public Session validateSession(String token) {
        if (token == null || token.trim().isEmpty()) {
            return null;
        }
        Session session = sessions.get(token.trim());
        if (session == null) {
            return null;
        }
        long now = System.currentTimeMillis();
        if (now > session.expiresAt) {
            sessions.remove(token.trim(), session);
            return null;
        }
        session.lastAccessedAt = now;
        return session;
    }

    /**
     * Immediately revokes a session token (used on logout and rotation).
     */
    public boolean invalidateSession(String token) {
        if (token == null || token.trim().isEmpty()) {
            return false;
        }
        return sessions.remove(token.trim()) != null;
    }

    /**
     * Revokes all active sessions belonging to a user (used on account disable, role change, or password reset).
     */
    public int invalidateUserSessions(String username) {
        if (username == null || username.isBlank()) return 0;
        String target = username.trim();
        int[] removed = {0};
        sessions.entrySet().removeIf(entry -> {
            if (entry.getValue().username != null && entry.getValue().username.equalsIgnoreCase(target)) {
                removed[0]++;
                return true;
            }
            return false;
        });
        return removed[0];
    }

    public void purgeExpiredSessions() {
        long now = System.currentTimeMillis();
        sessions.entrySet().removeIf(entry -> now > entry.getValue().expiresAt);
    }

    public int getActiveSessionCount() {
        purgeExpiredSessions();
        return sessions.size();
    }

    /**
     * Builds the Set-Cookie header value for an active session.
     * Note: Secure is included only when isSecureTransport is true (TLS).
     */
    public String buildSetCookieHeader(String token, boolean isSecureTransport) {
        long maxAgeSeconds = Math.max(1L, ttlMillis / 1000L);
        StringBuilder sb = new StringBuilder();
        sb.append(COOKIE_NAME).append("=").append(token)
          .append("; Path=/; HttpOnly; SameSite=Lax; Max-Age=").append(maxAgeSeconds);
        if (isSecureTransport) {
            sb.append("; Secure");
        }
        return sb.toString();
    }

    /**
     * Builds a Set-Cookie header that immediately clears the session cookie in the browser.
     */
    public String buildClearCookieHeader(boolean isSecureTransport) {
        StringBuilder sb = new StringBuilder();
        sb.append(COOKIE_NAME).append("=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
        if (isSecureTransport) {
            sb.append("; Secure");
        }
        return sb.toString();
    }

    /**
     * Extracts the session token from the HTTP Cookie header (or Authorization Bearer fallback).
     */
    public static String extractToken(HttpExchange ex) {
        if (ex == null) return null;
        List<String> cookieHeaders = ex.getRequestHeaders().get("Cookie");
        if (cookieHeaders != null) {
            for (String header : cookieHeaders) {
                String[] parts = header.split(";");
                for (String part : parts) {
                    String trimmed = part.trim();
                    if (trimmed.startsWith(COOKIE_NAME + "=")) {
                        String val = trimmed.substring((COOKIE_NAME + "=").length()).trim();
                        if (!val.isEmpty()) {
                            return val;
                        }
                    }
                }
            }
        }

        String authHeader = ex.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String bearer = authHeader.substring(7).trim();
            if (!bearer.isEmpty()) {
                return bearer;
            }
        }
        return null;
    }
}
