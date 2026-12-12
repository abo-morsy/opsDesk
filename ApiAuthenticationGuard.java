import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Central server-side authentication and RBAC authorization guard for protected OpsDesk HTTP endpoints.
 *
 * Responsibilities:
 * - Extracts the OPSDESK_SESSION cookie from incoming HTTP requests.
 * - Validates the session token via SessionManager (rejecting missing, forged,
 *   expired, and revoked sessions with HTTP 401).
 * - Optionally enforces server-verified role membership (rejecting unauthorized
 *   authenticated users with HTTP 403).
 * - Supplies the server-verified SessionManager.Session to protected handlers
 *   so handlers never trust client-supplied usernames or roles.
 */
public class ApiAuthenticationGuard implements HttpHandler {

    @FunctionalInterface
    public interface AuthenticatedHandler {
        void handle(HttpExchange exchange, SessionManager.Session session) throws IOException;
    }

    private final SessionManager sessionManager;
    private final Set<String> allowedRoles;
    private final AuthorizationService.Permission requiredPermission;
    private final AuthenticatedHandler delegate;

    public ApiAuthenticationGuard(SessionManager sessionManager, AuthenticatedHandler delegate) {
        this(sessionManager, Collections.emptySet(), null, delegate);
    }

    public ApiAuthenticationGuard(SessionManager sessionManager, Set<String> allowedRoles, AuthenticatedHandler delegate) {
        this(sessionManager, allowedRoles, null, delegate);
    }

    public ApiAuthenticationGuard(SessionManager sessionManager, Set<String> allowedRoles,
                                  AuthorizationService.Permission requiredPermission, AuthenticatedHandler delegate) {
        if (sessionManager == null || delegate == null) {
            throw new IllegalArgumentException("SessionManager and delegate handler are required");
        }
        this.sessionManager = sessionManager;
        this.allowedRoles = (allowedRoles == null || allowedRoles.isEmpty())
                ? Collections.emptySet()
                : Collections.unmodifiableSet(new HashSet<>(allowedRoles));
        this.requiredPermission = requiredPermission;
        this.delegate = delegate;
    }

    public static HttpHandler protect(SessionManager sessionManager, AuthenticatedHandler delegate) {
        return new ApiAuthenticationGuard(sessionManager, delegate);
    }

    public static HttpHandler protectRoles(SessionManager sessionManager, Set<String> allowedRoles, AuthenticatedHandler delegate) {
        return new ApiAuthenticationGuard(sessionManager, allowedRoles, null, delegate);
    }

    public static HttpHandler protectPermission(SessionManager sessionManager,
                                                AuthorizationService.Permission permission,
                                                AuthenticatedHandler delegate) {
        return new ApiAuthenticationGuard(sessionManager, Collections.emptySet(), permission, delegate);
    }

    public static final String CSRF_HEADER = "X-CSRF-Token";
    private static final Set<String> STATE_CHANGING_METHODS = Set.of("POST", "PUT", "PATCH", "DELETE");

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        String token = extractSessionCookie(exchange);
        SessionManager.Session session = sessionManager.validateSession(token);
        if (session == null) {
            sendErrorJson(exchange, 401, "{\"status\":\"FAIL\",\"authenticated\":false,\"message\":\"Authentication required\"}");
            return;
        }
        String path = exchange.getRequestURI() != null ? exchange.getRequestURI().getPath() : "";
        if (requiredPermission != null && !AuthorizationService.hasPermission(session.getRole(), requiredPermission)) {
            DatabaseManager.logSecurityAudit("ACCESS_DENIED", session.getUsername(), session.getRole(),
                    path, "DENIED", "Missing permission " + requiredPermission.name());
            sendErrorJson(exchange, 403, "{\"status\":\"FAIL\",\"message\":\"Forbidden: insufficient permissions\"}");
            return;
        }
        if (!allowedRoles.isEmpty() && !AuthorizationService.hasRole(session.getRole(), allowedRoles)) {
            DatabaseManager.logSecurityAudit("ACCESS_DENIED", session.getUsername(), session.getRole(),
                    path, "DENIED", "Role not permitted for endpoint");
            sendErrorJson(exchange, 403, "{\"status\":\"FAIL\",\"message\":\"Forbidden: insufficient permissions\"}");
            return;
        }
        String method = exchange.getRequestMethod() != null ? exchange.getRequestMethod().toUpperCase() : "GET";
        if (STATE_CHANGING_METHODS.contains(method) && !isValidCsrfToken(exchange, session)) {
            DatabaseManager.logSecurityAudit("CSRF_REJECTED", session.getUsername(), session.getRole(),
                    path, "DENIED", "Missing or invalid CSRF token");
            sendErrorJson(exchange, 403, "{\"status\":\"FAIL\",\"message\":\"Invalid or missing CSRF token\"}");
            return;
        }
        delegate.handle(exchange, session);
    }

    public static boolean isValidCsrfToken(HttpExchange exchange, SessionManager.Session session) {
        if (exchange == null || session == null) return false;
        String provided = exchange.getRequestHeaders().getFirst(CSRF_HEADER);
        String expected = session.getCsrfToken();
        if (provided == null || expected == null || provided.isEmpty()) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                provided.trim().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Extracts OPSDESK_SESSION strictly from HTTP Cookie headers.
     */
    public static String extractSessionCookie(HttpExchange exchange) {
        if (exchange == null) return null;
        List<String> cookieHeaders = exchange.getRequestHeaders().get("Cookie");
        if (cookieHeaders == null) return null;

        for (String header : cookieHeaders) {
            String[] parts = header.split(";");
            for (String part : parts) {
                String trimmed = part.trim();
                if (trimmed.startsWith(SessionManager.COOKIE_NAME + "=")) {
                    String val = trimmed.substring((SessionManager.COOKIE_NAME + "=").length()).trim();
                    if (!val.isEmpty()) {
                        return val;
                    }
                }
            }
        }
        return null;
    }

    private static void sendErrorJson(HttpExchange exchange, int statusCode, String jsonBody) throws IOException {
        byte[] data = jsonBody.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.sendResponseHeaders(statusCode, data.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(data);
        }
    }
}
