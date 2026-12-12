import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Centralized server-side RBAC authorization service (deny by default).
 * Separates authorization decisions from HTTP transport and session authentication.
 */
public final class AuthorizationService {

    public enum Permission {
        // Admin-only user & system management
        USERS_VIEW,
        USERS_CREATE,
        USERS_EDIT,
        USERS_DISABLE,
        USERS_CHANGE_ROLE,
        USERS_RESET_PASSWORD,
        SYSTEM_SETTINGS_VIEW,
        SYSTEM_SETTINGS_EDIT,
        SLA_POLICY_MANAGE,
        AUDIT_LOGS_VIEW,
        TICKETS_REASSIGN,

        // Shared staff permissions (ADMIN + IT_SUPPORT)
        METRICS_VIEW,
        AUDIT_REPORT_EXPORT,
        TICKETS_VIEW_ALL,
        TICKETS_CLAIM,
        TICKETS_RESOLVE,
        TICKETS_UPDATE_PRIORITY,
        REMOTE_DEVICES_VIEW_ALL,
        REMOTE_SESSIONS_VIEW_ALL,
        REMOTE_SESSION_REQUEST,
        REMOTE_STREAM_VIEW,
        REMOTE_CONTROL_REQUEST,
        REMOTE_CONTROL_INPUT,
        REMOTE_AUDIT_VIEW,

        // Common authenticated permissions (with ownership checks where applicable)
        TICKETS_CREATE,
        TICKETS_VIEW_OWN,
        CHAT_GENERAL,
        ROOM_MESSAGES_ACCESS,
        FILES_VIEW,
        FILES_UPLOAD,
        FILES_DOWNLOAD,
        PROFILE_VIEW,
        PROFILE_UPDATE_OWN,
        REMOTE_DEVICES_VIEW_OWN,
        REMOTE_SESSIONS_VIEW_OWN,
        REMOTE_CONSENT,
        REMOTE_DISCONNECT_OWN
    }

    private static final Map<Role, Set<Permission>> ROLE_PERMISSIONS = new EnumMap<>(Role.class);

    static {
        // EMPLOYEE permissions
        Set<Permission> employeePerms = EnumSet.of(
                Permission.TICKETS_CREATE,
                Permission.TICKETS_VIEW_OWN,
                Permission.CHAT_GENERAL,
                Permission.ROOM_MESSAGES_ACCESS,
                Permission.FILES_VIEW,
                Permission.FILES_UPLOAD,
                Permission.FILES_DOWNLOAD,
                Permission.PROFILE_VIEW,
                Permission.PROFILE_UPDATE_OWN,
                Permission.REMOTE_DEVICES_VIEW_OWN,
                Permission.REMOTE_SESSIONS_VIEW_OWN,
                Permission.REMOTE_CONSENT,
                Permission.REMOTE_DISCONNECT_OWN
        );
        ROLE_PERMISSIONS.put(Role.EMPLOYEE, Set.copyOf(employeePerms));

        // IT_SUPPORT inherits EMPLOYEE operational permissions + technical support permissions
        Set<Permission> supportPerms = EnumSet.copyOf(employeePerms);
        supportPerms.addAll(EnumSet.of(
                Permission.METRICS_VIEW,
                Permission.AUDIT_REPORT_EXPORT,
                Permission.TICKETS_VIEW_ALL,
                Permission.TICKETS_CLAIM,
                Permission.TICKETS_RESOLVE,
                Permission.TICKETS_UPDATE_PRIORITY,
                Permission.REMOTE_DEVICES_VIEW_ALL,
                Permission.REMOTE_SESSIONS_VIEW_ALL,
                Permission.REMOTE_SESSION_REQUEST,
                Permission.REMOTE_STREAM_VIEW,
                Permission.REMOTE_CONTROL_REQUEST,
                Permission.REMOTE_CONTROL_INPUT,
                Permission.REMOTE_AUDIT_VIEW
        ));
        ROLE_PERMISSIONS.put(Role.IT_SUPPORT, Set.copyOf(supportPerms));

        // ADMIN has full platform access
        ROLE_PERMISSIONS.put(Role.ADMIN, Set.copyOf(EnumSet.allOf(Permission.class)));
    }

    private AuthorizationService() {}

    public static boolean hasPermission(String roleName, Permission permission) {
        if (permission == null) return false;
        Role role = Role.parse(roleName);
        if (role == null) return false;
        Set<Permission> perms = ROLE_PERMISSIONS.get(role);
        return perms != null && perms.contains(permission);
    }

    public static boolean hasRole(String roleName, Set<String> allowedRoles) {
        if (allowedRoles == null || allowedRoles.isEmpty()) return false;
        Role userRole = Role.parse(roleName);
        if (userRole == null) return false;
        for (String allowed : allowedRoles) {
            Role r = Role.parse(allowed);
            if (r == userRole) return true;
        }
        return false;
    }

    /**
     * Enforces ticket visibility/room access:
     * - ADMIN: all tickets
     * - IT_SUPPORT: unassigned tickets, tickets assigned to them, or tickets they created
     * - EMPLOYEE: strictly their own tickets
     */
    public static boolean canAccessTicket(SessionManager.Session session, TicketModel ticket) {
        if (session == null || ticket == null) return false;
        Role role = Role.parse(session.getRole());
        if (role == null) return false;
        if (role == Role.ADMIN) return true;
        String user = session.getUsername();
        if (user == null) return false;
        boolean isCreator = ticket.getCreator() != null && ticket.getCreator().equalsIgnoreCase(user);
        if (role == Role.EMPLOYEE) {
            return isCreator;
        }
        // IT_SUPPORT
        String assigned = ticket.getAssignedTo();
        boolean isUnassigned = assigned == null || assigned.isBlank() || "Unassigned".equalsIgnoreCase(assigned);
        boolean isAssignedToMe = assigned != null && assigned.equalsIgnoreCase(user);
        return isCreator || isUnassigned || isAssignedToMe;
    }

    /**
     * Enforces attachment ownership:
     * - ADMIN & IT_SUPPORT: authorized to view/download support attachments
     * - EMPLOYEE: strictly their own uploaded attachments
     */
    public static boolean canAccessAttachment(SessionManager.Session session, String uploaderUsername) {
        if (session == null) return false;
        Role role = Role.parse(session.getRole());
        if (role == null) return false;
        if (role == Role.ADMIN || role == Role.IT_SUPPORT) return true;
        return uploaderUsername != null && uploaderUsername.equalsIgnoreCase(session.getUsername());
    }

    public static Set<Permission> getPermissionsForRole(String roleName) {
        Role role = Role.parse(roleName);
        if (role == null) return Set.of();
        return ROLE_PERMISSIONS.getOrDefault(role, Set.of());
    }
}
