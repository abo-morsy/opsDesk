/**
 * Primary RBAC roles supported by OpsDesk.
 * Supports safe normalization from legacy mixed-case role names during migration.
 */
public enum Role {
    ADMIN,
    IT_SUPPORT,
    EMPLOYEE;

    /**
     * Parses a role string into one of the three canonical roles.
     * Returns null for unknown, blank, or invalid roles (fail closed).
     */
    public static Role parse(String raw) {
        if (raw == null) return null;
        String norm = raw.trim().toUpperCase().replace(' ', '_');
        return switch (norm) {
            case "ADMIN" -> ADMIN;
            case "IT_SUPPORT" -> IT_SUPPORT;
            case "EMPLOYEE" -> EMPLOYEE;
            default -> null;
        };
    }

    public static String normalizeName(String raw) {
        Role r = parse(raw);
        return r != null ? r.name() : null;
    }

    public boolean isStaff() {
        return this == ADMIN || this == IT_SUPPORT;
    }

    public boolean isAdmin() {
        return this == ADMIN;
    }
}
