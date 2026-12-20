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
