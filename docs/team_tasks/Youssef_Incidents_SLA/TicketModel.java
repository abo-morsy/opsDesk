import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

/**
 * كلاس نموذج التذكرة والمهام (Ticket & SLA Model)
 */
public class TicketModel implements Serializable {
    private static final long serialVersionUID = 1L;

    private int id;
    private String title;
    private String creator;
    private String assignedTo;
    private String priority; // LOW, MEDIUM, HIGH, CRITICAL
    private String status;   // PENDING, IN_PROGRESS, RESOLVED, BREACHED
    private long createdAt;
    private long slaDurationMs;
    private boolean isEscalated;
    private List<String> privateChatMessages = new ArrayList<>();

    public TicketModel(int id, String title, String creator, String priority) {
        this.id = id;
        this.title = title;
        this.creator = creator;
        this.priority = priority.toUpperCase();
        this.assignedTo = "Unassigned";
        this.status = "PENDING";
        this.createdAt = System.currentTimeMillis();
        this.isEscalated = false;

        // تحديد مهلة الـ SLA بحسب درجة خطورة العطل
        switch (this.priority) {
            case "CRITICAL":
                this.slaDurationMs = 2 * 60 * 1000; // دقيقتين للأعطال الحرجة
                break;
            case "HIGH":
                this.slaDurationMs = 5 * 60 * 1000; // 5 دقائق للأعطال العالية
                break;
            case "MEDIUM":
                this.slaDurationMs = 10 * 60 * 1000; // 10 دقائق للأعطال المتوسطة
                break;
            default:
                this.slaDurationMs = 30 * 60 * 1000; // 30 دقيقة للمهام العادية
                break;
        }
    }

    public int getId() { return id; }
    public String getTitle() { return title; }
    public String getCreator() { return creator; }
    public String getAssignedTo() { return assignedTo; }
    public void setAssignedTo(String assignedTo) { this.assignedTo = assignedTo; }
    public String getPriority() { return priority; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public long getCreatedAt() { return createdAt; }
    public boolean isEscalated() { return isEscalated; }
    public void setEscalated(boolean escalated) { isEscalated = escalated; }
    public List<String> getPrivateChatMessages() { return privateChatMessages; }

    public void addChatMessage(String msg) {
        privateChatMessages.add(msg);
    }

    /**
     * حساب الثواني المتبقية قبل كسر اتفاقية مستوى الخدمة (SLA Breach)
     */
    public long getRemainingSlaSeconds() {
        if ("RESOLVED".equals(status)) return 0;
        long elapsed = System.currentTimeMillis() - createdAt;
        long remaining = (slaDurationMs - elapsed) / 1000;
        return Math.max(0, remaining);
    }

    public boolean isSlaBreached() {
        if ("RESOLVED".equals(status)) return false;
        return (System.currentTimeMillis() - createdAt) > slaDurationMs;
    }

    /**
     * تحويل التذكرة لصيغة نصية لنقلها بأمان عبر السوكيت
     */
    public String serialize() {
        // id | title | creator | assignedTo | priority | status | remainingSeconds | isEscalated
        return String.format("%d|%s|%s|%s|%s|%s|%d|%b",
                id,
                title.replace("|", " "),
                creator,
                assignedTo,
                priority,
                status,
                getRemainingSlaSeconds(),
                isEscalated);
    }

    public static TicketModel deserialize(String data) {
        try {
            String[] parts = data.split("\\|");
            int id = Integer.parseInt(parts[0]);
            String title = parts[1];
            String creator = parts[2];
            String assignedTo = parts[3];
            String priority = parts[4];
            String status = parts[5];
            boolean isEscalated = Boolean.parseBoolean(parts[7]);

            TicketModel model = new TicketModel(id, title, creator, priority);
            model.setAssignedTo(assignedTo);
            model.setStatus(status);
            model.setEscalated(isEscalated);
            return model;
        } catch (Exception e) {
            return null;
        }
    }
}
