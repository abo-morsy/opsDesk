            stmt.execute("CREATE TABLE IF NOT EXISTS remote_devices (" +
                    "device_id VARCHAR(64) PRIMARY KEY, " +
                    "device_name VARCHAR(120) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "agent_token_hash VARCHAR(64) NOT NULL, " +
                    "agent_version VARCHAR(32) NOT NULL, " +
                    "registered_at BIGINT NOT NULL, " +
                    "last_seen_at BIGINT NOT NULL, " +
                    "connection_status VARCHAR(20) NOT NULL, " +
                    "is_revoked BOOLEAN DEFAULT FALSE)");

            // 7. جدول جلسات الدعم عن بعد (Remote Support Sessions)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_sessions (" +
                    "session_id VARCHAR(64) PRIMARY KEY, " +
                    "device_id VARCHAR(64) NOT NULL, " +
                    "owner_username VARCHAR(50) NOT NULL, " +
                    "support_username VARCHAR(50) NOT NULL, " +
                    "state VARCHAR(30) NOT NULL, " +
                    "created_at BIGINT NOT NULL, " +
                    "expires_at BIGINT NOT NULL, " +
                    "updated_at BIGINT NOT NULL, " +
                    "end_reason VARCHAR(120), " +
                    "ticket_id INT DEFAULT 0)");
            stmt.execute("ALTER TABLE remote_sessions ADD COLUMN IF NOT EXISTS ticket_id INT DEFAULT 0");

            // 8. جدول سجل تدقيق الدعم عن بعد (Remote Audit Events)
            stmt.execute("CREATE TABLE IF NOT EXISTS remote_audit_events (" +
                    "id INT AUTO_INCREMENT PRIMARY KEY, " +
                    "event_type VARCHAR(40) NOT NULL, " +
                    "actor_username VARCHAR(50), " +
                    "device_id VARCHAR(64), " +
                    "session_id VARCHAR(64), " +