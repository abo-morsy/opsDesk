import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;

/**
 * Generates and persists a unique Device ID inside the agent data directory.
 * Note: Device ID is strictly an identifier, NEVER an authentication credential.
 */
public class DeviceIdentityManager {
    private static final SecureRandom RANDOM = new SecureRandom();
    private final Path idFile;

    public DeviceIdentityManager(Path dataDir) {
        this.idFile = dataDir.resolve("device.id");
    }

    public synchronized String getOrCreateDeviceId() throws IOException {
        if (Files.isRegularFile(idFile)) {
            String existing = Files.readString(idFile, StandardCharsets.UTF_8).trim();
            if (existing.matches("[A-Za-z0-9_-]{6,64}")) {
                return existing;
            }
        }
        Files.createDirectories(idFile.getParent());
        int n1 = 100 + RANDOM.nextInt(900);
        int n2 = 100 + RANDOM.nextInt(900);
        int n3 = 100 + RANDOM.nextInt(900);
        String newId = String.format("DEV-%d-%d-%d", n1, n2, n3);
        Files.writeString(idFile, newId, StandardCharsets.UTF_8);
        return newId;
    }
}
