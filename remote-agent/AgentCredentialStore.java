import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.util.Base64;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;

/**
 * Protects the server-issued agent credential at rest using Windows DPAPI
 * (DataProtectionScope.CurrentUser) and owner-only Windows ACLs.
 *
 * Fails closed if Windows DPAPI is unavailable — never silently falls back
 * to deterministic key derivation. Never stores user passwords or session cookies.
 */
public class AgentCredentialStore {
    private final Path credFile;
    private volatile String cachedToken;

    public AgentCredentialStore(Path dataDir, String deviceId) {
        this.credFile = dataDir.resolve("agent.cred");
    }

    public synchronized boolean hasToken() {
        return Files.isRegularFile(credFile);
    }

    public synchronized void saveToken(String agentToken) throws IOException {
        if (agentToken == null || agentToken.isBlank()) {
            throw new IllegalArgumentException("Agent token must not be blank");
        }
        ensureWindows();
        Files.createDirectories(credFile.getParent());
        String inputB64 = Base64.getEncoder().encodeToString(agentToken.trim().getBytes(StandardCharsets.UTF_8));
        String ps = "Add-Type -AssemblyName System.Security; "
                + "$raw = [Convert]::FromBase64String('" + inputB64 + "'); "
                + "$prot = [System.Security.Cryptography.ProtectedData]::Protect($raw, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                + "[Convert]::ToBase64String($prot)";
        String protectedB64 = runDpapiPowerShell(ps);
        Files.writeString(credFile, "DPAPI:" + protectedB64, StandardCharsets.UTF_8);
        restrictFileOwnerOnly(credFile);
        this.cachedToken = agentToken.trim();
    }

    public synchronized String loadToken() throws IOException {
        if (cachedToken != null) return cachedToken;
        if (!Files.isRegularFile(credFile)) return null;
        ensureWindows();
        String raw = Files.readString(credFile, StandardCharsets.UTF_8).trim();
        if (!raw.startsWith("DPAPI:")) {
            throw new IOException("Unsupported or unprotected credential format; DPAPI required");
        }
        String protectedB64 = raw.substring(6).trim();
        if (!protectedB64.matches("[A-Za-z0-9+/=]+")) {
            throw new IOException("Corrupted DPAPI credential payload (len=" + protectedB64.length() + ")");
        }
        String ps = "Add-Type -AssemblyName System.Security; "
                + "$prot = [Convert]::FromBase64String('" + protectedB64 + "'); "
                + "$raw = [System.Security.Cryptography.ProtectedData]::Unprotect($prot, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                + "[Convert]::ToBase64String($raw)";
        String plainB64 = runDpapiPowerShell(ps);
        String token = new String(Base64.getDecoder().decode(plainB64), StandardCharsets.UTF_8);
        this.cachedToken = token;
        return token;
    }

    public synchronized void clearToken() throws IOException {
        this.cachedToken = null;
        Files.deleteIfExists(credFile);
    }

    private static void ensureWindows() throws IOException {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (!os.contains("win")) {
            throw new IOException("Windows DPAPI protection unavailable on non-Windows OS: " + os);
        }
    }

    private static String runDpapiPowerShell(String script) throws IOException {
        byte[] utf16 = script.getBytes(StandardCharsets.UTF_16LE);
        String encoded = Base64.getEncoder().encodeToString(utf16);
        Process p = new ProcessBuilder("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
                .start();
        StringBuilder out = new StringBuilder();
        StringBuilder err = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
             BufferedReader er = new BufferedReader(new InputStreamReader(p.getErrorStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (!line.isBlank()) out.append(line.trim());
            }
            while ((line = er.readLine()) != null) {
                if (!line.isBlank()) err.append(line.trim()).append(' ');
            }
        }
        int exit;
        try {
            exit = p.waitFor();
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new IOException("DPAPI invocation interrupted", ie);
        }
        if (exit != 0 || out.length() == 0) {
            throw new IOException("Windows DPAPI protection failed (exit=" + exit + "): " + err);
        }
        return out.toString();
    }

    private static void restrictFileOwnerOnly(Path path) {
        try {
            AclFileAttributeView aclView = Files.getFileAttributeView(path, AclFileAttributeView.class);
            if (aclView != null) {
                UserPrincipal owner = aclView.getOwner();
                AclEntry entry = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                aclView.setAcl(Collections.singletonList(entry));
            }
        } catch (Exception ignored) {}
    }
}
