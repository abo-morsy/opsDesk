import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * طبقة التشفير وحماية البيانات (Security & Cryptography Layer)
 * توفر تشفير متناظر AES-128 وتوليد توقيع SHA-256 للتأكد من سلامة الرسائل والملفات
 * بالإضافة إلى تجزئة كلمات المرور باستخدام PBKDF2WithHmacSHA256 مع Salt عشوائي
 */
public class CryptoUtils {
    // مفتاح تشفير AES-128 (16 بايت)
    private static final byte[] AES_KEY = "IT_SECURE_KEY128".getBytes(StandardCharsets.UTF_8);
    private static final String ALGORITHM = "AES";

    private static final String PBKDF2_PREFIX = "pbkdf2_sha256";
    private static final String PBKDF2_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_SALT_BYTES = 16;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /**
     * Checks whether a stored password value already uses the salted PBKDF2 format.
     */
    public static boolean isPasswordHashed(String storedValue) {
        if (storedValue == null) return false;
        String[] parts = storedValue.split("\\$");
        return parts.length == 4 && PBKDF2_PREFIX.equals(parts[0]);
    }

    /**
     * Hashes a plaintext password using PBKDF2WithHmacSHA256 and a random 16-byte salt.
     */
    public static String hashPassword(String plainPassword) {
        if (plainPassword == null || plainPassword.isEmpty()) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        try {
            byte[] salt = new byte[PBKDF2_SALT_BYTES];
            SECURE_RANDOM.nextBytes(salt);
            byte[] derived = pbkdf2(plainPassword.toCharArray(), salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
            return PBKDF2_PREFIX + "$" + PBKDF2_ITERATIONS + "$"
                    + Base64.getEncoder().encodeToString(salt) + "$"
                    + Base64.getEncoder().encodeToString(derived);
        } catch (Exception e) {
            throw new IllegalStateException("Password hashing failed", e);
        }
    }

    /**
     * Verifies a candidate plaintext password against a stored PBKDF2 hash in constant time.
     */
    public static boolean verifyPassword(String candidatePassword, String storedHash) {
        if (candidatePassword == null || storedHash == null || !isPasswordHashed(storedHash)) {
            return false;
        }
        try {
            String[] parts = storedHash.split("\\$");
            int iterations = Integer.parseInt(parts[1]);
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] expectedHash = Base64.getDecoder().decode(parts[3]);
            byte[] actualHash = pbkdf2(candidatePassword.toCharArray(), salt, iterations, expectedHash.length * 8);
            return MessageDigest.isEqual(expectedHash, actualHash);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] pbkdf2(char[] password, byte[] salt, int iterations, int keyBits) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, keyBits);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(PBKDF2_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * تشفير نص صريح إلى نص مشفر بصيغة Base64
     */
    public static String encrypt(String plainText) {
        if (plainText == null || plainText.isEmpty()) return plainText;
        try {
            SecretKeySpec secretKey = new SecretKeySpec(AES_KEY, ALGORITHM);
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey);
            byte[] encryptedBytes = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            return Base64.getEncoder().encodeToString(encryptedBytes);
        } catch (Exception e) {
            System.err.println("Encryption Error: " + e.getMessage());
            return plainText;
        }
    }

    /**
     * فك تشفير نص مشفر بـ Base64 إلى نص صريح
     */
    public static String decrypt(String cipherText) {
        if (cipherText == null || cipherText.isEmpty()) return cipherText;
        try {
            SecretKeySpec secretKey = new SecretKeySpec(AES_KEY, ALGORITHM);
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey);
            byte[] decryptedBytes = cipher.doFinal(Base64.getDecoder().decode(cipherText));
            return new String(decryptedBytes, StandardCharsets.UTF_8);
        } catch (Exception e) {
            // في حالة كان النص غير مشفر أو حدث خطأ
            return cipherText;
        }
    }

    /**
     * حساب بصمة SHA-256 للملفات أو الرسائل للتحقق من تكامل البيانات (Integrity Checksum)
     */
    public static String computeSHA256(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(data);
            StringBuilder hexString = new StringBuilder();
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            return hexString.toString();
        } catch (Exception e) {
            return "UNKNOWN_HASH";
        }
    }
}
