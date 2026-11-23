import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * طبقة التشفير وحماية البيانات (Security & Cryptography Layer)
 * توفر تشفير متناظر AES-128 وتوليد توقيع SHA-256 للتأكد من سلامة الرسائل والملفات
 */
public class CryptoUtils {
    // مفتاح تشفير AES-128 (16 بايت)
    private static final byte[] AES_KEY = "IT_SECURE_KEY128".getBytes(StandardCharsets.UTF_8);
    private static final String ALGORITHM = "AES";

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
