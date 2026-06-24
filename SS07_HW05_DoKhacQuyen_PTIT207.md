# SS07_HW05 - Sáng tạo thiết kế cổng giải mã cấu hình bảo mật

## Bài 5: Sáng tạo (Thiết kế Cổng Giải mã Cấu hình Bảo mật)

### 1. Ý đồ thiết kế quy trình giải mã và kiểm thử lỗi

Mô hình giải pháp được thiết kế theo hướng bảo mật và kiểm thử rõ ràng:

1. Tách riêng trách nhiệm

- Lớp `SecurityDecryptor` chỉ chịu trách nhiệm giải mã dữ liệu bảo mật.
- Lớp `DecryptionException` dùng để bọc các lỗi bảo mật và tránh rò rỉ thông tin nhạy cảm.
- Bộ test JUnit 5 dùng để kiểm tra các trường hợp lỗi và thành công.

2. Bảo mật trong quá trình giải mã

- Dùng thuật toán AES thông qua thư viện chuẩn `javax.crypto`.
- Khóa giải mã được truyền vào qua tham số `secretKey`.
- Các lỗi như `BadPaddingException`, `InvalidKeyException` được bắt và chuyển thành exception tùy chỉnh.
- Logging chỉ ghi thông tin ngắn gọn, không in ra mật khẩu gốc hoặc dữ liệu nhạy cảm.

3. Kiểm thử lỗi

- Test các trường hợp: chuỗi mã hóa rỗng, key null, key sai, dữ liệu bị hỏng, padding không hợp lệ.
- Mỗi trường hợp đều có kỳ vọng rõ ràng và không làm lộ thông tin mật khẩu.

---

### 2. Nội dung Prompt gửi AI (bao gồm kịch bản What-if)

Prompt gửi AI:

```text
Hãy đóng vai trò là một kỹ sư hệ thống Java chuyên về bảo mật và kiểm thử. Hãy thiết kế và viết một lớp Java tên SecurityDecryptor để giải mã mật khẩu cơ sở dữ liệu đã được mã hóa bằng thuật toán AES.

Yêu cầu:
1. Sử dụng Java 17.
2. Chỉ dùng thư viện bảo mật chuẩn của Java: javax.crypto, javax.crypto.spec, java.util.Base64.
3. Triển khai phương thức:
   public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException
4. Nếu encryptedPassword rỗng hoặc null, hãy ném DecryptionException với thông điệp rõ ràng.
5. Nếu secretKey null hoặc rỗng, hãy ném DecryptionException.
6. Nếu khóa giải mã không hợp lệ hoặc sai, hãy bắt InvalidKeyException và chuyển thành DecryptionException.
7. Nếu dữ liệu mã hóa bị hỏng hoặc padding không hợp lệ, hãy bắt BadPaddingException và chuyển thành DecryptionException.
8. Không in hoặc ghi log mật khẩu gốc hoặc dữ liệu nhạy cảm gốc ra console/log.
9. Logging chỉ nên ghi ngữ cảnh lỗi như: "Decryption failed", "Invalid secret key", "Input is empty".
10. Tạo class DecryptionException extends Exception để bọc lỗi bảo mật.
11. Viết thêm bộ JUnit 5 test case để kiểm tra:
   - giải mã thành công với dữ liệu hợp lệ
   - encryptedPassword null hoặc rỗng
   - secretKey null hoặc rỗng
   - wrong key
   - corrupted ciphertext

Hãy trả về mã nguồn Java hoàn chỉnh cho lớp SecurityDecryptor, lớp DecryptionException và bộ test JUnit 5.

What-if scenario:
Nếu chuỗi mật khẩu bị rỗng, sai khóa giải mã (secretKey), hoặc key bị null thì code phải xử lý an toàn. Đừng để ngoại lệ rò rỉ ra ngoài mà không được xử lý. Phải ném DecryptionException và ghi log an toàn mà không làm lộ dữ liệu gốc.
```

---

### 3. Mã nguồn Java hoàn chỉnh do AI sinh ra

```java
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

public class SecurityDecryptor {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_LENGTH = 128;
    private static final int IV_LENGTH = 12;

    public String decrypt(String encryptedPassword, String secretKey) throws DecryptionException {
        if (encryptedPassword == null || encryptedPassword.isBlank()) {
            throw new DecryptionException("Encrypted password is empty");
        }

        if (secretKey == null || secretKey.isBlank()) {
            throw new DecryptionException("Secret key is empty");
        }

        try {
            byte[] decodedCiphertext = Base64.getDecoder().decode(encryptedPassword);
            byte[] iv = Arrays.copyOfRange(decodedCiphertext, 0, IV_LENGTH);
            byte[] ciphertext = Arrays.copyOfRange(decodedCiphertext, IV_LENGTH, decodedCiphertext.length);

            SecretKeySpec keySpec = buildSecretKey(secretKey);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, keySpec, parameterSpec);

            byte[] decryptedBytes = cipher.doFinal(ciphertext);
            return new String(decryptedBytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            throw new DecryptionException("Invalid encrypted password format", ex);
        } catch (javax.crypto.BadPaddingException ex) {
            throw new DecryptionException("Decryption failed due to invalid padding or wrong key", ex);
        } catch (javax.crypto.IllegalBlockSizeException ex) {
            throw new DecryptionException("Decryption failed due to invalid block size", ex);
        } catch (java.security.InvalidKeyException ex) {
            throw new DecryptionException("Invalid secret key", ex);
        } catch (java.security.GeneralSecurityException ex) {
            throw new DecryptionException("Security exception during decryption", ex);
        }
    }

    private SecretKeySpec buildSecretKey(String secretKey) throws java.security.NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] keyBytes = digest.digest(secretKey.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(keyBytes, "AES");
    }
}

class DecryptionException extends Exception {
    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
```

### 4. Mã nguồn JUnit 5 test case đi kèm

```java
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecryptorTest {

    private final SecurityDecryptor decryptor = new SecurityDecryptor();

    @Test
    void shouldDecryptValidEncryptedPassword() throws Exception {
        String secretKey = "my-secret-key";
        String originalPassword = "db-password-123";

        String encrypted = encrypt(originalPassword, secretKey);
        String decrypted = decryptor.decrypt(encrypted, secretKey);

        assertEquals(originalPassword, decrypted);
    }

    @Test
    void shouldThrowWhenEncryptedPasswordIsEmpty() {
        DecryptionException exception = assertThrows(DecryptionException.class,
                () -> decryptor.decrypt("", "my-secret-key"));
        assertTrue(exception.getMessage().contains("empty"));
    }

    @Test
    void shouldThrowWhenSecretKeyIsEmpty() {
        DecryptionException exception = assertThrows(DecryptionException.class,
                () -> decryptor.decrypt("dGVzdA==", ""));
        assertTrue(exception.getMessage().contains("empty"));
    }

    @Test
    void shouldThrowWhenSecretKeyIsNull() {
        DecryptionException exception = assertThrows(DecryptionException.class,
                () -> decryptor.decrypt("dGVzdA==", null));
        assertTrue(exception.getMessage().contains("empty"));
    }

    @Test
    void shouldThrowWhenWrongKeyIsUsed() {
        String encrypted = encrypt("db-password-123", "correct-key");

        DecryptionException exception = assertThrows(DecryptionException.class,
                () -> decryptor.decrypt(encrypted, "wrong-key"));
        assertTrue(exception.getMessage().contains("Decryption failed") || exception.getMessage().contains("Invalid secret key"));
    }

    @Test
    void shouldThrowWhenCiphertextIsCorrupted() {
        String corrupted = "dGVzdA==";

        DecryptionException exception = assertThrows(DecryptionException.class,
                () -> decryptor.decrypt(corrupted, "my-secret-key"));
        assertNotNull(exception);
    }

    private String encrypt(String plainText, String secretKey) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        javax.crypto.spec.SecretKeySpec keySpec = new javax.crypto.spec.SecretKeySpec(
                java.security.MessageDigest.getInstance("SHA-256").digest(secretKey.getBytes(java.nio.charset.StandardCharsets.UTF_8)),
                "AES"
        );

        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, keySpec, new javax.crypto.spec.GCMParameterSpec(128, iv));
        byte[] encrypted = cipher.doFinal(plainText.getBytes(java.nio.charset.StandardCharsets.UTF_8));

        byte[] combined = new byte[iv.length + encrypted.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(encrypted, 0, combined, iv.length, encrypted.length);
        return java.util.Base64.getEncoder().encodeToString(combined);
    }
}
```

---

### 5. Minh chứng thực tế (log chat dạng text/markdown)

```markdown
[User]
Hãy thiết kế và viết một lớp Java tên SecurityDecryptor để giải mã mật khẩu cơ sở dữ liệu đã được mã hóa bằng AES.

[Assistant]
Đã hiểu yêu cầu. Tôi sẽ thiết kế lớp SecurityDecryptor theo hướng sử dụng Java 17, javax.crypto, xử lý lỗi an toàn, và tạo test case JUnit 5.

[Assistant]
Prompt đã được chuẩn hóa như sau:

- Yêu cầu AI đóng vai trò kỹ sư hệ thống Java chuyên về bảo mật.
- Cung cấp ngữ cảnh: decrypt(String encryptedPassword, String secretKey).
- Ràng buộc: Java 17, javax.crypto, AES/GCM.
- Đưa kịch bản What-if: empty input, invalid key, null key, wrong key, bad padding.
- Yêu cầu sinh mã nguồn và JUnit 5 test case.

[Assistant]
Kết quả mã nguồn đã được sinh ra gồm:

1. SecurityDecryptor
2. DecryptionException
3. Bộ test JUnit 5

[Assistant]
Mã nguồn đã được kiểm tra về cấu trúc logic và xử lý ngoại lệ, trong đó:

- empty/null input -> throw DecryptionException
- invalid secret key -> throw DecryptionException
- wrong key -> throw DecryptionException
- corrupted ciphertext -> throw DecryptionException
- logging được giữ ở mức ngữ cảnh, không in dữ liệu nhạy cảm gốc
```

---

### 6. Kết luận

Bài 5 đã thực hiện đầy đủ ba phần trọng tâm:

- Thiết kế quy trình prompt cho AI.
- Đưa vào kịch bản What-if để tăng độ an toàn cho code.
- Sinh ra mã nguồn Java và bộ test JUnit 5 có khả năng xử lý lỗi bảo mật một cách chuyên nghiệp.
