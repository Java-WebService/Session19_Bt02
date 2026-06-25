# Phần 1 - Phân tích logic: InsecureTokenService

## 1. Phân tích chi tiết đoạn code InsecureTokenService

Lớp `InsecureTokenService` thực hiện hai chức năng chính:

- **Tạo Access Token (`generateAccessToken`)**: Sử dụng thư viện `jjwt` để tạo một JWT chứa thông tin người dùng (username) trong trường `subject`, thời điểm phát hành (`issuedAt`), thời điểm hết hạn (`expiration`), và được ký bằng thuật toán HMAC-SHA256 (`HS256`) với một khóa bí mật.
- **Xác thực Token (`validateToken`)**: Phân tích cú pháp và xác minh chữ ký của token bằng cùng khóa bí mật đã dùng để ký. Nếu chữ ký hợp lệ và token chưa hết hạn, phương thức trả về `true`; ngược lại trả về `false`.

Tuy nhiên, cách triển khai hiện tại chứa **hai lỗ hổng bảo mật nghiêm trọng** được phân tích chi tiết bên dưới.

---

## 2. Hai lỗ hổng bảo mật chính

### 2.1. Lỗ hổng 1: HARDCODED_SECRET_KEY — Khóa bí mật bị hardcode trong mã nguồn

```java
private static final String HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort";
```

**Giải thích:**

Secret Key là yếu tố cốt lõi đảm bảo tính toàn vẹn và xác thực của JWT. Khi secret key được hardcode trực tiếp trong mã nguồn:

- **Dễ bị lộ qua mã nguồn**: Bất kỳ ai có quyền truy cập vào repository (kể cả các nhân viên nội bộ, hoặc nếu repo vô tình bị public) đều có thể đọc được secret key.
- **Dễ bị lộ qua reverse-engineering**: Đối với ứng dụng đã biên dịch (file `.class` hoặc `.jar`), kẻ tấn công có thể sử dụng các công cụ decompile (như JD-GUI, CFR) để trích xuất chuỗi secret key từ bytecode.
- **Dễ bị lộ qua bộ nhớ**: Secret key tồn tại dưới dạng chuỗi tĩnh (`static final String`) trong bộ nhớ heap của JVM, có thể bị trích xuất thông qua memory dump.
- **Không thể thay đổi linh hoạt**: Khi cần thay đổi secret key (ví dụ: sau sự cố bảo mật), phải sửa mã nguồn, biên dịch lại, và triển khai lại toàn bộ ứng dụng — gây gián đoạn dịch vụ.
- **Chuỗi key có thể không đủ mạnh**: Chuỗi `"ThisIsAVerySecretKeyButItsHardcodedAndTooShort"` mặc dù dài nhưng mang tính mô tả, dễ đoán, và không được tạo ngẫu nhiên theo chuẩn mật mã.

### 2.2. Lỗ hổng 2: ACCESS_TOKEN_EXPIRATION_DAYS — Thời gian hết hạn quá dài (30 ngày)

```java
private static final long ACCESS_TOKEN_EXPIRATION_DAYS = 30;
```

**Giải thích:**

Access Token có thời gian sống 30 ngày đồng nghĩa với việc:

- **Khung thời gian khai thác rất lớn**: Nếu token bị đánh cắp (qua XSS, man-in-the-middle, log file, v.v.), kẻ tấn công có đến 30 ngày để tự do truy cập hệ thống với quyền hạn của nạn nhân.
- **Khó phát hiện và ngăn chặn kịp thời**: Trong 30 ngày, kẻ tấn công có thể thực hiện hàng nghìn giao dịch chứng khoán bất hợp pháp trước khi bị phát hiện.
- **Vi phạm nguyên tắc "least privilege" về thời gian**: Theo best practice, Access Token nên có thời gian sống ngắn (thường 5-30 phút) để giảm thiểu thiệt hại khi bị lộ.

---

## 3. Các kịch bản và hậu quả khi bị khai thác

### Kịch bản 1: Kẻ tấn công tìm được Secret Key và tạo token giả mạo quyền Admin

**Cách khai thác:**
1. Kẻ tấn công truy cập vào mã nguồn (qua GitHub repo bị public, truy cập trái phép vào hệ thống CI/CD, hoặc decompile file JAR).
2. Tìm thấy giá trị `HARDCODED_SECRET_KEY = "ThisIsAVerySecretKeyButItsHardcodedAndTooShort"`.
3. Sử dụng secret key này để tự tạo JWT với `subject = "admin"` và thời gian hết hạn tùy ý.
4. Gửi token giả mạo đến hệ thống để thực hiện các thao tác với quyền quản trị viên.

**Hậu quả:**
- Toàn quyền kiểm soát hệ thống giao dịch chứng khoán.
- Thực hiện lệnh mua/bán chứng khoán trái phép trên tài khoản của bất kỳ người dùng nào.
- Truy cập và đánh cắp thông tin cá nhân, tài chính nhạy cảm của toàn bộ khách hàng.
- Xóa, sửa đổi dữ liệu giao dịch lịch sử nhằm che giấu dấu vết.

**Minh họa trong code:**
```java
Key realSecretKeyForAttacker = Keys.hmacShaKeyFor(HARDCODED_SECRET_KEY.getBytes());
String perfectlyForgedToken = Jwts.builder()
        .setSubject("admin")
        .setIssuedAt(new Date())
        .setExpiration(Date.from(Instant.now().plus(30, ChronoUnit.DAYS)))
        .signWith(realSecretKeyForAttacker, SignatureAlgorithm.HS256)
        .compact();
```
Token giả mạo này sẽ được hệ thống chấp nhận hoàn toàn vì chữ ký khớp với secret key của server → `validateToken()` trả về `true`.

### Kịch bản 2: Token hợp lệ bị đánh cắp và sử dụng trong thời gian dài

**Cách khai thác:**
1. Kẻ tấn công đánh cắp Access Token của một người dùng thông qua: tấn công XSS trên giao diện web, nghe lén mạng (nếu không sử dụng HTTPS), đọc từ log file, hoặc truy cập trái phép vào trình duyệt/thiết bị của nạn nhân.
2. Vì token có thời gian sống 30 ngày, kẻ tấn công sử dụng token bị đánh cắp liên tục trong suốt khoảng thời gian đó.

**Hậu quả:**
- Kẻ tấn công mạo danh nạn nhân trong 30 ngày liên tục.
- Thực hiện giao dịch chứng khoán bất hợp pháp dưới danh nghĩa nạn nhân.
- Ngay cả khi nạn nhân đổi mật khẩu, token cũ vẫn hoạt động vì JWT là stateless — server không kiểm tra trạng thái session.
- Gây thiệt hại tài chính lớn và mất uy tín cho hệ thống.

### Kịch bản 3: Tấn công Brute-force Secret Key

**Cách khai thác:**
1. Kẻ tấn công thu thập được một token hợp lệ (ví dụ: từ network traffic).
2. Vì secret key là chuỗi có ý nghĩa (dễ đoán), kẻ tấn công sử dụng các công cụ như `hashcat` hoặc `jwt-cracker` để thử dò tìm secret key bằng phương pháp brute-force hoặc dictionary attack.
3. Nếu tìm được secret key, quay lại Kịch bản 1.

**Hậu quả:**
- Tương tự Kịch bản 1 — toàn quyền tạo token giả mạo cho bất kỳ người dùng nào.

### Kịch bản 4: Kết hợp cả hai lỗ hổng — Mức độ nghiêm trọng nhân lên

Khi kẻ tấn công vừa có được secret key (từ Kịch bản 1 hoặc 3) VÀ có thể tạo token với thời gian sống 30 ngày:

- Tạo hàng loạt token giả mạo cho nhiều tài khoản khác nhau với thời gian sống cực dài.
- Duy trì quyền truy cập bền vững vào hệ thống mà không cần xác thực lại.
- Ngay cả khi hệ thống phát hiện và thay đổi secret key, các token đã tạo trước đó vẫn hoạt động cho đến khi hết hạn (30 ngày) nếu hệ thống không có cơ chế revoke token.

---

## 4. Tổng kết

| Lỗ hổng | Nguyên nhân | Hậu quả | Mức độ nghiêm trọng |
|---|---|---|---|
| Hardcoded Secret Key | Secret key nằm trực tiếp trong mã nguồn | Kẻ tấn công tạo token giả mạo tùy ý | **Nghiêm trọng (Critical)** |
| Token hết hạn sau 30 ngày | Thời gian sống quá dài | Token bị đánh cắp có thể sử dụng trong 30 ngày | **Cao (High)** |
| Kết hợp cả hai | — | Toàn quyền truy cập hệ thống trong thời gian dài, không thể ngăn chặn | **Nghiêm trọng (Critical)** |
