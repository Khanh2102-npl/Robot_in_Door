# Hợp đồng API: Station, Robot và Server

Tài liệu này là chuẩn để viết Provisioning Station (đăng ký Robot) và firmware Robot.
Mọi số nguyên nhiều byte là Little Endian, giống phần còn lại của hệ thống.

## 1. Các khóa

| Khóa | Ai giữ | Dùng để |
|---|---|---|
| **Kp** | Door, server | Server đóng gói Kd cho Door (đã có từ giai đoạn 1) |
| **Kd** | Door, server | Gốc để dẫn xuất Kr của mọi Robot |
| **Ka** | Robot, server | Robot chứng minh danh tính với server và nhận Kr an toàn |
| **Kr** | Robot, Door | Khóa HMAC khi Robot xác thực với Door qua BLE (đã có ở Door) |

```
Kr        = HMAC-SHA256(Kd, "robot" | robot_id LE16)          (khớp derive_kr của Station và Door)
sign_key  = HMAC-SHA256(Ka, "api-sign-v1")                     (khóa ký request)
wrap_key  = HMAC-SHA256(Ka, "kr-wrap-v1")                      (khóa bọc Kr trong response)
KCV Robot = HMAC-SHA256(Ka, "RKCV" | robot_id LE16)[0:4]       (KCV Door dùng "KCV", tách miền)
```

`robot_id` dạng chuỗi là `ROBOT_001` (3-5 chữ số), dạng số là 1..65535 (số trong chuỗi).

## 2. Đăng ký Robot (Station -> Server)

1. Admin tạo Robot: `POST /api/admin/robots` `{"robot_id":"ROBOT_001"}` (header `X-Admin-Key`)
   -> `201 {"robot_id","status":"UNPROVISIONED","enrollment_token","expires_at"}`. Token chỉ hiện một lần.
2. Station sinh Ka (32 byte ngẫu nhiên), nạp xuống Robot, rồi gọi:

```
POST /api/robots/enroll
{
  "robot_id": "ROBOT_001",
  "device_id": "ESP32C6_<MAC hex hoa>",
  "enrollment_token": "<token bước 1>",
  "key_id": 1,                       // tăng mỗi lần nạp lại, > key_id trước đó
  "kcv": "<8 hex>",                  // KCV Robot ở trên, tính từ Ka vừa sinh
  "robot_key": "<64 hex = Ka>"
}
-> 200 {"status":"REGISTERED","robot_id","key_id","already_registered":false}
```

Gửi lại y nguyên sau khi mất phản hồi thì trả `already_registered: true`. KCV sai trả 400 và
**không** làm hỏng token. Lỗi 401/409 xem `main.py` / `robots.py`.

Quản trị thêm: `POST /api/admin/robots/{id}/enrollment-token` (cấp lại token),
`/reprovision` (nạp lại, key_id phải tăng), `/revoke` (thu hồi), `GET /api/admin/robots[/{id}]`.

## 3. Quyền Robot - Door

```
PUT    /api/admin/robots/{robot_id}/doors/{door_id}     cấp quyền nhận Kr của Door này (idempotent)
DELETE /api/admin/robots/{robot_id}/doors/{door_id}     thu quyền (204)
GET    /api/admin/grants?robot_id=&door_id=             liệt kê
```

Giai đoạn này quyền chỉ quyết định Robot nào **nhận được Kr**. Bit OPEN/CLOSE vẫn do ACL cục bộ
của Door quyết định (giai đoạn 5). Robot vẫn phải có trong ACL của Door.

## 4. Kd (phần tối thiểu của giai đoạn 2)

```
POST /api/admin/doors/{door_id}/kd
-> 200 {"door_id","version","status":"PENDING","package_b64":"<71 byte>"}
```

`package_b64` là gói Kd đúng định dạng `provision_kd.h` (nạp bằng lệnh `INJECT_KD`). Gọi lại khi
còn Kd PENDING thì trả lại **cùng** Kd (nạp lỗi thì gọi lại được).

```
POST /api/admin/doors/{door_id}/kd/{version}/confirm
-> 200 {"door_id","version","status":"ACTIVE"}
```

Station gọi `confirm` **sau khi** Door trả OK cho `INJECT_KD`. Chỉ Kd ACTIVE mới được dùng để cấp Kr,
nhờ vậy server không bao giờ cấp Kr của một Kd mà Door chưa cài. Kd cũ thành SUPERSEDED.

## 5. Robot xin Kr

```
POST /api/robots/{robot_id}/doors/{door_id}/key        (không có thân request)
X-Timestamp: <giây Unix, số nguyên>
X-Nonce:     <32 ký tự hex = 16 byte ngẫu nhiên, dùng một lần>
X-Signature: <64 ký tự hex>
```

Chuỗi ký (các dòng nối bằng `\n`, không có `\n` ở cuối):

```
v1
POST
/api/robots/ROBOT_001/doors/DOOR_001/key
<X-Timestamp>
<X-Nonce>
<hex thường của SHA-256(thân request)>      // thân rỗng: e3b0c442...b855
```

`X-Signature = hex( HMAC-SHA256(sign_key, chuỗi ký) )`. `path` là phần đường dẫn của URL, không gồm
query. Dùng chữ hex thường.

Server từ chối (401, cùng một thông báo cho mọi lý do) nếu: thiếu/sai định dạng header, Robot không
tồn tại hoặc không REGISTERED, chữ ký sai, giờ lệch quá `REQUEST_SKEW_SECONDS` (mặc định 60 giây),
hoặc nonce đã dùng. Vì vậy Robot **phải có giờ đúng** (SNTP) và sinh nonce mới cho mỗi lần gọi,
kể cả lần gọi lại.

```
-> 200 {"robot_id","door_id","kd_version","wrapped_kr":"<base64 của gói 69 byte>"}
   Header: Cache-Control: no-store
-> 403  Robot chưa được cấp quyền với Door này (hoặc Door không tồn tại)
-> 409  Door chưa có Kd được xác nhận
```

### Gói `wrapped_kr` (69 byte)

```
[0]      fmt = 0x01
[1..2]   robot_id
[3..4]   door_id
[5..8]   kd_version
[9..20]  nonce (12)
[21..52] ciphertext (32) = Kr
[53..68] tag (16)
```

AES-256-GCM, khóa `wrap_key`, nonce như trên, **AAD = 9 byte đầu** (fmt | robot_id | door_id |
kd_version). Robot phải kiểm tra `robot_id` và `door_id` trong header đúng là của mình và Door cần,
rồi lưu `Kr` cùng `kd_version`.

`kd_version` là số của Kd; byte cuối của Door Info (`reserved`) bằng `kd_version & 0xFF`, dùng để
Robot biết Kr đang giữ còn khớp Door hay không.

## 6. Giới hạn đã biết

- **Thu hồi Robot** chỉ chặn việc xin Kr mới. Kr Robot đã nhận vẫn còn hiệu lực với Door cho tới khi
  xoay Kd (giai đoạn 2) và Door bỏ Kd cũ (24 giờ ân hạn theo `DOOR_KD_GRACE_MS`).
- Chưa giới hạn tốc độ gọi sai (chữ ký, token). Kẻ biết `robot_id` có thể làm đầy nhật ký
  bằng các request chữ ký sai.
- TLS: server chạy sau HTTPS khi triển khai. Dù vậy Kr trong response vẫn được bọc bằng Ka.
- Ka lưu trong NVS của Robot: cần bật NVS encryption / flash encryption khi triển khai thật.
- `key_id`, `version` lưu kiểu `Integer`; trên PostgreSQL (32 bit có dấu) giới hạn thực tế là 2^31-1.