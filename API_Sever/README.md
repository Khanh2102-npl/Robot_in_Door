# API Server (giai đoạn 1 + giai đoạn 3)

Giai đoạn 1: nhận đăng ký Door từ Provisioning Station, lưu Kp đã mã hóa, quản lý enrollment token.
Giai đoạn 3 (làm trước giai đoạn 2): đăng ký Robot, quyền Robot-Door, Kd tối thiểu, Robot xin Kr.
Hợp đồng chi tiết cho Station và firmware Robot: [docs/robot_api.md](docs/robot_api.md).

## Chạy trên Windows (PowerShell)

```powershell
cd API_Server
python -m pip install -r requirements.txt

python -m app.tools gen-kek          # in ra KEY_ENCRYPTION_KEY, CẤT KỸ
python -m app.tools gen-admin-key    # in ra ADMIN_API_KEY

$env:KEY_ENCRYPTION_KEY = "<dán KEK>"
$env:ADMIN_API_KEY      = "<dán admin key>"
uvicorn app.main:create_app --factory --port 8000
```
Mở http://127.0.0.1:8000/docs để thử API (nút **Authorize** nhập X-Admin-Key).

**Mất KEY_ENCRYPTION_KEY là mất khả năng giải mã mọi Kp, Kd, Ka trong database.**
Dùng cùng một KEK mỗi lần chạy lại server.

Database của giai đoạn 1 dùng lại được: giai đoạn 3 chỉ thêm bảng mới (`robots`, `door_kd`,
`robot_grants`, `request_nonces`), không đổi bảng cũ.

## Chạy test
```powershell
python -m pytest -q
```

## Luồng với Station (Door)
```powershell
# 1. Tạo Door và lấy enrollment token (hiện đúng một lần)
$h = @{ "X-Admin-Key" = $env:ADMIN_API_KEY }
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/admin/doors -Headers $h `
  -ContentType "application/json" -Body '{"door_id":"DOOR_001","gateway_id":"GW_01"}'

# 2. Station nạp Kp và đăng ký (token lấy ở bước 1)
python provision_station.py provision --port COM7 --door-id DOOR_001 --gateway-id GW_01 `
  --enrollment-token <TOKEN> --server-url http://127.0.0.1:8000 --allow-http
```
`--allow-http` chỉ chấp nhận địa chỉ loopback. Khi triển khai thật dùng HTTPS
(chạy uvicorn với `--ssl-keyfile/--ssl-certfile` hoặc đặt sau Caddy/nginx).

## Luồng Robot và Kd (thử bằng PowerShell)
```powershell
$h = @{ "X-Admin-Key" = $env:ADMIN_API_KEY }
$u = "http://127.0.0.1:8000"

# 1. Tạo Robot, lấy enrollment token (Station sẽ dùng để nạp Ka và gọi /api/robots/enroll)
Invoke-RestMethod -Method Post -Uri $u/api/admin/robots -Headers $h `
  -ContentType "application/json" -Body '{"robot_id":"ROBOT_001"}'

# 2. Cho phép Robot nhận Kr của Door
Invoke-RestMethod -Method Put -Uri $u/api/admin/robots/ROBOT_001/doors/DOOR_001 -Headers $h

# 3. Cài Kd cho Door: Station gọi server sinh Kd, nạp vào Door qua INJECT_KD, rồi xác nhận
python provision_station.py install-kd --port COM7 --door-id DOOR_001 `
  --server-url http://127.0.0.1:8000 --allow-http          # khóa admin lấy từ $env:ADMIN_API_KEY
```
Nạp Robot (cắm Robot vào một cổng COM khác):
```powershell
python provision_station.py provision-robot --port COM8 --robot-id ROBOT_001 `
  --enrollment-token <TOKEN bước 1> --server-url http://127.0.0.1:8000 --allow-http
```
Robot gọi `POST /api/robots/{robot_id}/doors/{door_id}/key` với chữ ký HMAC (xem docs/robot_api.md).

## Việc chưa làm
- Firmware Robot: WiFi, đồng bộ giờ (SNTP), gọi HTTPS xin Kr, lưu Kr theo từng Door trong NVS, đọc
  `kd_version` từ Door Info, bỏ khóa mẫu biên dịch cứng (Station và console provisioning đã xong).
- Xoay Kd có kế hoạch, thu hồi Door, cơ chế Door/Gateway tự xác nhận Kd (giai đoạn 2, 4).
- Bit quyền OPEN/CLOSE trên server (giai đoạn 5).
- Giới hạn tốc độ thử token/chữ ký sai, Alembic, xoay KEK.