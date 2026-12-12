# API Server (giai đoạn 1)

Nhận đăng ký Door từ Provisioning Station, lưu Kp đã mã hóa, quản lý enrollment token.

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

**Mất KEY_ENCRYPTION_KEY là mất khả năng giải mã mọi Kp trong database.**
Dùng cùng một KEK mỗi lần chạy lại server.

## Chạy test
```powershell
python -m pytest -q
```

## Luồng với Station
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

## Việc chưa làm (giai đoạn sau)
- Sinh Kd, đóng gói bằng Kp, xoay khóa (giai đoạn 2).
- Đăng ký Robot, cấp Kr, xác thực Robot (giai đoạn 3).
- Giới hạn tốc độ thử token sai, Alembic, thu hồi Door, xoay KEK.
