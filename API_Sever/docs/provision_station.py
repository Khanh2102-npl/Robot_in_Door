#!/usr/bin/env python3
"""
Provisioning Station cho Door Node và Robot (ESP32-C6, cổng CH343/UART0).

Lệnh:
  hello                 đọc thông tin chip, MAC, trạng thái (Door hoặc Robot)
  status                đọc trạng thái, KCV (Door hoặc Robot)
  provision             (Door) sinh Kp, nạp vào Door, kiểm tra KCV, đăng ký lên server
  resume                (Door) đăng ký lại lên server nếu lần trước nạp xong mà server lỗi
  provision-robot       (Robot) sinh Ka, nạp vào Robot, kiểm tra KCV, đăng ký lên server
  resume-robot          (Robot) đăng ký lại lên server nếu lần trước nạp xong mà server lỗi
  install-kd            (Door) xin server sinh Kd, nạp vào Door qua INJECT_KD, rồi xác nhận
  erase                 xóa khóa trên Door (Kp/Kd) hoặc Robot (Ka); cần GIỮ nút BOOT
  test-kd               (thử nghiệm) tạo gói Kd mã hóa bằng Kp từ mock DB rồi nạp qua UART

Server: --mock-server FILE ghi bản đăng ký ra file JSON; --server-url URL gọi
POST <URL>/api/devices/enroll (Door) hoặc /api/robots/enroll (Robot). Mock DB chứa
khóa dạng rõ, CHỈ DÙNG ĐỂ THỬ. install-kd cần --server-url và khóa admin
(biến môi trường ADMIN_API_KEY, hoặc --admin-key).

Ví dụ nạp một Robot (token lấy từ POST /api/admin/robots):
  python provision_station.py provision-robot --port COM8 --robot-id ROBOT_001 \\
      --enrollment-token <TOKEN> --server-url http://127.0.0.1:8000 --allow-http

Giao thức UART xem provision_console.h bên Door và robot_provision_console.h bên Robot.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import serial

PREFIX = "@PROV "
ERR_NAMES = {
    0x01: "CRC sai", 0x02: "sai định dạng", 0x03: "lệnh không biết",
    0x04: "thiết bị đã có khóa (cần ERASE để nạp lại)", 0x05: "thiết bị chưa có khóa",
    0x06: "lỗi lưu trữ NVS", 0x07: "chưa giữ nút BOOT để xác nhận",
    0x08: "door_id khác DOOR_NODE_ID trong firmware", 0x09: "GCM tag sai (sai Kp hoặc gói hỏng)",
    0x0A: "replay: version không lớn hơn bản đang lưu", 0x0B: "key_id không khớp",
    0x0C: "lệnh bị tắt trong firmware", 0x0D: "gói Kd sai định dạng",
}


class ProvError(Exception):
    pass


class EnrollRejected(ProvError):
    """Server từ chối hẳn (4xx): gửi lại y nguyên cũng vô ích, không thử lại."""


# --------------------------------------------------------------------------- #
# Tiện ích mật mã / định dạng
# --------------------------------------------------------------------------- #
def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def compute_kcv(kp: bytes, door_num: int) -> bytes:
    return hmac.new(kp, b"KCV" + struct.pack("<H", door_num), hashlib.sha256).digest()[:4]


def compute_robot_kcv(ka: bytes, robot_num: int) -> bytes:
    """KCV của Robot dùng nhãn "RKCV" (Door dùng "KCV") để hai loại không bao giờ trùng."""
    return hmac.new(ka, b"RKCV" + struct.pack("<H", robot_num), hashlib.sha256).digest()[:4]


def derive_kr(kd: bytes, robot_id: int) -> bytes:
    return hmac.new(kd, b"robot" + struct.pack("<H", robot_id), hashlib.sha256).digest()


def build_kd_package(kp: bytes, door_num: int, key_id: int, version: int, kd: bytes) -> bytes:
    """fmt|door_id|version|key_id (AAD, 11 byte) | nonce(12) | ct(32) | tag(16)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    header = struct.pack("<BHII", 0x01, door_num, version, key_id)
    nonce = secrets.token_bytes(12)
    ct_tag = AESGCM(kp).encrypt(nonce, kd, header)      # ct(32) || tag(16)
    return header + nonce + ct_tag


def parse_door_id(text: str) -> int:
    m = re.fullmatch(r"DOOR_(\d+)", text.upper())
    value = int(m.group(1)) if m else int(text, 0)
    if not 1 <= value <= 0xFFFF:
        raise ProvError(f"door_id ngoài khoảng 1..65535: {text}")
    return value


def door_name(num: int) -> str:
    return f"DOOR_{num:03d}"


def parse_robot_id(text: str) -> int:
    """Nhận "ROBOT_001", "1" hoặc "0x1"."""
    m = re.fullmatch(r"ROBOT_(\d+)", text.upper())
    try:
        value = int(m.group(1)) if m else int(text, 0)
    except ValueError:
        raise ProvError(f"robot_id không hợp lệ: {text}")
    if not 1 <= value <= 0xFFFF:
        raise ProvError(f"robot_id ngoài khoảng 1..65535: {text}")
    return value


def robot_name(num: int) -> str:
    return f"ROBOT_{num:03d}"


def write_private(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)


# --------------------------------------------------------------------------- #
# Liên kết UART với Door hoặc Robot (cùng một giao thức dòng văn bản)
# --------------------------------------------------------------------------- #
class DoorLink:
    def __init__(self, port: str, baud: int = 115200, timeout: float = 3.0):
        self.ser = serial.Serial()
        self.ser.port = port
        self.ser.baudrate = baud
        self.ser.timeout = 0.2
        # Không để DTR/RTS reset chip khi mở cổng.
        self.ser.dtr = False
        self.ser.rts = False
        self.ser.open()
        self.timeout = timeout

    def close(self):
        self.ser.close()

    def request(self, cmd: str, payload: bytes = b"", retries: int = 1) -> bytes:
        """Gửi lệnh, trả payload của phản hồi OK. Chỉ HELLO/STATUS nên retries > 1."""
        last = None
        for _ in range(retries):
            try:
                return self._once(cmd, payload)
            except TimeoutError as e:
                last = e
        raise ProvError(f"{cmd}: không nhận được phản hồi ({last})")

    def _once(self, cmd: str, payload: bytes) -> bytes:
        body = f"{cmd} {payload.hex().upper() or '-'}"
        line = f"{PREFIX}{body} *{crc16_ccitt(body.encode()):04X}\n"
        self.ser.reset_input_buffer()
        self.ser.write(line.encode())
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            raw = self.ser.readline().decode(errors="replace").strip()
            if PREFIX not in raw:
                continue
            text = raw.split(PREFIX, 1)[1]
            if " *" not in text:
                continue
            rbody, crc_txt = text.rsplit(" *", 1)
            try:
                if int(crc_txt, 16) != crc16_ccitt(rbody.encode()):
                    continue                         # dòng bị log chen ngang
            except ValueError:
                continue
            parts = rbody.split(" ")
            if len(parts) != 3:
                continue
            status, rcmd, hexp = parts
            if rcmd != cmd and rcmd != "?":
                continue
            data = b"" if hexp == "-" else bytes.fromhex(hexp)
            if status == "OK":
                return data
            code = data[0] if data else 0
            raise ProvError(f"{cmd}: thiết bị báo lỗi 0x{code:02X} ({ERR_NAMES.get(code, '?')})")
        raise TimeoutError("hết thời gian chờ")

    # Lệnh có cấu trúc. Door và Robot trả lời HELLO/STATUS với độ dài khác nhau,
    # nên độ dài payload cho biết đang nói chuyện với loại thiết bị nào.
    def hello(self) -> dict:
        d = self.request("HELLO", retries=3)
        if len(d) == 13:
            ver, chip, fwM, fwm, state, mac, door = struct.unpack("<BBBBB6sH", d)
            return {"role": "door", "proto": ver, "chip": chip, "fw": f"{fwM}.{fwm}",
                    "provisioned": bool(state), "mac": mac, "door_id": door}
        if len(d) == 14:
            ver, chip, fwM, fwm, state, mac, robot, role = struct.unpack("<BBBBB6sHB", d)
            if role != 1:
                raise ProvError(f"HELLO: loại thiết bị không biết ({role})")
            return {"role": "robot", "proto": ver, "chip": chip, "fw": f"{fwM}.{fwm}",
                    "provisioned": bool(state), "mac": mac, "robot_id": robot}
        raise ProvError(f"HELLO: phản hồi dài {len(d)} byte, không đúng định dạng")

    def status(self) -> dict:
        d = self.request("STATUS", retries=3)
        if len(d) == 16:
            st, door, key_id, kd_p, kd_v, kcv = struct.unpack("<BHIBI4s", d)
            return {"role": "door", "provisioned": bool(st), "door_id": door, "key_id": key_id,
                    "kd_present": bool(kd_p), "kd_version": kd_v, "kcv": kcv}
        if len(d) == 11:
            st, robot, key_id, kcv = struct.unpack("<BHI4s", d)
            return {"role": "robot", "provisioned": bool(st), "robot_id": robot,
                    "key_id": key_id, "kcv": kcv}
        raise ProvError(f"STATUS: phản hồi dài {len(d)} byte, không đúng định dạng")


# --------------------------------------------------------------------------- #
# Server (mock hoặc HTTP)
# --------------------------------------------------------------------------- #
class MockServer:
    def __init__(self, path: str):
        self.path = path

    def _load(self) -> dict:
        if os.path.exists(self.path):
            with open(self.path) as f:
                return json.load(f)
        return {"devices": {}}

    def enroll(self, rec: dict) -> dict:
        db = self._load()
        if not rec.get("enrollment_token"):
            raise ProvError("mock server: thiếu enrollment_token")
        old = db["devices"].get(rec["door_id"])
        if old and old.get("status") == "REGISTERED":
            raise ProvError(f"mock server: {rec['door_id']} đã REGISTERED")
        kp = bytes.fromhex(rec["provisioning_key"])
        door_num = parse_door_id(rec["door_id"])
        if compute_kcv(kp, door_num).hex().upper() != rec["kcv"].upper():
            raise ProvError("mock server: KCV không khớp Kp")
        db["devices"][rec["door_id"]] = dict(rec, status="REGISTERED")
        write_private(self.path, db)
        return {"status": "REGISTERED"}

    def enroll_robot(self, rec: dict) -> dict:
        db = self._load()
        if not rec.get("enrollment_token"):
            raise ProvError("mock server: thiếu enrollment_token")
        robots = db.setdefault("robots", {})
        old = robots.get(rec["robot_id"])
        if old and old.get("status") == "REGISTERED":
            raise ProvError(f"mock server: {rec['robot_id']} đã REGISTERED")
        ka = bytes.fromhex(rec["robot_key"])
        robot_num = parse_robot_id(rec["robot_id"])
        if compute_robot_kcv(ka, robot_num).hex().upper() != rec["kcv"].upper():
            raise ProvError("mock server: KCV không khớp Ka")
        robots[rec["robot_id"]] = dict(rec, status="REGISTERED")
        write_private(self.path, db)
        return {"status": "REGISTERED"}

    def get_device(self, door_id: str) -> dict:
        dev = self._load()["devices"].get(door_id)
        if not dev:
            raise ProvError(f"mock DB không có {door_id}")
        return dev


class HttpServer:
    def __init__(self, base_url: str, admin_key: str = ""):
        self.base = base_url.rstrip("/")
        self.admin_key = admin_key

    def _request(self, method: str, path: str, body=None, admin: bool = False) -> dict:
        data = json.dumps(body).encode() if body is not None else (b"" if method == "POST" else None)
        headers = {"Content-Type": "application/json"} if body is not None else {}
        if admin:
            if not self.admin_key:
                raise ProvError("Cần khóa admin: đặt biến môi trường ADMIN_API_KEY (hoặc --admin-key)")
            headers["X-Admin-Key"] = self.admin_key
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:         # phải bắt trước URLError
            detail = ""
            try:
                detail = json.load(e).get("detail", "")
                if isinstance(detail, list):
                    detail = "; ".join(
                        f"{'.'.join(map(str, x.get('loc', [])))}: {x.get('msg', '')}"
                        for x in detail)
            except Exception:
                pass
            msg = f"server từ chối (HTTP {e.code}): {detail}"
            if 400 <= e.code < 500 and e.code not in (408, 429):
                raise EnrollRejected(msg)
            raise ProvError(msg)
        except (urllib.error.URLError, OSError) as e:
            raise ProvError(f"gọi server thất bại: {e}")

    def enroll(self, rec: dict) -> dict:
        return self._request("POST", "/api/devices/enroll", rec)

    def enroll_robot(self, rec: dict) -> dict:
        return self._request("POST", "/api/robots/enroll", rec)

    def admin(self, method: str, path: str) -> dict:
        return self._request(method, path, admin=True)


def make_server(a):
    if a.mock_server:
        return MockServer(a.mock_server)
    if a.server_url:
        u = urllib.parse.urlparse(a.server_url)
        loopback = u.hostname in ("127.0.0.1", "localhost", "::1")
        if not (u.scheme == "https" or (u.scheme == "http" and a.allow_http and loopback)):
            raise ProvError("Dùng https://. http:// chỉ được phép với 127.0.0.1/localhost "
                            "kèm --allow-http (khóa đang đi trong yêu cầu này)")
        return HttpServer(a.server_url, a.admin_key or os.environ.get("ADMIN_API_KEY", ""))
    raise ProvError("Cần --mock-server FILE hoặc --server-url URL")


# --------------------------------------------------------------------------- #
# Các lệnh
# --------------------------------------------------------------------------- #
def pending_path(a, name: str) -> str:
    return os.path.join(a.state_dir, f"pending_{name}.json")


def cmd_hello(a, link):
    h = link.hello()
    print(f"chip={h['chip']} (13 = ESP32-C6)  fw={h['fw']}  MAC={h['mac'].hex(':')}")
    if h["role"] == "door":
        print("Door:", "PROVISIONED" if h["provisioned"] else "UNPROVISIONED",
              f" door_id=0x{h['door_id']:04X}")
    else:
        print("Robot:", "PROVISIONED" if h["provisioned"] else "UNPROVISIONED",
              f" robot_id=0x{h['robot_id']:04X}")


def cmd_status(a, link):
    s = link.status()
    state = "PROVISIONED" if s["provisioned"] else "UNPROVISIONED"
    if s["role"] == "door":
        print("Door:", state,
              f"door_id=0x{s['door_id']:04X} key_id={s['key_id']} "
              f"kd={'v' + str(s['kd_version']) if s['kd_present'] else 'chưa có'} "
              f"KCV={s['kcv'].hex().upper()}")
    else:
        print("Robot:", state,
              f"robot_id=0x{s['robot_id']:04X} key_id={s['key_id']} KCV={s['kcv'].hex().upper()}")


def finish_enroll(a, rec: dict, robot: bool = False) -> bool:
    server = make_server(a)
    for attempt in range(1, 4):
        try:
            if robot:
                server.enroll_robot(rec)
            else:
                server.enroll(rec)
            return True
        except EnrollRejected as e:
            print(f"  server từ chối, không thử lại: {e}")
            return False
        except ProvError as e:
            print(f"  đăng ký lần {attempt} thất bại: {e}")
            time.sleep(1)
    return False


def cmd_provision(a, link):
    door_num = parse_door_id(a.door_id)
    name = door_name(door_num)
    make_server(a)                      # báo lỗi cấu hình server TRƯỚC khi đụng tới thiết bị
    h = link.hello()
    if h["role"] != "door":
        raise ProvError("Thiết bị trên cổng này là Robot, hãy dùng 'provision-robot'.")
    if h["provisioned"]:
        raise ProvError("Door đã có Kp. Muốn nạp lại: chạy 'erase' (giữ nút BOOT) rồi 'provision'.")
    device_id = "ESP32C6_" + h["mac"].hex().upper()
    print(f"Thiết bị {device_id}, fw {h['fw']}")

    kp = secrets.token_bytes(32)
    expected = compute_kcv(kp, door_num)
    rec = {"door_id": name, "device_id": device_id, "gateway_id": a.gateway_id,
           "enrollment_token": a.enrollment_token, "key_id": a.key_id,
           "kcv": expected.hex().upper(), "provisioning_key": kp.hex()}

    # Lưu bản dự phòng TRƯỚC khi nạp để không mất Kp nếu server lỗi sau đó.
    pend = pending_path(a, name)
    write_private(pend, rec)
    try:
        got = link.request("SET_KP", struct.pack("<HI", door_num, a.key_id) + kp)
    except ProvError as e:
        if "không nhận được phản hồi" not in str(e):
            os.remove(pend)                  # Door từ chối: chắc chắn chưa lưu
        raise
    if not hmac.compare_digest(got, expected):
        raise ProvError("KCV Door trả về KHÔNG khớp. Chạy 'status' kiểm tra, cần 'erase' nếu sai.")
    print(f"Đã nạp Kp, KCV khớp ({expected.hex().upper()}).")

    if finish_enroll(a, rec):
        os.remove(pend)
        print(f"Đăng ký server xong: {name} -> REGISTERED.")
    else:
        print(f"CHƯA đăng ký được server. Kp lưu tạm ở {pend}; chạy 'resume' khi server sẵn sàng.")
        sys.exit(2)


def cmd_resume(a, link):
    name = door_name(parse_door_id(a.door_id))
    pend = pending_path(a, name)
    if not os.path.exists(pend):
        raise ProvError(f"Không có bản đăng ký chờ cho {name}")
    with open(pend) as f:
        rec = json.load(f)
    if a.enrollment_token:
        rec["enrollment_token"] = a.enrollment_token
    if finish_enroll(a, rec):
        os.remove(pend)
        print(f"Đăng ký xong: {name}.")
    else:
        sys.exit(2)


def cmd_provision_robot(a, link):
    if not a.robot_id:
        raise ProvError("Cần --robot-id (ví dụ ROBOT_001)")
    robot_num = parse_robot_id(a.robot_id)
    name = robot_name(robot_num)
    make_server(a)                      # báo lỗi cấu hình server TRƯỚC khi đụng tới thiết bị
    h = link.hello()
    if h["role"] != "robot":
        raise ProvError("Thiết bị trên cổng này là Door, hãy dùng 'provision'.")
    if h["provisioned"]:
        raise ProvError("Robot đã có danh tính. Muốn nạp lại: chạy 'erase' (giữ nút BOOT) "
                        "rồi 'provision-robot'.")
    device_id = "ESP32C6_" + h["mac"].hex().upper()
    print(f"Thiết bị {device_id}, fw {h['fw']}")

    ka = secrets.token_bytes(32)
    expected = compute_robot_kcv(ka, robot_num)
    rec = {"robot_id": name, "device_id": device_id,
           "enrollment_token": a.enrollment_token, "key_id": a.key_id,
           "kcv": expected.hex().upper(), "robot_key": ka.hex()}

    # Lưu bản dự phòng TRƯỚC khi nạp để không mất Ka nếu server lỗi sau đó.
    pend = pending_path(a, name)
    write_private(pend, rec)
    try:
        got = link.request("SET_ROBOT", struct.pack("<HI", robot_num, a.key_id) + ka)
    except ProvError as e:
        if "không nhận được phản hồi" not in str(e):
            os.remove(pend)                  # Robot từ chối: chắc chắn chưa lưu
        raise
    if not hmac.compare_digest(got, expected):
        raise ProvError("KCV Robot trả về KHÔNG khớp. Chạy 'status' kiểm tra, cần 'erase' nếu sai.")
    print(f"Đã nạp Ka, KCV khớp ({expected.hex().upper()}).")

    if finish_enroll(a, rec, robot=True):
        os.remove(pend)
        print(f"Đăng ký server xong: {name} -> REGISTERED.")
        print(f"Bước tiếp: cấp quyền  PUT /api/admin/robots/{name}/doors/<DOOR_ID>  "
              f"và cài Kd cho Door bằng 'install-kd'.")
    else:
        print(f"CHƯA đăng ký được server. Ka lưu tạm ở {pend}; chạy 'resume-robot' khi server sẵn sàng.")
        sys.exit(2)


def cmd_resume_robot(a, link):
    if not a.robot_id:
        raise ProvError("Cần --robot-id (ví dụ ROBOT_001)")
    name = robot_name(parse_robot_id(a.robot_id))
    pend = pending_path(a, name)
    if not os.path.exists(pend):
        raise ProvError(f"Không có bản đăng ký chờ cho {name}")
    with open(pend) as f:
        rec = json.load(f)
    if a.enrollment_token:
        rec["enrollment_token"] = a.enrollment_token
    if finish_enroll(a, rec, robot=True):
        os.remove(pend)
        print(f"Đăng ký xong: {name}.")
    else:
        sys.exit(2)


def confirm_kd(server, name: str, version: int) -> bool:
    for attempt in range(1, 4):
        try:
            server.admin("POST", f"/api/admin/doors/{name}/kd/{version}/confirm")
            return True
        except EnrollRejected as e:
            print(f"  server từ chối xác nhận, không thử lại: {e}")
            return False
        except ProvError as e:
            print(f"  xác nhận lần {attempt} thất bại: {e}")
            time.sleep(1)
    return False


def cmd_install_kd(a, link):
    """Server sinh Kd -> nạp vào Door (INJECT_KD) -> xác nhận với server.
    Server chỉ cấp Kr theo Kd sau khi bước xác nhận thành công."""
    door_num = parse_door_id(a.door_id)
    name = door_name(door_num)
    server = make_server(a)
    if not isinstance(server, HttpServer):
        raise ProvError("install-kd cần --server-url (không dùng được với --mock-server)")

    if a.confirm_version:               # Door đã cài xong từ lần trước, chỉ còn xác nhận
        if confirm_kd(server, name, a.confirm_version):
            print(f"Server đã xác nhận Kd version={a.confirm_version} của {name}.")
            return
        sys.exit(2)

    s = link.status()
    if s["role"] != "door":
        raise ProvError("Thiết bị trên cổng này là Robot, install-kd chỉ dùng cho Door.")
    if not s["provisioned"]:
        raise ProvError("Door chưa có Kp: chạy 'provision' trước.")
    if s["door_id"] != door_num:
        raise ProvError(f"Door này có door_id=0x{s['door_id']:04X}, khác --door-id {a.door_id}")

    # Door từ chối Kd có version không lớn hơn bản nó đang giữ: xin version đủ lớn.
    min_version = s["kd_version"] + 1 if s["kd_present"] else 1
    r = server.admin("POST", f"/api/admin/doors/{name}/kd?min_version={min_version}")
    pkg = base64.b64decode(r["package_b64"])
    if len(pkg) != 71:
        raise ProvError(f"Gói Kd từ server dài {len(pkg)} byte, mong đợi 71")
    print(f"Server cấp Kd version={r['version']} cho {name}, đang nạp vào Door...")

    d = link.request("INJECT_KD", pkg)
    version = struct.unpack("<I", d)[0]
    if version != r["version"]:
        raise ProvError(f"Door báo version {version}, server cấp {r['version']}")
    print(f"Door đã cài Kd version={version}.")

    if confirm_kd(server, name, version):
        print(f"Server đã xác nhận: Kd version={version} của {name} -> ACTIVE.")
    else:
        print(f"Door ĐÃ cài Kd nhưng server CHƯA xác nhận. Chạy lại:\n"
              f"  install-kd --door-id {name} --server-url ... --confirm-version {version}")
        sys.exit(2)


def cmd_erase(a, link):
    h = link.hello()
    input("Giữ nút BOOT trên thiết bị, rồi nhấn Enter (giữ nút cho đến khi có kết quả)... ")
    link.request("ERASE")
    if h["role"] == "door":
        print("Đã xóa Kp và Kd trên Door. Nhớ thu hồi/đánh dấu bản ghi cũ trên server.")
    else:
        print("Đã xóa Ka trên Robot. Nhớ gọi /api/admin/robots/<id>/reprovision "
              "trên server trước khi nạp lại.")


def cmd_test_kd(a, link):
    """Mô phỏng việc server cấp Kd. Thật sự sau này do server làm."""
    if not a.mock_server:
        raise ProvError("test-kd cần --mock-server FILE (đọc Kp từ mock DB)")
    door_num = parse_door_id(a.door_id)
    dev = MockServer(a.mock_server).get_device(door_name(door_num))
    kp = bytes.fromhex(dev["provisioning_key"])
    kd = secrets.token_bytes(32)
    pkg = build_kd_package(kp, door_num, dev["key_id"], a.version, kd)
    d = link.request("INJECT_KD", pkg)
    print(f"Door đã cài Kd version={struct.unpack('<I', d)[0]}")
    if a.robot_id:
        rnum = parse_robot_id(a.robot_id)
        print(f"Kr cho robot_id={rnum} (dán vào ROBOT_DOOR_KEY_INIT để thử): {derive_kr(kd, rnum).hex()}")
    print("Chạy lại cùng --version để thử chống replay (mong đợi lỗi 0x0A).")


COMMANDS = {"hello": cmd_hello, "status": cmd_status, "provision": cmd_provision,
            "resume": cmd_resume, "provision-robot": cmd_provision_robot,
            "resume-robot": cmd_resume_robot, "install-kd": cmd_install_kd,
            "erase": cmd_erase, "test-kd": cmd_test_kd}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=COMMANDS)
    p.add_argument("--port", help="cổng COM, ví dụ COM5 hoặc /dev/ttyACM0")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--door-id", default="DOOR_001")
    p.add_argument("--robot-id", default="", help="ví dụ ROBOT_001 (provision-robot, resume-robot; "
                   "test-kd: in Kr của Robot này)")
    p.add_argument("--gateway-id", default="GW_01")
    p.add_argument("--key-id", type=int, default=1, help="định danh Kp/Ka (tăng khi re-provision)")
    p.add_argument("--enrollment-token", default="")
    p.add_argument("--mock-server", metavar="FILE")
    p.add_argument("--server-url")
    p.add_argument("--allow-http", action="store_true")
    p.add_argument("--admin-key", default="", help="khóa admin cho install-kd; nên dùng biến "
                   "môi trường ADMIN_API_KEY để khóa không hiện trong danh sách tiến trình")
    p.add_argument("--confirm-version", type=int, default=0,
                   help="install-kd: chỉ xác nhận Kd version này với server (Door đã cài xong)")
    p.add_argument("--state-dir", default="./station_state")
    p.add_argument("--version", type=int, default=1, help="test-kd: version của Kd")
    a = p.parse_args()

    link = None
    try:
        no_device = a.command in ("resume", "resume-robot") or \
            (a.command == "install-kd" and a.confirm_version)
        if not no_device:
            if not a.port:
                raise ProvError("Cần --port")
            link = DoorLink(a.port, a.baud)
        COMMANDS[a.command](a, link)
    except ProvError as e:
        print("LỖI:", e)
        sys.exit(1)
    finally:
        if link:
            link.close()


if __name__ == "__main__":
    main()