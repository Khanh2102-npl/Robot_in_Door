#!/usr/bin/env python3
"""
Provisioning Station cho Door Node (ESP32-C6, cổng CH343/UART0).

Lệnh:
  hello                 đọc thông tin chip, MAC, trạng thái
  status                đọc trạng thái, KCV
  provision             sinh Kp, nạp vào Door, kiểm tra KCV, đăng ký lên server
  resume                đăng ký lại lên server nếu lần trước nạp xong mà server lỗi
  erase                 xóa Kp/Kd (cần GIỮ nút BOOT trên Door)
  test-kd               (thử nghiệm) tạo gói Kd mã hóa bằng Kp từ mock DB rồi nạp qua UART

Server: --mock-server FILE ghi bản đăng ký ra file JSON; --server-url URL gọi
POST <URL>/api/devices/enroll. Mock DB chứa Kp dạng rõ, CHỈ DÙNG ĐỂ THỬ.

Giao thức UART xem provision_console.h bên Door.
"""
import argparse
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
    0x04: "Door đã có Kp (cần ERASE để nạp lại)", 0x05: "Door chưa có Kp",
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


def write_private(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)


# --------------------------------------------------------------------------- #
# Liên kết UART với Door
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
            raise ProvError(f"{cmd}: Door báo lỗi 0x{code:02X} ({ERR_NAMES.get(code, '?')})")
        raise TimeoutError("hết thời gian chờ")

    # Lệnh có cấu trúc
    def hello(self) -> dict:
        d = self.request("HELLO", retries=3)
        ver, chip, fwM, fwm, state, mac, door = struct.unpack("<BBBBB6sH", d)
        return {"proto": ver, "chip": chip, "fw": f"{fwM}.{fwm}", "provisioned": bool(state),
                "mac": mac, "door_id": door}

    def status(self) -> dict:
        d = self.request("STATUS", retries=3)
        st, door, key_id, kd_p, kd_v, kcv = struct.unpack("<BHIBI4s", d)
        return {"provisioned": bool(st), "door_id": door, "key_id": key_id,
                "kd_present": bool(kd_p), "kd_version": kd_v, "kcv": kcv}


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

    def get_device(self, door_id: str) -> dict:
        dev = self._load()["devices"].get(door_id)
        if not dev:
            raise ProvError(f"mock DB không có {door_id}")
        return dev


class HttpServer:
    def __init__(self, base_url: str):
        self.base = base_url.rstrip("/")

    def enroll(self, rec: dict) -> dict:
        req = urllib.request.Request(
            self.base + "/api/devices/enroll", data=json.dumps(rec).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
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
            raise ProvError(f"enroll thất bại: {e}")


def make_server(a):
    if a.mock_server:
        return MockServer(a.mock_server)
    if a.server_url:
        u = urllib.parse.urlparse(a.server_url)
        loopback = u.hostname in ("127.0.0.1", "localhost", "::1")
        if not (u.scheme == "https" or (u.scheme == "http" and a.allow_http and loopback)):
            raise ProvError("Dùng https://. http:// chỉ được phép với 127.0.0.1/localhost "
                            "kèm --allow-http (Kp đang đi trong yêu cầu này)")
        return HttpServer(a.server_url)
    raise ProvError("Cần --mock-server FILE hoặc --server-url URL")


# --------------------------------------------------------------------------- #
# Các lệnh
# --------------------------------------------------------------------------- #
def pending_path(a, door_id: str) -> str:
    return os.path.join(a.state_dir, f"pending_{door_id}.json")


def cmd_hello(a, link):
    h = link.hello()
    print(f"chip={h['chip']} (13 = ESP32-C6)  fw={h['fw']}  MAC={h['mac'].hex(':')}")
    print("trạng thái:", "PROVISIONED" if h["provisioned"] else "UNPROVISIONED",
          f" door_id=0x{h['door_id']:04X}")


def cmd_status(a, link):
    s = link.status()
    print(s["provisioned"] and "PROVISIONED" or "UNPROVISIONED",
          f"door_id=0x{s['door_id']:04X} key_id={s['key_id']} "
          f"kd={'v' + str(s['kd_version']) if s['kd_present'] else 'chưa có'} "
          f"KCV={s['kcv'].hex().upper()}")


def finish_enroll(a, rec: dict) -> bool:
    server = make_server(a)
    for attempt in range(1, 4):
        try:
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
    h = link.hello()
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


def cmd_erase(a, link):
    input("Giữ nút BOOT trên Door, rồi nhấn Enter (giữ nút cho đến khi có kết quả)... ")
    link.request("ERASE")
    print("Đã xóa Kp và Kd trên Door. Nhớ thu hồi/đánh dấu bản ghi cũ trên server.")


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
        print(f"Kr cho robot_id={a.robot_id} (dán vào ROBOT_DOOR_KEY_INIT để thử): {derive_kr(kd, a.robot_id).hex()}")
    print("Chạy lại cùng --version để thử chống replay (mong đợi lỗi 0x0A).")


COMMANDS = {"hello": cmd_hello, "status": cmd_status, "provision": cmd_provision,
            "resume": cmd_resume, "erase": cmd_erase, "test-kd": cmd_test_kd}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("command", choices=COMMANDS)
    p.add_argument("--port", help="cổng COM, ví dụ COM5 hoặc /dev/ttyACM0")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--door-id", default="DOOR_001")
    p.add_argument("--gateway-id", default="GW_01")
    p.add_argument("--key-id", type=int, default=1, help="định danh Kp (tăng khi re-provision)")
    p.add_argument("--enrollment-token", default="")
    p.add_argument("--mock-server", metavar="FILE")
    p.add_argument("--server-url")
    p.add_argument("--allow-http", action="store_true")
    p.add_argument("--state-dir", default="./station_state")
    p.add_argument("--version", type=int, default=1, help="test-kd: version của Kd")
    p.add_argument("--robot-id", type=int, default=0, help="test-kd: in Kr của robot này")
    a = p.parse_args()

    link = None
    try:
        if a.command != "resume":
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