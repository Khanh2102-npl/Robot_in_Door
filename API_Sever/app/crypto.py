"""Mật mã phía server.

KeyVault: envelope encryption. Mỗi bí mật (Kp, Kd, Ka) được mã hóa bằng một
khóa dữ liệu (DEK) ngẫu nhiên riêng, DEK lại được bọc bằng khóa chủ (KEK) lấy từ
biến môi trường. Cả hai lớp dùng AES-256-GCM và gắn "context" (ví dụ Door nào, đời
khóa nào) vào AAD, nên không thể lấy blob của Door này gắn sang Door khác.

Bố cục blob: fmt(1) | kek_id(1) | wrap_nonce(12) | DEK đã bọc(48) | data_nonce(12) | ciphertext+tag
"""
import hashlib
import hmac
import os
import re
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT_FORMAT = 0x01
_HEADER = 2
_WRAPPED_DEK = 32 + 16


class VaultError(Exception):
    pass


class KeyVault:
    def __init__(self, kek: bytes, kek_id: int = 1):
        if len(kek) != 32:
            raise VaultError("KEK phải dài 32 byte")
        self._kek = AESGCM(kek)
        self.kek_id = kek_id

    def seal(self, secret: bytes, context: bytes) -> bytes:
        dek = os.urandom(32)
        wrap_nonce = os.urandom(12)
        data_nonce = os.urandom(12)
        wrapped = self._kek.encrypt(wrap_nonce, dek, b"dek|" + context)
        ct = AESGCM(dek).encrypt(data_nonce, secret, b"data|" + context)
        return bytes([VAULT_FORMAT, self.kek_id]) + wrap_nonce + wrapped + data_nonce + ct

    def open(self, blob: bytes, context: bytes) -> bytes:
        min_len = _HEADER + 12 + _WRAPPED_DEK + 12 + 16
        if len(blob) < min_len or blob[0] != VAULT_FORMAT:
            raise VaultError("blob không hợp lệ")
        p = _HEADER
        wrap_nonce = blob[p:p + 12]; p += 12
        wrapped = blob[p:p + _WRAPPED_DEK]; p += _WRAPPED_DEK
        data_nonce = blob[p:p + 12]; p += 12
        ct = blob[p:]
        try:
            dek = self._kek.decrypt(wrap_nonce, wrapped, b"dek|" + context)
            return AESGCM(dek).decrypt(data_nonce, ct, b"data|" + context)
        except Exception:
            raise VaultError("giải mã thất bại (sai khóa chủ hoặc sai context)")


# --- Dùng chung định dạng với Provisioning Station và firmware Door ----------
_DOOR_RE = re.compile(r"^DOOR_(\d{3,5})$")
_ROBOT_RE = re.compile(r"^ROBOT_(\d{3,5})$")


def _parse_num(pattern: re.Pattern, text: str, what: str) -> int:
    m = pattern.fullmatch(text)
    if not m:
        raise ValueError(f"{what} sai định dạng")
    num = int(m.group(1))
    if not 1 <= num <= 0xFFFF:
        raise ValueError(f"{what} ngoài khoảng 1..65535")
    return num


def parse_door_num(door_id: str) -> int:
    return _parse_num(_DOOR_RE, door_id, "door_id")


def parse_robot_num(robot_id: str) -> int:
    return _parse_num(_ROBOT_RE, robot_id, "robot_id")


def compute_kcv(key: bytes, num: int, label: bytes = b"KCV") -> bytes:
    """4 byte đầu của HMAC-SHA256(key, label | id LE16).

    Door: label "KCV", key là Kp - giống Station và Door.
    Robot: label "RKCV", key là Ka (xem compute_robot_kcv): tách miền để KCV của
    Door không bao giờ trùng KCV của Robot."""
    return hmac.new(key, label + struct.pack("<H", num), hashlib.sha256).digest()[:4]


def compute_robot_kcv(ka: bytes, robot_num: int) -> bytes:
    return compute_kcv(ka, robot_num, b"RKCV")


def hash_token(token: str) -> str:
    """Server chỉ lưu băm của enrollment token, không lưu token."""
    return hashlib.sha256(token.encode()).hexdigest()


# --- Kd và Kr (khớp provision_station.py và firmware Door) --------------------
KD_PKG_FMT = 0x01
KD_PKG_LEN = 71


def derive_kr(kd: bytes, robot_num: int) -> bytes:
    """Kr = HMAC-SHA256(Kd, "robot" | robot_id LE16). Giống derive_robot_key của Door."""
    return hmac.new(kd, b"robot" + struct.pack("<H", robot_num), hashlib.sha256).digest()


def build_kd_package(kp: bytes, door_num: int, key_id: int, version: int, kd: bytes) -> bytes:
    """Gói Kd 71 byte cho Door: fmt|door_id|version|key_id (AAD, 11) | nonce(12) | ct(32) | tag(16)."""
    header = struct.pack("<BHII", KD_PKG_FMT, door_num, version, key_id)
    nonce = os.urandom(12)
    return header + nonce + AESGCM(kp).encrypt(nonce, kd, header)


# --- Xác thực request của Robot và gói Kr gửi về Robot -------------------------
# Ka không dùng trực tiếp: tách khóa ký và khóa bọc để một khóa không bị dùng cho
# hai mục đích.
SIGN_LABEL = b"api-sign-v1"
WRAP_LABEL = b"kr-wrap-v1"

KR_PKG_FMT = 0x01
KR_PKG_HDR_LEN = 9
KR_PKG_LEN = 69


def derive_subkey(ka: bytes, label: bytes) -> bytes:
    return hmac.new(ka, label, hashlib.sha256).digest()


def canonical_request(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    """v1 \\n METHOD \\n path \\n timestamp \\n nonce \\n hex(SHA-256(body))"""
    return "\n".join(["v1", method.upper(), path, timestamp, nonce,
                      hashlib.sha256(body).hexdigest()]).encode()


def sign_request(ka: bytes, method: str, path: str, timestamp: str, nonce: str,
                 body: bytes = b"") -> str:
    key = derive_subkey(ka, SIGN_LABEL)
    return hmac.new(key, canonical_request(method, path, timestamp, nonce, body),
                    hashlib.sha256).hexdigest()


def wrap_kr(ka: bytes, robot_num: int, door_num: int, kd_version: int, kr: bytes) -> bytes:
    """Gói Kr 69 byte: fmt|robot_id|door_id|kd_version (AAD, 9) | nonce(12) | ct(32) | tag(16)."""
    header = struct.pack("<BHHI", KR_PKG_FMT, robot_num, door_num, kd_version)
    nonce = os.urandom(12)
    return header + nonce + AESGCM(derive_subkey(ka, WRAP_LABEL)).encrypt(nonce, kr, header)


def unwrap_kr(ka: bytes, pkg: bytes) -> tuple[int, int, int, bytes]:
    """Phía Robot (dùng cho test và làm tài liệu tham chiếu). Trả (robot_num, door_num, kd_version, kr)."""
    if len(pkg) != KR_PKG_LEN or pkg[0] != KR_PKG_FMT:
        raise ValueError("gói Kr không hợp lệ")
    header, nonce, ct = pkg[:KR_PKG_HDR_LEN], pkg[KR_PKG_HDR_LEN:KR_PKG_HDR_LEN + 12], \
        pkg[KR_PKG_HDR_LEN + 12:]
    kr = AESGCM(derive_subkey(ka, WRAP_LABEL)).decrypt(nonce, ct, header)
    robot_num, door_num, version = struct.unpack("<HHI", header[1:])
    return robot_num, door_num, version, kr
