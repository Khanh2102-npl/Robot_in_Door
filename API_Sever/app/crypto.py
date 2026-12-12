"""Mật mã phía server.

KeyVault: envelope encryption. Mỗi bí mật (Kp, sau này là Kd) được mã hóa bằng một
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


def parse_door_num(door_id: str) -> int:
    m = _DOOR_RE.fullmatch(door_id)
    if not m:
        raise ValueError("door_id sai định dạng")
    num = int(m.group(1))
    if not 1 <= num <= 0xFFFF:
        raise ValueError("door_id ngoài khoảng 1..65535")
    return num


def compute_kcv(kp: bytes, door_num: int) -> bytes:
    """4 byte đầu của HMAC-SHA256(Kp, "KCV" | door_id LE16) - giống Station và Door."""
    return hmac.new(kp, b"KCV" + struct.pack("<H", door_num), hashlib.sha256).digest()[:4]


def hash_token(token: str) -> str:
    """Server chỉ lưu băm của enrollment token, không lưu token."""
    return hashlib.sha256(token.encode()).hexdigest()
