"""Cấu hình server, đọc từ biến môi trường. Thiếu khóa bí mật thì KHÔNG khởi động."""
import base64
import binascii
import os
from dataclasses import dataclass


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Settings:
    database_url: str
    kek: bytes              # khóa chủ 32 byte, chỉ nằm trong biến môi trường
    admin_key: str
    token_ttl_hours: int = 24


def load_settings() -> Settings:
    kek_text = os.environ.get("KEY_ENCRYPTION_KEY", "").strip()
    if not kek_text:
        raise ConfigError("Thiếu KEY_ENCRYPTION_KEY. Sinh bằng: python -m app.tools gen-kek")
    try:
        kek = base64.urlsafe_b64decode(kek_text + "=" * (-len(kek_text) % 4))
    except (binascii.Error, ValueError):
        raise ConfigError("KEY_ENCRYPTION_KEY không phải base64 hợp lệ")
    if len(kek) != 32:
        raise ConfigError("KEY_ENCRYPTION_KEY phải giải mã ra đúng 32 byte")

    admin_key = os.environ.get("ADMIN_API_KEY", "").strip()
    if len(admin_key) < 24:
        raise ConfigError("ADMIN_API_KEY phải dài ít nhất 24 ký tự. "
                          "Sinh bằng: python -m app.tools gen-admin-key")

    try:
        ttl = int(os.environ.get("TOKEN_TTL_HOURS", "24"))
    except ValueError:
        raise ConfigError("TOKEN_TTL_HOURS phải là số nguyên")
    if not 1 <= ttl <= 24 * 30:
        raise ConfigError("TOKEN_TTL_HOURS phải trong khoảng 1..720")

    return Settings(
        database_url=os.environ.get("DATABASE_URL", "sqlite:///./api_server.db"),
        kek=kek,
        admin_key=admin_key,
        token_ttl_hours=ttl,
    )
