"""Dữ liệu vào/ra của API."""
import re

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


class EnrollRequest(BaseModel):
    """Hợp đồng với Provisioning Station (xem rec trong cmd_provision)."""
    model_config = ConfigDict(extra="forbid")

    door_id: str = Field(pattern=r"^DOOR_\d{3,5}$")
    device_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,64}$")
    gateway_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,32}$")
    enrollment_token: str = Field(min_length=16, max_length=128)
    key_id: int = Field(ge=1, le=0xFFFFFFFF)
    kcv: str = Field(pattern=r"^[0-9A-Fa-f]{8}$")
    provisioning_key: SecretStr

    @field_validator("provisioning_key")
    @classmethod
    def _kp_is_32_bytes_hex(cls, v: SecretStr) -> SecretStr:
        if not _HEX64.fullmatch(v.get_secret_value()):
            raise ValueError("provisioning_key phải là 64 ký tự hex (32 byte)")
        return v


class EnrollResponse(BaseModel):
    status: str
    door_id: str
    key_id: int
    already_registered: bool = False


class DoorCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    door_id: str = Field(pattern=r"^DOOR_\d{3,5}$")
    gateway_id: str = Field(pattern=r"^[A-Za-z0-9_\-]{1,32}$")
    device_type: str = Field(default="ESP32-C6", max_length=32)


class TokenIssued(BaseModel):
    door_id: str
    gateway_id: str
    status: str
    enrollment_token: str          # chỉ hiện MỘT lần, server chỉ lưu băm
    expires_at: str


class DoorOut(BaseModel):
    door_id: str
    gateway_id: str
    device_type: str
    device_id: str | None
    status: str
    key_id: int
    kcv: str | None
    created_at: str
    registered_at: str | None


class AuditOut(BaseModel):
    ts: str
    actor: str
    action: str
    door_id: str | None
    detail: str
