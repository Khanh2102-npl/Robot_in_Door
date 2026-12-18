"""Mô hình dữ liệu (SQLAlchemy 2.0). SQLite khi phát triển, PostgreSQL khi triển khai."""
from datetime import datetime, timezone

from sqlalchemy import (DateTime, Integer, LargeBinary, String, UniqueConstraint,
                        create_engine)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

STATUS_UNPROVISIONED = "UNPROVISIONED"
STATUS_REGISTERED = "REGISTERED"
STATUS_REVOKED = "REVOKED"              # chỉ dùng cho Robot

KD_PENDING = "PENDING"                  # đã sinh, Door chưa xác nhận đã cài
KD_ACTIVE = "ACTIVE"                    # Door đã cài: đây là Kd dùng để cấp Kr
KD_SUPERSEDED = "SUPERSEDED"


def utcnow() -> datetime:
    """UTC không kèm tzinfo, để SQLite và PostgreSQL cùng hành vi."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class Door(Base):
    __tablename__ = "doors"

    id: Mapped[int] = mapped_column(primary_key=True)
    door_id: Mapped[str] = mapped_column(String(16), unique=True, index=True)
    gateway_id: Mapped[str] = mapped_column(String(32))
    device_type: Mapped[str] = mapped_column(String(32), default="ESP32-C6")
    device_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default=STATUS_UNPROVISIONED)
    key_id: Mapped[int] = mapped_column(Integer, default=0)       # đời Kp, chỉ tăng
    kcv: Mapped[str | None] = mapped_column(String(8), nullable=True)
    kp_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class EnrollmentToken(Base):
    """Token đăng ký dùng chung cho Door và Robot. Cột door_id giữ ID của đối tượng
    được đăng ký (DOOR_xxx hoặc ROBOT_xxx); hai tiền tố không bao giờ trùng nhau.
    Giữ nguyên tên cột để không phải migrate database của giai đoạn 1."""
    __tablename__ = "enrollment_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    door_id: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Robot(Base):
    __tablename__ = "robots"

    id: Mapped[int] = mapped_column(primary_key=True)
    robot_id: Mapped[str] = mapped_column(String(16), unique=True, index=True)
    device_type: Mapped[str] = mapped_column(String(32), default="ESP32-C6")
    device_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default=STATUS_UNPROVISIONED)
    key_id: Mapped[int] = mapped_column(Integer, default=0)       # đời Ka, chỉ tăng
    kcv: Mapped[str | None] = mapped_column(String(8), nullable=True)
    ka_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    registered_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class DoorKd(Base):
    """Kd của Door theo từng version. kp_key_id là đời Kp đã dùng để đóng gói: nếu
    Door được nạp lại Kp mới thì các Kd cũ này không còn được dùng để cấp Kr."""
    __tablename__ = "door_kd"
    __table_args__ = (UniqueConstraint("door_id", "version", name="uq_door_kd_version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    door_id: Mapped[str] = mapped_column(String(16), index=True)
    version: Mapped[int] = mapped_column(Integer)                 # chỉ tăng
    kp_key_id: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default=KD_PENDING)
    kd_enc: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RobotGrant(Base):
    """Robot nào được nhận Kr của Door nào. Chưa chứa bit OPEN/CLOSE (giai đoạn 5)."""
    __tablename__ = "robot_grants"
    __table_args__ = (UniqueConstraint("robot_id", "door_id", name="uq_robot_grant"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    robot_id: Mapped[str] = mapped_column(String(16), index=True)
    door_id: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RequestNonce(Base):
    """Nonce đã dùng của request Robot, để chặn phát lại trong cửa sổ thời gian."""
    __tablename__ = "request_nonces"
    __table_args__ = (UniqueConstraint("robot_id", "nonce", name="uq_request_nonce"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    robot_id: Mapped[str] = mapped_column(String(16))
    nonce: Mapped[str] = mapped_column(String(32))
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class AuditLog(Base):
    """Nhật ký. TUYỆT ĐỐI không ghi Kp, Kd, Kr, Ka hay token vào cột detail."""
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(32))
    door_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    detail: Mapped[str] = mapped_column(String(200), default="")


def make_engine(url: str) -> Engine:
    if url.startswith("sqlite"):
        if url in ("sqlite://", "sqlite:///:memory:"):
            return create_engine(url, connect_args={"check_same_thread": False},
                                 poolclass=StaticPool)
        return create_engine(url, connect_args={"check_same_thread": False})
    return create_engine(url, pool_pre_ping=True)
