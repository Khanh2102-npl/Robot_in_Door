"""Mô hình dữ liệu (SQLAlchemy 2.0). SQLite khi phát triển, PostgreSQL khi triển khai."""
from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, LargeBinary, String, create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.pool import StaticPool

STATUS_UNPROVISIONED = "UNPROVISIONED"
STATUS_REGISTERED = "REGISTERED"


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
    __tablename__ = "enrollment_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    door_id: Mapped[str] = mapped_column(String(16), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime)
    used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class AuditLog(Base):
    """Nhật ký. TUYỆT ĐỐI không ghi Kp, Kd, Kr hay token vào cột detail."""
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
