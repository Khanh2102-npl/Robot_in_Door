"""API Server - quản lý Door, Robot, token đăng ký, cấp khóa.

Giai đoạn 1: Door, enrollment token, enroll từ Provisioning Station.
Giai đoạn 3 (làm trước giai đoạn 2): đăng ký Robot, quyền Robot-Door, Kd tối thiểu,
Robot xin Kr (xem robots.py và docs/robot_api.md).

Chạy:  uvicorn app.main:create_app --factory --port 8000
"""
import hmac
import secrets
from datetime import timedelta
from typing import Iterator

from fastapi import Depends, FastAPI, HTTPException, Path, Query
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings, load_settings
from .crypto import KeyVault, compute_kcv, hash_token, parse_door_num
from .db import (STATUS_REGISTERED, STATUS_UNPROVISIONED, AuditLog, Base, Door,
                 EnrollmentToken, make_engine, utcnow)
from .robots import register_routes as register_robot_routes
from .schemas import (AuditOut, DoorCreate, DoorOut, EnrollRequest, EnrollResponse,
                      TokenIssued)

DOOR_ID_PATH = Path(pattern=r"^DOOR_\d{3,5}$")


def _iso(dt) -> str | None:
    return None if dt is None else dt.isoformat() + "Z"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    vault = KeyVault(settings.kek)
    engine = make_engine(settings.database_url)
    Base.metadata.create_all(engine)            # sau này đổi sang Alembic
    SessionLocal = sessionmaker(engine, expire_on_commit=False)

    app = FastAPI(title="Door-Robot API Server", version="0.2.0")
    app.state.SessionLocal = SessionLocal
    app.state.vault = vault

    admin_header = APIKeyHeader(name="X-Admin-Key", auto_error=False)

    # ---- Xử lý lỗi: KHÔNG bao giờ trả lại dữ liệu đầu vào (có thể chứa Kp) ----
    @app.exception_handler(RequestValidationError)
    async def _validation_error(_request, exc: RequestValidationError):
        details = [{"loc": list(e.get("loc", ())), "msg": e.get("msg", "")}
                   for e in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": details})

    # ---- Phụ thuộc ----------------------------------------------------------
    def get_db() -> Iterator[Session]:
        with SessionLocal() as db:
            yield db

    def require_admin(key: str | None = Depends(admin_header)) -> None:
        if not key or not hmac.compare_digest(key.encode(), settings.admin_key.encode()):
            raise HTTPException(status_code=401, detail="Thiếu hoặc sai X-Admin-Key")

    # ---- Hàm phụ ------------------------------------------------------------
    def audit(db: Session, actor: str, action: str, door_id: str | None, detail: str = "") -> None:
        db.add(AuditLog(actor=actor, action=action, door_id=door_id, detail=detail[:200]))

    def deny(db: Session, status: int, message: str, door_id: str | None, detail: str):
        """Ghi nhật ký rồi từ chối. Commit trước khi raise để nhật ký không bị mất."""
        audit(db, "device", "ENROLL_DENIED", door_id, detail)
        db.commit()
        raise HTTPException(status_code=status, detail=message)

    def issue_token(db: Session, door: Door) -> tuple[str, str]:
        now = utcnow()
        # Token cũ chưa dùng của Door này bị vô hiệu: mỗi lúc chỉ một token còn sống.
        db.execute(update(EnrollmentToken)
                   .where(EnrollmentToken.door_id == door.door_id,
                          EnrollmentToken.used_at.is_(None),
                          EnrollmentToken.expires_at > now)
                   .values(expires_at=now))
        token = secrets.token_urlsafe(32)
        expires = now + timedelta(hours=settings.token_ttl_hours)
        db.add(EnrollmentToken(token_hash=hash_token(token), door_id=door.door_id,
                               expires_at=expires))
        return token, _iso(expires)

    def door_out(d: Door) -> DoorOut:
        return DoorOut(door_id=d.door_id, gateway_id=d.gateway_id, device_type=d.device_type,
                       device_id=d.device_id, status=d.status, key_id=d.key_id, kcv=d.kcv,
                       created_at=_iso(d.created_at), registered_at=_iso(d.registered_at))

    def get_door_or_404(db: Session, door_id: str) -> Door:
        door = db.scalar(select(Door).where(Door.door_id == door_id))
        if door is None:
            raise HTTPException(status_code=404, detail="Không có Door này")
        return door

    # ---- Công khai ----------------------------------------------------------
    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.post("/api/devices/enroll", response_model=EnrollResponse)
    def enroll(req: EnrollRequest, db: Session = Depends(get_db)):
        """Provisioning Station đăng ký Door và gửi Kp (qua HTTPS khi triển khai thật)."""
        now = utcnow()
        try:
            door_num = parse_door_num(req.door_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="door_id ngoài khoảng cho phép")

        tok = db.scalar(select(EnrollmentToken)
                        .where(EnrollmentToken.token_hash == hash_token(req.enrollment_token)))
        door = db.scalar(select(Door).where(Door.door_id == req.door_id))
        # Cùng một thông báo cho "token sai" và "Door không tồn tại": không để dò Door.
        if tok is None or door is None or tok.door_id != req.door_id:
            deny(db, 401, "Enrollment token không hợp lệ", req.door_id, "token hoac door khong hop le")

        if tok.used_at is not None:
            # Station gửi lại sau khi mất phản hồi: nếu mọi thứ khớp thì coi là thành công.
            if (door.status == STATUS_REGISTERED and door.device_id == req.device_id
                    and door.key_id == req.key_id
                    and (door.kcv or "").upper() == req.kcv.upper()):
                return EnrollResponse(status=door.status, door_id=door.door_id,
                                      key_id=door.key_id, already_registered=True)
            deny(db, 401, "Enrollment token đã được dùng", req.door_id, "token da dung")
        if tok.expires_at <= now:
            deny(db, 401, "Enrollment token đã hết hạn", req.door_id, "token het han")

        if door.status != STATUS_UNPROVISIONED:
            deny(db, 409, "Door đã được đăng ký (cần reprovision có kiểm soát)",
                 req.door_id, "door da REGISTERED")
        if req.gateway_id != door.gateway_id:
            deny(db, 409, "gateway_id không khớp với bản ghi Door", req.door_id,
                 "gateway_id sai")
        other = db.scalar(select(Door).where(Door.device_id == req.device_id, Door.id != door.id))
        if other is not None:
            deny(db, 409, "device_id đã gắn với Door khác", req.door_id, "device_id trung")
        if req.key_id <= door.key_id:
            deny(db, 409, f"key_id phải lớn hơn đời trước ({door.key_id})", req.door_id,
                 "key_id khong tang")

        kp = bytes.fromhex(req.provisioning_key.get_secret_value())
        expected_kcv = compute_kcv(kp, door_num).hex().upper()
        if not hmac.compare_digest(expected_kcv.encode(), req.kcv.upper().encode()):
            # Chưa tiêu token: Station sửa lỗi rồi gửi lại được.
            deny(db, 400, "KCV không khớp với Kp gửi lên", req.door_id, "kcv sai")

        # Tiêu token NGUYÊN TỬ: hai request song song cùng token thì chỉ một cái thắng.
        claimed = db.execute(update(EnrollmentToken)
                             .where(EnrollmentToken.id == tok.id,
                                    EnrollmentToken.used_at.is_(None))
                             .values(used_at=now))
        if claimed.rowcount != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Token vừa được dùng bởi yêu cầu khác")

        door.kp_enc = vault.seal(kp, f"kp|{door.door_id}|{req.key_id}".encode())
        door.device_id = req.device_id
        door.key_id = req.key_id
        door.kcv = expected_kcv
        door.status = STATUS_REGISTERED
        door.registered_at = now
        audit(db, "device", "ENROLLED", door.door_id,
              f"device_id={req.device_id} key_id={req.key_id}")
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Xung đột dữ liệu, thử lại")
        return EnrollResponse(status=door.status, door_id=door.door_id, key_id=door.key_id)

    # ---- Quản trị (cần X-Admin-Key) ----------------------------------------
    admin = [Depends(require_admin)]

    @app.post("/api/admin/doors", response_model=TokenIssued, status_code=201,
              dependencies=admin)
    def create_door(body: DoorCreate, db: Session = Depends(get_db)):
        try:
            parse_door_num(body.door_id)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        if db.scalar(select(Door).where(Door.door_id == body.door_id)) is not None:
            raise HTTPException(status_code=409, detail="Door đã tồn tại")
        door = Door(door_id=body.door_id, gateway_id=body.gateway_id,
                    device_type=body.device_type)
        db.add(door)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Door đã tồn tại")
        token, expires = issue_token(db, door)
        audit(db, "admin", "DOOR_CREATED", door.door_id, f"gateway={door.gateway_id}")
        db.commit()
        return TokenIssued(door_id=door.door_id, gateway_id=door.gateway_id,
                           status=door.status, enrollment_token=token, expires_at=expires)

    @app.post("/api/admin/doors/{door_id}/enrollment-token", response_model=TokenIssued,
              dependencies=admin)
    def new_token(door_id: str = DOOR_ID_PATH, db: Session = Depends(get_db)):
        door = get_door_or_404(db, door_id)
        if door.status != STATUS_UNPROVISIONED:
            raise HTTPException(status_code=409,
                                detail="Door đã đăng ký; dùng /reprovision nếu cần nạp lại")
        token, expires = issue_token(db, door)
        audit(db, "admin", "TOKEN_ISSUED", door.door_id)
        db.commit()
        return TokenIssued(door_id=door.door_id, gateway_id=door.gateway_id,
                           status=door.status, enrollment_token=token, expires_at=expires)

    @app.post("/api/admin/doors/{door_id}/reprovision", response_model=TokenIssued,
              dependencies=admin)
    def reprovision(door_id: str = DOOR_ID_PATH, db: Session = Depends(get_db)):
        """Re-provisioning có kiểm soát: xóa Kp cũ, đưa Door về UNPROVISIONED.
        key_id được giữ lại nên đời Kp mới bắt buộc phải có key_id lớn hơn."""
        door = get_door_or_404(db, door_id)
        if door.status != STATUS_REGISTERED:
            raise HTTPException(status_code=409, detail="Door chưa ở trạng thái REGISTERED")
        door.status = STATUS_UNPROVISIONED
        door.device_id = None
        door.kcv = None
        door.kp_enc = None
        door.registered_at = None
        token, expires = issue_token(db, door)
        audit(db, "admin", "REPROVISION", door.door_id, f"key_id_cu={door.key_id}")
        db.commit()
        return TokenIssued(door_id=door.door_id, gateway_id=door.gateway_id,
                           status=door.status, enrollment_token=token, expires_at=expires)

    @app.get("/api/admin/doors", response_model=list[DoorOut], dependencies=admin)
    def list_doors(db: Session = Depends(get_db)):
        return [door_out(d) for d in db.scalars(select(Door).order_by(Door.door_id))]

    @app.get("/api/admin/doors/{door_id}", response_model=DoorOut, dependencies=admin)
    def get_door(door_id: str = DOOR_ID_PATH, db: Session = Depends(get_db)):
        return door_out(get_door_or_404(db, door_id))

    @app.get("/api/admin/audit", response_model=list[AuditOut], dependencies=admin)
    def list_audit(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
        rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
        return [AuditOut(ts=_iso(r.ts), actor=r.actor, action=r.action,
                         door_id=r.door_id, detail=r.detail) for r in rows]

    # ---- Robot, quyền Robot-Door, Kd, cấp Kr ----------------------------------
    register_robot_routes(app, settings=settings, vault=vault, get_db=get_db,
                          require_admin=require_admin, audit=audit)

    return app
