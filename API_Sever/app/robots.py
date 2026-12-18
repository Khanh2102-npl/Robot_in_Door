"""API cho Robot (giai đoạn 3) và phần tối thiểu của giai đoạn 2 (sinh Kd).

Gồm:
  - Quản trị Robot: tạo, cấp token đăng ký, thu hồi, nạp lại.
  - Đăng ký Robot từ Provisioning Station (nhận Ka).
  - Quyền Robot-Door (chỉ quyết định Robot nào được nhận Kr của Door nào).
  - Kd: sinh, đóng gói bằng Kp để Station nạp cho Door, xác nhận đã cài.
  - Robot xin Kr: request ký bằng Ka, chống phát lại, response bọc bằng Ka.

Hợp đồng chi tiết (header, chuỗi ký, định dạng gói) nằm ở docs/robot_api.md.
"""
import base64
import hmac
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable

from fastapi import (Depends, FastAPI, Header, HTTPException, Path, Query, Request,
                     Response)
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import Settings
from .crypto import (KeyVault, VaultError, build_kd_package, compute_robot_kcv, derive_kr,
                     hash_token, parse_door_num, parse_robot_num, sign_request, wrap_kr)
from .db import (KD_ACTIVE, KD_PENDING, KD_SUPERSEDED, STATUS_REGISTERED, STATUS_REVOKED,
                 STATUS_UNPROVISIONED, Door, DoorKd, EnrollmentToken, RequestNonce, Robot,
                 RobotGrant, utcnow)
from .schemas import (GrantOut, KdIssued, KdOut, KeyResponse, RobotCreate,
                      RobotEnrollRequest, RobotEnrollResponse, RobotOut, RobotTokenIssued)

ROBOT_ID_PATH = Path(pattern=r"^ROBOT_\d{3,5}$")
DOOR_ID_PATH = Path(pattern=r"^DOOR_\d{3,5}$")

_TS_RE = re.compile(r"^\d{1,12}$")
_NONCE_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SIG_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_MAX_U32 = 0xFFFFFFFF

AUTH_FAIL_MESSAGE = "Xác thực Robot thất bại"


def _iso(dt) -> str | None:
    return None if dt is None else dt.isoformat() + "Z"


async def _raw_body(request: Request) -> bytes:
    """Thân request nguyên văn, để tính SHA-256 đưa vào chuỗi ký."""
    return await request.body()


@dataclass
class AuthedRobot:
    robot: Robot
    ka: bytes


def register_routes(app: FastAPI, *, settings: Settings, vault: KeyVault,
                    get_db: Callable, require_admin: Callable, audit: Callable) -> None:
    admin = [Depends(require_admin)]

    # ---- Hàm phụ ------------------------------------------------------------
    def issue_token(db: Session, subject_id: str) -> tuple[str, str]:
        """Giống issue_token của Door: mỗi lúc chỉ một token còn sống cho mỗi đối tượng."""
        now = utcnow()
        db.execute(update(EnrollmentToken)
                   .where(EnrollmentToken.door_id == subject_id,
                          EnrollmentToken.used_at.is_(None),
                          EnrollmentToken.expires_at > now)
                   .values(expires_at=now))
        token = secrets.token_urlsafe(32)
        expires = now + timedelta(hours=settings.token_ttl_hours)
        db.add(EnrollmentToken(token_hash=hash_token(token), door_id=subject_id,
                               expires_at=expires))
        return token, _iso(expires)

    def robot_out(r: Robot) -> RobotOut:
        return RobotOut(robot_id=r.robot_id, device_type=r.device_type,
                        device_id=r.device_id, status=r.status, key_id=r.key_id,
                        kcv=r.kcv, created_at=_iso(r.created_at),
                        registered_at=_iso(r.registered_at))

    def get_robot_or_404(db: Session, robot_id: str) -> Robot:
        robot = db.scalar(select(Robot).where(Robot.robot_id == robot_id))
        if robot is None:
            raise HTTPException(status_code=404, detail="Không có Robot này")
        return robot

    def get_door_or_404(db: Session, door_id: str) -> Door:
        door = db.scalar(select(Door).where(Door.door_id == door_id))
        if door is None:
            raise HTTPException(status_code=404, detail="Không có Door này")
        return door

    def deny_enroll(db: Session, status: int, message: str, robot_id: str, detail: str):
        """Ghi nhật ký rồi từ chối. Commit trước khi raise để nhật ký không bị mất."""
        audit(db, "device", "ENROLL_DENIED", None, f"robot={robot_id} {detail}")
        db.commit()
        raise HTTPException(status_code=status, detail=message)

    def ka_context(robot_id: str, key_id: int) -> bytes:
        return f"ka|{robot_id}|{key_id}".encode()

    def kd_context(door_id: str, version: int) -> bytes:
        return f"kd|{door_id}|{version}".encode()

    # ==========================================================================
    # Quản trị Robot
    # ==========================================================================
    @app.post("/api/admin/robots", response_model=RobotTokenIssued, status_code=201,
              dependencies=admin)
    def create_robot(body: RobotCreate, db: Session = Depends(get_db)):
        try:
            parse_robot_num(body.robot_id)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
        if db.scalar(select(Robot).where(Robot.robot_id == body.robot_id)) is not None:
            raise HTTPException(status_code=409, detail="Robot đã tồn tại")
        robot = Robot(robot_id=body.robot_id, device_type=body.device_type)
        db.add(robot)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Robot đã tồn tại")
        token, expires = issue_token(db, robot.robot_id)
        audit(db, "admin", "ROBOT_CREATED", None, f"robot={robot.robot_id}")
        db.commit()
        return RobotTokenIssued(robot_id=robot.robot_id, status=robot.status,
                                enrollment_token=token, expires_at=expires)

    @app.post("/api/admin/robots/{robot_id}/enrollment-token",
              response_model=RobotTokenIssued, dependencies=admin)
    def new_robot_token(robot_id: str = ROBOT_ID_PATH, db: Session = Depends(get_db)):
        robot = get_robot_or_404(db, robot_id)
        if robot.status != STATUS_UNPROVISIONED:
            raise HTTPException(status_code=409,
                                detail="Robot đã đăng ký; dùng /reprovision nếu cần nạp lại")
        token, expires = issue_token(db, robot.robot_id)
        audit(db, "admin", "ROBOT_TOKEN", None, f"robot={robot.robot_id}")
        db.commit()
        return RobotTokenIssued(robot_id=robot.robot_id, status=robot.status,
                                enrollment_token=token, expires_at=expires)

    @app.post("/api/admin/robots/{robot_id}/revoke", response_model=RobotOut,
              dependencies=admin)
    def revoke_robot(robot_id: str = ROBOT_ID_PATH, db: Session = Depends(get_db)):
        """Thu hồi: xóa Ka khỏi server, Robot không xin được Kr nữa. Kr đã cấp trước đó
        vẫn dùng được cho tới khi Door xoay Kd (xem docs/robot_api.md)."""
        robot = get_robot_or_404(db, robot_id)
        if robot.status != STATUS_REGISTERED:
            raise HTTPException(status_code=409, detail="Robot chưa ở trạng thái REGISTERED")
        robot.status = STATUS_REVOKED
        robot.ka_enc = None
        audit(db, "admin", "ROBOT_REVOKED", None, f"robot={robot.robot_id}")
        db.commit()
        return robot_out(robot)

    @app.post("/api/admin/robots/{robot_id}/reprovision", response_model=RobotTokenIssued,
              dependencies=admin)
    def reprovision_robot(robot_id: str = ROBOT_ID_PATH, db: Session = Depends(get_db)):
        """Nạp lại Robot: xóa Ka cũ, về UNPROVISIONED. key_id được giữ nên Ka mới bắt buộc
        phải có key_id lớn hơn. Quyền Robot-Door được giữ nguyên."""
        robot = get_robot_or_404(db, robot_id)
        if robot.status == STATUS_UNPROVISIONED:
            raise HTTPException(status_code=409, detail="Robot chưa được đăng ký")
        old_key_id = robot.key_id
        robot.status = STATUS_UNPROVISIONED
        robot.device_id = None
        robot.kcv = None
        robot.ka_enc = None
        robot.registered_at = None
        token, expires = issue_token(db, robot.robot_id)
        audit(db, "admin", "ROBOT_REPROV", None, f"robot={robot.robot_id} key_id_cu={old_key_id}")
        db.commit()
        return RobotTokenIssued(robot_id=robot.robot_id, status=robot.status,
                                enrollment_token=token, expires_at=expires)

    @app.get("/api/admin/robots", response_model=list[RobotOut], dependencies=admin)
    def list_robots(db: Session = Depends(get_db)):
        return [robot_out(r) for r in db.scalars(select(Robot).order_by(Robot.robot_id))]

    @app.get("/api/admin/robots/{robot_id}", response_model=RobotOut, dependencies=admin)
    def get_robot(robot_id: str = ROBOT_ID_PATH, db: Session = Depends(get_db)):
        return robot_out(get_robot_or_404(db, robot_id))

    # ==========================================================================
    # Đăng ký Robot từ Provisioning Station
    # ==========================================================================
    @app.post("/api/robots/enroll", response_model=RobotEnrollResponse)
    def enroll_robot(req: RobotEnrollRequest, db: Session = Depends(get_db)):
        """Station đăng ký Robot và gửi Ka (qua HTTPS khi triển khai thật)."""
        now = utcnow()
        try:
            robot_num = parse_robot_num(req.robot_id)
        except ValueError:
            raise HTTPException(status_code=422, detail="robot_id ngoài khoảng cho phép")

        tok = db.scalar(select(EnrollmentToken)
                        .where(EnrollmentToken.token_hash == hash_token(req.enrollment_token)))
        robot = db.scalar(select(Robot).where(Robot.robot_id == req.robot_id))
        # Cùng một thông báo cho "token sai" và "Robot không tồn tại": không để dò Robot.
        # Token của Door có door_id = DOOR_xxx nên không bao giờ khớp robot_id ở đây.
        if tok is None or robot is None or tok.door_id != req.robot_id:
            deny_enroll(db, 401, "Enrollment token không hợp lệ", req.robot_id,
                        "token hoac robot khong hop le")

        if tok.used_at is not None:
            # Station gửi lại sau khi mất phản hồi: nếu mọi thứ khớp thì coi là thành công.
            if (robot.status == STATUS_REGISTERED and robot.device_id == req.device_id
                    and robot.key_id == req.key_id
                    and (robot.kcv or "").upper() == req.kcv.upper()):
                return RobotEnrollResponse(status=robot.status, robot_id=robot.robot_id,
                                           key_id=robot.key_id, already_registered=True)
            deny_enroll(db, 401, "Enrollment token đã được dùng", req.robot_id, "token da dung")
        if tok.expires_at <= now:
            deny_enroll(db, 401, "Enrollment token đã hết hạn", req.robot_id, "token het han")

        if robot.status != STATUS_UNPROVISIONED:
            deny_enroll(db, 409, "Robot đã được đăng ký (cần reprovision có kiểm soát)",
                        req.robot_id, "robot khong o UNPROVISIONED")
        other = db.scalar(select(Robot).where(Robot.device_id == req.device_id,
                                              Robot.id != robot.id))
        if other is not None:
            deny_enroll(db, 409, "device_id đã gắn với Robot khác", req.robot_id,
                        "device_id trung")
        if db.scalar(select(Door).where(Door.device_id == req.device_id)) is not None:
            deny_enroll(db, 409, "device_id đang gắn với một Door", req.robot_id,
                        "device_id thuoc Door")
        if req.key_id <= robot.key_id:
            deny_enroll(db, 409, f"key_id phải lớn hơn đời trước ({robot.key_id})",
                        req.robot_id, "key_id khong tang")

        ka = bytes.fromhex(req.robot_key.get_secret_value())
        expected_kcv = compute_robot_kcv(ka, robot_num).hex().upper()
        if not hmac.compare_digest(expected_kcv.encode(), req.kcv.upper().encode()):
            # Chưa tiêu token: Station sửa lỗi rồi gửi lại được.
            deny_enroll(db, 400, "KCV không khớp với Ka gửi lên", req.robot_id, "kcv sai")

        # Tiêu token NGUYÊN TỬ: hai request song song cùng token thì chỉ một cái thắng.
        claimed = db.execute(update(EnrollmentToken)
                             .where(EnrollmentToken.id == tok.id,
                                    EnrollmentToken.used_at.is_(None))
                             .values(used_at=now))
        if claimed.rowcount != 1:
            db.rollback()
            raise HTTPException(status_code=409, detail="Token vừa được dùng bởi yêu cầu khác")

        robot.ka_enc = vault.seal(ka, ka_context(robot.robot_id, req.key_id))
        robot.device_id = req.device_id
        robot.key_id = req.key_id
        robot.kcv = expected_kcv
        robot.status = STATUS_REGISTERED
        robot.registered_at = now
        audit(db, "device", "ROBOT_ENROLLED", None,
              f"robot={robot.robot_id} device_id={req.device_id} key_id={req.key_id}")
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(status_code=409, detail="Xung đột dữ liệu, thử lại")
        return RobotEnrollResponse(status=robot.status, robot_id=robot.robot_id,
                                   key_id=robot.key_id)

    # ==========================================================================
    # Quyền Robot - Door (chỉ quyết định việc cấp Kr)
    # ==========================================================================
    @app.put("/api/admin/robots/{robot_id}/doors/{door_id}", response_model=GrantOut,
             dependencies=admin)
    def set_grant(robot_id: str = ROBOT_ID_PATH, door_id: str = DOOR_ID_PATH,
                  db: Session = Depends(get_db)):
        robot = get_robot_or_404(db, robot_id)
        door = get_door_or_404(db, door_id)
        grant = db.scalar(select(RobotGrant).where(RobotGrant.robot_id == robot.robot_id,
                                                   RobotGrant.door_id == door.door_id))
        if grant is None:
            grant = RobotGrant(robot_id=robot.robot_id, door_id=door.door_id)
            db.add(grant)
            audit(db, "admin", "GRANT_SET", door.door_id, f"robot={robot.robot_id}")
            try:
                db.commit()
            except IntegrityError:          # hai lệnh song song: coi như đã có
                db.rollback()
                grant = db.scalar(select(RobotGrant)
                                  .where(RobotGrant.robot_id == robot.robot_id,
                                         RobotGrant.door_id == door.door_id))
        return GrantOut(robot_id=grant.robot_id, door_id=grant.door_id,
                        created_at=_iso(grant.created_at))

    @app.delete("/api/admin/robots/{robot_id}/doors/{door_id}", status_code=204,
                dependencies=admin)
    def delete_grant(robot_id: str = ROBOT_ID_PATH, door_id: str = DOOR_ID_PATH,
                     db: Session = Depends(get_db)):
        grant = db.scalar(select(RobotGrant).where(RobotGrant.robot_id == robot_id,
                                                   RobotGrant.door_id == door_id))
        if grant is None:
            raise HTTPException(status_code=404, detail="Không có quyền này")
        db.delete(grant)
        audit(db, "admin", "GRANT_REVOKED", door_id, f"robot={robot_id}")
        db.commit()
        return Response(status_code=204)

    @app.get("/api/admin/grants", response_model=list[GrantOut], dependencies=admin)
    def list_grants(robot_id: str | None = Query(None, pattern=r"^ROBOT_\d{3,5}$"),
                    door_id: str | None = Query(None, pattern=r"^DOOR_\d{3,5}$"),
                    db: Session = Depends(get_db)):
        q = select(RobotGrant).order_by(RobotGrant.robot_id, RobotGrant.door_id)
        if robot_id is not None:
            q = q.where(RobotGrant.robot_id == robot_id)
        if door_id is not None:
            q = q.where(RobotGrant.door_id == door_id)
        return [GrantOut(robot_id=g.robot_id, door_id=g.door_id, created_at=_iso(g.created_at))
                for g in db.scalars(q)]

    # ==========================================================================
    # Kd (phần tối thiểu của giai đoạn 2)
    # ==========================================================================
    @app.post("/api/admin/doors/{door_id}/kd", response_model=KdIssued, dependencies=admin)
    def issue_kd(door_id: str = DOOR_ID_PATH,
                 min_version: int = Query(1, ge=1, le=_MAX_U32),
                 db: Session = Depends(get_db)):
        """Sinh Kd mới (PENDING) và trả gói 71 byte mã hóa bằng Kp để Station INJECT_KD.
        Nếu đã có Kd PENDING (cùng đời Kp, version >= min_version) thì dùng lại nó, để
        Station gọi lại an toàn khi lần nạp trước chưa xong. Kd chỉ được dùng để cấp Kr
        sau khi /confirm.

        min_version: Door từ chối Kd có version không lớn hơn bản nó đang giữ (chống
        replay). Station đọc version Door đang giữ (STATUS) và truyền vào đây là
        "version Door đang giữ + 1" để server luôn sinh version đủ lớn."""
        door = get_door_or_404(db, door_id)
        if door.status != STATUS_REGISTERED or door.kp_enc is None:
            raise HTTPException(status_code=409, detail="Door chưa đăng ký, chưa có Kp")
        door_num = parse_door_num(door.door_id)
        try:
            kp = vault.open(door.kp_enc, f"kp|{door.door_id}|{door.key_id}".encode())
        except VaultError:
            raise HTTPException(status_code=500, detail="Không mở được Kp của Door")

        pending = db.scalar(select(DoorKd)
                            .where(DoorKd.door_id == door.door_id,
                                   DoorKd.status == KD_PENDING,
                                   DoorKd.kp_key_id == door.key_id)
                            .order_by(DoorKd.version.desc()).limit(1))
        if pending is not None and pending.version < min_version:
            pending = None              # Door đã giữ version cao hơn: không dùng lại được
        if pending is not None:
            version = pending.version
            try:
                kd = vault.open(pending.kd_enc, kd_context(door.door_id, version))
            except VaultError:
                raise HTTPException(status_code=500, detail="Không mở được Kd đang chờ")
        else:
            last = db.scalar(select(func.max(DoorKd.version))
                             .where(DoorKd.door_id == door.door_id)) or 0
            version = max(last, min_version - 1) + 1
            if version > _MAX_U32:
                raise HTTPException(status_code=409, detail="Hết số version Kd")
            kd = os.urandom(32)
            # Các Kd PENDING cũ (thuộc đời Kp khác) không còn dùng được.
            db.execute(update(DoorKd)
                       .where(DoorKd.door_id == door.door_id, DoorKd.status == KD_PENDING)
                       .values(status=KD_SUPERSEDED))
            db.add(DoorKd(door_id=door.door_id, version=version, kp_key_id=door.key_id,
                          status=KD_PENDING,
                          kd_enc=vault.seal(kd, kd_context(door.door_id, version))))
            audit(db, "admin", "KD_ISSUED", door.door_id, f"version={version}")
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                raise HTTPException(status_code=409, detail="Xung đột dữ liệu, thử lại")

        package = build_kd_package(kp, door_num, door.key_id, version, kd)
        return KdIssued(door_id=door.door_id, version=version, status=KD_PENDING,
                        package_b64=base64.b64encode(package).decode())

    @app.post("/api/admin/doors/{door_id}/kd/{version}/confirm", response_model=KdOut,
              dependencies=admin)
    def confirm_kd(door_id: str = DOOR_ID_PATH,
                   version: int = Path(ge=1, le=_MAX_U32),
                   db: Session = Depends(get_db)):
        """Station báo Door đã cài Kd này (INJECT_KD thành công). Từ đây server mới cấp Kr
        theo Kd này; Kd ACTIVE trước đó chuyển sang SUPERSEDED."""
        door = get_door_or_404(db, door_id)
        row = db.scalar(select(DoorKd).where(DoorKd.door_id == door_id,
                                             DoorKd.version == version))
        if row is None:
            raise HTTPException(status_code=404, detail="Không có Kd version này")
        if row.status == KD_ACTIVE:
            return KdOut(door_id=row.door_id, version=row.version, status=row.status)
        if (row.status != KD_PENDING or door.status != STATUS_REGISTERED
                or row.kp_key_id != door.key_id):
            raise HTTPException(status_code=409, detail="Kd này không còn xác nhận được")
        db.execute(update(DoorKd)
                   .where(DoorKd.door_id == door_id, DoorKd.status == KD_ACTIVE)
                   .values(status=KD_SUPERSEDED))
        row.status = KD_ACTIVE
        row.activated_at = utcnow()
        audit(db, "admin", "KD_CONFIRMED", door_id, f"version={version}")
        db.commit()
        return KdOut(door_id=row.door_id, version=row.version, status=row.status)

    # ==========================================================================
    # Robot xin Kr
    # ==========================================================================
    def consume_nonce(db: Session, robot_id: str, nonce: str) -> bool:
        """Ghi nonce đã dùng. False nếu nonce này đã gặp (request bị phát lại).
        Một request hợp lệ về giờ còn được chấp nhận tối đa 2 * skew giây kể từ lúc nó
        được nhận lần đầu, nên giữ nonce lâu hơn mức đó một chút."""
        now = utcnow()
        keep = timedelta(seconds=2 * settings.request_skew_seconds + 5)
        db.execute(delete(RequestNonce).where(RequestNonce.ts < now - keep))
        db.add(RequestNonce(robot_id=robot_id, nonce=nonce.lower(), ts=now))
        try:
            db.commit()
            return True
        except IntegrityError:
            db.rollback()
            return False

    def authenticate_robot(request: Request,
                           robot_id: str = ROBOT_ID_PATH,
                           body: bytes = Depends(_raw_body),
                           x_timestamp: str | None = Header(default=None),
                           x_nonce: str | None = Header(default=None),
                           x_signature: str | None = Header(default=None),
                           db: Session = Depends(get_db)) -> AuthedRobot:
        """Xác thực request bằng chữ ký HMAC với Ka. Mọi lỗi đều trả CÙNG một thông báo 401
        để không lộ Robot nào tồn tại."""
        def fail(robot: Robot | None, reason: str):
            if robot is not None:       # chỉ ghi nhật ký khi Robot có thật, tránh rác
                audit(db, "robot", "AUTH_DENIED", None, f"robot={robot.robot_id} {reason}")
                db.commit()
            raise HTTPException(status_code=401, detail=AUTH_FAIL_MESSAGE)

        if (not x_timestamp or not x_nonce or not x_signature
                or not _TS_RE.fullmatch(x_timestamp) or not _NONCE_RE.fullmatch(x_nonce)
                or not _SIG_RE.fullmatch(x_signature)):
            fail(None, "")

        robot = db.scalar(select(Robot).where(Robot.robot_id == robot_id))
        if robot is None or robot.status != STATUS_REGISTERED or robot.ka_enc is None:
            fail(None if robot is None else robot, "robot khong o REGISTERED")
        try:
            ka = vault.open(robot.ka_enc, ka_context(robot.robot_id, robot.key_id))
        except VaultError:
            raise HTTPException(status_code=500, detail="Không mở được khóa của Robot")

        expected = sign_request(ka, request.method, request.url.path,
                                x_timestamp, x_nonce, body)
        if not hmac.compare_digest(expected.encode(), x_signature.lower().encode()):
            fail(robot, "chu ky sai")
        if abs(int(time.time()) - int(x_timestamp)) > settings.request_skew_seconds:
            fail(robot, "gio lech qua gioi han")
        if not consume_nonce(db, robot.robot_id, x_nonce):
            fail(robot, "nonce da dung (phat lai)")
        return AuthedRobot(robot=robot, ka=ka)

    @app.post("/api/robots/{robot_id}/doors/{door_id}/key", response_model=KeyResponse)
    def get_robot_key(response: Response,
                      door_id: str = DOOR_ID_PATH,
                      authed: AuthedRobot = Depends(authenticate_robot),
                      db: Session = Depends(get_db)):
        """Robot xin Kr của một Door. Kr = HMAC(Kd, "robot" | robot_id), bọc bằng Ka."""
        response.headers["Cache-Control"] = "no-store"
        robot = authed.robot

        door = db.scalar(select(Door).where(Door.door_id == door_id))
        grant = db.scalar(select(RobotGrant).where(RobotGrant.robot_id == robot.robot_id,
                                                   RobotGrant.door_id == door_id))
        # Cùng một thông báo cho "Door không tồn tại" và "chưa được cấp quyền".
        if door is None or grant is None:
            audit(db, "robot", "KEY_DENIED", door_id, f"robot={robot.robot_id} khong co quyen")
            db.commit()
            raise HTTPException(status_code=403,
                                detail="Robot không được cấp quyền với Door này")

        kd_row = None
        if door.status == STATUS_REGISTERED:
            kd_row = db.scalar(select(DoorKd)
                               .where(DoorKd.door_id == door.door_id,
                                      DoorKd.status == KD_ACTIVE,
                                      DoorKd.kp_key_id == door.key_id)
                               .order_by(DoorKd.version.desc()).limit(1))
        if kd_row is None:
            raise HTTPException(status_code=409, detail="Door chưa có Kd được xác nhận")
        try:
            kd = vault.open(kd_row.kd_enc, kd_context(door.door_id, kd_row.version))
        except VaultError:
            raise HTTPException(status_code=500, detail="Không mở được Kd của Door")

        robot_num = parse_robot_num(robot.robot_id)
        door_num = parse_door_num(door.door_id)
        package = wrap_kr(authed.ka, robot_num, door_num, kd_row.version,
                          derive_kr(kd, robot_num))
        audit(db, "robot", "KEY_ISSUED", door.door_id,
              f"robot={robot.robot_id} kd_version={kd_row.version}")
        db.commit()
        return KeyResponse(robot_id=robot.robot_id, door_id=door.door_id,
                           kd_version=kd_row.version,
                           wrapped_kr=base64.b64encode(package).decode())