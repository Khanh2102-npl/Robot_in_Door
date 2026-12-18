import base64
import hashlib
import hmac
import os
import struct
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.crypto import derive_kr, sign_request, unwrap_kr
from app.db import Robot
from app.main import create_app

ADMIN = {"X-Admin-Key": "a" * 32}


@pytest.fixture()
def client():
    settings = Settings(database_url="sqlite://", kek=os.urandom(32), admin_key="a" * 32,
                        token_ttl_hours=24)
    with TestClient(create_app(settings)) as c:
        yield c


# --- Hàm tính độc lập với app.crypto, để bắt lỗi lệch hợp đồng ----------------
def door_kcv(kp: bytes, num: int) -> str:
    return hmac.new(kp, b"KCV" + struct.pack("<H", num), hashlib.sha256).digest()[:4].hex().upper()


def robot_kcv(ka: bytes, num: int) -> str:
    return hmac.new(ka, b"RKCV" + struct.pack("<H", num), hashlib.sha256).digest()[:4].hex().upper()


# --- Dựng dữ liệu -----------------------------------------------------------------
def enroll_door(client, kp=None, door_id="DOOR_001", gw="GW_01", device="ESP32C6_AABBCCDDEEFF"):
    kp = kp or os.urandom(32)
    r = client.post("/api/admin/doors", json={"door_id": door_id, "gateway_id": gw}, headers=ADMIN)
    assert r.status_code == 201, r.text
    body = {"door_id": door_id, "device_id": device, "gateway_id": gw,
            "enrollment_token": r.json()["enrollment_token"], "key_id": 1,
            "kcv": door_kcv(kp, int(door_id[5:])), "provisioning_key": kp.hex()}
    assert client.post("/api/devices/enroll", json=body).status_code == 200
    return kp


def make_robot(client, robot_id="ROBOT_001") -> str:
    r = client.post("/api/admin/robots", json={"robot_id": robot_id}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["enrollment_token"]


def robot_body(token, ka, key_id=1, robot_id="ROBOT_001", device="ESP32C6_112233445566"):
    return {"robot_id": robot_id, "device_id": device, "enrollment_token": token,
            "key_id": key_id, "kcv": robot_kcv(ka, int(robot_id[6:])), "robot_key": ka.hex()}


def enroll_robot(client, ka=None, robot_id="ROBOT_001", device="ESP32C6_112233445566"):
    ka = ka or os.urandom(32)
    token = make_robot(client, robot_id)
    r = client.post("/api/robots/enroll", json=robot_body(token, ka, robot_id=robot_id, device=device))
    assert r.status_code == 200, r.text
    return ka


def grant(client, robot_id="ROBOT_001", door_id="DOOR_001"):
    r = client.put(f"/api/admin/robots/{robot_id}/doors/{door_id}", headers=ADMIN)
    assert r.status_code == 200, r.text


def issue_kd(client, kp, door_id="DOOR_001"):
    r = client.post(f"/api/admin/doors/{door_id}/kd", headers=ADMIN)
    assert r.status_code == 200, r.text
    j = r.json()
    pkg = base64.b64decode(j["package_b64"])
    assert len(pkg) == 71
    header, nonce, ct = pkg[:11], pkg[11:23], pkg[23:]
    fmt, door_num, version, key_id = struct.unpack("<BHII", header)
    assert fmt == 1 and door_num == int(door_id[5:]) and version == j["version"]
    return j["version"], AESGCM(kp).decrypt(nonce, ct, header), key_id


def confirm_kd(client, version, door_id="DOOR_001"):
    r = client.post(f"/api/admin/doors/{door_id}/kd/{version}/confirm", headers=ADMIN)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "ACTIVE"


def world(client, with_kd=True):
    """Door + Robot đã đăng ký, đã cấp quyền, (tùy chọn) Kd v1 đã được xác nhận."""
    kp = enroll_door(client)
    ka = enroll_robot(client)
    grant(client)
    kd = None
    if with_kd:
        version, kd, _ = issue_kd(client, kp)
        confirm_kd(client, version)
    return kp, ka, kd


def key_request(client, ka, robot="ROBOT_001", door="DOOR_001", ts=None, nonce=None,
                signing_key=None, sign_path=None):
    path = f"/api/robots/{robot}/doors/{door}/key"
    ts = str(int(time.time()) if ts is None else ts)
    nonce = nonce or os.urandom(16).hex()
    sig = sign_request(signing_key or ka, "POST", sign_path or path, ts, nonce, b"")
    return client.post(path, headers={"X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig})


# --- Đăng ký Robot -----------------------------------------------------------------
def test_enroll_robot_ok_and_ka_encrypted_at_rest(client):
    token, ka = make_robot(client), os.urandom(32)
    r = client.post("/api/robots/enroll", json=robot_body(token, ka))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "REGISTERED"

    d = client.get("/api/admin/robots/ROBOT_001", headers=ADMIN).json()
    assert d["status"] == "REGISTERED" and d["key_id"] == 1
    assert "ka" not in d and "robot_key" not in str(d)

    with client.app.state.SessionLocal() as db:
        blob = db.scalar(select(Robot.ka_enc).where(Robot.robot_id == "ROBOT_001"))
    assert ka not in blob and ka.hex().encode() not in blob
    assert client.app.state.vault.open(blob, b"ka|ROBOT_001|1") == ka


def test_enroll_retry_after_lost_response_is_idempotent(client):
    token, ka = make_robot(client), os.urandom(32)
    assert client.post("/api/robots/enroll", json=robot_body(token, ka)).status_code == 200
    r = client.post("/api/robots/enroll", json=robot_body(token, ka))
    assert r.status_code == 200 and r.json()["already_registered"] is True


def test_wrong_kcv_does_not_burn_token(client):
    token, ka = make_robot(client), os.urandom(32)
    bad = robot_body(token, ka)
    bad["kcv"] = "00000000"
    assert client.post("/api/robots/enroll", json=bad).status_code == 400
    assert client.post("/api/robots/enroll", json=robot_body(token, ka)).status_code == 200


def test_door_kcv_label_is_not_accepted_for_robot(client):
    token, ka = make_robot(client), os.urandom(32)
    bad = robot_body(token, ka)
    bad["kcv"] = door_kcv(ka, 1)          # KCV kiểu Door (label "KCV") phải bị từ chối
    assert client.post("/api/robots/enroll", json=bad).status_code == 400


def test_bad_token_and_unknown_robot_same_answer(client):
    make_robot(client)
    ka = os.urandom(32)
    r1 = client.post("/api/robots/enroll", json=robot_body("x" * 43, ka))
    r2 = client.post("/api/robots/enroll", json=robot_body("x" * 43, ka, robot_id="ROBOT_999"))
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_door_token_cannot_enroll_robot(client):
    r = client.post("/api/admin/doors", json={"door_id": "DOOR_001", "gateway_id": "GW_01"},
                    headers=ADMIN)
    door_token = r.json()["enrollment_token"]
    make_robot(client)
    ka = os.urandom(32)
    assert client.post("/api/robots/enroll",
                       json=robot_body(door_token, ka)).status_code == 401


def test_robot_token_bound_to_its_robot(client):
    t1 = make_robot(client, "ROBOT_001")
    make_robot(client, "ROBOT_002")
    ka = os.urandom(32)
    assert client.post("/api/robots/enroll",
                       json=robot_body(t1, ka, robot_id="ROBOT_002")).status_code == 401


def test_robot_device_id_cannot_belong_to_a_door(client):
    enroll_door(client, device="ESP32C6_SHAREDDEVICE")
    token, ka = make_robot(client), os.urandom(32)
    r = client.post("/api/robots/enroll",
                    json=robot_body(token, ka, device="ESP32C6_SHAREDDEVICE"))
    assert r.status_code == 409


def test_reprovision_robot_requires_higher_key_id(client):
    enroll_robot(client)
    r = client.post("/api/admin/robots/ROBOT_001/reprovision", headers=ADMIN)
    assert r.status_code == 200
    token, ka2 = r.json()["enrollment_token"], os.urandom(32)
    assert client.post("/api/robots/enroll",
                       json=robot_body(token, ka2, key_id=1)).status_code == 409
    assert client.post("/api/robots/enroll",
                       json=robot_body(token, ka2, key_id=2)).status_code == 200


def test_validation_error_never_echoes_ka(client):
    token = make_robot(client)
    bad = robot_body(token, os.urandom(32))
    bad["robot_key"] = "SECRETVALUE123"
    r = client.post("/api/robots/enroll", json=bad)
    assert r.status_code == 422 and "SECRETVALUE123" not in r.text


def test_robot_admin_requires_key(client):
    assert client.get("/api/admin/robots").status_code == 401
    assert client.post("/api/admin/robots", json={"robot_id": "ROBOT_001"}).status_code == 401


# --- Quyền Robot-Door ---------------------------------------------------------------
def test_grants_crud(client):
    enroll_door(client)
    enroll_robot(client)
    grant(client)
    grant(client)                                           # idempotent
    g = client.get("/api/admin/grants", headers=ADMIN).json()
    assert len(g) == 1 and g[0]["robot_id"] == "ROBOT_001" and g[0]["door_id"] == "DOOR_001"
    assert client.delete("/api/admin/robots/ROBOT_001/doors/DOOR_001",
                         headers=ADMIN).status_code == 204
    assert client.delete("/api/admin/robots/ROBOT_001/doors/DOOR_001",
                         headers=ADMIN).status_code == 404
    assert client.get("/api/admin/grants", headers=ADMIN).json() == []


def test_grant_needs_existing_robot_and_door(client):
    enroll_door(client)
    assert client.put("/api/admin/robots/ROBOT_001/doors/DOOR_001",
                      headers=ADMIN).status_code == 404
    enroll_robot(client)
    assert client.put("/api/admin/robots/ROBOT_001/doors/DOOR_777",
                      headers=ADMIN).status_code == 404


# --- Kd -------------------------------------------------------------------------------
def test_kd_requires_registered_door(client):
    client.post("/api/admin/doors", json={"door_id": "DOOR_001", "gateway_id": "GW_01"},
                headers=ADMIN)
    assert client.post("/api/admin/doors/DOOR_001/kd", headers=ADMIN).status_code == 409


def test_kd_package_decrypts_with_kp_and_pending_is_reused(client):
    kp = enroll_door(client)
    v1, kd1, key_id = issue_kd(client, kp)
    v2, kd2, _ = issue_kd(client, kp)                       # chưa confirm: dùng lại
    assert (v1, key_id) == (1, 1) and v2 == 1 and kd1 == kd2 and len(kd1) == 32


def test_kd_min_version_skips_versions_the_door_already_holds(client):
    kp = enroll_door(client)
    r = client.post("/api/admin/doors/DOOR_001/kd?min_version=5", headers=ADMIN)
    assert r.status_code == 200 and r.json()["version"] == 5
    # Kd PENDING version 5 vẫn dùng lại được khi min_version không cao hơn.
    r = client.post("/api/admin/doors/DOOR_001/kd?min_version=5", headers=ADMIN)
    assert r.json()["version"] == 5
    # Door báo đã giữ version 5: phải sinh version mới lớn hơn.
    r = client.post("/api/admin/doors/DOOR_001/kd?min_version=6", headers=ADMIN)
    assert r.json()["version"] == 6
    assert client.post("/api/admin/doors/DOOR_001/kd?min_version=0",
                       headers=ADMIN).status_code == 422


def test_kd_rotation_and_confirm_rules(client):
    kp, ka, kd1 = world(client)
    v2, kd2, _ = issue_kd(client, kp)
    assert v2 == 2 and kd2 != kd1
    # Chưa confirm v2: vẫn cấp Kr theo v1.
    r = key_request(client, ka)
    assert r.status_code == 200 and r.json()["kd_version"] == 1
    confirm_kd(client, 2)
    assert confirm_kd(client, 2) is None                    # confirm lặp: idempotent
    r = key_request(client, ka)
    assert r.json()["kd_version"] == 2
    # v1 đã SUPERSEDED: không confirm lại được.
    assert client.post("/api/admin/doors/DOOR_001/kd/1/confirm",
                       headers=ADMIN).status_code == 409
    assert client.post("/api/admin/doors/DOOR_001/kd/9/confirm",
                       headers=ADMIN).status_code == 404


def test_pending_kd_cannot_be_confirmed_after_door_reprovision(client):
    kp = enroll_door(client)
    issue_kd(client, kp)                                    # v1 PENDING
    # Door được nạp lại Kp: v1 PENDING thuộc đời Kp cũ không còn xác nhận được.
    client.post("/api/admin/doors/DOOR_001/reprovision", headers=ADMIN)
    assert client.post("/api/admin/doors/DOOR_001/kd/1/confirm",
                       headers=ADMIN).status_code == 409


# --- Robot xin Kr ----------------------------------------------------------------------
def test_signature_and_package_match_documented_contract(client):
    kp, ka, kd = world(client)
    path = "/api/robots/ROBOT_001/doors/DOOR_001/key"
    ts, nonce = str(int(time.time())), os.urandom(16).hex()
    canonical = "\n".join(["v1", "POST", path, ts, nonce, hashlib.sha256(b"").hexdigest()]).encode()
    sign_key = hmac.new(ka, b"api-sign-v1", hashlib.sha256).digest()
    sig = hmac.new(sign_key, canonical, hashlib.sha256).hexdigest()
    r = client.post(path, headers={"X-Timestamp": ts, "X-Nonce": nonce, "X-Signature": sig})
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"

    pkg = base64.b64decode(r.json()["wrapped_kr"])
    assert len(pkg) == 69
    header, nonce12, ct = pkg[:9], pkg[9:21], pkg[21:]
    assert struct.unpack("<BHHI", header) == (1, 1, 1, 1)
    wrap_key = hmac.new(ka, b"kr-wrap-v1", hashlib.sha256).digest()
    kr = AESGCM(wrap_key).decrypt(nonce12, ct, header)
    assert kr == hmac.new(kd, b"robot" + struct.pack("<H", 1), hashlib.sha256).digest()
    assert unwrap_kr(ka, pkg) == (1, 1, 1, derive_kr(kd, 1))


def test_two_robots_get_different_kr_for_same_door(client):
    kp, ka1, kd = world(client)
    ka2 = enroll_robot(client, robot_id="ROBOT_002", device="ESP32C6_AAAAAAAAAAAA")
    grant(client, "ROBOT_002")
    r1 = key_request(client, ka1, robot="ROBOT_001").json()
    r2 = key_request(client, ka2, robot="ROBOT_002").json()
    kr1 = unwrap_kr(ka1, base64.b64decode(r1["wrapped_kr"]))[3]
    kr2 = unwrap_kr(ka2, base64.b64decode(r2["wrapped_kr"]))[3]
    assert kr1 != kr2 and kr1 == derive_kr(kd, 1) and kr2 == derive_kr(kd, 2)


def test_kr_wrapped_for_one_robot_cannot_be_opened_by_another(client):
    kp, ka1, kd = world(client)
    ka2 = enroll_robot(client, robot_id="ROBOT_002", device="ESP32C6_AAAAAAAAAAAA")
    pkg = base64.b64decode(key_request(client, ka1).json()["wrapped_kr"])
    with pytest.raises(Exception):
        unwrap_kr(ka2, pkg)


def test_unconfirmed_kd_is_not_served(client):
    kp = enroll_door(client)
    ka = enroll_robot(client)
    grant(client)
    issue_kd(client, kp)                                    # PENDING, chưa confirm
    assert key_request(client, ka).status_code == 409


def test_no_grant_is_forbidden_and_unknown_door_looks_the_same(client):
    kp = enroll_door(client)
    ka = enroll_robot(client)
    v, _, _ = issue_kd(client, kp)
    confirm_kd(client, v)
    r1 = key_request(client, ka)                            # có Door, chưa cấp quyền
    r2 = key_request(client, ka, door="DOOR_999")           # Door không tồn tại
    assert r1.status_code == r2.status_code == 403 and r1.json() == r2.json()


def test_bad_signature_and_unknown_robot_same_answer(client):
    kp, ka, _ = world(client)
    r1 = key_request(client, ka, signing_key=os.urandom(32))
    r2 = key_request(client, ka, robot="ROBOT_777")
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_signature_covers_path(client):
    kp, ka, _ = world(client)
    enroll_door(client, door_id="DOOR_002", gw="GW_01", device="ESP32C6_BBBBBBBBBBBB")
    grant(client, door_id="DOOR_002")
    r = key_request(client, ka, door="DOOR_002",
                    sign_path="/api/robots/ROBOT_001/doors/DOOR_001/key")
    assert r.status_code == 401


def test_malformed_auth_headers_rejected(client):
    world(client)
    path = "/api/robots/ROBOT_001/doors/DOOR_001/key"
    assert client.post(path).status_code == 401
    bad = {"X-Timestamp": "abc", "X-Nonce": "zz", "X-Signature": "00"}
    assert client.post(path, headers=bad).status_code == 401


def test_replayed_request_is_rejected(client):
    kp, ka, _ = world(client)
    path = "/api/robots/ROBOT_001/doors/DOOR_001/key"
    ts, nonce = str(int(time.time())), os.urandom(16).hex()
    headers = {"X-Timestamp": ts, "X-Nonce": nonce,
               "X-Signature": sign_request(ka, "POST", path, ts, nonce, b"")}
    assert client.post(path, headers=headers).status_code == 200
    assert client.post(path, headers=headers).status_code == 401


def test_stale_and_future_timestamps_rejected(client):
    kp, ka, _ = world(client)
    assert key_request(client, ka, ts=int(time.time()) - 3600).status_code == 401
    assert key_request(client, ka, ts=int(time.time()) + 3600).status_code == 401
    assert key_request(client, ka).status_code == 200


def test_revoked_robot_gets_no_key_and_can_be_reprovisioned(client):
    kp, ka, _ = world(client)
    assert key_request(client, ka).status_code == 200
    r = client.post("/api/admin/robots/ROBOT_001/revoke", headers=ADMIN)
    assert r.status_code == 200 and r.json()["status"] == "REVOKED"
    assert key_request(client, ka).status_code == 401
    assert client.post("/api/admin/robots/ROBOT_001/revoke", headers=ADMIN).status_code == 409
    assert client.post("/api/admin/robots/ROBOT_001/reprovision", headers=ADMIN).status_code == 200


def test_key_not_served_after_door_reprovision(client):
    kp, ka, _ = world(client)
    client.post("/api/admin/doors/DOOR_001/reprovision", headers=ADMIN)
    assert key_request(client, ka).status_code == 409


def test_audit_has_no_secrets(client):
    kp, ka, kd = world(client)
    r = key_request(client, ka)
    kr = derive_kr(kd, 1)
    text = client.get("/api/admin/audit?limit=500", headers=ADMIN).text
    for secret in (kp.hex(), ka.hex(), kd.hex(), kr.hex(), r.json()["wrapped_kr"]):
        assert secret not in text
    assert "KEY_ISSUED" in text