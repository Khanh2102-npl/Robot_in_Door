import base64
import os
import struct
import hashlib
import hmac

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.config import Settings
from app.crypto import KeyVault, VaultError
from app.db import Door, EnrollmentToken, utcnow
from app.main import create_app

ADMIN = {"X-Admin-Key": "a" * 32}


@pytest.fixture()
def client():
    settings = Settings(database_url="sqlite://", kek=os.urandom(32), admin_key="a" * 32,
                        token_ttl_hours=24)
    with TestClient(create_app(settings)) as c:
        yield c


def kcv(kp: bytes, num: int) -> str:
    return hmac.new(kp, b"KCV" + struct.pack("<H", num), hashlib.sha256).digest()[:4].hex().upper()


def make_door(client, door_id="DOOR_001", gw="GW_01") -> str:
    r = client.post("/api/admin/doors", json={"door_id": door_id, "gateway_id": gw}, headers=ADMIN)
    assert r.status_code == 201, r.text
    return r.json()["enrollment_token"]


def body(token, kp, key_id=1, door_id="DOOR_001", gw="GW_01", device="ESP32C6_AABBCCDDEEFF"):
    return {"door_id": door_id, "device_id": device, "gateway_id": gw,
            "enrollment_token": token, "key_id": key_id,
            "kcv": kcv(kp, int(door_id[5:])), "provisioning_key": kp.hex()}


def test_enroll_ok_and_kp_encrypted_at_rest(client):
    token, kp = make_door(client), os.urandom(32)
    r = client.post("/api/devices/enroll", json=body(token, kp))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "REGISTERED"

    d = client.get("/api/admin/doors/DOOR_001", headers=ADMIN).json()
    assert d["status"] == "REGISTERED" and d["key_id"] == 1
    assert "kp" not in str(d).lower()

    with client.app.state.SessionLocal() as db:
        blob = db.scalar(select(Door.kp_enc).where(Door.door_id == "DOOR_001"))
    assert kp not in blob and kp.hex().encode() not in blob
    assert client.app.state.vault.open(blob, b"kp|DOOR_001|1") == kp


def test_retry_after_lost_response_is_idempotent(client):
    token, kp = make_door(client), os.urandom(32)
    assert client.post("/api/devices/enroll", json=body(token, kp)).status_code == 200
    r = client.post("/api/devices/enroll", json=body(token, kp))
    assert r.status_code == 200 and r.json()["already_registered"] is True


def test_wrong_kcv_does_not_burn_token(client):
    token, kp = make_door(client), os.urandom(32)
    bad = body(token, kp); bad["kcv"] = "00000000"
    assert client.post("/api/devices/enroll", json=bad).status_code == 400
    assert client.post("/api/devices/enroll", json=body(token, kp)).status_code == 200


def test_bad_token_and_unknown_door_same_answer(client):
    make_door(client)
    kp = os.urandom(32)
    r1 = client.post("/api/devices/enroll", json=body("x" * 43, kp))
    r2 = client.post("/api/devices/enroll", json=body("x" * 43, kp, door_id="DOOR_999"))
    assert r1.status_code == r2.status_code == 401 and r1.json() == r2.json()


def test_token_bound_to_its_door(client):
    t1 = make_door(client, "DOOR_001")
    make_door(client, "DOOR_002")
    kp = os.urandom(32)
    assert client.post("/api/devices/enroll",
                       json=body(t1, kp, door_id="DOOR_002")).status_code == 401


def test_expired_token(client):
    token, kp = make_door(client), os.urandom(32)
    with client.app.state.SessionLocal() as db:
        db.execute(update(EnrollmentToken).values(expires_at=utcnow()))
        db.commit()
    assert client.post("/api/devices/enroll", json=body(token, kp)).status_code == 401


def test_gateway_mismatch(client):
    token, kp = make_door(client), os.urandom(32)
    assert client.post("/api/devices/enroll",
                       json=body(token, kp, gw="GW_99")).status_code == 409


def test_admin_requires_key(client):
    assert client.get("/api/admin/doors").status_code == 401
    assert client.get("/api/admin/doors", headers={"X-Admin-Key": "wrong"}).status_code == 401


def test_reprovision_requires_higher_key_id(client):
    token, kp = make_door(client), os.urandom(32)
    client.post("/api/devices/enroll", json=body(token, kp, key_id=1))
    r = client.post("/api/admin/doors/DOOR_001/reprovision", headers=ADMIN)
    assert r.status_code == 200
    new_token, kp2 = r.json()["enrollment_token"], os.urandom(32)
    assert client.post("/api/devices/enroll",
                       json=body(new_token, kp2, key_id=1)).status_code == 409
    assert client.post("/api/devices/enroll",
                       json=body(new_token, kp2, key_id=2)).status_code == 200


def test_validation_error_never_echoes_kp(client):
    token = make_door(client)
    bad = body(token, os.urandom(32)); bad["provisioning_key"] = "SECRETVALUE123"
    r = client.post("/api/devices/enroll", json=bad)
    assert r.status_code == 422 and "SECRETVALUE123" not in r.text


def test_audit_has_no_secrets(client):
    token, kp = make_door(client), os.urandom(32)
    client.post("/api/devices/enroll", json=body(token, kp))
    text = client.get("/api/admin/audit", headers=ADMIN).text
    assert kp.hex() not in text and token not in text


def test_vault_context_binding():
    v = KeyVault(os.urandom(32))
    blob = v.seal(b"s" * 32, b"kp|DOOR_001|1")
    assert v.open(blob, b"kp|DOOR_001|1") == b"s" * 32
    with pytest.raises(VaultError):
        v.open(blob, b"kp|DOOR_002|1")
