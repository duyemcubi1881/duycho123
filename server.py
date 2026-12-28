import base64
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from fastapi import FastAPI, Request, Cookie, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, FileResponse
from pydantic import BaseModel
import uvicorn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "keys.db")
PRIV_PATH = os.path.join(BASE_DIR, "private_key.pem")
SHOT_DIR = os.path.join(BASE_DIR, "screenshots")
os.makedirs(SHOT_DIR, exist_ok=True)

ADMIN_PASSWORD = os.environ.get("LITEMATE_ADMIN_PASS", "admin123")
KEY_HMAC_SECRET = b"LTM_KEY_FMT_2026_V2_SECRET"
ADMIN_COOKIE_SECRET = secrets.token_hex(32)
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

with open(PRIV_PATH, "rb") as f:
    PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)

FFVN_OFFSETS = {
    "InitBaseJson": 0xA97BB60,
    "StaticClass": 0xB8,
    "CurrentMatch": 0x90,
    "MatchStatus": 0xCC,
    "LocalPlayer": 0xD8,
    "DictionaryEntities": 0x128,
    "ObserverPlayer": 0x680,
    "Player_IsDead": 0x7C,
    "Player_Name": 0x508,
    "Player_Data": 0x70,
    "Pool_Health": 0x10,
    "Player_ShadowBase": 0x1A60,
    "XPose": 0x78,
    "AvatarManager": 0x7F0,
    "Avatar": 0x138,
    "Avatar_IsVisible": 0x109,
    "Player_IsVisible": 0xB78,
    "Avatar_Data": 0x28,
    "Avatar_Data_IsTeam": 0x81,
    "CameraControllerManager": 0xE0,
    "CameraControllerManager_MainCamera": 0x20,
    "Camera": 0x10,
    "ViewMatrix": 0x100,
    "LockedAimingCollider": 0x80,
    "AimVisibleColliderWrite": 0x80,
    "HeadCollider": 0x7B8,
    "HeadColliderFallbackA": 0x400,
    "HeadColliderFallbackB": 0x1B88,
    "BoneBase": 0x718,
    "BoneHead": 0x720,
    "BoneNeck": 0x730,
    "BoneHip": 0x728,
    "BoneRoot": 0x748,
    "BoneLeftShoulder": 0x788,
    "BoneRightShoulder": 0x790,
    "BoneLeftElbow": 0x7B0,
    "BoneRightElbow": 0x7A8,
    "BoneLeftWrist": 0x7A0,
    "BoneRightWrist": 0x798,
    "BoneLeftKnee": 0x758,
    "BoneRightKnee": 0x760,
    "BoneLeftFoot": 0x768,
    "BoneRightFoot": 0x770,
}

app = FastAPI(title="Litemate Auth Key Portal", docs_url=None, redoc_url=None)


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT UNIQUE NOT NULL,
            duration_sec INTEGER NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            hwid TEXT DEFAULT '',
            note TEXT DEFAULT '',
            created_at INTEGER NOT NULL,
            activated_at INTEGER DEFAULT 0,
            expires_at INTEGER DEFAULT 0,
            last_heartbeat INTEGER DEFAULT 0,
            last_ip TEXT DEFAULT '',
            pc_name TEXT DEFAULT '',
            os_info TEXT DEFAULT '',
            cpu_info TEXT DEFAULT '',
            res_info TEXT DEFAULT ''
        )
        """
    )
    # Migrate existing keys table if missing device columns
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(keys)").fetchall()}
    for c in ("pc_name", "os_info", "cpu_info", "res_info"):
        if c not in cols:
            conn.execute(f"ALTER TABLE keys ADD COLUMN {c} TEXT DEFAULT ''")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key_code TEXT NOT NULL,
            hwid TEXT DEFAULT '',
            ip TEXT DEFAULT '',
            pc_name TEXT DEFAULT '',
            os_info TEXT DEFAULT '',
            cpu_info TEXT DEFAULT '',
            res_info TEXT DEFAULT '',
            result TEXT NOT NULL,
            screenshot_file TEXT DEFAULT '',
            created_at INTEGER NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS banned_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT UNIQUE NOT NULL,
            reason TEXT DEFAULT '',
            created_at INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


init_db()


def compute_key_checksum(body_12: str) -> str:
    mac = hmac.new(KEY_HMAC_SECRET, body_12.encode("ascii"), hashlib.sha256).digest()
    return ALPHABET[mac[0] % len(ALPHABET)] + ALPHABET[mac[1] % len(ALPHABET)]


def generate_key_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(12))
    cc = compute_key_checksum(raw)
    return f"LTM-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{cc}"


def is_valid_key_format(key_code: str) -> bool:
    parts = key_code.strip().upper().split("-")
    if len(parts) != 5 or parts[0] != "LTM":
        return False
    if len(parts[1]) != 4 or len(parts[2]) != 4 or len(parts[3]) != 4 or len(parts[4]) != 2:
        return False
    body = parts[1] + parts[2] + parts[3]
    if not all(c in ALPHABET for c in body + parts[4]):
        return False
    return hmac.compare_digest(parts[4], compute_key_checksum(body))


def encrypt_offsets_for_client(nonce: str, hwid: str) -> str:
    plain = json.dumps(FFVN_OFFSETS, separators=(",", ":")).encode("utf-8")
    seed = f"{nonce}|{hwid}|LTM_OFF_STREAM_V1".encode("utf-8")
    out = bytearray(len(plain))
    counter = 0
    pos = 0
    while pos < len(plain):
        block = hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
        take = min(32, len(plain) - pos)
        for i in range(take):
            out[pos + i] = plain[pos + i] ^ block[i]
        pos += take
        counter += 1
    return base64.b64encode(bytes(out)).decode("ascii")


def sign_payload(payload_obj: dict) -> dict:
    payload_bytes = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    der_sig = PRIVATE_KEY.sign(payload_bytes, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return {
        "ok": True,
        "payload": base64.b64encode(payload_bytes).decode("ascii"),
        "sig": base64.b64encode(raw_sig).decode("ascii"),
    }


def make_admin_token() -> str:
    ts = str(int(time.time()))
    mac = hmac.new(ADMIN_COOKIE_SECRET.encode(), ts.encode(), hashlib.sha256).hexdigest()
    return f"{ts}.{mac}"


def verify_admin_token(tok: Optional[str]) -> bool:
    if not tok or "." not in tok:
        return False
    ts, mac = tok.split(".", 1)
    expected = hmac.new(ADMIN_COOKIE_SECRET.encode(), ts.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(mac, expected)


def save_screenshot(key_code: str, b64_data: str) -> str:
    if not b64_data or len(b64_data) > 2_500_000:
        return ""
    try:
        raw = base64.b64decode(b64_data, validate=True)
        if len(raw) < 200 or raw[:2] != b"\xff\xd8":  # Must be valid JPEG
            return ""
        fname = f"{int(time.time())}_{secrets.token_hex(4)}.jpg"
        with open(os.path.join(SHOT_DIR, fname), "wb") as f:
            f.write(raw)
        return fname
    except Exception:
        return ""


class ClientAuthReq(BaseModel):
    key: str
    hwid: str
    nonce: str
    pc_name: str = ""
    os_info: str = ""
    cpu_info: str = ""
    res_info: str = ""
    screenshot_b64: str = ""


class CreateKeyReq(BaseModel):
    count: int = 1
    duration_hours: int = 24
    note: str = ""


class KeyActionReq(BaseModel):
    id: int
    hours: int = 24


class IpActionReq(BaseModel):
    ip: str
    reason: str = "Admin blocked"


class EncryptedCfgReq(BaseModel):
    m: str
    d: str


def decrypt_client_envelope(m_hex: str, d_b64: str) -> Optional[dict]:
    if not m_hex or not d_b64 or len(m_hex) < 16 or len(d_b64) > 16384:
        return None
    try:
        enc = base64.b64decode(d_b64, validate=True)
        seed = f"{m_hex}|LTM_REQ_V2".encode("utf-8")
        out = bytearray(len(enc))
        counter = 0
        pos = 0
        while pos < len(enc):
            block = hashlib.sha256(seed + counter.to_bytes(4, "little")).digest()
            take = min(32, len(enc) - pos)
            for i in range(take):
                out[pos + i] = enc[pos + i] ^ block[i]
            pos += take
            counter += 1
        return json.loads(bytes(out).decode("utf-8"))
    except Exception:
        return None


@app.post("/v2/cfg")
def api_unified_cfg(env: EncryptedCfgReq, request: Request):
    data = decrypt_client_envelope(env.m.strip().lower(), env.d.strip())
    if not isinstance(data, dict):
        return JSONResponse({"ok": False, "err": "BAD_REQ"}, status_code=403)
    op = str(data.get("op", ""))
    req = ClientAuthReq(
        key=str(data.get("key", "")),
        hwid=str(data.get("hwid", "")),
        nonce=str(data.get("nonce", "")),
        pc_name=str(data.get("pc_name", "")),
        res_info=str(data.get("res_info", "")),
    )
    if op == "a":
        return api_login(req, request)
    elif op == "b":
        return api_heartbeat(req, request)
    return JSONResponse({"ok": False, "err": "BAD_OP"}, status_code=403)


@app.get("/")
def root():
    return RedirectResponse("/admin")


def api_login(req: ClientAuthReq, request: Request):
    key_code = req.key.strip().upper()
    hwid = req.hwid.strip().lower()
    nonce = req.nonce.strip().lower()
    ip = request.client.host if request.client else ""
    now = int(time.time())

    pc_name = req.pc_name.strip()[:48]
    os_info = req.os_info.strip()[:64]
    cpu_info = req.cpu_info.strip()[:64]
    res_info = req.res_info.strip()[:32]
    shot_file = save_screenshot(key_code, req.screenshot_b64)

    conn = get_db()

    def log_attempt(res: str):
        conn.execute(
            "INSERT INTO login_logs (key_code, hwid, ip, pc_name, os_info, cpu_info, res_info, result, screenshot_file, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (key_code, hwid, ip, pc_name, os_info, cpu_info, res_info, res, shot_file, now),
        )
        conn.commit()

    banned_ip = conn.execute("SELECT 1 FROM banned_ips WHERE ip = ?", (ip,)).fetchone()
    if banned_ip:
        log_attempt("IP_BANNED")
        conn.close()
        return JSONResponse({"ok": False, "err": "IP_BANNED"}, status_code=403)

    if len(hwid) < 16 or len(nonce) < 16 or not is_valid_key_format(key_code):
        log_attempt("INVALID_KEY_FORMAT")
        conn.close()
        return JSONResponse({"ok": False, "err": "INVALID_KEY_FORMAT"}, status_code=403)

    row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
    if not row:
        log_attempt("KEY_NOT_FOUND")
        conn.close()
        return JSONResponse({"ok": False, "err": "KEY_NOT_FOUND"}, status_code=403)

    if row["status"] != "active":
        log_attempt("KEY_BANNED")
        conn.close()
        return JSONResponse({"ok": False, "err": "KEY_BANNED"}, status_code=403)

    bound_hwid = (row["hwid"] or "").strip().lower()
    if bound_hwid and bound_hwid != hwid:
        log_attempt("HWID_MISMATCH")
        conn.close()
        return JSONResponse({"ok": False, "err": "HWID_MISMATCH"}, status_code=403)

    activated_at = row["activated_at"]
    expires_at = row["expires_at"]
    dur = int(row["duration_sec"])
    if activated_at == 0:
        activated_at = now
        expires_at = (now + dur) if dur > 0 else (now + 10 * 365 * 86400)

    if expires_at <= now:
        log_attempt("KEY_EXPIRED")
        conn.close()
        return JSONResponse({"ok": False, "err": "KEY_EXPIRED"}, status_code=403)

    conn.execute(
        "UPDATE keys SET hwid = ?, activated_at = ?, expires_at = ?, last_heartbeat = ?, last_ip = ?, pc_name = ?, os_info = ?, cpu_info = ?, res_info = ? WHERE id = ?",
        (hwid, activated_at, expires_at, now, ip, pc_name, os_info, cpu_info, res_info, row["id"]),
    )
    log_attempt("SUCCESS")
    conn.close()

    rem = max(0, expires_at - now)
    user_label = (row["note"] or pc_name or "Member")[:24]
    payload = {
        "ok": True,
        "nonce": nonce,
        "hwid": hwid,
        "exp": expires_at,
        "rem": rem,
        "user": user_label,
        "offsets_enc": encrypt_offsets_for_client(nonce, hwid),
    }
    return sign_payload(payload)


def api_heartbeat(req: ClientAuthReq, request: Request):
    key_code = req.key.strip().upper()
    hwid = req.hwid.strip().lower()
    nonce = req.nonce.strip().lower()
    ip = request.client.host if request.client else ""

    if not is_valid_key_format(key_code):
        return JSONResponse({"ok": False, "err": "INVALID_KEY"}, status_code=403)

    now = int(time.time())
    conn = get_db()
    if conn.execute("SELECT 1 FROM banned_ips WHERE ip = ?", (ip,)).fetchone():
        conn.close()
        return JSONResponse({"ok": False, "err": "IP_BANNED"}, status_code=403)

    row = conn.execute("SELECT * FROM keys WHERE key_code = ?", (key_code,)).fetchone()
    if not row or row["status"] != "active":
        conn.close()
        return JSONResponse({"ok": False, "err": "KEY_REVOKED"}, status_code=403)

    if (row["hwid"] or "").strip().lower() != hwid:
        conn.close()
        return JSONResponse({"ok": False, "err": "HWID_MISMATCH"}, status_code=403)

    if int(row["expires_at"]) <= now:
        conn.close()
        return JSONResponse({"ok": False, "err": "KEY_EXPIRED"}, status_code=403)

    conn.execute("UPDATE keys SET last_heartbeat = ?, last_ip = ? WHERE id = ?", (now, ip, row["id"]))
    conn.commit()
    conn.close()

    return sign_payload({
        "ok": True,
        "nonce": nonce,
        "hwid": hwid,
        "rem": max(0, int(row["expires_at"]) - now),
    })


@app.post("/admin/login")
async def admin_login(request: Request):
    data = await request.json()
    if hmac.compare_digest(str(data.get("password", "")), ADMIN_PASSWORD):
        resp = JSONResponse({"ok": True})
        resp.set_cookie("ltm_admin", make_admin_token(), httponly=True, samesite="lax")
        return resp
    raise HTTPException(status_code=401, detail="Wrong password")


@app.get("/admin/api/dashboard")
def admin_dashboard(ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    conn = get_db()
    keys = [dict(r) for r in conn.execute("SELECT * FROM keys ORDER BY id DESC").fetchall()]
    logs = [dict(r) for r in conn.execute("SELECT * FROM login_logs ORDER BY id DESC LIMIT 100").fetchall()]
    banned_ips = [dict(r) for r in conn.execute("SELECT * FROM banned_ips ORDER BY id DESC").fetchall()]
    conn.close()
    return {"now": int(time.time()), "keys": keys, "logs": logs, "banned_ips": banned_ips}


@app.get("/admin/screenshots/{filename}")
def admin_get_screenshot(filename: str, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    safe = os.path.basename(filename)
    path = os.path.join(SHOT_DIR, safe)
    if not os.path.isfile(path):
        raise HTTPException(status_code=404)
    return FileResponse(path, media_type="image/jpeg")


@app.post("/admin/api/create")
def admin_create_keys(req: CreateKeyReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    cnt = max(1, min(50, req.count))
    dur_sec = max(0, req.duration_hours) * 3600
    now = int(time.time())
    created = []
    conn = get_db()
    for _ in range(cnt):
        kc = generate_key_code()
        conn.execute(
            "INSERT INTO keys (key_code, duration_sec, status, note, created_at) VALUES (?, ?, 'active', ?, ?)",
            (kc, dur_sec, req.note.strip()[:32], now),
        )
        created.append(kc)
    conn.commit()
    conn.close()
    return {"ok": True, "created": created}


@app.post("/admin/api/toggle_ban")
def admin_toggle_ban(req: KeyActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    conn = get_db()
    row = conn.execute("SELECT status FROM keys WHERE id = ?", (req.id,)).fetchone()
    if row:
        new_st = "banned" if row["status"] == "active" else "active"
        conn.execute("UPDATE keys SET status = ? WHERE id = ?", (new_st, req.id))
        conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/admin/api/reset_hwid")
def admin_reset_hwid(req: KeyActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    conn = get_db()
    conn.execute("UPDATE keys SET hwid = '' WHERE id = ?", (req.id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/admin/api/extend")
def admin_extend(req: KeyActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    add_sec = max(1, req.hours) * 3600
    now = int(time.time())
    conn = get_db()
    row = conn.execute("SELECT activated_at, expires_at, duration_sec FROM keys WHERE id = ?", (req.id,)).fetchone()
    if row:
        if row["activated_at"] == 0:
            conn.execute("UPDATE keys SET duration_sec = duration_sec + ? WHERE id = ?", (add_sec, req.id))
        else:
            base = max(now, int(row["expires_at"]))
            conn.execute("UPDATE keys SET expires_at = ? WHERE id = ?", (base + add_sec, req.id))
        conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/admin/api/delete")
def admin_delete(req: KeyActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    conn = get_db()
    conn.execute("DELETE FROM keys WHERE id = ?", (req.id,))
    conn.commit()
    conn.close()
    return {"ok": True}


@app.post("/admin/api/ban_ip")
def admin_ban_ip(req: IpActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    ip = req.ip.strip()
    if ip:
        conn = get_db()
        conn.execute("INSERT OR IGNORE INTO banned_ips (ip, reason, created_at) VALUES (?, ?, ?)", (ip, req.reason[:64], int(time.time())))
        conn.commit()
        conn.close()
    return {"ok": True}


@app.post("/admin/api/unban_ip")
def admin_unban_ip(req: IpActionReq, ltm_admin: Optional[str] = Cookie(default=None)):
    if not verify_admin_token(ltm_admin):
        raise HTTPException(status_code=401)
    conn = get_db()
    conn.execute("DELETE FROM banned_ips WHERE ip = ?", (req.ip.strip(),))
    conn.commit()
    conn.close()
    return {"ok": True}


ADMIN_HTML = """<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Litemate Auth Portal • v1.3</title>
<style>
  :root{
    --bg:#07090e;--side:#0c0f17;--panel:#111622;--panel2:#171d2c;--border:#222a3d;
    --text:#eef2f8;--muted:#828ea5;--accent:#e11d48;--accentH:#f43f5e;
    --green:#22c55e;--amber:#f59e0b;--red:#ef4444;--blue:#3b82f6;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;min-height:100vh}
  .layout{display:flex;min-height:100vh}
  .sidebar{
    width:248px;background:var(--side);border-right:1px solid var(--border);
    padding:22px 14px;display:flex;flex-direction:column;gap:6px;flex-shrink:0;
  }
  .brand{display:flex;align-items:center;gap:12px;padding:4px 8px 18px;border-bottom:1px solid var(--border);margin-bottom:10px}
  .logo{
    width:40px;height:40px;border-radius:12px;display:grid;place-items:center;
    background:linear-gradient(135deg,#e11d48,#9f1239);box-shadow:0 8px 22px rgba(225,29,72,.35);flex-shrink:0;
  }
  .brand b{font-size:16px;display:block} .brand small{color:var(--muted);font-size:11.5px}
  .nav-btn{
    display:flex;align-items:center;gap:10px;padding:11px 13px;border-radius:11px;
    color:var(--muted);font-size:13.5px;font-weight:600;cursor:pointer;border:1px solid transparent;transition:all .15s;background:none;width:100%;text-align:left;
  }
  .nav-btn:hover{background:rgba(255,255,255,.03);color:#fff}
  .nav-btn.on{background:rgba(225,29,72,.14);border-color:rgba(225,29,72,.35);color:#fff}
  .nav-badge{margin-left:auto;background:var(--panel2);border:1px solid var(--border);padding:2px 8px;border-radius:999px;font-size:11px;color:var(--muted)}
  .side-foot{margin-top:auto;padding:12px;border-radius:12px;background:var(--panel);border:1px solid var(--border);font-size:12px;color:var(--muted)}
  .main{flex:1;padding:24px 26px 48px;overflow-x:hidden;background:radial-gradient(800px 360px at 85% -10%, rgba(225,29,72,.09), transparent 60%)}
  .topbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:20px;gap:12px;flex-wrap:wrap}
  .topbar h2{margin:0;font-size:21px}
  .pill-sec{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;background:rgba(34,197,94,.1);border:1px solid rgba(34,197,94,.25);color:#4ade80;font-size:12px;font-weight:600}
  .stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:18px}
  .stat{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px;position:relative;overflow:hidden}
  .stat::after{content:'';position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,var(--accent),transparent)}
  .stat .k{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px}
  .stat .v{font-size:26px;font-weight:700;margin-top:6px;display:block}
  .card{background:var(--panel);border:1px solid var(--border);border-radius:16px;padding:20px;margin-bottom:18px;box-shadow:0 12px 30px rgba(0,0,0,.25)}
  .card-title{font-size:15px;font-weight:700;margin:0 0 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  input,select{background:#0b0e15;color:var(--text);border:1px solid var(--border);border-radius:10px;padding:9px 12px;font-size:13px;outline:none}
  input:focus,select:focus{border-color:var(--accent)}
  button.btn{background:var(--accent);color:#fff;border:none;border-radius:10px;padding:9px 15px;font-size:13px;font-weight:600;cursor:pointer;transition:all .15s}
  button.btn:hover{background:var(--accentH);transform:translateY(-1px)}
  .btn-sec{background:var(--panel2);border:1px solid var(--border);color:var(--text);border-radius:10px;padding:9px 14px;font-size:13px;font-weight:600;cursor:pointer}
  .btn-sec:hover{background:#1f273b;border-color:#384461}
  .btn-sm{padding:5px 10px;font-size:11.5px;border-radius:8px}
  .btn-danger{background:rgba(239,68,68,.15);border:1px solid rgba(239,68,68,.35);color:#fca5a5;border-radius:8px;padding:5px 10px;font-size:11.5px;font-weight:600;cursor:pointer}
  .btn-danger:hover{background:var(--red);color:#fff}
  .chips{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
  .chip{padding:6px 12px;border-radius:999px;font-size:12px;font-weight:600;cursor:pointer;background:var(--panel2);border:1px solid var(--border);color:var(--muted)}
  .chip.on,.chip:hover{background:rgba(225,29,72,.16);border-color:var(--accent);color:#fff}
  .table-wrap{overflow-x:auto}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{padding:11px 10px;border-bottom:1px solid #1b2232;text-align:left;white-space:nowrap}
  th{color:var(--muted);font-size:11.5px;text-transform:uppercase;letter-spacing:.6px}
  tr:hover td{background:rgba(255,255,255,.02)}
  .mono{font-family:Consolas,monospace}
  .key-pill{display:inline-flex;align-items:center;gap:8px;padding:4px 9px;border-radius:8px;background:#0a0d14;border:1px solid var(--border);font-family:Consolas,monospace;font-size:12px}
  .badge{padding:3px 9px;border-radius:999px;font-size:11px;font-weight:700;display:inline-block}
  .b-ok{background:rgba(34,197,94,.14);color:#4ade80;border:1px solid rgba(34,197,94,.28)}
  .b-bad{background:rgba(239,68,68,.15);color:#f87171;border:1px solid rgba(239,68,68,.3)}
  .b-warn{background:rgba(245,158,11,.15);color:#fbbf24;border:1px solid rgba(245,158,11,.3)}
  .b-wait{background:rgba(136,146,166,.14);color:#cbd5e1;border:1px solid rgba(136,146,166,.28)}
  .live-dot{display:inline-flex;align-items:center;gap:6px;color:#4ade80;font-weight:600;font-size:12px}
  .live-dot i{width:8px;height:8px;border-radius:50%;background:#22c55e;box-shadow:0 0 8px #22c55e;display:inline-block}
  .shot-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:16px}
  .shot-card{background:var(--panel2);border:1px solid var(--border);border-radius:14px;overflow:hidden;transition:transform .15s}
  .shot-card:hover{transform:translateY(-2px);border-color:var(--accent)}
  .shot-card img{width:100%;height:170px;object-fit:cover;display:block;cursor:pointer;background:#080a0f}
  .shot-meta{padding:12px 14px;font-size:12px;display:flex;flex-direction:column;gap:4px}
  .modal{position:fixed;inset:0;background:rgba(0,0,0,.84);display:none;align-items:center;justify-content:center;z-index:200;padding:24px}
  .modal img{max-width:94vw;max-height:88vh;border-radius:12px;border:1px solid var(--border);box-shadow:0 20px 60px rgba(0,0,0,.7)}
  .toast{position:fixed;right:22px;bottom:22px;background:#161b26;border:1px solid var(--accent);color:#fff;padding:10px 16px;border-radius:10px;font-size:13px;font-weight:600;opacity:0;transform:translateY(10px);transition:all .2s;pointer-events:none;z-index:300}
  .toast.show{opacity:1;transform:translateY(0)}
  .tab{display:none} .tab.on{display:block}
</style>
</head>
<body>
<div id="loginBox" style="max-width:400px;margin:100px auto;display:none" class="card">
  <div style="text-align:center">
    <div class="logo" style="margin:0 auto 14px"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><path d="M20.24 12.24a6 6 0 0 0-8.49-8.49L5 10.5V19h8.5z"/><line x1="16" y1="8" x2="2" y2="22"/><line x1="17.5" y1="15" x2="9" y2="15"/></svg></div>
    <h2 style="margin:0 0 6px">Litemate Auth Portal</h2>
    <div style="color:var(--muted);font-size:13px;margin-bottom:18px">ECDSA P-256 • Server Offsets • Device Monitor</div>
  </div>
  <div class="row"><input id="pw" type="password" placeholder="Mật khẩu Admin..." style="flex:1" onkeydown="if(event.key==='Enter')doLogin()"><button class="btn" onclick="doLogin()">Đăng nhập</button></div>
  <div id="lerr" style="color:#f87171;font-size:12px;margin-top:10px;text-align:center"></div>
</div>

<div id="app" class="layout" style="display:none">
  <aside class="sidebar">
    <div class="brand">
      <div class="logo"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2"><path d="M20.24 12.24a6 6 0 0 0-8.49-8.49L5 10.5V19h8.5z"/><line x1="16" y1="8" x2="2" y2="22"/><line x1="17.5" y1="15" x2="9" y2="15"/></svg></div>
      <div><b>Litemate v1.3</b><small>Auth Key Server</small></div>
    </div>
    <button class="nav-btn on" onclick="switchTab('overview',this)"><span>📊</span> Tổng Quan <span class="nav-badge" id="nbLive">0</span></button>
    <button class="nav-btn" onclick="switchTab('keys',this)"><span>🔑</span> Quản Lý Key <span class="nav-badge" id="nbKeys">0</span></button>
    <button class="nav-btn" onclick="switchTab('devices',this)"><span>💻</span> Thiết Bị &amp; IP <span class="nav-badge" id="nbDev">0</span></button>
    <button class="nav-btn" onclick="switchTab('shots',this)"><span>📸</span> Ảnh Màn Hình <span class="nav-badge" id="nbShots">0</span></button>
    <button class="nav-btn" onclick="switchTab('logs',this)"><span>🛡️</span> Nhật Ký &amp; Chặn IP</button>
    <div class="side-foot">
      <div><b>Bảo mật:</b> ECDSA P-256</div>
      <div style="margin-top:4px">Offset cấp động sau khi ký số</div>
    </div>
  </aside>

  <main class="main">
    <div class="topbar">
      <h2 id="pageTitle">Tổng Quan Hệ Thống</h2>
      <div class="row">
        <span class="pill-sec">● Server Online (ECDSA P-256)</span>
        <button class="btn-sec" onclick="loadAll()">↻ Làm mới</button>
      </div>
    </div>

    <!-- TAB 1: OVERVIEW -->
    <section id="tab-overview" class="tab on">
      <div class="stats">
        <div class="stat"><span class="k">Tổng số Key</span><span class="v" id="stTotal">0</span></div>
        <div class="stat"><span class="k">Đang Online (Live)</span><span class="v" style="color:#4ade80" id="stLive">0</span></div>
        <div class="stat"><span class="k">Key Khả Dụng</span><span class="v" style="color:#60a5fa" id="stActive">0</span></div>
        <div class="stat"><span class="k">Lượt Login Ghi Nhận</span><span class="v" style="color:#fbbf24" id="stLogs">0</span></div>
      </div>
      <div class="card">
        <div class="card-title"><span>Hoạt Động Đăng Nhập Gần Nhất</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Thời gian</th><th>Key</th><th>Kết quả</th><th>Máy / PC</th><th>IP</th><th>Ảnh</th></tr></thead>
            <tbody id="tbRecent"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 2: KEYS -->
    <section id="tab-keys" class="tab">
      <div class="card">
        <div class="card-title"><span>+ Tạo Key Mới (LTM-XXXX-XXXX-XXXX-CC)</span></div>
        <div class="chips" id="durChips">
          <div class="chip" onclick="setDur(3,this)">3 Giờ</div>
          <div class="chip on" onclick="setDur(24,this)">1 Ngày</div>
          <div class="chip" onclick="setDur(72,this)">3 Ngày</div>
          <div class="chip" onclick="setDur(168,this)">7 Ngày</div>
          <div class="chip" onclick="setDur(720,this)">30 Ngày</div>
          <div class="chip" onclick="setDur(87600,this)">Vĩnh viễn</div>
        </div>
        <div class="row">
          <input id="durHours" type="number" value="24" min="1" style="width:100px" title="Giờ">
          <input id="cnt" type="number" value="1" min="1" max="50" style="width:80px" title="Số lượng">
          <input id="note" placeholder="Ghi chú / Tên khách hàng..." style="flex:1;min-width:200px">
          <button class="btn" onclick="createKeys()">+ Tạo Key</button>
        </div>
        <div id="newKeysBox" style="display:none;margin-top:12px;padding:12px;border-radius:10px;background:#0c1411;border:1px solid rgba(34,197,94,.3);color:#4ade80;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap" class="mono">
          <span id="newKeysText"></span>
          <button class="btn-sec btn-sm" onclick="copyText(lastCreated)">Copy Tất Cả</button>
        </div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>Danh Sách Key</span>
          <div class="row">
            <input id="searchBox" placeholder="Tìm key, ghi chú, HWID, IP..." oninput="renderKeys()" style="width:220px;padding:7px 11px">
            <select id="filterSel" onchange="renderKeys()" style="padding:7px 11px">
              <option value="all">Tất cả</option><option value="live">Đang Online</option>
              <option value="active">Active</option><option value="unused">Chưa dùng</option>
              <option value="expired">Hết hạn</option><option value="banned">Đã khóa</option>
            </select>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Key</th><th>Trạng thái</th><th>Thời hạn</th><th>HWID</th><th>Ghi chú</th><th>Online</th><th>Thao tác</th></tr></thead>
            <tbody id="tbKeys"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 3: DEVICES & IP -->
    <section id="tab-devices" class="tab">
      <div class="card">
        <div class="card-title"><span>Thiết Bị &amp; Địa Chỉ IP Đã Kích Hoạt</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Key</th><th>Tên Máy (PC)</th><th>Hệ Điều Hành</th><th>CPU / Màn hình</th><th>HWID</th><th>Địa chỉ IP</th><th>Online</th><th>Thao tác</th></tr></thead>
            <tbody id="tbDevices"></tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- TAB 4: SCREENSHOTS -->
    <section id="tab-shots" class="tab">
      <div class="card">
        <div class="card-title"><span>Ảnh Chụp Màn Hình Khi Đăng Nhập Key</span></div>
        <div id="shotGrid" class="shot-grid"></div>
      </div>
    </section>

    <!-- TAB 5: LOGS & IP BAN -->
    <section id="tab-logs" class="tab">
      <div class="card">
        <div class="card-title"><span>Chặn Địa Chỉ IP</span></div>
        <div class="row">
          <input id="banIpInput" placeholder="Nhập IP cần chặn (vd: 1.2.3.4)" style="width:220px">
          <input id="banReason" placeholder="Lý do..." style="flex:1;min-width:180px">
          <button class="btn" onclick="banIp()">Chặn IP</button>
        </div>
        <div id="bannedList" class="row" style="margin-top:12px"></div>
      </div>
      <div class="card">
        <div class="card-title"><span>Nhật Ký Xác Thực (100 Gần Nhất)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Thời gian</th><th>Key</th><th>Kết quả</th><th>IP</th><th>PC</th><th>OS</th><th>HWID</th></tr></thead>
            <tbody id="tbLogs"></tbody>
          </table>
        </div>
      </div>
    </section>
  </main>
</div>

<div id="imgModal" class="modal" onclick="this.style.display='none'"><img id="modalImg" src=""></div>
<div id="toast" class="toast"></div>

<script>
let D = {now:0, keys:[], logs:[], banned_ips:[]}, lastCreated = '';
const titles = {overview:'Tổng Quan Hệ Thống', keys:'Quản Lý License Key', devices:'Kiểm Tra Thiết Bị & IP', shots:'Ảnh Màn Hình Đăng Nhập', logs:'Nhật Ký Bảo Mật & Chặn IP'};
function switchTab(name, el){
  document.querySelectorAll('.tab').forEach(t=>t.classList.remove('on'));
  document.getElementById('tab-'+name).classList.add('on');
  document.querySelectorAll('.nav-btn').forEach(b=>b.classList.remove('on'));
  if(el) el.classList.add('on');
  document.getElementById('pageTitle').innerText = titles[name] || '';
}
function showToast(m){const t=document.getElementById('toast');t.innerText=m;t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1800);}
function copyText(txt){if(!txt)return;navigator.clipboard.writeText(txt);showToast('Đã copy!');}
function setDur(h,el){document.getElementById('durHours').value=h;document.querySelectorAll('#durChips .chip').forEach(c=>c.classList.remove('on'));el.classList.add('on');}
function fmtTime(ts){if(!ts)return '-';return new Date(ts*1000).toLocaleString('vi-VN');}
function fmtRem(k){
  if(k.activated_at===0) return Math.round(k.duration_sec/3600)+'h (chưa dùng)';
  const r=k.expires_at-D.now; if(r<=0) return 'Hết hạn';
  const d=Math.floor(r/86400),h=Math.floor((r%86400)/3600),m=Math.floor((r%3600)/60);
  return d>0?`${d}d ${h}h ${m}m`:`${h}h ${m}m`;
}
function keyState(k){
  const live = k.last_heartbeat && (D.now - k.last_heartbeat) < 75;
  if(k.status!=='active') return {tag:'banned',label:'Đã khóa',cls:'b-bad',live};
  if(k.activated_at===0) return {tag:'unused',label:'Chưa dùng',cls:'b-wait',live};
  if(k.expires_at<=D.now) return {tag:'expired',label:'Hết hạn',cls:'b-warn',live};
  return {tag:'active',label:'Active',cls:'b-ok',live};
}
async function doLogin(){
  const r = await fetch('/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});
  if(r.ok){document.getElementById('loginBox').style.display='none';document.getElementById('app').style.display='flex';loadAll();}
  else document.getElementById('lerr').innerText='Sai mật khẩu Admin!';
}
async function loadAll(){
  const r = await fetch('/admin/api/dashboard');
  if(r.status===401){document.getElementById('loginBox').style.display='block';document.getElementById('app').style.display='none';return;}
  document.getElementById('loginBox').style.display='none';document.getElementById('app').style.display='flex';
  D = await r.json();
  let live=0, act=0, devs=0;
  D.keys.forEach(k=>{const s=keyState(k); if(s.live)live++; if(s.tag==='active'||s.tag==='unused')act++; if(k.hwid)devs++;});
  const shots = D.logs.filter(l=>l.screenshot_file);
  document.getElementById('stTotal').innerText = D.keys.length;
  document.getElementById('stLive').innerText = live;
  document.getElementById('stActive').innerText = act;
  document.getElementById('stLogs').innerText = D.logs.length;
  document.getElementById('nbLive').innerText = live;
  document.getElementById('nbKeys').innerText = D.keys.length;
  document.getElementById('nbDev').innerText = devs;
  document.getElementById('nbShots').innerText = shots.length;
  renderOverview(); renderKeys(); renderDevices(); renderShots(shots); renderLogs();
}
function renderOverview(){
  const tb = document.getElementById('tbRecent'); tb.innerHTML='';
  D.logs.slice(0,12).forEach(l=>{
    const cls = l.result==='SUCCESS'?'b-ok':'b-bad';
    const shot = l.screenshot_file ? `<button class="btn-sec btn-sm" onclick="openShot('/admin/screenshots/${l.screenshot_file}')">Xem ảnh</button>` : '-';
    tb.innerHTML += `<tr><td>${fmtTime(l.created_at)}</td><td class="mono">${l.key_code}</td><td><span class="badge ${cls}">${l.result}</span></td><td>${l.pc_name||'-'}</td><td class="mono">${l.ip||'-'}</td><td>${shot}</td></tr>`;
  });
}
function renderKeys(){
  const q = document.getElementById('searchBox').value.trim().toLowerCase();
  const f = document.getElementById('filterSel').value;
  const tb = document.getElementById('tbKeys'); tb.innerHTML='';
  D.keys.forEach(k=>{
    const st = keyState(k);
    if(f==='live' && !st.live) return;
    if(f!=='all' && f!=='live' && st.tag!==f) return;
    if(q && !(`${k.key_code} ${k.note} ${k.hwid} ${k.last_ip}`.toLowerCase().includes(q))) return;
    const hw = k.hwid ? `<span class="mono" style="cursor:pointer;color:#93c5fd" onclick="copyText('${k.hwid}')">${k.hwid.slice(0,10)}...</span>` : '<span style="color:var(--muted)">Chưa gắn</span>';
    tb.innerHTML += `<tr>
      <td><span class="key-pill">${k.key_code} <button class="btn-sec btn-sm" onclick="copyText('${k.key_code}')">Copy</button></span></td>
      <td><span class="badge ${st.cls}">${st.label}</span></td><td>${fmtRem(k)}</td><td>${hw}</td><td>${k.note||'-'}</td>
      <td>${st.live?'<span class="live-dot"><i></i>Live</span>':'<span style="color:var(--muted)">Offline</span>'}</td>
      <td class="row" style="gap:5px">
        <button class="btn-sec btn-sm" onclick="act('/admin/api/reset_hwid',${k.id},'Đã reset HWID')">Reset HWID</button>
        <button class="btn-sec btn-sm" onclick="act('/admin/api/extend',${k.id},'Đã +24h',24)">+24h</button>
        <button class="btn-sec btn-sm" onclick="act('/admin/api/toggle_ban',${k.id},'Đã đổi trạng thái')">${k.status==='active'?'Khoá':'Mở'}</button>
        <button class="btn-danger" onclick="act('/admin/api/delete',${k.id},'Đã xoá')">Xoá</button>
      </td></tr>`;
  });
}
function renderDevices(){
  const tb = document.getElementById('tbDevices'); tb.innerHTML='';
  D.keys.filter(k=>k.hwid||k.last_ip).forEach(k=>{
    const st = keyState(k);
    tb.innerHTML += `<tr>
      <td class="mono">${k.key_code}</td><td><b>${k.pc_name||'-'}</b></td><td>${k.os_info||'-'}</td>
      <td>${k.cpu_info||'-'} • ${k.res_info||'-'}</td>
      <td class="mono" style="cursor:pointer;color:#93c5fd" onclick="copyText('${k.hwid}')">${k.hwid?k.hwid.slice(0,12)+'...':'-'}</td>
      <td class="mono">${k.last_ip||'-'}</td>
      <td>${st.live?'<span class="live-dot"><i></i>Live</span>':'Offline'}</td>
      <td class="row" style="gap:5px">
        <button class="btn-sec btn-sm" onclick="act('/admin/api/reset_hwid',${k.id},'Đã reset HWID')">Reset HWID</button>
        ${k.last_ip?`<button class="btn-danger" onclick="quickBanIp('${k.last_ip}')">Chặn IP</button>`:''}
      </td></tr>`;
  });
}
function renderShots(shots){
  const g = document.getElementById('shotGrid'); g.innerHTML='';
  if(!shots.length){g.innerHTML='<div style="color:var(--muted)">Chưa có ảnh chụp màn hình nào khi đăng nhập key.</div>';return;}
  shots.forEach(s=>{
    g.innerHTML += `<div class="shot-card">
      <img src="/admin/screenshots/${s.screenshot_file}" onclick="openShot('/admin/screenshots/${s.screenshot_file}')">
      <div class="shot-meta">
        <div style="display:flex;justify-content:space-between"><b class="mono">${s.key_code}</b><span class="badge ${s.result==='SUCCESS'?'b-ok':'b-bad'}">${s.result}</span></div>
        <div style="color:var(--muted)">PC: ${s.pc_name||'-'} • IP: <span class="mono">${s.ip||'-'}</span></div>
        <div style="color:var(--muted)">${s.os_info||''} • ${fmtTime(s.created_at)}</div>
      </div></div>`;
  });
}
function renderLogs(){
  const bl = document.getElementById('bannedList'); bl.innerHTML='';
  D.banned_ips.forEach(b=>{
    bl.innerHTML += `<span class="key-pill">${b.ip} (${b.reason}) <button class="btn-sec btn-sm" onclick="unbanIp('${b.ip}')">Gỡ</button></span>`;
  });
  const tb = document.getElementById('tbLogs'); tb.innerHTML='';
  D.logs.forEach(l=>{
    const cls = l.result==='SUCCESS'?'b-ok':'b-bad';
    tb.innerHTML += `<tr><td>${fmtTime(l.created_at)}</td><td class="mono">${l.key_code}</td><td><span class="badge ${cls}">${l.result}</span></td><td class="mono">${l.ip||'-'}</td><td>${l.pc_name||'-'}</td><td>${l.os_info||'-'}</td><td class="mono">${l.hwid?l.hwid.slice(0,10)+'...':'-'}</td></tr>`;
  });
}
function openShot(url){document.getElementById('modalImg').src=url;document.getElementById('imgModal').style.display='flex';}
async function createKeys(){
  const r = await fetch('/admin/api/create',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({count:+document.getElementById('cnt').value,duration_hours:+document.getElementById('durHours').value,note:document.getElementById('note').value})});
  const d = await r.json(); lastCreated = (d.created||[]).join('\\n');
  document.getElementById('newKeysText').innerText = 'Đã tạo: ' + (d.created||[]).join('  |  ');
  document.getElementById('newKeysBox').style.display = 'flex'; showToast('Đã tạo key!'); loadAll();
}
async function act(url,id,msg,hours=24){await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id,hours})});showToast(msg);loadAll();}
async function banIp(){const ip=document.getElementById('banIpInput').value;if(!ip)return;await fetch('/admin/api/ban_ip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,reason:document.getElementById('banReason').value||'Admin blocked'})});showToast('Đã chặn IP');loadAll();}
async function quickBanIp(ip){await fetch('/admin/api/ban_ip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip,reason:'Blocked from Devices'})});showToast('Đã chặn '+ip);loadAll();}
async function unbanIp(ip){await fetch('/admin/api/unban_ip',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip})});showToast('Đã gỡ '+ip);loadAll();}
loadAll();
setInterval(()=>{if(document.getElementById('app').style.display==='flex')loadAll();},10000);
</script>
</body></html>"""


@app.get("/admin", response_class=HTMLResponse)
def admin_page():
    return ADMIN_HTML


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8080)))
