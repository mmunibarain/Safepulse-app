"""SafePulse (PulseShield) backend - FastAPI.
Har user ka apna account hai (register par token milta hai): apna naam, number,
location, contacts aur medical ID. Data Upstash Redis mein save hota hai (Vercel ke liye),
Redis na ho to memory mein (local)."""
import hashlib
import json
import math
import os
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel

app = FastAPI(title="SafePulse Backend")
app.add_middleware(CORSMiddleware, allow_origins=["*"],
                   allow_methods=["*"], allow_headers=["*"])

COUNTDOWN_SECONDS = 15
NEARBY_RADIUS_KM = 5  # is se kareeb rishtedar "nearby" mane jayenge

# Medical aur police ke liye numbers/webhooks (env se). Set na hon to simulate hota hai.
POLICE_PHONE = os.getenv("POLICE_PHONE")
MEDICAL_PHONE = os.getenv("MEDICAL_PHONE")
POLICE_WEBHOOK = os.getenv("POLICE_WEBHOOK_URL")
MEDICAL_WEBHOOK = os.getenv("MEDICAL_WEBHOOK_URL")
# Live tracking link ka base. Khali ho to request ka host use hota hai.
TRACK_BASE_URL = os.getenv("TRACK_BASE_URL", "").rstrip("/")
CURRENT_BASE = "http://127.0.0.1:8000"

# Kis emergency par kaun notify hoga
ROUTING = {
    "accident": ["relatives", "medics", "police"],
    "earthquake": ["relatives", "medics"],
    "sos": ["relatives", "medics", "police"],
    "snatch": ["relatives", "police"],
    "power_off": ["relatives", "police"],
}

SILENT_TYPES = {"snatch", "power_off"}  # inpar siren nahi bajta, chupke se alert jata hai

EMERGENCY_TITLES = {
    "accident": "Impact Detected - Accident",
    "earthquake": "Earthquake Detected",
    "snatch": "Phone Snatch Detected",
    "sos": "Manual SOS",
    "power_off": "Power-Off Attempt",
}

# ---------------- Per-user state ----------------
USERS: dict[str, dict] = {}   # token -> user ka poora data
ALERTS: dict[str, dict] = {}  # alertId -> alert (owner: alert["_uid"])
_cur: ContextVar = ContextVar("cur_user", default=None)
_created: ContextVar = ContextVar("created_alerts", default=None)


class _State:
    """STATE[...] hamesha *maujooda request ke user* ka data deta hai."""

    def _d(self):
        u = _cur.get()
        if not u or u not in USERS:
            raise HTTPException(401, "Pehle register ya login karein")
        return USERS[u]

    def __getitem__(self, k):
        return self._d()[k]

    def __setitem__(self, k, v):
        self._d()[k] = v

    def get(self, k, default=None):
        return self._d().get(k, default)


STATE = _State()


@contextmanager
def as_user(uid):
    t = _cur.set(uid)
    try:
        yield
    finally:
        _cur.reset(t)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def norm_phone(p):
    p = re.sub(r"[^\d+]", "", p or "")
    if p.startswith("00"):
        p = "+" + p[2:]
    if p.startswith("03") and len(p) == 11:
        p = "+92" + p[1:]
    elif p.startswith("92") and len(p) >= 12:
        p = "+" + p
    elif p.startswith("3") and len(p) == 10:
        p = "+92" + p
    return p


FAKE_SEQ = ("0123456", "1234567", "2345678", "3456789", "9876543", "8765432", "7654321", "6543210")
WEAK_PINS = {
    "0000", "1111", "2222", "3333", "4444", "5555", "6666", "7777", "8888", "9999",
    "1234", "4321", "0123", "3210", "2580", "1212", "2121", "1122", "2211",
}


def valid_phone(p):
    if not re.fullmatch(r"\+\d{10,15}", p or ""):
        return False
    digits = p[1:]
    # Reject repeated fake digits (e.g. 0000000, 1111111) or obvious sequences
    if re.search(r"(\d)\1{6,}", digits):
        return False
    local = digits[2:] if digits.startswith("92") else digits
    if any(seq in local for seq in FAKE_SEQ):
        return False
    # Enforce valid Pakistan mobile prefixes (+92 30x - +92 37x, including Onic 0370)
    if digits.startswith("92"):
        return bool(re.fullmatch(r"923[0-7]\d{8}", digits))
    return True


def hash_pin(salt, pin):
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 100000)
    return "pbkdf2$" + dk.hex()


def verify_pin_hash(salt, pin, stored):
    if stored.startswith("pbkdf2$"):
        return secrets.compare_digest(hash_pin(salt, pin), stored)
    legacy = hashlib.sha256((salt + pin).encode()).hexdigest()
    return secrets.compare_digest(legacy, stored)


def new_user(name, phone, pin, blood, allergies, notes):
    salt = secrets.token_hex(8)
    return {
        "user": {"name": name, "phone": phone},
        "auth": {"salt": salt, "pin": hash_pin(salt, pin)},
        "location": {"lat": None, "lng": None, "label": "GPS ka intezar",
                     "accuracy_m": None, "updatedAt": None},
        "battery_pct": None,
        "offline_sms_ready": True,
        "sensors": {"accident": True, "earthquake": True,
                    "voice_shake": True, "anti_snatch": True},
        "medical_id": {"blood_type": blood, "allergies": allergies, "notes": notes},
        "contacts": [],
        "shield": {"snatch_jerk": True, "bluetooth_alert": True,
                   "fake_poweroff": True, "last_gasp": True},
        "permissions": {"gps": True, "mic": True, "motion": True, "offline_sms": False},
        "settings": {"sensitivity": "Balanced", "theme": "System", "quake_radius_km": 50},
        "responders": {"police": {"name": "Police (15)", "detail": "Nearest station"},
                       "ambulance": {"name": "Rescue 1122 Ambulance"}},
        "alert_ids": [],
        "trails": {},
    }


# ---------------- Database (poora data yahan save hota hai) ----------------
# 1) Upstash Redis  : Vercel par (env: UPSTASH_REDIS_REST_URL/TOKEN ya KV_REST_API_URL/TOKEN)
# 2) SQLite file    : local par, main.py ke saath "safepulse.db" apne aap ban jati hai
STORE_URL = os.getenv("UPSTASH_REDIS_REST_URL") or os.getenv("KV_REST_API_URL")
STORE_TOKEN = os.getenv("UPSTASH_REDIS_REST_TOKEN") or os.getenv("KV_REST_API_TOKEN")
USE_REDIS = bool(STORE_URL and STORE_TOKEN)
ON_VERCEL = bool(os.getenv("VERCEL"))
DB_PATH = os.getenv("SAFEPULSE_DB") or (
    "/tmp/safepulse.db" if ON_VERCEL else str(Path(__file__).resolve().parent / "safepulse.db"))
STORAGE_KIND = ("redis" if USE_REDIS else
                "sqlite-tmp (Vercel par temporary hai, Redis connect karein)" if ON_VERCEL
                else "sqlite: " + DB_PATH)


async def redis_cmd(cmd):
    async with httpx.AsyncClient(timeout=5) as c:
        r = await c.post(STORE_URL, headers={"Authorization": f"Bearer {STORE_TOKEN}"}, json=cmd)
        r.raise_for_status()
        return r.json().get("result")


def redis_sync(cmd):
    r = httpx.post(STORE_URL, headers={"Authorization": f"Bearer {STORE_TOKEN}"}, json=cmd, timeout=5)
    r.raise_for_status()
    return r.json().get("result")


def sqlite_cmd(cmd):
    """Redis jaisi commands (GET, MGET, SET [NX], LPUSH, LRANGE) SQLite table 'kv' par."""
    con = sqlite3.connect(DB_PATH, timeout=10)
    try:
        con.execute("CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)")
        op = cmd[0]

        def get(k):
            row = con.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
            return row[0] if row else None

        def put(k, v):
            con.execute("INSERT INTO kv (k, v) VALUES (?, ?) "
                        "ON CONFLICT(k) DO UPDATE SET v = excluded.v", (k, v))

        with con:  # ek transaction
            if op == "GET":
                return get(cmd[1])
            if op == "MGET":
                return [get(k) for k in cmd[1:]]
            if op == "SET":
                if "NX" in cmd[3:]:
                    cur = con.execute("INSERT OR IGNORE INTO kv (k, v) VALUES (?, ?)", (cmd[1], cmd[2]))
                    return "OK" if cur.rowcount == 1 else None
                put(cmd[1], cmd[2])
                return "OK"
            if op == "LPUSH":
                lst = json.loads(get(cmd[1]) or "[]")
                lst.insert(0, cmd[2])
                put(cmd[1], json.dumps(lst))
                return len(lst)
            if op == "LRANGE":
                return json.loads(get(cmd[1]) or "[]")[int(cmd[2]):int(cmd[3]) + 1]
        raise ValueError("unknown command " + op)
    finally:
        con.close()


async def store_cmd(cmd):
    return await redis_cmd(cmd) if USE_REDIS else sqlite_cmd(cmd)


def store_sync(cmd):
    return redis_sync(cmd) if USE_REDIS else sqlite_cmd(cmd)


def claim(aid):
    """Alert par sirf ek kaam hone deta hai (dispatch YA cancel). Do requests ek saath aayen
    to sirf ek jeetti hai, is liye SMS do baar nahi jata aur cancel dispatch se takrata nahi."""
    try:
        return store_sync(["SET", "claim:" + aid, "1", "NX", "EX", "86400"]) == "OK"
    except Exception as e:
        print("claim failed:", e)
        return True


def dumps(o):
    return json.dumps(o, sort_keys=True)


async def load_for(token, path, before):
    """Is request ko jo user/alerts chahiye, Redis se laata hai."""
    ukeys = [token] if token else []
    akeys = []
    if token:
        raw = await store_cmd(["GET", "u:" + token])
        if raw:
            USERS[token] = json.loads(raw)
            akeys += USERS[token].get("alert_ids", [])[-5:]
        else:
            USERS.pop(token, None)
    m = re.match(r"/api/(?:alerts|track)/([^/]+)", path)
    if m:
        akeys.append(m.group(1))
    if path.startswith("/api/responder"):
        akeys += await store_cmd(["LRANGE", "alerts:all", "0", "49"]) or []
    akeys = list(dict.fromkeys(akeys))
    if akeys:
        vals = await store_cmd(["MGET"] + ["a:" + k for k in akeys])
        for k, v in zip(akeys, vals):
            if v:
                ALERTS[k] = json.loads(v)
    owners = [o for o in {ALERTS[k].get("_uid") for k in akeys if k in ALERTS}
              if o and o not in ukeys]
    if owners:
        vals = await store_cmd(["MGET"] + ["u:" + o for o in owners])
        for o, v in zip(owners, vals):
            if v:
                USERS[o] = json.loads(v)
    for u in ukeys + owners:
        if u in USERS:
            before["u:" + u] = dumps(USERS[u])
    for k in akeys:
        if k in ALERTS:
            before["a:" + k] = dumps(ALERTS[k])


async def save_changes(created, before):
    for key, old in before.items():
        kind, _, ident = key.partition(":")
        obj = USERS.get(ident) if kind == "u" else ALERTS.get(ident)
        if obj is not None and dumps(obj) != old:
            await store_cmd(["SET", key, dumps(obj)])
    for aid in created:
        a = ALERTS.get(aid)
        if a:
            await store_cmd(["SET", "a:" + aid, dumps(a)])
            await store_cmd(["LPUSH", "alerts:all", aid])


@app.middleware("http")
async def user_context(request, call_next):
    global CURRENT_BASE
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
    if host:
        CURRENT_BASE = f"{proto}://{host}"
    path = request.url.path
    token = request.headers.get("x-user") or None
    created = []
    t1, t2 = _cur.set(token), _created.set(created)
    try:
        if not path.startswith("/api"):
            return await call_next(request)
        before = {}
        try:
            await load_for(token, path, before)
        except Exception as e:
            print("Store load failed:", e)
            before = None
        response = await call_next(request)
        if before is not None:  # load fail hua ho to purana data overwrite na ho
            try:
                await save_changes(created, before)
            except Exception as e:
                print("Store save failed:", e)
        return response
    finally:
        _cur.reset(t1)
        _created.reset(t2)


# ---------------- Alert engine ----------------
def add_event(alert, text):
    alert["timeline"].append({"time": datetime.now().strftime("%H:%M:%S"), "text": text})


def km(lat1, lng1, lat2, lng2):
    r = 6371
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lng2 - lng1)
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


def maps_link(alert):
    loc = alert["location"]
    if loc.get("lat") is None:
        return "(location abhi available nahi)"
    return f"https://maps.google.com/?q={loc['lat']},{loc['lng']}"


def tracking_link(alert):
    return f"{TRACK_BASE_URL or CURRENT_BASE}/track/{alert['alertId']}"


def bat(alert):
    return f"{alert['batteryPct']}%" if alert.get("batteryPct") is not None else "?"


def sms(to, body):
    sid, token, frm = (os.getenv("TWILIO_SID"), os.getenv("TWILIO_TOKEN"),
                       os.getenv("TWILIO_FROM"))
    if not (sid and token and frm):
        return "simulated"
    try:
        from twilio.rest import Client
        Client(sid, token).messages.create(to=to, from_=frm, body=body)
        return "sent"
    except Exception as e:
        print("SMS failed:", to, e)
        return "failed"


def post_webhook(url, payload):
    try:
        httpx.post(url, json=payload, timeout=6).raise_for_status()
        return "sent"
    except Exception as e:
        print("Webhook failed:", url, e)
        return "failed"


def notify_relatives(alert):
    """API 1: rishtedaron ko location. Jo kareeb hain unhein alag message."""
    loc = alert["location"]
    rows = []
    for c in STATE["contacts"]:
        d = None
        if loc.get("lat") is not None and c.get("lat") is not None and c.get("lng") is not None:
            d = km(loc["lat"], loc["lng"], c["lat"], c["lng"])
        rows.append((c, d))
    rows.sort(key=lambda r: (r[1] is None, r[1] or 0, r[0]["priority"]))
    out = []
    for c, d in rows:
        nearby = d is not None and d <= NEARBY_RADIUS_KM
        body = (f"EMERGENCY: {alert['userName']} ({STATE['user']['phone']}) needs help "
                f"({alert['emergencyType']}). Battery: {bat(alert)}. "
                f"Location: {maps_link(alert)} Live: {tracking_link(alert)}")
        if nearby:
            body += f" -- Aap sirf {d:.1f} km door hain, jaldi pohanchein."
        out.append({"name": c["name"], "relation": c.get("relation"),
                    "distance_km": round(d, 1) if d is not None else None,
                    "nearby": nearby, "status": sms(c["phone"], body)})
    return {"count": len(out), "nearby": sum(r["nearby"] for r in out), "contacts": out}


def notify_medics(alert):
    """API 2: medical/ambulance ko location + medical details."""
    m = STATE["medical_id"]
    payload = {"alertId": alert["alertId"], "type": alert["emergencyType"],
               "patient": alert["userName"], "phone": STATE["user"]["phone"],
               "bloodType": m["blood_type"], "allergies": m["allergies"], "notes": m["notes"],
               "location": alert["location"], "mapsLink": maps_link(alert),
               "trackLink": tracking_link(alert)}
    body = (f"MEDICAL EMERGENCY: {alert['userName']} ({STATE['user']['phone']}), "
            f"{alert['emergencyType']}. Blood: {m['blood_type'] or 'unknown'}. "
            f"Allergies: {m['allergies'] or 'none stated'}. "
            f"Location: {maps_link(alert)} Live: {tracking_link(alert)}")
    return {"sms": sms(MEDICAL_PHONE, body) if MEDICAL_PHONE else "simulated",
            "webhook": post_webhook(MEDICAL_WEBHOOK, payload) if MEDICAL_WEBHOOK else "simulated"}


def notify_police(alert):
    """API 3: police ko location (medical details nahi)."""
    payload = {"alertId": alert["alertId"], "type": alert["emergencyType"],
               "trigger": alert["triggerSource"], "victim": alert["userName"],
               "phone": STATE["user"]["phone"], "location": alert["location"],
               "mapsLink": maps_link(alert), "trackLink": tracking_link(alert),
               "time": alert["createdAt"]}
    body = (f"POLICE ALERT: {alert['emergencyType']} - {alert['userName']} "
            f"({STATE['user']['phone']}). Location: {maps_link(alert)} Live: {tracking_link(alert)}")
    return {"sms": sms(POLICE_PHONE, body) if POLICE_PHONE else "simulated",
            "webhook": post_webhook(POLICE_WEBHOOK, payload) if POLICE_WEBHOOK else "simulated"}


def dispatch_all(alert):
    routes = ROUTING.get(alert["emergencyType"], ["relatives", "medics", "police"])
    alert["responderType"] = [r for r in ("police", "ambulance")
                              if (r == "police" and "police" in routes)
                              or (r == "ambulance" and "medics" in routes)]
    d = {}
    if "relatives" in routes:
        d["relatives"] = notify_relatives(alert)
        add_event(alert, f"Relatives notified ({d['relatives']['count']}, "
                         f"{d['relatives']['nearby']} nearby)")
    if "medics" in routes:
        d["medics"] = notify_medics(alert)
        add_event(alert, "Medical team alerted with Medical ID")
    if "police" in routes:
        d["police"] = notify_police(alert)
        add_event(alert, "Police alerted with live location")
    alert["dispatch"] = d


def refresh(alert):
    """Countdown khatam hote hi alert dispatch ho jata hai (owner ke data se)."""
    uid = alert.get("_uid")
    if alert["status"] == "countdown" and uid in USERS \
            and time.time() - alert["_start"] >= COUNTDOWN_SECONDS:
        if not claim(alert["alertId"]):
            return alert  # koi aur request dispatch kar rahi hai (ya cancel ho chuka)
        with as_user(uid):
            loc = STATE["location"]
            if loc["lat"] is not None:  # sab se taza location
                alert["location"] = {"lat": loc["lat"], "lng": loc["lng"]}
            alert["batteryPct"] = STATE["battery_pct"]
            alert["status"] = "active"
            add_event(alert, "Alert Sent")
            dispatch_all(alert)
    return alert


def public(alert):
    refresh(alert)
    remaining = 0
    if alert["status"] == "countdown":
        remaining = max(0, round(COUNTDOWN_SECONDS - (time.time() - alert["_start"])))
    out = {k: v for k, v in alert.items() if not k.startswith("_")}
    out["remainingSeconds"] = remaining
    out["remainingMs"] = (max(0, int((COUNTDOWN_SECONDS - (time.time() - alert["_start"])) * 1000))
                          if alert["status"] == "countdown" else 0)
    out["title"] = EMERGENCY_TITLES.get(alert["emergencyType"], "Emergency")
    uid = alert.get("_uid")
    if uid in USERS:
        with as_user(uid):
            active = alert["status"] == "active"
            out["dispatchPreview"] = {
                "police": {**STATE["responders"]["police"],
                           "status": "Dispatched" if active else "Pending"},
                "ambulance": {**STATE["responders"]["ambulance"],
                              "status": "Alerted" if active else "Pending"},
                "contacts": {"names": [c["name"].split()[0] for c in STATE["contacts"]],
                             "count": len(STATE["contacts"]),
                             "status": "Sent" if active else "Pending"},
            }
    return out


def create_alert(emergency_type, trigger_source, immediate=False):
    uid = _cur.get()
    loc = STATE["location"]  # user na ho to 401
    aid = "alt_" + uuid.uuid4().hex[:6]
    has_loc = loc["lat"] is not None
    alert = {
        "alertId": aid,
        "userName": STATE["user"]["name"],
        "bloodType": STATE["medical_id"]["blood_type"],
        "emergencyType": emergency_type,
        "triggerSource": trigger_source,
        "status": "countdown",
        "location": {"lat": loc["lat"], "lng": loc["lng"]},
        "batteryPct": STATE["battery_pct"],
        "contactsNotified": [c["phone"] for c in STATE["contacts"]],
        "silent": emergency_type in SILENT_TYPES,
        "responderType": ["police", "ambulance"],
        "createdAt": now_iso(),
        "timeline": [],
        "trail": [{"lat": loc["lat"], "lng": loc["lng"], "t": now_iso()}] if has_loc else [],
        "_uid": uid,
        "_start": time.time() - (COUNTDOWN_SECONDS if immediate else 0),
    }
    add_event(alert, "Alert triggered")
    ALERTS[aid] = alert
    ids = STATE["alert_ids"]
    ids.append(aid)
    del ids[:-10]
    trails = STATE._d().setdefault("trails", {})
    trails[aid] = []
    for old in [k for k in trails if k not in ids[-2:]]:
        del trails[old]
    lst = _created.get()
    if lst is not None:
        lst.append(aid)
    return alert


def own_alert(alert_id):
    a = ALERTS.get(alert_id)
    if not a or a.get("_uid") != _cur.get() or _cur.get() not in USERS:
        raise HTTPException(404, "Alert not found")
    return a


# ---------------- Schemas ----------------
class RegisterIn(BaseModel):
    name: str
    phone: str
    pin: str
    otp_code: str = ""
    website: str = ""  # honeypot anti-bot field
    blood_type: str = ""
    allergies: str = ""
    contact_name: str
    contact_phone: str
    contact_relation: str = "Family"


class OtpRequestIn(BaseModel):
    phone: str
    website: str = ""  # honeypot anti-bot field


class LoginIn(BaseModel):
    phone: str
    pin: str


class TriggerIn(BaseModel):
    emergencyType: str = "sos"
    triggerSource: str = "manual_sos"
    immediate: bool = False  # True ho to countdown ke baghair foran dispatch (snatch/power-off)


class PinIn(BaseModel):
    pin: str


class ContactIn(BaseModel):
    name: str
    phone: str
    channel: str = "SMS"
    priority: int = 99
    relation: str = "Family"
    lat: Optional[float] = None
    lng: Optional[float] = None


class MedicalIn(BaseModel):
    name: Optional[str] = None
    blood_type: Optional[str] = None
    allergies: Optional[str] = None
    notes: Optional[str] = None


class LocationIn(BaseModel):
    lat: Optional[float] = None
    lng: Optional[float] = None
    label: Optional[str] = None
    accuracy_m: Optional[int] = None
    battery_pct: Optional[int] = None


# ---------------- 0. Auth, OTP & Anti-Spam Rate Limiting ----------------
async def token_for_phone(phone):
    return await store_cmd(["GET", "p:" + phone])


def _client_ip(request: Request):
    fwd = request.headers.get("x-forwarded-for", "")
    return (fwd.split(",")[0].strip() if fwd else "") or (request.client.host if request.client else "unknown")


async def check_rate_limit(key: str, max_hits: int, window_sec: int, msg: str):
    now = int(time.time())
    raw = await store_cmd(["GET", "rl:" + key])
    hits = [t for t in (json.loads(raw) if raw else []) if now - t < window_sec]
    if len(hits) >= max_hits:
        wait_min = max(1, (window_sec - (now - hits[0]) + 59) // 60)
        raise HTTPException(429, f"{msg} ({wait_min} min baad dobara koshish karein)")
    hits.append(now)
    await store_cmd(["SET", "rl:" + key, json.dumps(hits)])


async def reset_rate_limit(key: str):
    await store_cmd(["SET", "rl:" + key, "[]"])


@app.post("/api/auth/send-otp")
async def send_otp(r: OtpRequestIn, request: Request):
    if r.website.strip():
        raise HTTPException(400, "Spam request blocked")
    phone = norm_phone(r.phone)
    if not valid_phone(phone):
        raise HTTPException(400, "Fake ya galat mobile number allowed nahi (sahi Pakistani number dalein, jaise 0300 4829173)")
    if await token_for_phone(phone):
        raise HTTPException(409, "Ye number pehle se registered hai, Login tab mein jayein")
    await check_rate_limit("otp:" + phone, 3, 900, "Bohot zyada OTP requests bheji gayi hain")
    await check_rate_limit("otp-ip:" + _client_ip(request), 8, 900, "Is device se bohot zyada OTP requests hui hain")
    otp = str(secrets.randbelow(900000) + 100000)
    salt = secrets.token_hex(8)
    rec = {"salt": salt, "hash": hash_pin(salt, otp), "exp": int(time.time()) + 600, "tries": 0}
    await store_cmd(["SET", "otp:" + phone, json.dumps(rec)])
    sent = sms(phone, f"PulseShield verification code: {otp}. Ye code 10 minute ke liye valid hai.")
    real_sent = (sent is True) or (isinstance(sent, dict) and sent.get("sent") is True and sent.get("mode") == "twilio")
    out = {"ok": True, "sent": real_sent, "expiresInSec": 600}
    if not real_sent:
        out["demoOtp"] = otp
        out["note"] = "Twilio set nahi hai, is liye test OTP dikhaya ja raha hai"
    return out


@app.post("/api/register", status_code=201)
async def register(r: RegisterIn, request: Request):
    if r.website.strip():
        raise HTTPException(400, "Spam request blocked")
    await check_rate_limit("reg-ip:" + _client_ip(request), 5, 3600, "Is device se account banane ki limit poori ho gayi hai")
    name = r.name.strip()
    phone, cphone = norm_phone(r.phone), norm_phone(r.contact_phone)
    if len(name) < 2 or not re.search(r"[A-Za-z]", name):
        raise HTTPException(400, "Sahi poora naam likhein")
    if not valid_phone(phone):
        raise HTTPException(400, "Fake ya galat mobile number allowed nahi (jaise 0300 4829173)")
    if not re.fullmatch(r"\d{4}", r.pin):
        raise HTTPException(400, "PIN 4 ankon ka hona chahiye")
    if r.pin in WEAK_PINS:
        raise HTTPException(400, "Ye PIN bohot aasan hai (1234, 0000 waghera allowed nahi). Koi mazboot PIN chunein")
    if not r.contact_name.strip() or not valid_phone(cphone):
        raise HTTPException(400, "Emergency contact ka naam aur sahi number likhein (fake number allowed nahi)")
    if cphone == phone:
        raise HTTPException(400, "Apna hi number emergency contact mein nahi daal sakte")

    # Verify 6-digit OTP to stop fake sign-ups
    otp_raw = await store_cmd(["GET", "otp:" + phone])
    if not otp_raw:
        raise HTTPException(400, "Pehle 'Send OTP' par click kar ke apna number verify karein")
    otp_rec = json.loads(otp_raw)
    if int(time.time()) > otp_rec.get("exp", 0):
        raise HTTPException(400, "OTP expire ho gaya hai, naya OTP mangwayein")
    if otp_rec.get("tries", 0) >= 5:
        raise HTTPException(429, "Bohot zyada galat OTP koshishain — naya OTP mangwayein")
    if not re.fullmatch(r"\d{6}", r.otp_code.strip()) or not verify_pin_hash(otp_rec["salt"], r.otp_code.strip(), otp_rec["hash"]):
        otp_rec["tries"] = otp_rec.get("tries", 0) + 1
        await store_cmd(["SET", "otp:" + phone, json.dumps(otp_rec)])
        raise HTTPException(400, "OTP code galat hai")

    token = secrets.token_hex(16)
    state = new_user(name, phone, r.pin, r.blood_type.strip(), r.allergies.strip(), "")
    state["user"]["verified"] = True
    state["contacts"].append({"id": 1, "name": r.contact_name.strip(), "phone": cphone,
                              "channel": "SMS", "priority": 1,
                              "relation": r.contact_relation.strip() or "Family"})
    if not await store_cmd(["SET", "p:" + phone, token, "NX"]):
        raise HTTPException(409, "Ye number pehle se registered hai, login karein")
    await store_cmd(["SET", "u:" + token, dumps(state)])
    await store_cmd(["SET", "otp:" + phone, "{}"])
    USERS[token] = state
    return {"token": token, "name": name, "verified": True}


@app.post("/api/login")
async def login(r: LoginIn):
    phone = norm_phone(r.phone)
    if not valid_phone(phone):
        raise HTTPException(400, "Sahi mobile number likhein")
    rl_key = "login:" + phone
    now = int(time.time())
    raw_rl = await store_cmd(["GET", "rl:" + rl_key])
    fails = [t for t in (json.loads(raw_rl) if raw_rl else []) if now - t < 900]
    if len(fails) >= 5:
        wait_min = max(1, (900 - (now - fails[0]) + 59) // 60)
        raise HTTPException(429, f"Account 5 galat PIN koshishon par lock hai ({wait_min} min baad dobara koshish karein)")
    token = await token_for_phone(phone)
    state = None
    if token:
        raw = await store_cmd(["GET", "u:" + token])
        state = json.loads(raw) if raw else None
    if not state or not verify_pin_hash(state["auth"]["salt"], r.pin, state["auth"]["pin"]):
        fails.append(now)
        await store_cmd(["SET", "rl:" + rl_key, json.dumps(fails)])
        raise HTTPException(401, "Number ya PIN galat hai")
    await reset_rate_limit(rl_key)
    USERS[token] = state
    return {"token": token, "name": state["user"]["name"]}


@app.get("/api/health")
def health():
    """Database kahan save ho raha hai (redis ya sqlite) ye dekhne ke liye."""
    return {"ok": True, "storage": STORAGE_KIND}


@app.get("/api/me")
def me():
    return {"name": STATE["user"]["name"], "phone": STATE["user"]["phone"]}


# ---------------- 1. Home Protection Dashboard ----------------
@app.get("/api/dashboard")
def dashboard():
    s = STATE["sensors"]
    return {
        "location": STATE["location"],
        "batteryPct": STATE["battery_pct"],
        "offlineSmsReady": STATE["offline_sms_ready"],
        "sensors": s,
        "sensorsArmed": f"{sum(s.values())} / {len(s)} Armed",
    }


@app.put("/api/location")
def update_location(loc: LocationIn):
    """Browser/phone ka live GPS. Chalte alerts ke trail mein bhi judta hai."""
    # Latitude aur longitude ek hi fix se aane chahiye. Battery-only updates ko
    # GPS ka naya timestamp/location dikhane na dein.
    if (loc.lat is None) != (loc.lng is None):
        raise HTTPException(400, "Latitude aur longitude dono bhejein")
    if loc.lat is not None and loc.lng is not None:
        if not (-90 <= loc.lat <= 90 and -180 <= loc.lng <= 180):
            raise HTTPException(400, "GPS coordinates valid range mein nahi hain")
        STATE["location"].update({k: v for k, v in
                                  loc.model_dump(exclude={"battery_pct"}).items()
                                  if v is not None})
        STATE["location"]["updatedAt"] = now_iso()
    if loc.battery_pct is not None:
        STATE["battery_pct"] = loc.battery_pct
    if loc.lat is not None and loc.lng is not None:
        uid = _cur.get()
        trails = STATE._d().setdefault("trails", {})
        recent = STATE["alert_ids"][-2:]  # sirf sab se naye 2 alerts ka raasta rakhte hain
        for a in ALERTS.values():
            if a.get("_uid") == uid and a["alertId"] in recent and a["status"] in ("countdown", "active"):
                pts = trails.setdefault(a["alertId"], [])
                pts.append([round(loc.lat, 5), round(loc.lng, 5)])
                del pts[:-120]
        for old in [k for k in trails if k not in recent]:
            del trails[old]
    return STATE["location"]


@app.put("/api/sensors/{name}")
def toggle_sensor(name: str, enabled: bool):
    if name not in STATE["sensors"]:
        raise HTTPException(404, "Unknown sensor")
    STATE["sensors"][name] = enabled
    return STATE["sensors"]


# ---------------- 2. SOS + 15s countdown ----------------
@app.post("/api/sos/trigger")
def trigger(body: TriggerIn):
    if body.emergencyType not in EMERGENCY_TITLES:
        raise HTTPException(400, "emergencyType: " + " / ".join(EMERGENCY_TITLES))
    return public(create_alert(body.emergencyType, body.triggerSource, immediate=body.immediate))


@app.get("/api/alerts/{alert_id}")
def get_alert(alert_id: str):
    return public(own_alert(alert_id))


@app.post("/api/alerts/{alert_id}/cancel")
def cancel(alert_id: str):
    a = own_alert(alert_id)
    refresh(a)
    if a["status"] != "countdown" or not claim(alert_id):
        raise HTTPException(409, "Countdown khatam ho chuka, alert ja chuka hai")
    a["status"] = "cancelled"
    add_event(a, "Cancelled by user (I am safe)")
    return public(a)


# ---------------- 3. Live Tracking ----------------
@app.get("/api/alerts/{alert_id}/tracking")
def tracking(alert_id: str):
    a = own_alert(alert_id)
    p = public(a)
    return {
        "status": p["status"],
        "location": STATE["location"],
        "timeline": p["timeline"],
        "responders": STATE["responders"],
        "bloodType": a["bloodType"],
        "batteryPct": STATE["battery_pct"],
        "accuracy_m": STATE["location"]["accuracy_m"],
    }


@app.post("/api/alerts/{alert_id}/safe")
def mark_safe(alert_id: str):
    a = own_alert(alert_id)
    a["status"] = "resolved"
    add_event(a, "User marked safe")
    return public(a)


@app.get("/api/responder/alerts")
def responder_alerts(type: Optional[str] = None):
    """Responder dashboard: ?type=police ya ?type=ambulance se filter."""
    return [public(a) for a in ALERTS.values()
            if refresh(a)["status"] == "active"
            and (type is None or type in a.get("responderType", []))]


@app.get("/api/track/{alert_id}")
def track(alert_id: str):
    """Public live link: sirf location, battery aur status (medical details nahi)."""
    a = ALERTS.get(alert_id)
    if not a:
        raise HTTPException(404, "Alert not found")
    refresh(a)
    live = a["status"] in ("countdown", "active")
    uid = a.get("_uid")
    trail = list(a["trail"])
    if uid in USERS:
        trail += [{"lat": p[0], "lng": p[1]}
                  for p in USERS[uid].get("trails", {}).get(a["alertId"], [])]
    last = trail[-1] if trail else None
    loc = {"lat": last["lat"] if last else None, "lng": last["lng"] if last else None,
           "accuracy_m": None}
    battery = a.get("batteryPct")
    if live and uid in USERS:
        with as_user(uid):
            loc, battery = dict(STATE["location"]), STATE["battery_pct"]
    return {"alertId": a["alertId"], "userName": a["userName"],
            "emergencyType": a["emergencyType"], "status": a["status"],
            "batteryPct": battery, "location": loc,
            "trail": trail, "mapsLink": maps_link(a)}


# ---------------- 4. Contacts + Medical ID ----------------
@app.get("/api/contacts")
def get_contacts():
    return sorted(STATE["contacts"], key=lambda c: c["priority"])


@app.post("/api/contacts", status_code=201)
def add_contact(c: ContactIn):
    phone = norm_phone(c.phone)
    if not c.name.strip() or not valid_phone(phone):
        raise HTTPException(400, "Naam aur sahi mobile number likhein (fake number allowed nahi)")
    if phone == STATE["user"]["phone"]:
        raise HTTPException(400, "Apna hi number emergency contact mein nahi daal sakte")
    if any(x["phone"] == phone for x in STATE["contacts"]):
        raise HTTPException(409, "Ye contact number pehle se save hai")
    if len(STATE["contacts"]) >= 10:
        raise HTTPException(400, "Maximum 10 trusted contacts save kar sakte hain")
    item = {"id": max([x["id"] for x in STATE["contacts"]] + [0]) + 1,
            **c.model_dump(), "name": c.name.strip(), "phone": phone}
    STATE["contacts"].append(item)
    return item


@app.put("/api/contacts/{cid}/location")
def contact_location(cid: int, loc: LocationIn):
    """Rishtedar ka phone apni location yahan bheje, to 'nearby' ka hisab lagta hai."""
    for c in STATE["contacts"]:
        if c["id"] == cid:
            if loc.lat is None or loc.lng is None:
                raise HTTPException(400, "lat aur lng dono chahiye")
            c["lat"], c["lng"] = loc.lat, loc.lng
            return c
    raise HTTPException(404, "Contact not found")


@app.delete("/api/contacts/{cid}")
def delete_contact(cid: int):
    STATE["contacts"] = [c for c in STATE["contacts"] if c["id"] != cid]
    return {"deleted": cid}


@app.get("/api/medical-id")
def get_medical():
    return {**STATE["medical_id"], "name": STATE["user"]["name"],
            "phone": STATE["user"]["phone"]}


@app.put("/api/medical-id")
def update_medical(m: MedicalIn):
    if m.name and len(m.name.strip()) >= 2:
        STATE["user"]["name"] = m.name.strip()
    STATE["medical_id"].update({k: v for k, v in m.model_dump(exclude={"name"}).items()
                                if v is not None})
    return get_medical()


@app.post("/api/test-sms")
async def test_sms():
    await check_rate_limit("sms:" + STATE["user"]["phone"], 3, 600, "SMS spam protection: 3 test SMS ke baad wait karein")
    """Contacts page ka 'Send Test Alert SMS' button."""
    loc = STATE["location"]
    where = (f"{loc['lat']:.4f}, {loc['lng']:.4f}" if loc["lat"] is not None
             else "location abhi available nahi")
    body = (f"TEST: SOS! {STATE['user']['name']} ({STATE['user']['phone']}) needs help at "
            f"{where}. Blood: {STATE['medical_id']['blood_type'] or 'unknown'}.")
    res = [{"name": c["name"], "status": sms(c["phone"], body)} for c in STATE["contacts"]]
    return {"sent": len(res), "results": res}


# ---------------- Permissions (onboarding screen) ----------------
@app.get("/api/permissions")
def get_permissions():
    return STATE["permissions"]


@app.put("/api/permissions/{name}")
def set_permission(name: str, enabled: bool):
    if name not in STATE["permissions"]:
        raise HTTPException(404, "Unknown permission")
    STATE["permissions"][name] = enabled
    return STATE["permissions"]


# ---------------- Emergency PIN (fake power-off decoy se nikalne ke liye) ----------------
@app.get("/api/emergency-pin")
def epin_status():
    return {"set": bool(STATE["auth"].get("epin"))}


@app.put("/api/emergency-pin")
def epin_set(p: PinIn):
    if not re.fullmatch(r"\d{4,6}", p.pin):
        raise HTTPException(400, "PIN 4 se 6 ankon ka hona chahiye")
    salt = secrets.token_hex(8)
    STATE["auth"]["epin"] = {"salt": salt, "pin": hash_pin(salt, p.pin)}
    return {"set": True}


@app.post("/api/emergency-pin/verify")
def epin_verify(p: PinIn):
    """Emergency PIN, ya (agar set nahi) login PIN sahi ho to ok."""
    auth = STATE["auth"]
    e = auth.get("epin") or {"salt": auth["salt"], "pin": auth["pin"]}
    if not secrets.compare_digest(hash_pin(e["salt"], p.pin), e["pin"]):
        raise HTTPException(401, "PIN galat hai")
    return {"ok": True}


# ---------------- 5. Anti-Snatch Shield ----------------
@app.get("/api/shield")
def get_shield():
    return STATE["shield"]


@app.put("/api/shield/{feature}")
def set_shield(feature: str, enabled: bool):
    if feature not in STATE["shield"]:
        raise HTTPException(404, "Unknown feature")
    STATE["shield"][feature] = enabled
    return STATE["shield"]


@app.post("/api/shield/last-gasp")
def last_gasp():
    """Phone shutdown/3% battery par app ye call karti hai."""
    return public(create_alert("power_off", "last_gasp_ping", immediate=True))


# ---------------- 6. Earthquake Center + Settings ----------------
@app.get("/api/earthquakes")
async def earthquakes():
    radius = STATE["settings"]["quake_radius_km"]
    loc = STATE["location"]
    if loc["lat"] is None:
        return {"source": "location pending", "radius_km": radius, "quakes": []}
    url = ("https://earthquake.usgs.gov/fdsnws/event/1/query?format=geojson"
           f"&latitude={loc['lat']}&longitude={loc['lng']}"
           f"&maxradiuskm={radius}&orderby=time&limit=10")
    try:
        async with httpx.AsyncClient(timeout=6) as c:
            feats = (await c.get(url)).json()["features"]
        quakes = []
        for f in feats:
            p, g = f["properties"], f["geometry"]["coordinates"]
            hrs = (time.time() * 1000 - p["time"]) / 3.6e6
            quakes.append({"id": f.get("id"), "mag": p["mag"], "place": p["place"],
                           "time": p["time"], "depth_km": round(g[2]),
                           "distance_km": round(km(loc["lat"], loc["lng"], g[1], g[0])),
                           "ago": f"{hrs:.0f}h ago"})
        return {"source": "USGS live", "radius_km": radius, "quakes": quakes}
    except Exception:
        return {"source": "USGS reachable nahi", "radius_km": radius, "quakes": []}


@app.get("/api/settings")
def get_settings():
    return STATE["settings"]


@app.put("/api/settings")
def update_settings(sensitivity: Optional[str] = None, theme: Optional[str] = None,
                    quake_radius_km: Optional[int] = None):
    if sensitivity:
        if sensitivity not in ("Low", "Balanced", "High"):
            raise HTTPException(400, "sensitivity: Low / Balanced / High")
        STATE["settings"]["sensitivity"] = sensitivity
    if theme:
        if theme not in ("Light", "Dark", "System"):
            raise HTTPException(400, "theme: Light / Dark / System")
        STATE["settings"]["theme"] = theme
    if quake_radius_km:
        if quake_radius_km not in (25, 50, 100):
            raise HTTPException(400, "quake_radius_km: 25 / 50 / 100")
        STATE["settings"]["quake_radius_km"] = quake_radius_km
    return STATE["settings"]


# ---------------- Demo Mode ----------------
@app.post("/api/demo/{kind}")
def demo(kind: str):
    kinds = {"accident": ("accident", "demo_accident_impact"),
             "earthquake": ("earthquake", "demo_quake_m6_2"),
             "snatch": ("snatch", "demo_snatch_jerk")}
    if kind not in kinds:
        raise HTTPException(404, "kind: accident / earthquake / snatch")
    return public(create_alert(*kinds[kind]))


# ---------------- Pages ----------------
@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/ui/home_protection_dashboard/code.html")


@app.get("/ui/app.js")
def app_js():
    return Response(APP_JS, media_type="text/javascript")


@app.get("/track/{alert_id}")
def track_page(alert_id: str):
    """Rishtedar/police ye link kholein to live map dekhein."""
    return HTMLResponse(TRACK_HTML)


@app.get("/ui/{name}/code.html")
def screen(name: str):
    html = PAGES.get(name)
    if html is None:
        raise HTTPException(404, "Screen not found")
    return HTMLResponse(html)


# ======================= EMBEDDED FRONTEND (alag files ki zaroorat nahi) =======================
# Frontend glue code (har page par load hota hai)
APP_JS = r'''/* SafePulse - frontend <-> backend glue. Har page ye file load karta hai. */
(function () {
  const API = location.origin;
  const page = location.pathname;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} },
    del(k) { try { localStorage.removeItem(k); } catch (e) {} },
  };
  const TOKEN = store.get('sp-token');
  const isRegister = page.includes('/register/');
  const go = (folder) => (location.href = '../' + folder + '/code.html');
  if (!TOKEN && !isRegister) { go('register'); return; }

  async function api(path, method = 'GET', body) {
    const headers = { 'Content-Type': 'application/json' };
    if (TOKEN) headers['X-User'] = TOKEN;
    const res = await fetch(API + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    if (res.status === 401 && !isRegister) { store.del('sp-token'); go('register'); throw new Error('Login chahiye'); }
    if (!res.ok) {
      let m = ''; try { m = (await res.json()).detail; } catch (e) {}
      throw new Error(m || res.status);
    }
    return res.json();
  }
  const getAlertId = () => sessionStorage.getItem('alertId');
  const setAlertId = (id) => sessionStorage.setItem('alertId', id);
  const onboarded = () => store.get('sp-onboarded') === '1';

  // ---------- REGISTER / LOGIN PAGE ----------
  if (isRegister) {
    const regForm = $('#reg-form'), logForm = $('#log-form');
    const tabReg = $('#tab-reg'), tabLog = $('#tab-log'), err = $('#form-error');
    const show = (login) => {
      regForm.hidden = login; logForm.hidden = !login; err.hidden = true;
      tabReg.setAttribute('aria-selected', String(!login)); tabLog.setAttribute('aria-selected', String(login));
      tabReg.classList.toggle('sp-tab-on', !login); tabLog.classList.toggle('sp-tab-on', login);
    };
    tabReg.addEventListener('click', () => show(false));
    tabLog.addEventListener('click', () => show(true));
    show(false);
    const fail = (m) => { err.textContent = m; err.hidden = false; err.scrollIntoView({ block: 'center' }); };
    const done = (r) => {
      store.set('sp-token', r.token); store.del('sp-onboarded'); sessionStorage.removeItem('sp-place');
      go(r.fresh ? 'emergency_onboarding_permissions' : 'home_protection_dashboard');
    };
    const otpBtn = $('#send-otp-btn'), otpInfo = $('#otp-info');
    if (otpBtn) {
      otpBtn.addEventListener('click', async () => {
        err.hidden = true; if (otpInfo) otpInfo.hidden = true;
        const phone = $('#reg-phone').value.trim();
        if (!phone) { fail('Pehle apna mobile number likhein'); return; }
        otpBtn.disabled = true; otpBtn.textContent = 'Sending...';
        try {
          const r = await api('/api/auth/send-otp', 'POST', { phone, website: ($('#reg-website') || { value: '' }).value });
          if (otpInfo) {
            otpInfo.textContent = r.demoOtp
              ? 'Demo OTP: ' + r.demoOtp + ' (Twilio set karne par asli SMS jayega)'
              : '6-digit OTP SMS bhej diya gaya hai! 10 min ke andar enter karein.';
            otpInfo.hidden = false;
          }
          if (r.demoOtp) $('#reg-otp').value = r.demoOtp;
          let wait = 30;
          const iv = setInterval(() => {
            wait -= 1;
            if (wait <= 0) { clearInterval(iv); otpBtn.disabled = false; otpBtn.textContent = 'Resend OTP'; }
            else otpBtn.textContent = wait + 's';
          }, 1000);
        } catch (ex) { fail(ex.message); otpBtn.disabled = false; otpBtn.textContent = 'Send OTP'; }
      });
    }
    regForm.addEventListener('submit', async (e) => {
      e.preventDefault(); err.hidden = true;
      const v = (id) => $('#' + id).value.trim();
      const btn = $('#reg-submit'); btn.disabled = true;
      try {
        const r = await api('/api/register', 'POST', {
          name: v('reg-name'), phone: v('reg-phone'), pin: v('reg-pin'),
          otp_code: v('reg-otp'), website: ($('#reg-website') || { value: '' }).value,
          blood_type: v('reg-blood'), allergies: v('reg-allergies'),
          contact_name: v('reg-c-name'), contact_phone: v('reg-c-phone'), contact_relation: v('reg-c-rel'),
        });
        done({ token: r.token, fresh: true });
      } catch (ex) { fail(ex.message); btn.disabled = false; }
    });
    logForm.addEventListener('submit', async (e) => {
      e.preventDefault(); err.hidden = true;
      const btn = $('#log-submit'); btn.disabled = true;
      try {
        const r = await api('/api/login', 'POST', { phone: $('#log-phone').value.trim(), pin: $('#log-pin').value.trim() });
        store.set('sp-onboarded', '1'); store.set('sp-token', r.token); go('home_protection_dashboard');
      } catch (ex) { fail(ex.message); btn.disabled = false; }
    });
    return;
  }

  // ---------- ASLI USER KA DATA: sample naam/location ki jagah ----------
  const D = { name: '', lat: null, lng: null, place: sessionStorage.getItem('sp-place') || '', batt: null, blood: '' };
  const tracked = [];
  (function collect() {
    const re = /Islamabad|F-7\/2|33\.7|Ayesha|84%|Kohsar|Blood: O\+/;
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (w.nextNode()) if (re.test(w.currentNode.nodeValue)) tracked.push([w.currentNode, w.currentNode.nodeValue]);
  })();
  const coords = () => D.lat == null ? 'GPS ka intezar' :
    Math.abs(D.lat).toFixed(4) + '° ' + (D.lat >= 0 ? 'N' : 'S') + ', ' + Math.abs(D.lng).toFixed(4) + '° ' + (D.lng >= 0 ? 'E' : 'W');
  const placeTxt = () => D.place || (D.lat == null ? 'Location dhoond rahe hain...' : 'Aap ki location');
  const RULES = [
    [/Sector F-7\/2, Islamabad/g, () => placeTxt()],
    [/F-7\/2/g, () => placeTxt()],
    [/33\.7294° N, 73\.0931° E \(F-6 Markaz\)/g, () => coords() + ' (' + placeTxt() + ')'],
    [/33\.7(215|294)° N, 73\.0(433|931)° E/g, () => coords()],
    [/33\.72°N/g, () => D.lat == null ? '--' : Math.abs(D.lat).toFixed(2) + '°' + (D.lat >= 0 ? 'N' : 'S')],
    [/Kohsar (PS|Police) · [0-9.]+ km( away)?/g, () => 'Nearest police station'],
    [/Ayesha Khan/g, () => D.name || 'Aap'],
    [/Ayesha/g, () => (D.name || 'Aap').split(' ')[0]],
    [/Blood: O\+/g, () => 'Blood: ' + (D.blood || 'unknown')],
    [/84%/g, () => D.batt == null ? '--' : D.batt + '%'],
    [/Islamabad/g, () => placeTxt()],
  ];
  function render() {
    tracked.forEach(([n, orig]) => {
      let t = orig; RULES.forEach(([re, fn]) => { t = t.replace(re, fn()); }); n.nodeValue = t;
    });
  }
  const distM = (a1, o1, a2, o2) => {
    const r = Math.PI / 180, R = 6371000, dA = (a2 - a1) * r, dO = (o2 - o1) * r;
    const h = Math.sin(dA / 2) ** 2 + Math.cos(a1 * r) * Math.cos(a2 * r) * Math.sin(dO / 2) ** 2;
    return 2 * R * Math.asin(Math.sqrt(h));
  };
  let placeAt = null, placeLookupAt = 0, placeLookupSeq = 0;
  async function lookupPlace(lat, lng) {
    const now = Date.now();
    if (placeAt && now - placeLookupAt < 1000) return;
    if (D.place && placeAt && distM(placeAt.lat, placeAt.lng, lat, lng) < 500) return;
    placeAt = { lat, lng }; placeLookupAt = now;
    const seq = ++placeLookupSeq;
    try {
      const r = await fetch('https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=16&lat=' + lat + '&lon=' + lng,
        { signal: AbortSignal.timeout(8000) });
      if (!r.ok) throw new Error('Reverse geocoding failed');
      const a = (await r.json()).address || {};
      const place = [a.suburb || a.neighbourhood || a.road, a.city || a.town || a.village || a.state].filter(Boolean).join(', ');
      if (seq !== placeLookupSeq) return;
      D.place = place || 'Current GPS location';
      sessionStorage.setItem('sp-place', D.place);
      render();
    } catch (e) { if (seq === placeLookupSeq) console.warn('Place lookup failed:', e.message); }
  }
  render();
  api('/api/me').then((m) => { D.name = m.name; render(); }).catch(() => {});
  api('/api/dashboard').then((d) => {
    D.lat = d.location.lat; D.lng = d.location.lng; D.batt = d.batteryPct; render();
    if (D.lat != null) lookupPlace(D.lat, D.lng);
  }).catch(() => {});
  api('/api/medical-id').then((m) => { D.blood = m.blood_type; render(); }).catch(() => {});

  const replaceText = (from, to) => {
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (w.nextNode()) if (w.currentNode.nodeValue.trim() === from) w.currentNode.nodeValue = to;
  };

  async function startAlert(kind) {
    try {
      const a = kind
        ? await api('/api/demo/' + kind, 'POST')
        : await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'manual_sos' });
      setAlertId(a.alertId);
      go('active_alert_15s_countdown');
    } catch (e) { alert('Alert shuru nahi hua: ' + e.message); }
  }

  function syncToggles(buttons, keys, getState, setState) {
    getState().then((st) => {
      buttons.forEach((b, i) => {
        const want = !!st[keys[i]];
        if ((b.getAttribute('aria-checked') === 'true') !== want) b.click();
      });
      buttons.forEach((b, i) =>
        b.addEventListener('click', () =>
          setTimeout(() => setState(keys[i], b.getAttribute('aria-checked') === 'true').catch(() => {}), 0)));
    }).catch(() => {});
  }

  const toast = (msg) => {
    const t = document.createElement('div'); t.textContent = msg;
    t.style.cssText = 'position:fixed;top:14px;left:50%;transform:translateX(-50%);z-index:99999;background:#111827;color:#fff;padding:10px 16px;border-radius:999px;font:14px system-ui;box-shadow:0 4px 16px rgba(0,0,0,.35)';
    document.body.appendChild(t); setTimeout(() => t.remove(), 5000);
  };

  // <<pure>>
  const THRESH = { Low: { acc: 45, snatch: 30, shake: 18, quake: 5.5 }, Balanced: { acc: 35, snatch: 22, shake: 14, quake: 4.5 }, High: { acc: 28, snatch: 18, shake: 10, quake: 4.0 } };
  function classifySpike(m, T, speedBefore) {
    if (m >= T.acc && (speedBefore >= 5 || m >= T.acc * 1.6)) return 'accident';
    if (m >= T.snatch) return 'jerk';
    return null;
  }
  function isSnatch(speedBefore, maxSpeedAfter) { return speedBefore <= 1.5 && maxSpeedAfter >= 2.5; }
  function pickQuake(quakes, minMag, seen, now) {
    return quakes.find((q) => q.mag >= minMag && now - q.time < 20 * 60000 && !seen.includes(q.id)) || null;
  }
  // <</pure>>

  // ---------- SIREN (Dual-tone WebAudio emergency wail) ----------
  const siren = (() => {
    let ctx = null, osc1 = null, osc2 = null, filter = null, gain = null, timer = null, on = false, muted = false;
    const label = () => $('#siren-status-text');
    const wail = () => {
      if (!osc1 || !osc2 || !ctx) return;
      const t = ctx.currentTime;
      osc1.frequency.cancelScheduledValues(t);
      osc2.frequency.cancelScheduledValues(t);
      osc1.frequency.setValueAtTime(680, t);
      osc1.frequency.linearRampToValueAtTime(1220, t + 0.55);
      osc1.frequency.linearRampToValueAtTime(680, t + 1.1);
      osc2.frequency.setValueAtTime(1020, t);
      osc2.frequency.linearRampToValueAtTime(1830, t + 0.55);
      osc2.frequency.linearRampToValueAtTime(1020, t + 1.1);
    };
    const begin = () => {
      if (osc1 || !ctx) return;
      osc1 = ctx.createOscillator(); osc2 = ctx.createOscillator();
      filter = ctx.createBiquadFilter(); gain = ctx.createGain();
      osc1.type = 'sawtooth'; osc2.type = 'triangle';
      filter.type = 'lowpass'; filter.frequency.value = 2400;
      const g2 = ctx.createGain(); g2.gain.value = 0.25;
      gain.gain.value = muted ? 0 : 0.42;
      osc1.connect(filter); osc2.connect(g2); g2.connect(filter);
      filter.connect(gain); gain.connect(ctx.destination);
      osc1.start(); osc2.start();
      wail(); timer = setInterval(wail, 1100);
    };
    async function start() {
      if (on) return; on = true;
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return;
      if (!ctx) ctx = new AC();
      try { await ctx.resume(); } catch (e) {}
      if (ctx.state === 'running') {
        begin(); const s = label(); if (s) s.textContent = muted ? 'Siren Muted' : 'Siren Beacon Active';
      } else {
        const s = label(); if (s) s.textContent = 'Siren ke liye screen ko ek baar touch karein';
        const evs = ['pointerdown', 'touchstart', 'keydown', 'click'];
        const cleanup = () => evs.forEach((e) => document.removeEventListener(e, unlock, true));
        const unlock = async () => {
          try { await ctx.resume(); } catch (e) {}
          if (on && ctx.state === 'running') { begin(); const s2 = label(); if (s2) s2.textContent = muted ? 'Siren Muted' : 'Siren Beacon Active'; }
          cleanup();
        };
        evs.forEach((e) => document.addEventListener(e, unlock, true));
      }
      if (navigator.vibrate) navigator.vibrate(Array(20).fill([600, 250]).flat());
    }
    function stop() {
      on = false; clearInterval(timer); timer = null;
      try { if (osc1) osc1.stop(); } catch (e) {}
      try { if (osc2) osc2.stop(); } catch (e) {}
      osc1 = null; osc2 = null; filter = null;
      if (navigator.vibrate) navigator.vibrate(0);
    }
    function setMuted(m) {
      muted = m; if (gain) gain.gain.value = m ? 0 : 0.42;
      if (m && navigator.vibrate) navigator.vibrate(0);
      const s = label(); if (s && on) s.textContent = m ? 'Siren Muted' : 'Siren Beacon Active';
    }
    return { start, stop, setMuted, isRunning: () => on };
  })();
  window.addEventListener('pagehide', () => siren.stop());

  // ---------- FAKE POWER-OFF DECOY ----------
  const decoy = (() => {
    let el = null, wake = null;
    function hide() {
      if (el) { el.remove(); el = null; }
      sessionStorage.removeItem('sp-decoy');
      try { if (wake) wake.release(); } catch (e) {} wake = null;
      try { if (document.fullscreenElement) document.exitFullscreen(); } catch (e) {}
    }
    function show() {
      if (el) return;
      sessionStorage.setItem('sp-decoy', '1');
      el = document.createElement('div'); el.id = 'sp-decoy';
      el.style.cssText = 'position:fixed;inset:0;z-index:2147483647;background:#000;color:#9ca3af;display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif;user-select:none;-webkit-user-select:none;touch-action:none;cursor:none';
      el.innerHTML = '<style>@keyframes spdc{to{transform:rotate(360deg)}}</style>' +
        '<div class="msg" style="text-align:center"><div style="width:34px;height:34px;border:3px solid #374151;border-top-color:#9ca3af;border-radius:50%;margin:0 auto 14px;animation:spdc 1s linear infinite"></div><div style="font-size:18px">Shutting down…</div></div>' +
        '<div class="hot" style="position:absolute;top:0;left:0;width:96px;height:96px"></div>';
      document.body.appendChild(el);
      el.addEventListener('contextmenu', (e) => e.preventDefault());
      setTimeout(() => { const m = $('.msg', el || document); if (m) m.style.display = 'none'; }, 3200);
      let taps = [];
      $('.hot', el).addEventListener('click', async () => {  // chupa hua raasta: 5 tap top-left + PIN
        const now = Date.now(); taps = taps.filter((t) => now - t < 5000); taps.push(now);
        if (taps.length < 5) return; taps = [];
        const preview = sessionStorage.getItem('sp-decoy-preview') === '1';
        if (preview) { sessionStorage.removeItem('sp-decoy-preview'); hide(); toast('Fake Power-Off preview band ho gaya'); return; }
        const pin = prompt('Emergency PIN dalein (unlock karne ke liye):'); if (pin === null) return;
        try { await api('/api/emergency-pin/verify', 'POST', { pin }); hide(); toast('Shield unlocked'); }
        catch (e) { toast(e.message || 'Galat PIN'); }
      });
      try { if (navigator.wakeLock) navigator.wakeLock.request('screen').then((w) => { wake = w; }).catch(() => {}); } catch (e) {}
      try { if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(() => {}); } catch (e) {}
    }
    return { show, hide };
  })();
  if (sessionStorage.getItem('sp-decoy') === '1') decoy.show();

  // ---------- Settings (sensitivity, shield, sensors) ----------
  let cfg = { sensors: {}, shield: {}, sens: 'Balanced' };
  async function loadCfg() {
    try {
      const [d, sh, st] = await Promise.all([api('/api/dashboard'), api('/api/shield'), api('/api/settings')]);
      cfg = { sensors: d.sensors, shield: sh, sens: st.sensitivity };
    } catch (e) {}
  }
  loadCfg(); setInterval(loadCfg, 60000);

  // ---------- ASLI GPS (status patti ke saath) ----------
  let onFix = null, lastFixAt = null, lastAcc = null, gpsMsg = '', watchId = null;
  const pill = document.createElement('div');
  pill.style.cssText = 'position:fixed;left:10px;bottom:78px;z-index:9999;background:rgba(17,24,39,.9);color:#fff;font:12px/1.3 system-ui,sans-serif;padding:7px 12px;border-radius:999px;max-width:86vw;cursor:pointer';
  pill.title = 'Dobara koshish ke liye click karein';
  document.body.appendChild(pill);
  const showPill = () => {
    if (gpsMsg) { pill.textContent = '📍 ' + gpsMsg; return; }
    if (lastFixAt == null) { pill.textContent = '📍 Location dhoond rahe hain…'; return; }
    const ago = Math.round((Date.now() - lastFixAt) / 1000);
    pill.textContent = '📍 ±' + lastAcc + ' m · ' + (ago < 3 ? 'abhi' : ago + 's pehle') + (lastAcc > 500 ? ' (kam sahi: Wi-Fi/IP se)' : '');
  };
  setInterval(showPill, 2000); showPill();
  function onPos(p) {
    gpsMsg = ''; lastFixAt = Date.now(); lastAcc = Math.round(p.coords.accuracy);
    D.lat = p.coords.latitude; D.lng = p.coords.longitude;
    api('/api/location', 'PUT', { lat: D.lat, lng: D.lng, accuracy_m: lastAcc,
      label: D.lat.toFixed(4) + ', ' + D.lng.toFixed(4) }).catch(() => {});
    render(); lookupPlace(D.lat, D.lng); showPill();
    if (onFix) onFix(p);
  }
  async function fallbackIpLocation() {
    if (D.lat != null) return;
    try {
      const r = await fetch('https://ipwho.is/', { signal: AbortSignal.timeout(6000) });
      const j = await r.json();
      if (j && j.success && j.latitude != null && j.longitude != null && D.lat == null) {
        gpsMsg = ''; lastFixAt = Date.now(); lastAcc = 1500;
        D.lat = j.latitude; D.lng = j.longitude;
        D.place = [j.city, j.region, j.country].filter(Boolean).join(', ');
        if (D.place) sessionStorage.setItem('sp-place', D.place);
        api('/api/location', 'PUT', { lat: D.lat, lng: D.lng, accuracy_m: lastAcc, label: D.place || 'Approx IP location' }).catch(() => {});
        render(); showPill();
      }
    } catch (e) {}
  }
  function startWatch(high) {
    if (!navigator.geolocation) {
      gpsMsg = 'Browser GPS support nahi hai — approx location dhoond rahe hain…';
      showPill(); fallbackIpLocation(); return;
    }
    if (!window.isSecureContext && location.hostname !== 'localhost' && location.hostname !== '127.0.0.1') {
      gpsMsg = 'Live GPS ke liye HTTPS zaroori hai'; showPill(); return;
    }
    // 1) Fast coarse fix so location shows immediately in ~1 second (especially on laptops/indoors)
    if (high && D.lat == null) {
      navigator.geolocation.getCurrentPosition(onPos, () => fallbackIpLocation(), {
        enableHighAccuracy: false, maximumAge: 60000, timeout: 6000
      });
    }
    // 2) Continuous live GPS watch (upgrades accuracy as soon as satellites lock)
    if (watchId != null) navigator.geolocation.clearWatch(watchId);
    watchId = navigator.geolocation.watchPosition(onPos, (err) => {
      if (err.code === 1) {
        gpsMsg = 'Location permission band hai. Address bar lock icon > Location > Allow karein, phir click karein';
        showPill();
      } else if (high) {
        startWatch(false);
      } else {
        gpsMsg = err.code === 3 ? 'GPS signal slow hai — approx location use ho rahi hai' : 'Device GPS off hai — approx location use ho rahi hai';
        showPill(); fallbackIpLocation();
      }
    }, { enableHighAccuracy: high, maximumAge: high ? 0 : 60000, timeout: high ? 12000 : 20000 });
  }
  pill.addEventListener('click', () => { gpsMsg = ''; lastFixAt = null; startWatch(true); showPill(); });
  startWatch(true);
  window.addEventListener('pagehide', () => {
    if (watchId != null && navigator.geolocation) navigator.geolocation.clearWatch(watchId);
  });

  // ---------- ASLI BATTERY (live) + LAST-GASP ----------
  // Battery API sirf Chrome/Edge/Android par hai. Safari (iPhone) aur Firefox mein '--' dikhta hai.
  if (navigator.getBattery) navigator.getBattery().then((b) => {
    let sent = null;
    const upd = () => {
      D.batt = Math.round(b.level * 100); render();
      if (sent !== D.batt) { sent = D.batt; api('/api/location', 'PUT', { battery_pct: D.batt }).catch(() => {}); }
      if (b.level <= 0.03 && !b.charging && cfg.shield.last_gasp && !sessionStorage.getItem('sp-gasp')) {
        sessionStorage.setItem('sp-gasp', '1');  // battery khatam hone se pehle aakhri alert
        api('/api/shield/last-gasp', 'POST').then((a) => setAlertId(a.alertId)).catch(() => {});
      }
    };
    upd(); b.addEventListener('levelchange', upd); b.addEventListener('chargingchange', upd);
  });

  // ---------- DETECTION: accident / snatch / earthquake ----------
  const QUIET = /active_alert|loading_navigation|live_tracking/.test(page);
  if (!QUIET) {
    const hist = []; let lastFix = null;
    onFix = (p) => {
      const now = Date.now(); let v = p.coords.speed;
      if ((v == null || v < 0) && lastFix) {
        const dt = (now - lastFix.t) / 1000;
        if (dt >= 0.5 && dt <= 15) {
          const R = 6371000, r = Math.PI / 180, dLat = (p.coords.latitude - lastFix.lat) * r, dLng = (p.coords.longitude - lastFix.lng) * r;
          const h = Math.sin(dLat / 2) ** 2 + Math.cos(lastFix.lat * r) * Math.cos(p.coords.latitude * r) * Math.sin(dLng / 2) ** 2;
          v = 2 * R * Math.asin(Math.sqrt(h)) / dt;
        }
      }
      lastFix = { t: now, lat: p.coords.latitude, lng: p.coords.longitude };
      if (v != null && v >= 0) { hist.push({ t: now, v }); if (hist.length > 60) hist.shift(); }
    };
    const maxSpeed = (from, to) => hist.filter((h) => h.t >= from && h.t <= to).reduce((m, h) => Math.max(m, h.v), 0);

    let busy = false;
    async function fire(kind, source, silent) {
      if (busy || Date.now() - Number(sessionStorage.getItem('sp-last-trig') || 0) < 120000) return;
      busy = true;
      try {
        const a = await api('/api/sos/trigger', 'POST', { emergencyType: kind, triggerSource: source, immediate: !!silent });
        sessionStorage.setItem('sp-last-trig', String(Date.now())); setAlertId(a.alertId);
        if (!silent) go('active_alert_15s_countdown');
        else if (cfg.shield.fake_poweroff) decoy.show();
        else toast('Snatch alert chupke se bhej diya gaya');
      } catch (e) { console.warn('alert fail:', e.message); }
      busy = false;
    }

    let lastSpike = 0, pending = null, prevG = null, shakeTimes = [], lastShakeAt = 0;
    window.__spLive = { accel: 0, gForce: 0, shakes: 0, lastEvent: 'Idle' };
    function onMotion(e) {
      const g = e.accelerationIncludingGravity;
      const lin = e.acceleration;
      if (!g && !lin) return;
      const m = g ? Math.hypot(g.x || 0, g.y || 0, g.z || 0) : Math.hypot(lin.x || 0, lin.y || 0, lin.z || 0);
      const linMag = (lin && (lin.x != null || lin.y != null || lin.z != null))
        ? Math.hypot(lin.x || 0, lin.y || 0, lin.z || 0) : 0;
      const now = Date.now();
      const delta = (g && prevG) ? Math.hypot((g.x || 0) - prevG.x, (g.y || 0) - prevG.y, (g.z || 0) - prevG.z) : 0;
      if (g) prevG = { x: g.x || 0, y: g.y || 0, z: g.z || 0 };
      const shakePower = Math.max(linMag, delta);
      const T = THRESH[cfg.sens] || THRESH.Balanced;
      window.__spLive.accel = Math.round(m * 10) / 10;
      window.__spLive.gForce = Math.round((m / 9.81) * 10) / 10;

      // 1) 3x SHAKE-TO-SOS LOGIC (uses linear accel + gravity delta for reliable phone detection)
      const voiceShakeOn = cfg.sensors.voice_shake !== false;
      if (voiceShakeOn && shakePower >= T.shake && now - lastShakeAt > 300) {
        lastShakeAt = now;
        shakeTimes = shakeTimes.filter((t) => now - t < 3000);
        shakeTimes.push(now);
        window.__spLive.shakes = shakeTimes.length;
        window.__spLive.lastEvent = 'Shake ' + shakeTimes.length + '/3';
        if (navigator.vibrate) try { navigator.vibrate(60); } catch (err) {}
        if (shakeTimes.length < 3) {
          toast('Shake detected (' + shakeTimes.length + '/3) — keep shaking for SOS');
        } else {
          shakeTimes = [];
          window.__spLive.shakes = 0;
          lastSpike = now;
          toast('3x Shake confirmed! SOS starting…');
          fire('sos', 'shake_3x', false);
          return;
        }
      }

      if (now - lastSpike < 1500) return;

      // 2) ACCIDENT / IMPACT DETECTION
      const kind = classifySpike(m, T, maxSpeed(now - 5000, now));
      if (kind === 'accident' && cfg.sensors.accident) {
        lastSpike = now;
        window.__spLive.lastEvent = 'Impact ' + window.__spLive.gForce + 'G';
        fire('accident', 'impact_' + Math.round(m) + 'ms2', false);
        return;
      }

      // 3) ANTI-SNATCH (Jerk + speed spike OR severe sudden snatch fallback)
      if (kind && m >= T.snatch && cfg.sensors.anti_snatch && !pending) {
        lastSpike = now;
        window.__spLive.lastEvent = 'Jerk detected';
        const before = maxSpeed(now - 4000, now);
        if (m >= T.snatch * 1.45) {
          window.__spLive.lastEvent = 'Snatch triggered';
          fire('snatch', 'snatch_severe_jerk', true);
          return;
        }
        pending = setTimeout(() => {
          pending = null;
          if (isSnatch(before, maxSpeed(now, Date.now()))) {
            window.__spLive.lastEvent = 'Snatch confirmed';
            fire('snatch', 'snatch_jerk_speed', true);
          }
        }, 6000);
      }
    }
    let motionAttached = false;
    async function enableMotion() {
      if (typeof DeviceMotionEvent === 'undefined') { return false; }
      if (typeof DeviceMotionEvent.requestPermission === 'function') {
        try {
          const perm = await DeviceMotionEvent.requestPermission();
          if (perm !== 'granted') { toast('Motion permission allow karein (Shake/Accident/Snatch ke liye)'); return false; }
        } catch (e) { return false; }
      }
      if (!motionAttached) { window.addEventListener('devicemotion', onMotion); motionAttached = true; }
      return true;
    }
    if (typeof DeviceMotionEvent !== 'undefined' && typeof DeviceMotionEvent.requestPermission !== 'function') {
      window.addEventListener('devicemotion', onMotion); motionAttached = true;
    }

    // ---------- REAL VOICE TRIGGER (Web Speech API: "help me" / "helps me" / "bachao" / "sos") ----------
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    const VOICE_WORDS = /\b(help\s*me|helps\s*me|help|bachao|save\s*me|emergency|s\s*o\s*s)\b/i;
    let rec = null, voiceOn = false, voiceRestartTimer = null;
    const setVoiceUI = (txt, active) => {
      const lab = $('#voice-trigger-label'), pillEl = $('#voice-trigger-pill');
      if (lab) lab.textContent = txt;
      if (pillEl) pillEl.style.borderColor = active ? '#16a34a' : '';
    };
    function startVoice() {
      if (!SR) {
        setVoiceUI('Shake 3x active (Voice needs Chrome/Edge)', false);
        toast('Is browser mein live voice recognition support nahi hai — Chrome ya Edge use karein');
        return false;
      }
      if (voiceOn) return true;
      voiceOn = true;
      store.set('sp-voice-on', '1');
      if (!rec) {
        rec = new SR();
        rec.continuous = true;
        rec.interimResults = true;
        rec.lang = 'en-US';
        rec.onstart = () => setVoiceUI('Listening… say "Help Me" or Shake 3x', true);
        rec.onresult = (ev) => {
          for (let i = ev.resultIndex; i < ev.results.length; i++) {
            const tr = (ev.results[i][0] && ev.results[i][0].transcript) || '';
            window.__spLive.lastEvent = 'Heard: ' + tr.trim().slice(-24);
            if (VOICE_WORDS.test(tr) && cfg.sensors.voice_shake !== false) {
              toast('Voice trigger heard ("' + tr.trim() + '")! SOS starting…');
              stopVoice();
              fire('sos', 'voice_help_me', false);
              return;
            }
          }
        };
        rec.onerror = (ev) => {
          if (ev.error === 'not-allowed' || ev.error === 'service-not-allowed') {
            voiceOn = false; store.del('sp-voice-on');
            setVoiceUI('Mic blocked — tap to allow "Help Me"', false);
            toast('Microphone permission allow karein voice trigger ke liye');
          }
        };
        rec.onend = () => {
          if (voiceOn && !QUIET) {
            clearTimeout(voiceRestartTimer);
            voiceRestartTimer = setTimeout(() => { try { rec.start(); } catch (e) {} }, 400);
          }
        };
      }
      try { rec.start(); setVoiceUI('Listening… say "Help Me" or Shake 3x', true); } catch (e) {}
      return true;
    }
    function stopVoice() {
      voiceOn = false;
      clearTimeout(voiceRestartTimer);
      store.del('sp-voice-on');
      try { if (rec) rec.stop(); } catch (e) {}
      setVoiceUI('Tap to enable "Help Me" or Shake 3x', false);
    }
    window.__spEnableSensors = async () => {
      await enableMotion();
      if (voiceOn) { stopVoice(); toast('Voice listener paused'); }
      else { startVoice(); toast('Voice "Help Me" + 3x Shake active!'); }
    };
    window.__spVoiceActive = () => voiceOn;
    if (store.get('sp-voice-on') === '1' && cfg.sensors.voice_shake !== false) {
      setTimeout(() => { if (!voiceOn) startVoice(); }, 800);
    }

    async function checkQuakes() {
      if (!cfg.sensors.earthquake || D.lat == null) return;
      try {
        const r = await api('/api/earthquakes');
        const seen = JSON.parse(store.get('sp-quakes') || '[]');
        const q = pickQuake(r.quakes, (THRESH[cfg.sens] || THRESH.Balanced).quake, seen, Date.now());
        if (q) { seen.push(q.id); store.set('sp-quakes', JSON.stringify(seen.slice(-30))); fire('earthquake', 'usgs_m' + q.mag); }
      } catch (e) {}
    }
    setTimeout(checkQuakes, 6000); setInterval(checkQuakes, 60000);
  }

  // ---------- ONBOARDING ----------
  if (page.includes('emergency_onboarding_permissions')) {
    const toggles = $$('.perm-toggle');
    const ask = {
      0: () => navigator.geolocation && navigator.geolocation.getCurrentPosition(() => {}, () => {}),
      1: () => navigator.mediaDevices && navigator.mediaDevices.getUserMedia({ audio: true })
        .then((s) => s.getTracks().forEach((t) => t.stop())).catch(() => {}),
      2: () => (window.DeviceMotionEvent && DeviceMotionEvent.requestPermission)
        ? DeviceMotionEvent.requestPermission().catch(() => {}) : null,
    };
    syncToggles(toggles, ['gps', 'mic', 'motion', 'offline_sms'],
      () => api('/api/permissions'),
      (k, v) => api('/api/permissions/' + k + '?enabled=' + v, 'PUT'));
    toggles.forEach((b, i) => b.addEventListener('click', (e) => {
      if (e.isTrusted && ask[i]) setTimeout(() => b.getAttribute('aria-checked') === 'true' && ask[i](), 0);
    }));
    const done = $('#grant-all-btn');
    if (done) done.addEventListener('click', async (e) => {
      e.preventDefault(); store.set('sp-onboarded', '1');
      for (const i of [0, 1, 2]) { try { await ask[i](); } catch (err) {} }
      go('home_protection_dashboard');
    });
  }

  // ---------- HOME ----------
  if (page.includes('home_protection_dashboard')) {
    if (!onboarded() && !sessionStorage.getItem('sp-asked')) {
      sessionStorage.setItem('sp-asked', '1'); go('emergency_onboarding_permissions');
    }
    const sos = $('#sos-trigger-btn');
    if (sos) sos.addEventListener('click', (e) => { e.preventDefault(); startAlert(); });
    const vPill = $('#voice-trigger-pill');
    if (vPill) {
      vPill.style.cursor = 'pointer';
      vPill.setAttribute('role', 'button');
      vPill.addEventListener('click', (e) => {
        e.preventDefault();
        if (window.__spEnableSensors) window.__spEnableSensors();
      });
    }
    const updateArmed = () => {
      const cnt = $$('.sensor-toggle').filter((b) => b.getAttribute('aria-checked') === 'true').length;
      const lbl = $('#armed-count-text');
      if (lbl) lbl.textContent = cnt + ' / 4 Armed';
    };
    syncToggles($$('.sensor-toggle'), ['accident', 'earthquake', 'voice_shake', 'anti_snatch'],
      () => api('/api/dashboard').then((d) => { setTimeout(updateArmed, 50); return d.sensors; }),
      (k, v) => api('/api/sensors/' + k + '?enabled=' + v, 'PUT').then((r) => {
        cfg.sensors[k] = v;
        setTimeout(updateArmed, 50);
        return r;
      }));
  }

  // ---------- COUNTDOWN (local clock + siren) ----------
  if (page.includes('active_alert_15s_countdown')) {
    const secs = $('#countdown-seconds'), ring = $('#countdown-ring');
    const badge = $('span[role="status"] span.font-label');
    const cancelBtn = $('a[role="button"]');
    const muteBtn = $('button[aria-label="Mute Siren"]');
    let id = getAlertId(), endAt = null, stopped = false;
    const draw = () => {
      if (endAt == null) return;
      const ms = Math.max(0, endAt - Date.now());
      if (secs) secs.textContent = Math.ceil(ms / 1000) + 's';
      if (ring) ring.style.strokeDashoffset = 490.09 * (1 - ms / 15000);
    };
    const ticker = setInterval(draw, 100);
    const finish = (next, delay) => { stopped = true; clearInterval(ticker); siren.stop(); setTimeout(() => go(next), delay); };
    async function poll() {
      if (stopped) return;
      let wait = 1000;
      try {
        if (!id) { const a0 = await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'manual_sos' }); id = a0.alertId; setAlertId(id); }
        const t0 = Date.now();
        const a = await api('/api/alerts/' + id);
        if (badge) badge.textContent = a.title.toUpperCase();
        if (a.status === 'countdown') {
          endAt = Date.now() + a.remainingMs - (Date.now() - t0) / 2;  // network delay ka hisab
          if (!a.silent) siren.start();
          if (a.remainingMs < 1500) wait = 400;
        } else if (a.status === 'active') {
          endAt = Date.now(); draw(); finish('loading_navigation_transition', 1200); return;
        } else { finish('home_protection_dashboard', 0); return; }
      } catch (e) { console.error(e); }
      setTimeout(poll, wait);
    }
    poll();
    if (muteBtn) muteBtn.addEventListener('click', () => siren.setMuted(muteBtn.getAttribute('aria-pressed') === 'true'));
    if (cancelBtn) cancelBtn.addEventListener('click', async (e) => {
      e.preventDefault(); siren.stop();
      try { await api('/api/alerts/' + id + '/cancel', 'POST'); } catch (err) {}
      stopped = true; go('home_protection_dashboard');
    });
  }

  // ---------- LOADING ----------
  if (page.includes('loading_navigation_transition') && getAlertId()) {
    setTimeout(() => go('live_tracking_responder_map'), 3500);
  }

  // ---------- LIVE MAP ----------
  if (page.includes('live_tracking_responder_map')) {
    const id = getAlertId();
    const safeBtn = $('a[role="button"]');
    if (safeBtn) safeBtn.addEventListener('click', async (e) => {
      e.preventDefault();
      if (id) { try { await api('/api/alerts/' + id + '/safe', 'POST'); } catch (err) {} }
      go('home_protection_dashboard');
    });
    const mapSec = $('section[aria-label="Live Responder Vector Map"]');
    if (mapSec && id) {
      const f = document.createElement('iframe');
      f.src = '/track/' + id + '?embed=1';
      f.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;border:0;z-index:5';
      mapSec.appendChild(f);
      const share = document.createElement('button');
      share.textContent = 'Share live link';
      share.style.cssText = 'position:absolute;right:10px;bottom:10px;z-index:6;background:#2563eb;color:#fff;border:0;border-radius:8px;padding:8px 12px;font-size:13px';
      share.onclick = () => {
        const link = location.origin + '/track/' + id;
        (navigator.clipboard ? navigator.clipboard.writeText(link) : Promise.reject()).then(
          () => alert('Link copy ho gaya:\n' + link), () => prompt('Link copy karein:', link));
      };
      mapSec.appendChild(share);
    }
    if (id) api('/api/alerts/' + id + '/tracking').then((t) => {
      const times = $$('span').filter((s) => /^\d\d:\d\d:\d\d$/.test(s.textContent.trim()));
      if (t.timeline[1] && times[0]) times[0].textContent = t.timeline[1].time;
      if (t.timeline[2] && times[1]) times[1].textContent = t.timeline[2].time;
      replaceText('O+', t.bloodType || 'N/A');
    }).catch(() => {});
  }

  // ---------- CONTACTS + MEDICAL ID ----------
  if (page.includes('emergency_contacts_medical_id')) {
    const list = $('#contacts-list');
    const countText = $('#contacts-count-text');
    const tpl = list.firstElementChild.cloneNode(true);
    const sec = $('section[aria-label="Digital Medical ID"]');
    const label = (t) => $$('span', sec).find((s) => s.textContent.trim() === t);

    async function renderContacts() {
      const [cs, med] = await Promise.all([api('/api/contacts'), api('/api/medical-id')]);
      list.innerHTML = '';
      if (!cs.length) {
        list.innerHTML = '<p class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">Abhi koi emergency contact save nahi hai. Upar “Add Trusted Contact” dabaa kar naam aur phone number add karein.</p>';
      }
      cs.forEach((c) => {
        const el = tpl.cloneNode(true);
        const avatar = $('.rounded-full', el);
        avatar.textContent = c.name.split(' ').map((w) => w[0]).slice(0, 2).join('').toUpperCase();
        avatar.style.cursor = 'pointer'; avatar.title = 'Delete karne ke liye click karein';
        avatar.addEventListener('click', async () => {
          if (confirm(c.name + ' ko delete karein?')) { await api('/api/contacts/' + c.id, 'DELETE'); renderContacts(); }
        });
        const sp = $$('.flex-wrap span', el);
        sp[0].textContent = c.name; if (sp[1]) sp[1].textContent = c.relation;
        $('span.font-mono', el).textContent = c.phone + ' · ' + (c.channel || 'SMS');
        const call = $('a[href^="tel:"]', el);
        if (call) { call.href = 'tel:' + c.phone; call.setAttribute('aria-label', 'Call ' + c.name); }
        list.appendChild(el);
      });
      if (countText) countText.textContent = cs.length + ' Trusted · ' + (med.blood_type || 'Blood: set karein');
    }
    renderContacts().catch((e) => {
      list.innerHTML = '';
      const error = document.createElement('p');
      error.className = 'rounded-xl bg-red-100 p-gutter-md text-body-sm text-red-800';
      error.textContent = 'Contacts load nahi hue: ' + e.message;
      list.appendChild(error);
      if (countText) countText.textContent = 'Contacts unavailable';
    });

    const oldForm = $('#add-contact-form');
    if (oldForm) {
      const form = oldForm.cloneNode(true); oldForm.replaceWith(form);
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = $('#contact-name', form).value.trim();
        const phone = $('#contact-phone', form).value.trim();
        const rel = $('#contact-relation', form).value.trim() || 'Trusted';
        if (!name || phone.length < 7) { $('#modal-error').removeAttribute('hidden'); return; }
        $('#modal-error').setAttribute('hidden', '');
        try {
          await api('/api/contacts', 'POST', { name, phone, relation: rel, channel: 'SMS', priority: list.children.length + 1 });
          form.reset(); $('#add-contact-modal').setAttribute('hidden', ''); renderContacts();
        } catch (ex) { alert(ex.message); }
      });
    }
    const testBtn = $('#send-test-sms-btn');
    if (testBtn) testBtn.addEventListener('click', () => api('/api/test-sms', 'POST').catch(() => {}));

    api('/api/medical-id').then((m) => {
      const bt = label('Blood Type'), al = label('Allergies');
      const show = (key, v) => key === 'blood_type' ? (v ? v + (v.endsWith('+') ? ' Positive' : '') : 'Set karein') : (v || 'Set karein');
      const fields = [[$('h2', sec), 'name', 'Naam'], [bt && bt.nextElementSibling, 'blood_type', 'Blood Type'],
        [al && al.nextElementSibling, 'allergies', 'Allergies']];
      fields.forEach(([el, key, lab]) => {
        if (!el) return;
        el.textContent = key === 'name' ? m.name : show(key, m[key]);
        el.style.cursor = 'pointer'; el.title = 'Edit karne ke liye click karein';
        el.addEventListener('click', async () => {
          const v = prompt(lab + ':', m[key] || ''); if (v === null) return;
          try {
            const r = await api('/api/medical-id', 'PUT', { [key]: v }); m[key] = r[key];
            el.textContent = key === 'name' ? r.name : show(key, r[key]);
            if (key === 'name') D.name = r.name;
            if (key === 'blood_type') D.blood = r.blood_type;
            render(); renderContacts();
          } catch (ex) { alert(ex.message); }
        });
      });
    }).catch(() => {});
  }

  // ---------- SHIELD ----------
  if (page.includes('anti_snatch_power_off_shield')) {
    syncToggles($$('.shield-toggle'), ['snatch_jerk', 'bluetooth_alert', 'fake_poweroff', 'last_gasp'],
      () => api('/api/shield'),
      (k, v) => api('/api/shield/' + k + '?enabled=' + v, 'PUT'));
    const pinInput = $('#emergency-pin'), savePin = $('#save-pin-btn');
    if (pinInput) {
      pinInput.value = '';
      api('/api/emergency-pin').then((s) => { pinInput.placeholder = s.set ? 'PIN set hai (naya likhein to badal jayega)' : '4–6 ankon ka PIN set karein'; }).catch(() => {});
    }
    if (savePin && pinInput) savePin.addEventListener('click', async () => {
      try {
        await api('/api/emergency-pin', 'PUT', { pin: pinInput.value.trim() });
        pinInput.value = '';
        toast('Emergency PIN saved!');
      } catch (e) { alert(e.message); }
    });
    const testDecoyBtn = $('#test-decoy-btn');
    if (testDecoyBtn) testDecoyBtn.addEventListener('click', (e) => {
      e.preventDefault();
      sessionStorage.setItem('sp-decoy-preview', '1');
      decoy.show();
    });
    const exitDecoyBtn = $('#exit-decoy-btn');
    if (exitDecoyBtn) exitDecoyBtn.addEventListener('click', (e) => {
      e.preventDefault();
      sessionStorage.removeItem('sp-decoy-preview');
      decoy.hide();
    });
  }

  // ---------- SAFETY TEST LAB (Siren / Shake / Snatch / Fake Shutdown / Accident) ----------
  if (/home_protection_dashboard|anti_snatch_power_off_shield|settings_earthquake_center/.test(page)) {
    const fab = document.createElement('button');
    fab.type = 'button';
    fab.textContent = 'Test Lab';
    fab.setAttribute('aria-label', 'Open Safety Test Lab');
    fab.style.cssText = 'position:fixed;right:12px;bottom:78px;z-index:9998;background:#0B1B3B;color:#fff;border:1px solid rgba(255,255,255,.18);border-radius:999px;padding:8px 14px;font:600 12px/1.2 system-ui,sans-serif;box-shadow:0 6px 18px rgba(0,0,0,.28);cursor:pointer';
    const panel = document.createElement('div');
    panel.hidden = true;
    panel.style.cssText = 'position:fixed;right:12px;bottom:118px;z-index:9998;width:270px;background:#0f172a;color:#f8fafc;border:1px solid rgba(255,255,255,.15);border-radius:16px;padding:12px;font:12px/1.35 system-ui,sans-serif;box-shadow:0 12px 32px rgba(0,0,0,.45)';
    panel.innerHTML =
      '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">' +
      '<strong style="font-size:13px">Safety Logic Test Lab</strong>' +
      '<button type="button" id="sp-lab-close" style="background:none;border:0;color:#94a3b8;font-size:16px;cursor:pointer">&times;</button></div>' +
      '<div id="sp-lab-stats" style="font-size:11px;color:#cbd5e1;background:rgba(255,255,255,.06);border-radius:10px;padding:6px 8px;margin-bottom:8px">G-force: 0.0G · Shakes: 0/3 · Ready</div>' +
      '<div style="display:grid;gap:6px">' +
      '<button type="button" id="sp-t-siren" style="padding:8px 10px;border-radius:999px;border:0;background:#2563eb;color:#fff;font-weight:600;cursor:pointer">🔊 Test Siren Audio</button>' +
      '<button type="button" id="sp-t-voice" style="padding:8px 10px;border-radius:999px;border:0;background:#7c3aed;color:#fff;font-weight:600;cursor:pointer">🎤 Start Voice "Help Me"</button>' +
      '<button type="button" id="sp-t-shake" style="padding:8px 10px;border-radius:999px;border:0;background:#16a34a;color:#fff;font-weight:600;cursor:pointer">📳 Simulate 3x Shake SOS</button>' +
      '<button type="button" id="sp-t-acc" style="padding:8px 10px;border-radius:999px;border:0;background:#dc2626;color:#fff;font-weight:600;cursor:pointer">🚗 Simulate Accident Impact</button>' +
      '<button type="button" id="sp-t-snatch" style="padding:8px 10px;border-radius:999px;border:0;background:#ea580c;color:#fff;font-weight:600;cursor:pointer">🏃 Simulate Snatch Alert</button>' +
      '<button type="button" id="sp-t-decoy" style="padding:8px 10px;border-radius:999px;border:0;background:#334155;color:#fff;font-weight:600;cursor:pointer">🌑 Preview Fake Shutdown</button>' +
      '</div>' +
      '<div style="font-size:10px;color:#94a3b8;margin-top:8px">Fake Shutdown preview: tap top-left corner 5x to exit.</div>';
    document.body.appendChild(fab);
    document.body.appendChild(panel);
    fab.onclick = () => { panel.hidden = !panel.hidden; };
    $('#sp-lab-close', panel).onclick = () => { panel.hidden = true; };
    const voiceBtn = $('#sp-t-voice', panel);
    if (voiceBtn) voiceBtn.onclick = async () => {
      if (window.__spEnableSensors) {
        await window.__spEnableSensors();
        voiceBtn.textContent = (window.__spVoiceActive && window.__spVoiceActive()) ? '⏹ Stop Voice Listener' : '🎤 Start Voice "Help Me"';
      } else { toast('Open Home or Shield screen to enable live voice'); }
    };
    const sirenBtn = $('#sp-t-siren', panel);
    sirenBtn.onclick = () => {
      if (siren.isRunning()) { siren.stop(); sirenBtn.textContent = '🔊 Test Siren Audio'; sirenBtn.style.background = '#2563eb'; }
      else { siren.start(); sirenBtn.textContent = '⏹ Stop Siren Audio'; sirenBtn.style.background = '#b91c1c'; }
    };
    $('#sp-t-shake', panel).onclick = async () => {
      try {
        const a = await api('/api/sos/trigger', 'POST', { emergencyType: 'sos', triggerSource: 'shake_3x', immediate: false });
        setAlertId(a.alertId); go('active_alert_15s_countdown');
      } catch (e) { toast(e.message || 'SOS failed'); }
    };
    $('#sp-t-acc', panel).onclick = async () => {
      try {
        const a = await api('/api/demo/accident', 'POST');
        setAlertId(a.alertId); go('active_alert_15s_countdown');
      } catch (e) { toast(e.message || 'Accident demo failed'); }
    };
    $('#sp-t-snatch', panel).onclick = async () => {
      try {
        const a = await api('/api/demo/snatch', 'POST');
        setAlertId(a.alertId);
        toast('Silent Snatch alert sent!');
        if (cfg.shield && cfg.shield.fake_poweroff) decoy.show();
      } catch (e) { toast(e.message || 'Snatch demo failed'); }
    };
    $('#sp-t-decoy', panel).onclick = () => {
      panel.hidden = true;
      sessionStorage.setItem('sp-decoy-preview', '1');
      decoy.show();
    };
    setInterval(() => {
      if (panel.hidden) return;
      const lv = window.__spLive || { gForce: 0, shakes: 0, lastEvent: 'Idle' };
      const st = $('#sp-lab-stats', panel);
      if (st) st.textContent = 'G-force: ' + lv.gForce + 'G · Shakes: ' + lv.shakes + '/3 · ' + lv.lastEvent;
    }, 400);
  }

  // ---------- SETTINGS + DEMO + LOGOUT ----------
  if (page.includes('settings_earthquake_center')) {
    api('/api/settings').then((s) => {
      const sb = $$('.sens-btn').find((x) => x.textContent.trim() === s.sensitivity); if (sb) sb.click();
      const rb = $$('.radius-btn').find((x) => parseInt(x.textContent, 10) === s.quake_radius_km); if (rb) rb.click();
    }).catch(() => {});
    $$('.sens-btn').forEach((b) => b.addEventListener('click', () =>
      api('/api/settings?sensitivity=' + b.textContent.trim(), 'PUT').catch(() => {})));
    $$('.radius-btn').forEach((b) => b.addEventListener('click', () => {
      const km = parseInt(b.textContent, 10);
      if (km) api('/api/settings?quake_radius_km=' + km, 'PUT').catch(() => {});
    }));
    $$('[data-theme-choice]').forEach((b) => b.addEventListener('click', () => {
      const c = b.dataset.themeChoice;
      api('/api/settings?theme=' + c[0].toUpperCase() + c.slice(1), 'PUT').catch(() => {});
    }));
    const demos = { Accident: 'accident', Quake: 'earthquake', Snatch: 'snatch' };
    $$('section[aria-label="Hackathon Demo Mode"] a').forEach((a) => {
      const key = Object.keys(demos).find((k) => a.textContent.includes(k));
      if (key) a.addEventListener('click', (e) => { e.preventDefault(); startAlert(demos[key]); });
    });
    const main = $('main');
    if (main) {
      const out = document.createElement('button');
      out.textContent = 'Log out';
      out.style.cssText = 'margin:16px auto 8px;display:block;padding:12px 28px;border-radius:999px;border:1px solid #cbd5e1;background:transparent;font-size:14px;cursor:pointer';
      out.onclick = () => { store.del('sp-token'); store.del('sp-onboarded'); sessionStorage.clear(); go('register'); };
      main.appendChild(out);
    }
  }
})();
'''

# Live location share karne wala map page (/track/<alert id>)
TRACK_HTML = r'''<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SafePulse - Live Location</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.css">
<style>
  html,body{margin:0;height:100%;font-family:system-ui,Arial,sans-serif}
  #bar{position:absolute;top:0;left:0;right:0;z-index:1000;background:#fff;padding:10px 14px;
       box-shadow:0 2px 8px rgba(0,0,0,.2);display:flex;gap:10px;align-items:center;flex-wrap:wrap}
  #status{font-weight:700;padding:3px 10px;border-radius:12px;color:#fff;background:#6b7280}
  #status.active{background:#dc2626}#status.countdown{background:#d97706}
  #meta{font-size:13px;color:#374151;flex:1}
  button,a.btn{border:0;background:#2563eb;color:#fff;padding:7px 12px;border-radius:8px;font-size:13px;text-decoration:none;cursor:pointer}
  #map{position:absolute;inset:0}
  body.embed #bar{display:none}
  .pulse{width:18px;height:18px;border-radius:50%;background:#dc2626;border:3px solid #fff;
         box-shadow:0 0 0 0 rgba(220,38,38,.7);animation:p 1.6s infinite}
  @keyframes p{70%{box-shadow:0 0 0 18px rgba(220,38,38,0)}100%{box-shadow:0 0 0 0 rgba(220,38,38,0)}}
</style></head>
<body>
<div id="bar">
  <span id="status">Loading...</span>
  <span id="meta">Live location load ho rahi hai...</span>
  <button id="recenter">Recenter</button>
  <a class="btn" id="gmaps" target="_blank" rel="noopener">Open in Google Maps</a>
</div>
<div id="map"></div>
<script src="https://cdn.jsdelivr.net/npm/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
const qs = new URLSearchParams(location.search);
const id = qs.get('id') || location.pathname.split('/').pop();
if (qs.get('embed')) document.body.classList.add('embed');

const map = L.map('map').setView([30.37, 69.34], 5);
L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png',
  {maxZoom: 19, attribution: '&copy; OpenStreetMap'}).addTo(map);
const marker = L.marker([0, 0], {icon: L.divIcon({className: '', html: '<div class="pulse"></div>', iconSize: [18, 18]})});
const accCircle = L.circle([0, 0], {radius: 0, color: '#dc2626', weight: 1, fillOpacity: .08});
const trail = L.polyline([], {color: '#dc2626', weight: 4, opacity: .7}).addTo(map);
let follow = true, placed = false, lastUpdate = null;
map.on('dragstart', () => follow = false);
document.getElementById('recenter').onclick = () => { follow = true; map.setView(marker.getLatLng(), Math.max(map.getZoom(), 15)); };

async function tick() {
  try {
    const r = await fetch('/api/track/' + encodeURIComponent(id));
    if (!r.ok) throw new Error('Alert nahi mila');
    const d = await r.json();
    if (d.location.lat == null) {
      document.getElementById('meta').textContent = d.userName + ' ki location ka intezar hai...';
      document.getElementById('status').textContent = 'WAITING GPS';
      return;
    }
    const ll = [d.location.lat, d.location.lng];
    marker.setLatLng(ll); accCircle.setLatLng(ll).setRadius(d.location.accuracy_m || 0);
    trail.setLatLngs(d.trail.map(p => [p.lat, p.lng]));
    if (!placed) {
      marker.addTo(map); accCircle.addTo(map); placed = true;
      if ((d.location.accuracy_m || 0) > 300) map.fitBounds(accCircle.getBounds(), {maxZoom: 16});  // kam sahi location: poora ilaqa dikhao
      else map.setView(ll, 17);
    }
    else if (follow) map.panTo(ll);
    const st = document.getElementById('status');
    st.textContent = {countdown: 'ALERT STARTING', active: 'EMERGENCY ACTIVE'}[d.status] || 'ENDED';
    st.className = d.status;
    document.getElementById('meta').textContent =
      d.userName + ' | ' + d.emergencyType + ' | Battery ' + (d.batteryPct == null ? '?' : d.batteryPct + '%') | +/-' + (d.location.accuracy_m || '?') + ' m';
    document.getElementById('gmaps').href = 'https://maps.google.com/?q=' + ll[0] + ',' + ll[1];
    lastUpdate = Date.now();
  } catch (e) {
    document.getElementById('meta').textContent = e.message;
  }
}
tick(); setInterval(tick, 3000);
</script></body></html>
'''

# Saari screens. Design badalna ho to us screen ke naam wali string mein badlein.
PAGES = {
    'active_alert_15s_countdown': '<!DOCTYPE html><html lang="en" class="dark"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Active Alert &amp; 15s Countdown</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes sonarPulse {\n      0% { transform: scale(0.85); opacity: 0.55; }\n      100% { transform: scale(1.35); opacity: 0; }\n    }\n    @keyframes sirenPulse {\n      0%, 100% { transform: scaleY(0.45); opacity: 0.6; }\n      50% { transform: scaleY(1); opacity: 1; }\n    }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    .animate-sonar { animation: sonarPulse 2s cubic-bezier(0.4, 0, 0.2, 1) infinite; }\n    .animate-sonar-delay { animation: sonarPulse 2s cubic-bezier(0.4, 0, 0.2, 1) 1s infinite; }\n    .siren-bar-1 { animation: sirenPulse 0.7s ease-in-out infinite; }\n    .siren-bar-2 { animation: sirenPulse 0.7s ease-in-out 0.15s infinite; }\n    .siren-bar-3 { animation: sirenPulse 0.7s ease-in-out 0.3s infinite; }\n    .animate-enter { animation: fadeSlideUp 0.32s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.32s cubic-bezier(0.2, 0, 0, 1) 80ms both; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-sonar, .animate-sonar-delay, .siren-bar-1, .siren-bar-2, .siren-bar-3, .animate-enter, .animate-enter-delay-1 { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-dark-surface text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-gradient-to-b from-brand-navy via-brand-navy-mid to-dark-sos-container flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Top Urgent Header -->\n    <header class="px-page-margin pt-[max(16px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-xs">\n      <a href="../home_protection_dashboard/code.html" aria-label="Return to Home Dashboard" class="w-10 h-10 rounded-full bg-dark-surface-container-high text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n      </a>\n      <span data-component-id="badge-error" data-component-type="badge" data-component-variant="error" role="status" class="inline-flex items-center gap-1.5 px-gutter-md py-1.5 rounded-full bg-dark-sos text-dark-on-sos shadow-md">\n        <span class="material-symbols-outlined text-body-md" aria-hidden="true">warning</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">IMPACT DETECTED · 3.4G SPIKE</span>\n      </span>\n      <button id="theme-toggle" data-component-id="button-icon-dark" data-component-type="button" data-component-variant="icon-dark" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-dark-surface-container-high text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n        <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">light_mode</span>\n      </button>\n    </header>\n\n    <!-- Main Alert Content -->\n    <main class="flex-1 px-page-margin py-gutter-sm flex flex-col justify-between gap-gutter-md">\n\n      <!-- Dramatic Countdown Stage -->\n      <section aria-label="Emergency Dispatch Countdown" class="animate-enter flex flex-col items-center gap-gutter-sm py-gutter-sm">\n        <div class="relative w-52 h-52 flex items-center justify-center">\n          <span class="absolute inset-0 rounded-full border-2 border-sos-crimson-bright/40 animate-sonar pointer-events-none" aria-hidden="true"></span>\n          <span class="absolute inset-4 rounded-full border border-sos-crimson-bright/30 animate-sonar-delay pointer-events-none" aria-hidden="true"></span>\n          <svg class="w-48 h-48 -rotate-90 relative z-10" viewBox="0 0 180 180" aria-hidden="true">\n            <circle cx="90" cy="90" r="78" fill="none" stroke="#450A0A" stroke-width="12"></circle>\n            <circle id="countdown-ring" cx="90" cy="90" r="78" fill="none" stroke="#EF4444" stroke-width="12" stroke-linecap="round" stroke-dasharray="490.09" stroke-dashoffset="98.02" class="transition-all duration-300"></circle>\n          </svg>\n          <div class="absolute inset-0 flex flex-col items-center justify-center gap-0.5 z-10">\n            <span id="countdown-seconds" class="font-display text-display-lg text-dark-on-surface-strong tabular-nums" data-design-text-token="display-lg-mobile">12s</span>\n            <span class="font-label text-label-sm text-dark-on-sos-container" data-design-text-token="label-sm">AUTO-DISPATCH</span>\n          </div>\n        </div>\n\n        <!-- Siren Waveform & Captured Coordinates -->\n        <div class="flex flex-col items-center gap-1.5">\n          <div class="inline-flex items-center gap-gutter-sm px-gutter-md py-1.5 rounded-full bg-dark-sos-container text-dark-on-sos-container shadow-sm">\n            <span class="material-symbols-outlined text-body-md" aria-hidden="true">volume_up</span>\n            <div class="flex items-center gap-1 h-4" aria-hidden="true">\n              <span class="w-1 h-3 rounded-full bg-sos-crimson-bright siren-bar-1"></span>\n              <span class="w-1 h-4 rounded-full bg-sos-crimson-bright siren-bar-2"></span>\n              <span class="w-1 h-3 rounded-full bg-sos-crimson-bright siren-bar-3"></span>\n              <span class="w-1 h-4 rounded-full bg-sos-crimson-bright siren-bar-1"></span>\n            </div>\n            <span id="siren-status-text" class="font-label text-label-sm" data-design-text-token="label-sm">Siren Beacon Active</span>\n          </div>\n          <span class="font-mono text-label-sm text-dark-on-surface-variant tabular-nums" data-design-text-token="label-sm">09:42:03 PKT · 33.7215° N, 73.0433° E</span>\n        </div>\n      </section>\n\n      <!-- Simultaneous Dispatch Tracker Card -->\n      <section aria-label="Simultaneous Dispatch Tracker" class="animate-enter-delay-1 rounded-xl bg-dark-surface-container/95 p-gutter-lg flex flex-col gap-gutter-sm shadow-lg">\n        <header class="flex items-center justify-between gap-gutter-sm">\n          <h1 class="font-title text-title-md text-dark-on-surface-strong" data-design-text-token="title-md">Simultaneous Dispatch</h1>\n          <a href="../live_tracking_responder_map/code.html" class="inline-flex items-center gap-0.5 px-gutter-sm py-1 rounded-full bg-dark-primary-container font-label text-label-sm text-dark-on-primary-container" data-design-text-token="label-sm">\n            <span>Live Map</span>\n            <span class="material-symbols-outlined text-body-md" aria-hidden="true">chevron_right</span>\n          </a>\n        </header>\n\n        <div class="flex flex-col gap-gutter-xs">\n          <!-- Police Station -->\n          <div class="rounded-lg bg-dark-surface-container-low p-gutter-md flex items-center justify-between gap-gutter-sm">\n            <div class="flex items-center gap-gutter-sm min-w-0">\n              <div class="w-9 h-9 rounded-full bg-dark-primary-container text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">local_police</span>\n              </div>\n              <div class="min-w-0">\n                <p class="font-label text-label-lg text-dark-on-surface-strong truncate" data-design-text-token="label-lg">Police Station (15)</p>\n                <p class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Kohsar PS · 0.8 km away</p>\n              </div>\n            </div>\n            <span class="shrink-0 px-gutter-sm py-1 rounded-full bg-dark-safe-container text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">Connected</span>\n          </div>\n\n          <!-- Rescue 1122 Ambulance -->\n          <div class="rounded-lg bg-dark-surface-container-low p-gutter-md flex items-center justify-between gap-gutter-sm">\n            <div class="flex items-center gap-gutter-sm min-w-0">\n              <div class="w-9 h-9 rounded-full bg-dark-sos-container text-dark-on-sos-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">ambulance</span>\n              </div>\n              <div class="min-w-0">\n                <p class="font-label text-label-lg text-dark-on-surface-strong truncate" data-design-text-token="label-lg">Rescue 1122 EMS</p>\n                <p class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Medical ID + GPS Payload</p>\n              </div>\n            </div>\n            <span class="shrink-0 px-gutter-sm py-1 rounded-full bg-dark-warning-container text-dark-on-warning-container font-label text-label-sm" data-design-text-token="label-sm">Sending SMS</span>\n          </div>\n\n          <!-- Family Contacts -->\n          <div class="rounded-lg bg-dark-surface-container-low p-gutter-md flex items-center justify-between gap-gutter-sm">\n            <div class="flex items-center gap-gutter-sm min-w-0">\n              <div class="w-9 h-9 rounded-full bg-dark-primary-container text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">contacts</span>\n              </div>\n              <div class="min-w-0">\n                <p class="font-label text-label-lg text-dark-on-surface-strong truncate" data-design-text-token="label-lg">Family Contacts (3)</p>\n                <p class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Amina, Bilal, Dr. Nadia</p>\n              </div>\n            </div>\n            <span class="shrink-0 px-gutter-sm py-1 rounded-full bg-dark-primary-container text-dark-on-primary-container font-label text-label-sm" data-design-text-token="label-sm">Pending</span>\n          </div>\n        </div>\n      </section>\n\n      <!-- Bottom Dock: Slide/Tap Cancel + Quick Actions -->\n      <section aria-label="Cancel Emergency Alert" class="animate-enter-delay-1 pb-[max(12px,env(safe-area-inset-bottom))] flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" role="button" class="flex-1 min-w-0 min-h-[56px] px-gutter-sm rounded-full bg-light-surface-container text-light-on-surface-strong inline-flex items-center justify-between gap-gutter-xs shadow-lg transition-transform duration-state-change active:scale-[0.98]">\n          <span class="w-10 h-10 rounded-full bg-light-safe text-light-on-safe inline-flex items-center justify-center shrink-0">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">verified_user</span>\n          </span>\n          <span class="font-label text-label-lg whitespace-nowrap truncate" data-design-text-token="label-lg">I AM SAFE · CANCEL</span>\n          <span class="material-symbols-outlined text-title-md text-light-on-surface-variant shrink-0" aria-hidden="true">double_arrow</span>\n        </a>\n        <button type="button" onclick="const s = document.getElementById(&#39;siren-status-text&#39;); const muted = this.getAttribute(&#39;aria-pressed&#39;) === &#39;true&#39;; this.setAttribute(&#39;aria-pressed&#39;, String(!muted)); if(s) s.textContent = !muted ? &#39;Siren Muted&#39; : &#39;Siren Beacon Active&#39;;" aria-pressed="false" aria-label="Mute Siren" class="w-14 h-14 rounded-full bg-dark-surface-container-high text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-md transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-headline-md" aria-hidden="true">volume_off</span>\n        </button>\n        <a href="tel:15" aria-label="Call Police 15" class="w-14 h-14 rounded-full bg-gradient-to-b from-sos-crimson to-light-on-sos-container text-light-on-sos ring-2 ring-sos-crimson/40 inline-flex items-center justify-center shrink-0 shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_8px_18px_rgba(220,38,38,0.35)] transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-headline-md" aria-hidden="true">call</span>\n        </a>\n      </section>\n    </main>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      function applyTheme(mode) {\n        if (mode === \'light\') {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        } else {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        }\n      }\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      const secEl = document.getElementById(\'countdown-seconds\');\n      const ringEl = document.getElementById(\'countdown-ring\');\n      const total = 15;\n      let current = 12;\n      const circumference = 490.09;\n      setInterval(function () {\n        current = current > 1 ? current - 1 : 15;\n        if (secEl) secEl.textContent = current + \'s\';\n        if (ringEl) {\n          const offset = circumference * (1 - current / total);\n          ringEl.setAttribute(\'stroke-dashoffset\', offset.toFixed(2));\n        }\n      }, 1000);\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'anti_snatch_power_off_shield': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Anti-Snatch &amp; Power-Off Shield</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    @keyframes spinSlow {\n      from { transform: rotate(0deg); }\n      to { transform: rotate(360deg); }\n    }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 70ms both; }\n    .animate-enter-delay-2 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 140ms both; }\n    .animate-spin-slow { animation: spinSlow 2.4s linear infinite; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-enter, .animate-enter-delay-1, .animate-enter-delay-2, .animate-spin-slow { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <h1 class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">Anti-Snatch Shield</h1>\n          <span id="shield-count-pill" class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start leading-none" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            <span id="shield-count-text">4 / 4 Armed</span>\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Protection alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Main Content -->\n    <main class="flex-1 px-page-margin pt-gutter-sm pb-32 flex flex-col gap-gutter-md">\n\n      <!-- Deep Navy Gradient Hero Security Score Card -->\n      <section aria-label="Shield Security Score" class="animate-enter relative overflow-hidden rounded-xl bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary p-gutter-lg flex items-center gap-gutter-lg shadow-lg">\n        <!-- Donut Gauge -->\n        <div class="relative w-24 h-24 flex items-center justify-center shrink-0">\n          <svg class="w-24 h-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">\n            <circle cx="48" cy="48" r="38" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="8"></circle>\n            <circle id="shield-score-ring" cx="48" cy="48" r="38" fill="none" stroke="#16A34A" stroke-width="8" stroke-linecap="round" stroke-dasharray="238.76" stroke-dashoffset="19.10" class="transition-all duration-300"></circle>\n          </svg>\n          <div class="absolute inset-0 flex flex-col items-center justify-center">\n            <span id="shield-score-pct" class="font-mono text-headline-md text-light-on-primary leading-none tabular-nums" data-design-text-token="headline-md">92%</span>\n            <span class="font-label text-label-sm text-dark-primary leading-none mt-0.5" data-design-text-token="label-sm">Shielded</span>\n          </div>\n        </div>\n\n        <div class="flex flex-col gap-1.5 min-w-0 flex-1">\n          <div class="flex items-center gap-1.5 flex-wrap">\n            <span class="px-2 py-0.5 rounded-full bg-dark-safe-container text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">Stealth Active</span>\n            <span class="px-2 py-0.5 rounded-full bg-dark-surface-container-high/80 text-dark-on-surface-strong font-mono text-label-sm" data-design-text-token="label-sm">ACTION_SHUTDOWN</span>\n          </div>\n          <h2 class="font-title text-title-md text-light-on-primary leading-snug" data-design-text-token="title-md">Decoy &amp; Theft Guard</h2>\n          <p class="font-body text-body-sm text-dark-on-surface-variant leading-snug" data-design-text-token="body-sm">\n            Blocks unauthorized power-off and streams 15s GPS beacons if snatched.\n          </p>\n        </div>\n      </section>\n\n      <!-- 4 Elevated Tactile Protection Cards (No Hairline Dividers) -->\n      <section aria-label="Protection Sensors" class="animate-enter-delay-1 flex flex-col gap-gutter-sm">\n        <!-- Card 1 -->\n        <div class="shield-card rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-11 h-11 rounded-full bg-light-sos-container dark:bg-dark-sos-container text-light-on-sos-container dark:text-dark-on-sos-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">vibration</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <div class="flex items-center gap-gutter-xs flex-wrap">\n                <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Snatch-Jerk</span>\n                <span class="shield-badge px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">ARMED</span>\n              </div>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Detects &gt;3.2G pull &amp; rapid flee</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Toggle Snatch-Jerk and Speed-Spike" class="shield-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Card 2 -->\n        <div class="shield-card rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-11 h-11 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">bluetooth_searching</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <div class="flex items-center gap-gutter-xs flex-wrap">\n                <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Bluetooth Guard</span>\n                <span class="shield-badge px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">ARMED</span>\n              </div>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Alerts if watch separates &gt;12m</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Toggle Bluetooth Disconnect Alert" class="shield-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Card 3 -->\n        <div class="shield-card rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-11 h-11 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">power_settings_new</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <div class="flex items-center gap-gutter-xs flex-wrap">\n                <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Fake Power-Off Decoy</span>\n                <span class="shield-badge px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">ARMED</span>\n              </div>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Shows pitch-black shutdown while SOS runs</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Toggle Fake Power-Off Decoy" class="shield-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Card 4 -->\n        <div class="shield-card rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-11 h-11 rounded-full bg-light-warning-container dark:bg-dark-warning-container text-light-on-warning-container dark:text-dark-on-warning-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">cell_tower</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <div class="flex items-center gap-gutter-xs flex-wrap">\n                <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Last-Gasp Power Ping</span>\n                <span class="shield-badge px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">ARMED</span>\n              </div>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Fires GPS + cell tower SMS on hard power cut</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Toggle Last-Gasp Power Ping" class="shield-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n      </section>\n\n      <!-- Side-by-Side Decoy Preview Widget -->\n      <section aria-label="Decoy Mode Preview" class="animate-enter-delay-2 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md shadow-sm flex items-center gap-gutter-md">\n        <!-- Mini Pitch-Black Phone Preview -->\n        <div class="w-24 h-36 rounded-lg bg-dark-surface border-2 border-dark-outline-variant p-2 flex flex-col items-center justify-center gap-2 shrink-0 shadow-md">\n          <div class="w-7 h-7 rounded-full border-2 border-dark-outline border-t-dark-on-surface-strong animate-spin-slow" aria-hidden="true"></div>\n          <span class="font-label text-label-sm text-dark-on-surface-strong text-center leading-tight" data-design-text-token="label-sm">Shutting Down...</span>\n        </div>\n\n        <!-- Live Telemetry Description -->\n        <div class="flex flex-col gap-gutter-sm min-w-0 flex-1">\n          <span class="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            Background GPS Streaming\n          </span>\n          <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant leading-snug" data-design-text-token="body-sm">\n            Thief sees a powered-off screen while PulseShield silently transmits live 15s coordinates to police &amp; family.\n          </p>\n          <div class="flex items-center gap-gutter-xs">\n            <span class="px-2 py-0.5 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high font-mono text-label-sm text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-sm">15s Beacon</span>\n            <span class="px-2 py-0.5 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high font-mono text-label-sm text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-sm">PIN Exit</span>\n          </div>\n        </div>\n      </section>\n\n      <!-- Bottom Action Card: Test Decoy + Emergency Lock PIN Pill Input -->\n      <section aria-label="Decoy Test and Emergency PIN" class="animate-enter-delay-2 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-lg shadow-sm flex flex-col gap-gutter-md">\n        <div class="flex flex-col gap-1">\n          <label for="emergency-pin" class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Emergency Lock PIN</label>\n          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Required to exit Fake Power-Off Decoy screen.</span>\n        </div>\n\n        <div class="flex items-center gap-gutter-sm">\n          <div class="relative flex-1">\n            <span class="material-symbols-outlined text-title-md text-light-on-surface-variant dark:text-dark-on-surface-variant absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true">lock</span>\n            <input id="emergency-pin" type="password" inputmode="numeric" maxlength="6" value="4829" placeholder="Enter 4–6 digit PIN" class="w-full min-h-[52px] pl-11 pr-4 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong border-0 font-mono text-mono-md focus:ring-2 focus:ring-light-primary dark:focus:ring-dark-primary">\n          </div>\n          <button id="save-pin-btn" type="button" class="min-h-[52px] px-gutter-lg rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-lg shrink-0 shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_8px_18px_rgba(11,27,59,0.28)] transition-transform duration-state-change active:scale-95">\n            Save\n          </button>\n        </div>\n        <p id="pin-status" hidden class="font-label text-label-sm text-light-safe dark:text-dark-on-safe-container" data-design-text-token="label-sm">Emergency Lock PIN updated.</p>\n\n        <button id="test-decoy-btn" type="button" class="min-h-[52px] w-full px-gutter-xl rounded-full bg-gradient-to-b from-sos-crimson to-light-on-sos-container text-light-on-sos inline-flex items-center justify-center gap-gutter-sm shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_8px_18px_rgba(220,38,38,0.3)] transition-transform duration-state-change active:scale-[0.98]">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">visibility_off</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">Test Decoy Screen</span>\n        </button>\n      </section>\n    </main>\n\n    <!-- Floating Rounded Pill Bottom Navigation -->\n    <nav aria-label="Primary Navigation" class="fixed bottom-3 left-1/2 -translate-x-1/2 w-[calc(100%-32px)] max-w-[358px] md:max-w-[480px] z-30 rounded-full bg-light-surface-container/95 dark:bg-dark-surface-container/95 px-gutter-sm py-1.5 shadow-[0_10px_30px_rgba(11,27,59,0.14)] dark:shadow-[0_10px_30px_rgba(0,0,0,0.45)] grid grid-cols-5 gap-1">\n      <a href="../home_protection_dashboard/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">home</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Home</span>\n      </a>\n      <a href="../live_tracking_responder_map/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">map</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Map</span>\n      </a>\n      <a href="../emergency_contacts_medical_id/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">group</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Contacts</span>\n      </a>\n      <a href="../anti_snatch_power_off_shield/code.html" aria-current="page" class="min-h-[44px] rounded-full bg-brand-navy text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong flex flex-col items-center justify-center gap-0.5 shadow-sm">\n        <span class="material-symbols-outlined text-title-md" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">security</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Shield</span>\n      </a>\n      <a href="../settings_earthquake_center/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">settings</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Settings</span>\n      </a>\n    </nav>\n\n    <!-- Full-Screen Decoy Overlay -->\n    <div id="decoy-overlay" hidden class="fixed inset-0 z-50 bg-dark-surface text-dark-on-surface-strong flex flex-col items-center justify-center p-gutter-xl gap-gutter-lg">\n      <div class="w-14 h-14 rounded-full border-4 border-dark-outline border-t-dark-on-surface-strong animate-spin-slow" aria-hidden="true"></div>\n      <p class="font-headline text-headline-md text-center" data-design-text-token="headline-md">Shutting Down...</p>\n      <p class="font-body text-body-sm text-dark-on-surface-variant text-center max-w-xs" data-design-text-token="body-sm">\n        Decoy simulation active. Background GPS beacon running silently.\n      </p>\n      <button id="exit-decoy-btn" type="button" class="mt-4 min-h-[48px] px-gutter-xl rounded-full bg-dark-surface-container-high border border-dark-outline text-dark-on-surface-strong font-label text-label-lg transition-transform duration-state-change active:scale-95">\n        Exit Decoy Preview\n      </button>\n    </div>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      const shieldToggles = document.querySelectorAll(\'.shield-toggle\');\n      const countText = document.getElementById(\'shield-count-text\');\n      const scorePct = document.getElementById(\'shield-score-pct\');\n      const scoreRing = document.getElementById(\'shield-score-ring\');\n      const decoyOverlay = document.getElementById(\'decoy-overlay\');\n      const testDecoyBtn = document.getElementById(\'test-decoy-btn\');\n      const exitDecoyBtn = document.getElementById(\'exit-decoy-btn\');\n      const savePinBtn = document.getElementById(\'save-pin-btn\');\n      const pinStatus = document.getElementById(\'pin-status\');\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      function updateScore() {\n        const active = Array.from(shieldToggles).filter(t => t.getAttribute(\'aria-checked\') === \'true\').length;\n        const pct = Math.round((active / shieldToggles.length) * 92);\n        if (countText) countText.textContent = active + \' / 4 Armed\';\n        if (scorePct) scorePct.textContent = pct + \'%\';\n        if (scoreRing) {\n          const c = 238.76;\n          scoreRing.style.strokeDashoffset = String(c - (pct / 100) * c);\n        }\n      }\n\n      shieldToggles.forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          const isChecked = btn.getAttribute(\'aria-checked\') === \'true\';\n          const card = btn.closest(\'.shield-card\');\n          const badge = card ? card.querySelector(\'.shield-badge\') : null;\n          const dot = btn.querySelector(\'.toggle-dot\');\n          btn.setAttribute(\'aria-checked\', String(!isChecked));\n          if (isChecked) {\n            btn.classList.remove(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.add(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (dot) {\n              dot.classList.remove(\'bg-safe-emerald\');\n              dot.classList.add(\'bg-light-outline\', \'dark:bg-dark-outline\');\n            }\n            if (badge) {\n              badge.classList.remove(\'bg-light-safe-container\', \'dark:bg-dark-safe-container\', \'text-light-on-safe-container\', \'dark:text-dark-on-safe-container\');\n              badge.classList.add(\'bg-light-surface-container-low\', \'dark:bg-dark-surface-container-high\', \'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n              badge.textContent = \'PAUSED\';\n            }\n          } else {\n            btn.classList.add(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.remove(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (dot) {\n              dot.classList.add(\'bg-safe-emerald\');\n              dot.classList.remove(\'bg-light-outline\', \'dark:bg-dark-outline\');\n            }\n            if (badge) {\n              badge.classList.add(\'bg-light-safe-container\', \'dark:bg-dark-safe-container\', \'text-light-on-safe-container\', \'dark:text-dark-on-safe-container\');\n              badge.classList.remove(\'bg-light-surface-container-low\', \'dark:bg-dark-surface-container-high\', \'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n              badge.textContent = \'ARMED\';\n            }\n          }\n          updateScore();\n        });\n      });\n\n      if (testDecoyBtn && decoyOverlay) {\n        testDecoyBtn.addEventListener(\'click\', function () { decoyOverlay.removeAttribute(\'hidden\'); });\n      }\n      if (exitDecoyBtn && decoyOverlay) {\n        exitDecoyBtn.addEventListener(\'click\', function () { decoyOverlay.setAttribute(\'hidden\', \'\'); });\n      }\n      if (savePinBtn && pinStatus) {\n        savePinBtn.addEventListener(\'click\', function () {\n          pinStatus.removeAttribute(\'hidden\');\n          setTimeout(function () { pinStatus.setAttribute(\'hidden\', \'\'); }, 2200);\n        });\n      }\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'emergency_contacts_medical_id': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Emergency Contacts &amp; Medical ID</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 70ms both; }\n    .animate-enter-delay-2 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 140ms both; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-enter, .animate-enter-delay-1, .animate-enter-delay-2 { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <h1 class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">Contacts &amp; Medical ID</h1>\n          <span id="contacts-count-badge" class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start leading-none" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            <span id="contacts-count-text">3 Trusted · O+</span>\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Protection alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Main Content -->\n    <main class="flex-1 px-page-margin pt-gutter-sm pb-32 flex flex-col gap-gutter-md">\n\n      <!-- Digital Medical ID Hero Card (Credit-Card Style Deep Navy Gradient) -->\n      <section aria-label="Digital Medical ID" class="animate-enter relative overflow-hidden rounded-xl bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary p-gutter-lg flex flex-col gap-gutter-md shadow-lg">\n        <div class="flex items-start justify-between gap-gutter-md">\n          <div class="flex flex-col gap-1">\n            <span class="font-label text-label-sm text-dark-primary uppercase tracking-wider" data-design-text-token="label-sm">Emergency Medical ID</span>\n            <h2 class="font-headline text-headline-md text-light-on-primary leading-tight" data-design-text-token="headline-md">Ayesha Khan</h2>\n            <span class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Islamabad · Verified Responder Card</span>\n          </div>\n\n          <!-- Inline SVG Emergency QR Preview -->\n          <div class="w-14 h-14 rounded-lg bg-light-surface-container p-1.5 shrink-0 shadow-md flex items-center justify-center" aria-label="Emergency Medical QR Code">\n            <svg class="w-full h-full" viewBox="0 0 36 36" fill="none" aria-hidden="true">\n              <rect x="2" y="2" width="10" height="10" rx="1.5" stroke="#0B1B3B" stroke-width="2.5"></rect>\n              <rect x="5.5" y="5.5" width="3" height="3" fill="#0B1B3B"></rect>\n              <rect x="24" y="2" width="10" height="10" rx="1.5" stroke="#0B1B3B" stroke-width="2.5"></rect>\n              <rect x="27.5" y="5.5" width="3" height="3" fill="#0B1B3B"></rect>\n              <rect x="2" y="24" width="10" height="10" rx="1.5" stroke="#0B1B3B" stroke-width="2.5"></rect>\n              <rect x="5.5" y="27.5" width="3" height="3" fill="#0B1B3B"></rect>\n              <rect x="16" y="4" width="4" height="4" fill="#DC2626"></rect>\n              <rect x="16" y="12" width="4" height="4" fill="#0B1B3B"></rect>\n              <rect x="16" y="20" width="6" height="4" fill="#0B1B3B"></rect>\n              <rect x="26" y="16" width="8" height="4" fill="#0B1B3B"></rect>\n              <rect x="24" y="26" width="4" height="8" fill="#0B1B3B"></rect>\n              <rect x="30" y="26" width="4" height="4" fill="#DC2626"></rect>\n            </svg>\n          </div>\n        </div>\n\n        <!-- 4 Medical Data Chips -->\n        <div class="grid grid-cols-2 gap-gutter-sm">\n          <div class="rounded-lg bg-dark-surface-container-high/80 p-gutter-sm flex items-center justify-between">\n            <div class="flex flex-col">\n              <span class="font-label text-label-sm text-dark-on-surface-variant" data-design-text-token="label-sm">Blood Type</span>\n              <span class="font-title text-title-md text-light-on-primary" data-design-text-token="title-md">O+ Positive</span>\n            </div>\n            <span class="px-2 py-0.5 rounded-full bg-sos-crimson text-light-on-sos font-mono text-label-sm" data-design-text-token="label-sm">O+</span>\n          </div>\n\n          <div class="rounded-lg bg-dark-surface-container-high/80 p-gutter-sm flex flex-col">\n            <span class="font-label text-label-sm text-dark-on-surface-variant" data-design-text-token="label-sm">Allergies</span>\n            <span class="font-title text-title-md text-light-on-primary" data-design-text-token="title-md">Penicillin</span>\n          </div>\n\n          <div class="rounded-lg bg-dark-surface-container-high/80 p-gutter-sm flex flex-col">\n            <span class="font-label text-label-sm text-dark-on-surface-variant" data-design-text-token="label-sm">Conditions</span>\n            <span class="font-title text-title-md text-light-on-primary" data-design-text-token="title-md">Mild Asthma</span>\n          </div>\n\n          <div class="rounded-lg bg-dark-surface-container-high/80 p-gutter-sm flex flex-col">\n            <span class="font-label text-label-sm text-dark-on-surface-variant" data-design-text-token="label-sm">Organ Donor</span>\n            <span class="font-title text-title-md text-dark-on-safe-container" data-design-text-token="title-md">Registered</span>\n          </div>\n        </div>\n      </section>\n\n      <!-- Trusted Contacts List (Separate Elevated Cards) -->\n      <section aria-label="Trusted Contacts" class="animate-enter-delay-1 flex flex-col gap-gutter-sm">\n        <div class="flex items-center justify-between px-1">\n          <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Trusted Circle</h2>\n          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">Auto-notified on SOS</span>\n        </div>\n\n        <div id="contacts-list" class="flex flex-col gap-gutter-sm">\n          <!-- Contact 1 -->\n          <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-sm shadow-sm">\n            <div class="flex items-center gap-gutter-md min-w-0">\n              <div class="w-11 h-11 rounded-full bg-brand-navy dark:bg-brand-navy-mid text-light-on-primary flex items-center justify-center shrink-0 font-title text-title-md">\n                AK\n              </div>\n              <div class="flex flex-col gap-0.5 min-w-0">\n                <div class="flex items-center gap-gutter-xs flex-wrap">\n                  <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Amir Khan</span>\n                  <span class="px-2 py-0.5 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container font-label text-label-sm" data-design-text-token="label-sm">Spouse</span>\n                </div>\n                <span class="font-mono text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">+92 300 555 0142 · SMS</span>\n              </div>\n            </div>\n            <div class="flex items-center gap-gutter-xs shrink-0">\n              <a href="tel:+923005550142" aria-label="Call Amir Khan" class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">call</span>\n              </a>\n            </div>\n          </div>\n\n          <!-- Contact 2 -->\n          <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-sm shadow-sm">\n            <div class="flex items-center gap-gutter-md min-w-0">\n              <div class="w-11 h-11 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0 font-title text-title-md">\n                ZK\n              </div>\n              <div class="flex flex-col gap-0.5 min-w-0">\n                <div class="flex items-center gap-gutter-xs flex-wrap">\n                  <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Zainab Tariq</span>\n                  <span class="px-2 py-0.5 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container font-label text-label-sm" data-design-text-token="label-sm">Sister</span>\n                </div>\n                <span class="font-mono text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">+92 321 555 0198 · Live Map</span>\n              </div>\n            </div>\n            <div class="flex items-center gap-gutter-xs shrink-0">\n              <a href="tel:+923215550198" aria-label="Call Zainab Tariq" class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">call</span>\n              </a>\n            </div>\n          </div>\n\n          <!-- Contact 3 -->\n          <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-sm shadow-sm">\n            <div class="flex items-center gap-gutter-md min-w-0">\n              <div class="w-11 h-11 rounded-full bg-light-sos-container dark:bg-dark-sos-container text-light-on-sos-container dark:text-dark-on-sos-container flex items-center justify-center shrink-0 font-title text-title-md">\n                Dr\n              </div>\n              <div class="flex flex-col gap-0.5 min-w-0">\n                <div class="flex items-center gap-gutter-xs flex-wrap">\n                  <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Dr. Bilal Ahmed</span>\n                  <span class="px-2 py-0.5 rounded-full bg-light-sos-container dark:bg-dark-sos-container text-light-on-sos-container dark:text-dark-on-sos-container font-label text-label-sm" data-design-text-token="label-sm">Doctor</span>\n                </div>\n                <span class="font-mono text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">+92 333 555 0114 · Medical ID</span>\n              </div>\n            </div>\n            <div class="flex items-center gap-gutter-xs shrink-0">\n              <a href="tel:+923335550114" aria-label="Call Dr. Bilal Ahmed" class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">call</span>\n              </a>\n            </div>\n          </div>\n        </div>\n\n        <!-- Full-Width Add Trusted Contact Pill Button -->\n        <button id="open-add-modal-btn" type="button" class="min-h-[52px] w-full px-gutter-xl rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary inline-flex items-center justify-center gap-gutter-sm shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_8px_18px_rgba(11,27,59,0.28)] transition-transform duration-state-change active:scale-[0.98]">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">person_add</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">+ Add Trusted Contact</span>\n        </button>\n      </section>\n\n      <section aria-label="Emergency Services" class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md shadow-sm flex flex-col gap-gutter-sm">\n        <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong">Emergency Services</h2>\n        <div class="flex items-center justify-between gap-3 rounded-lg bg-light-surface-container-low dark:bg-dark-surface-container-high p-gutter-sm">\n          <span class="font-label text-body-md text-light-on-surface-strong dark:text-dark-on-surface-strong">Police</span>\n          <span class="font-mono text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">15 · Nearest station</span>\n        </div>\n        <div class="flex items-center justify-between gap-3 rounded-lg bg-light-surface-container-low dark:bg-dark-surface-container-high p-gutter-sm">\n          <span class="font-label text-body-md text-light-on-surface-strong dark:text-dark-on-surface-strong">Ambulance</span>\n          <span class="font-mono text-body-md text-light-on-surface-variant dark:text-dark-on-surface-variant">Rescue 1122</span>\n        </div>\n      </section>\n\n      <!-- Test Alert SMS Preview Card -->\n      <section aria-label="Send Test Alert SMS" class="animate-enter-delay-2 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-lg shadow-sm flex flex-col gap-gutter-sm">\n        <div class="flex items-center justify-between gap-gutter-sm">\n          <div class="flex items-center gap-gutter-xs">\n            <span class="material-symbols-outlined text-title-md text-light-primary dark:text-dark-primary" aria-hidden="true">sms</span>\n            <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Send Test Alert SMS</h2>\n          </div>\n          <button id="send-test-sms-btn" type="button" class="min-h-[44px] px-gutter-md rounded-full bg-gradient-to-b from-light-safe to-light-on-safe-container text-light-on-safe font-label text-label-sm shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_6px_14px_rgba(21,128,61,0.28)] transition-transform duration-state-change active:scale-95">\n            Send Test\n          </button>\n        </div>\n\n        <div class="rounded-lg bg-light-surface-container-low dark:bg-dark-surface-container-high p-gutter-md">\n          <p class="font-mono text-body-sm text-light-on-surface dark:text-dark-on-surface leading-relaxed" data-design-text-token="body-sm">\n            “SOS! Ayesha needs help at 33.7294° N, 73.0931° E (F-6 Markaz). Blood: O+. Battery: 84%.”\n          </p>\n        </div>\n        <p id="sms-sent-toast" hidden class="font-label text-label-sm text-light-safe dark:text-dark-on-safe-container" data-design-text-token="label-sm">\n          Test SMS queued to 3 trusted contacts (no emergency dispatched).\n        </p>\n      </section>\n    </main>\n\n    <!-- Add Contact Pill-Input Modal -->\n    <div id="add-contact-modal" hidden class="fixed inset-0 z-50 bg-brand-navy/60 flex items-end sm:items-center justify-center p-page-margin">\n      <div class="w-full max-w-md rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-lg shadow-xl flex flex-col gap-gutter-md">\n        <div class="flex items-center justify-between">\n          <h3 class="font-headline text-headline-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="headline-md">Add Trusted Contact</h3>\n          <button id="close-add-modal-btn" type="button" aria-label="Close modal" class="w-10 h-10 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">close</span>\n          </button>\n        </div>\n\n        <form id="add-contact-form" class="flex flex-col gap-gutter-sm" novalidate>\n          <div>\n            <label for="contact-name" class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-1">Full Name</label>\n            <input id="contact-name" type="text" placeholder="e.g. Tariq Mahmood" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong border-0 font-body text-body-md focus:ring-2 focus:ring-light-primary dark:focus:ring-dark-primary">\n          </div>\n          <div>\n            <label for="contact-phone" class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-1">Phone Number</label>\n            <input id="contact-phone" type="tel" placeholder="+92 300 000 0000" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong border-0 font-mono text-mono-md focus:ring-2 focus:ring-light-primary dark:focus:ring-dark-primary">\n          </div>\n          <div>\n            <label for="contact-relation" class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant block mb-1">Relationship</label>\n            <input id="contact-relation" type="text" placeholder="e.g. Brother" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong border-0 font-body text-body-md focus:ring-2 focus:ring-light-primary dark:focus:ring-dark-primary">\n          </div>\n          <p id="modal-error" hidden class="font-label text-label-sm text-light-sos dark:text-sos-crimson-bright" data-design-text-token="label-sm">Please enter both a valid name and phone number.</p>\n          <button type="submit" class="mt-1 min-h-[52px] w-full rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-lg shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_8px_18px_rgba(11,27,59,0.28)]">\n            Save Contact\n          </button>\n        </form>\n      </div>\n    </div>\n\n    <!-- Floating Rounded Pill Bottom Navigation -->\n    <nav aria-label="Primary Navigation" class="fixed bottom-3 left-1/2 -translate-x-1/2 w-[calc(100%-32px)] max-w-[358px] md:max-w-[480px] z-30 rounded-full bg-light-surface-container/95 dark:bg-dark-surface-container/95 px-gutter-sm py-1.5 shadow-[0_10px_30px_rgba(11,27,59,0.14)] dark:shadow-[0_10px_30px_rgba(0,0,0,0.45)] grid grid-cols-5 gap-1">\n      <a href="../home_protection_dashboard/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">home</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Home</span>\n      </a>\n      <a href="../live_tracking_responder_map/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">map</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Map</span>\n      </a>\n      <a href="../emergency_contacts_medical_id/code.html" aria-current="page" class="min-h-[44px] rounded-full bg-brand-navy text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong flex flex-col items-center justify-center gap-0.5 shadow-sm">\n        <span class="material-symbols-outlined text-title-md" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">group</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Contacts</span>\n      </a>\n      <a href="../anti_snatch_power_off_shield/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">security</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Shield</span>\n      </a>\n      <a href="../settings_earthquake_center/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">settings</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Settings</span>\n      </a>\n    </nav>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      const openModalBtn = document.getElementById(\'open-add-modal-btn\');\n      const closeModalBtn = document.getElementById(\'close-add-modal-btn\');\n      const modal = document.getElementById(\'add-contact-modal\');\n      const form = document.getElementById(\'add-contact-form\');\n      const modalError = document.getElementById(\'modal-error\');\n      const contactsList = document.getElementById(\'contacts-list\');\n      const countText = document.getElementById(\'contacts-count-text\');\n      const testSmsBtn = document.getElementById(\'send-test-sms-btn\');\n      const smsToast = document.getElementById(\'sms-sent-toast\');\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      if (openModalBtn && modal) {\n        openModalBtn.addEventListener(\'click\', function () {\n          if (modalError) modalError.setAttribute(\'hidden\', \'\');\n          modal.removeAttribute(\'hidden\');\n        });\n      }\n      if (closeModalBtn && modal) {\n        closeModalBtn.addEventListener(\'click\', function () { modal.setAttribute(\'hidden\', \'\'); });\n      }\n\n      if (form && contactsList) {\n        form.addEventListener(\'submit\', function (e) {\n          e.preventDefault();\n          const nameInput = document.getElementById(\'contact-name\');\n          const phoneInput = document.getElementById(\'contact-phone\');\n          const relInput = document.getElementById(\'contact-relation\');\n          const name = nameInput ? nameInput.value.trim() : \'\';\n          const phone = phoneInput ? phoneInput.value.trim() : \'\';\n          const rel = relInput && relInput.value.trim() ? relInput.value.trim() : \'Trusted\';\n\n          if (!name || phone.length < 7) {\n            if (modalError) modalError.removeAttribute(\'hidden\');\n            if (nameInput && !name) nameInput.classList.add(\'ring-2\', \'ring-sos-crimson\');\n            if (phoneInput && phone.length < 7) phoneInput.classList.add(\'ring-2\', \'ring-sos-crimson\');\n            return;\n          }\n\n          if (modalError) modalError.setAttribute(\'hidden\', \'\');\n          const initials = name.split(\' \').map(w => w[0]).join(\'\').slice(0, 2).toUpperCase();\n          const card = document.createElement(\'div\');\n          card.className = \'rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-sm shadow-sm\';\n          card.innerHTML =\n            \'<div class="flex items-center gap-gutter-md min-w-0">\' +\n              \'<div class="w-11 h-11 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0 font-title text-title-md">\' + initials + \'</div>\' +\n              \'<div class="flex flex-col gap-0.5 min-w-0">\' +\n                \'<div class="flex items-center gap-gutter-xs flex-wrap">\' +\n                  \'<span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug">\' + name + \'</span>\' +\n                  \'<span class="px-2 py-0.5 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container font-label text-label-sm">\' + rel + \'</span>\' +\n                \'</div>\' +\n                \'<span class="font-mono text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant">\' + phone + \' · SMS + Live Map</span>\' +\n              \'</div>\' +\n            \'</div>\' +\n            \'<a href="tel:\' + phone + \'" aria-label="Call \' + name + \'" class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container inline-flex items-center justify-center shrink-0">\' +\n              \'<span class="material-symbols-outlined text-title-md" aria-hidden="true">call</span>\' +\n            \'</a>\';\n          contactsList.appendChild(card);\n          if (countText) countText.textContent = contactsList.children.length + \' Trusted · O+\';\n          form.reset();\n          if (modal) modal.setAttribute(\'hidden\', \'\');\n        });\n      }\n\n      if (testSmsBtn && smsToast) {\n        testSmsBtn.addEventListener(\'click\', function () {\n          smsToast.removeAttribute(\'hidden\');\n          setTimeout(function () { smsToast.setAttribute(\'hidden\', \'\'); }, 2600);\n        });\n      }\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'emergency_onboarding_permissions': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Emergency Onboarding &amp; Permissions</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 80ms both; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-enter, .animate-enter-delay-1 { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <h1 class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">Protection Setup</h1>\n          <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant leading-none" data-design-text-token="body-sm">4 core permissions</span>\n        </div>\n      </div>\n\n      <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n        <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n      </button>\n    </header>\n\n    <!-- Main Onboarding Content -->\n    <main class="flex-1 px-page-margin py-gutter-md pb-[max(24px,env(safe-area-inset-bottom))] flex flex-col gap-gutter-md">\n\n      <!-- Readiness Ring Card (Deep Navy Gradient) -->\n      <section aria-label="Shield Readiness" class="animate-enter rounded-xl bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary p-gutter-lg flex items-center gap-gutter-lg shadow-lg">\n        <div class="relative w-20 h-20 flex items-center justify-center shrink-0">\n          <svg class="w-20 h-20 -rotate-90" viewBox="0 0 88 88" aria-hidden="true">\n            <circle cx="44" cy="44" r="36" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="8"></circle>\n            <circle id="readiness-ring" cx="44" cy="44" r="36" fill="none" stroke="#16A34A" stroke-width="8" stroke-linecap="round" stroke-dasharray="226.19" stroke-dashoffset="56.55" class="transition-all duration-300"></circle>\n          </svg>\n          <span id="readiness-pct" class="absolute font-mono text-title-md text-light-on-primary tabular-nums" data-design-text-token="title-md">75%</span>\n        </div>\n        <div class="flex flex-col gap-1 min-w-0 flex-1">\n          <div class="flex items-center justify-between gap-gutter-xs">\n            <span id="readiness-badge" class="px-gutter-sm py-0.5 rounded-full bg-dark-safe-container text-dark-on-safe-container font-label text-label-sm tabular-nums" data-design-text-token="label-sm">3 / 4 Granted</span>\n            <button id="grant-all-quick" type="button" onclick="document.querySelectorAll(&#39;.perm-toggle[aria-checked=\\&#39;false\\&#39;]&#39;).forEach(b =&gt; b.click());" class="px-gutter-sm py-0.5 rounded-full bg-dark-surface-container-high text-dark-on-surface-strong font-label text-label-sm transition-transform duration-state-change active:scale-95">Grant All</button>\n          </div>\n          <h2 class="font-title text-title-md text-light-on-primary leading-snug" data-design-text-token="title-md">Arm Background Sensors</h2>\n          <p class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">\n            Required for 2s SOS dispatch, crash detection, and offline SMS.\n          </p>\n        </div>\n      </section>\n\n      <!-- Permissions Checklist Cards (Separate Elevated Cards) -->\n      <section aria-label="Required Permissions" class="animate-enter-delay-1 flex flex-col gap-gutter-sm">\n        <!-- Permission 1 -->\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">my_location</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Always-On GPS</span>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Streams live GPS to Rescue 1122</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Grant Always-On GPS" class="perm-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Permission 2 -->\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">mic</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Voice Trigger Mic</span>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Detects “Help Me” hands-free</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Grant Voice Trigger Mic" class="perm-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Permission 3 -->\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">sensors</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Motion &amp; Crash IMU</span>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Senses impact, shake &amp; snatch-jerk</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="true" aria-label="Grant Motion and Crash IMU" class="perm-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n          </button>\n        </div>\n\n        <!-- Permission 4 -->\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-md shadow-sm">\n          <div class="flex items-center gap-gutter-md min-w-0">\n            <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-title-md" aria-hidden="true">sms</span>\n            </div>\n            <div class="flex flex-col gap-0.5 min-w-0">\n              <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Offline SMS Fallback</span>\n              <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Sends alert when mobile data drops</span>\n            </div>\n          </div>\n          <button type="button" role="switch" aria-checked="false" aria-label="Grant Offline SMS Fallback" class="perm-toggle shrink-0 w-12 h-7 p-1 rounded-full bg-light-outline-variant dark:bg-dark-outline-variant flex items-center justify-start shadow-inner transition-colors duration-state-change">\n            <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-light-outline dark:bg-dark-outline"></span></span>\n          </button>\n        </div>\n      </section>\n\n      <!-- Action Buttons -->\n      <section aria-label="Complete Setup" class="animate-enter-delay-1 flex flex-col gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" id="grant-all-btn" role="button" class="min-h-[52px] w-full px-gutter-xl rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary inline-flex items-center justify-center gap-gutter-sm shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_8px_18px_rgba(11,27,59,0.28)] transition-transform duration-state-change hover:-translate-y-0.5 active:scale-[0.98]">\n          <span class="material-symbols-outlined text-headline-md" aria-hidden="true">verified_user</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">Enable All &amp; Continue</span>\n        </a>\n        <p class="font-body text-body-sm text-center text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">\n          Encrypted locally on device. Never shared unless SOS triggers.\n        </p>\n      </section>\n    </main>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      const ring = document.getElementById(\'readiness-ring\');\n      const pctEl = document.getElementById(\'readiness-pct\');\n      const badgeEl = document.getElementById(\'readiness-badge\');\n      const toggles = document.querySelectorAll(\'.perm-toggle\');\n      const circumference = 226.19;\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      function updateReadiness() {\n        const active = Array.from(toggles).filter(t => t.getAttribute(\'aria-checked\') === \'true\').length;\n        const pct = Math.round((active / toggles.length) * 100);\n        if (pctEl) pctEl.textContent = pct + \'%\';\n        if (badgeEl) badgeEl.textContent = active + \' / \' + toggles.length + \' Granted\';\n        if (ring) ring.style.strokeDashoffset = String(circumference - (pct / 100) * circumference);\n      }\n\n      toggles.forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          const isChecked = btn.getAttribute(\'aria-checked\') === \'true\';\n          const knob = btn.querySelector(\'span\');\n          btn.setAttribute(\'aria-checked\', String(!isChecked));\n          if (isChecked) {\n            btn.classList.remove(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.add(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (knob) { knob.classList.remove(\'bg-light-on-primary\'); knob.classList.add(\'bg-light-surface-container\', \'dark:bg-dark-on-surface\'); }\n          } else {\n            btn.classList.add(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.remove(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (knob) { knob.classList.add(\'bg-light-on-primary\'); knob.classList.remove(\'bg-light-surface-container\', \'dark:bg-dark-on-surface\'); }\n          }\n          updateReadiness();\n        });\n      });\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'home_protection_dashboard': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Home Protection Dashboard</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes sosRipple {\n      0% { transform: scale(0.88); opacity: 0.65; }\n      75% { transform: scale(1.26); opacity: 0; }\n      100% { transform: scale(1.26); opacity: 0; }\n    }\n    @keyframes wavePulse {\n      0%, 100% { transform: scaleY(0.45); opacity: 0.65; }\n      50% { transform: scaleY(1); opacity: 1; }\n    }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    @keyframes statusPulse {\n      0%, 100% { transform: scale(1); opacity: 1; }\n      50% { transform: scale(1.35); opacity: 0.65; }\n    }\n    .animate-sos-ripple { animation: sosRipple 2.4s cubic-bezier(0.4, 0, 0.2, 1) infinite; }\n    .animate-sos-ripple-delayed { animation: sosRipple 2.4s cubic-bezier(0.4, 0, 0.2, 1) 1.2s infinite; }\n    .wave-1 { animation: wavePulse 0.8s ease-in-out infinite; }\n    .wave-2 { animation: wavePulse 0.8s ease-in-out 0.2s infinite; }\n    .wave-3 { animation: wavePulse 0.8s ease-in-out 0.4s infinite; }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 70ms both; }\n    .animate-enter-delay-2 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 140ms both; }\n    .animate-status-dot { animation: statusPulse 2s ease-in-out infinite; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-sos-ripple, .animate-sos-ripple-delayed, .wave-1, .wave-2, .wave-3, .animate-enter, .animate-enter-delay-1, .animate-enter-delay-2, .animate-status-dot { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <div class="w-10 h-10 rounded-xl bg-gradient-to-b from-brand-navy-mid to-brand-navy flex items-center justify-center shrink-0 shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_6px_14px_rgba(11,27,59,0.25)]">\n          <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" aria-hidden="true">\n            <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" stroke="#FFFFFF" stroke-width="2" stroke-linejoin="round"></path>\n            <path d="M7.5 12.5H10L11.5 9.5L13 15L14.5 12.5H16.5" stroke="#EF4444" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></path>\n          </svg>\n        </div>\n        <div class="flex flex-col gap-0.5">\n          <span class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none tracking-tight" data-design-text-token="title-md">PulseShield</span>\n          <span data-component-id="badge-success" data-component-type="badge" data-component-variant="success" role="status" class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container self-start">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald animate-status-dot" aria-hidden="true"></span>\n            <span class="font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container leading-none" data-design-text-token="label-sm">Protected</span>\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Protection permissions and alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n        <a href="../loading_navigation_transition/code.html" aria-label="Sync status and profile" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">account_circle</span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Main Dashboard Content -->\n    <main class="flex-1 px-page-margin pt-gutter-sm pb-32 flex flex-col gap-gutter-md">\n\n      <!-- Hero SOS Stage (Deep Navy Card with Crimson Radial Glow) -->\n      <section aria-label="Emergency SOS Trigger" class="animate-enter relative overflow-hidden rounded-xl bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary p-gutter-lg flex flex-col items-center gap-gutter-md shadow-lg">\n        <!-- Soft Crimson Radial Glow -->\n        <div class="w-56 h-56 rounded-full bg-sos-crimson/20 absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true"></div>\n\n        <!-- Live Audio-Wave Pill -->\n        <button id="voice-trigger-pill" type="button" onclick="const active = this.getAttribute(&#39;aria-pressed&#39;) === &#39;true&#39;; this.setAttribute(&#39;aria-pressed&#39;, String(!active)); const label = this.querySelector(&#39;#voice-trigger-label&#39;); if (label) label.textContent = !active ? &#39;Listening · “Help Me” Armed&#39; : &#39;Say “Help Me” or Shake 3×&#39;;" aria-pressed="false" class="relative z-10 inline-flex items-center gap-gutter-sm px-gutter-md py-1.5 rounded-full bg-dark-surface-container-high/80 text-dark-on-surface-strong transition-transform duration-state-change active:scale-95">\n          <div class="flex items-center gap-0.5 h-3.5" aria-hidden="true">\n            <span class="w-0.5 h-2.5 rounded-full bg-safe-emerald wave-1"></span>\n            <span class="w-0.5 h-3.5 rounded-full bg-safe-emerald wave-2"></span>\n            <span class="w-0.5 h-2 rounded-full bg-safe-emerald wave-3"></span>\n          </div>\n          <span id="voice-trigger-label" class="font-label text-label-sm" data-design-text-token="label-sm">Say “Help Me” or Shake 3×</span>\n        </button>\n\n        <!-- 3D-Elevated Pulsing SOS Button -->\n        <div class="relative z-10 flex items-center justify-center w-44 h-44">\n          <span class="absolute inset-0 rounded-full border border-sos-crimson-bright/45 animate-sos-ripple pointer-events-none" aria-hidden="true"></span>\n          <span class="absolute inset-3 rounded-full border border-sos-crimson-bright/30 animate-sos-ripple-delayed pointer-events-none" aria-hidden="true"></span>\n          <a href="../active_alert_15s_countdown/code.html" id="sos-trigger-btn" role="button" aria-label="Hold for SOS Emergency Alert" class="relative z-10 w-36 h-36 rounded-full bg-gradient-to-b from-sos-crimson to-light-on-sos-container text-light-on-sos flex flex-col items-center justify-center gap-1 ring-4 ring-sos-crimson/35 shadow-xl transition-transform duration-state-change hover:scale-[1.04] active:scale-95">\n            <span class="material-symbols-outlined text-display-lg-mobile" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">emergency_share</span>\n            <span class="font-headline text-title-md tracking-tight leading-none" data-design-text-token="title-md">HOLD FOR SOS</span>\n            <span class="font-label text-label-sm leading-none" data-design-text-token="label-sm">2s Instant Dispatch</span>\n          </a>\n        </div>\n\n        <!-- Bottom Action Pills -->\n        <div class="relative z-10 w-full grid grid-cols-2 gap-gutter-sm">\n          <button type="button" onclick="const t = document.getElementById(&#39;safe-toast&#39;); if(t){ t.removeAttribute(&#39;hidden&#39;); setTimeout(() =&gt; t.setAttribute(&#39;hidden&#39;,&#39;&#39;), 2400); }" class="min-h-[52px] px-gutter-md rounded-full bg-gradient-to-b from-light-safe to-light-on-safe-container text-light-on-safe inline-flex items-center justify-center gap-1.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_8px_18px_rgba(21,128,61,0.3)] transition-transform duration-state-change active:scale-95">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">verified_user</span>\n            <span class="font-label text-label-lg" data-design-text-token="label-lg">Check-In Safe</span>\n          </button>\n          <a href="../active_alert_15s_countdown/code.html" class="min-h-[52px] px-gutter-md rounded-full bg-dark-surface-container-high text-dark-on-surface-strong border border-dark-outline inline-flex items-center justify-center gap-1.5 shadow-[inset_0_1px_0_rgba(255,255,255,0.12)] transition-transform duration-state-change active:scale-95">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">science</span>\n            <span class="font-label text-label-lg" data-design-text-token="label-lg">Quick Test</span>\n          </a>\n        </div>\n\n        <!-- Status Toast Pill (hidden by default) -->\n        <div id="safe-toast" hidden role="status" class="relative z-10 inline-flex items-center gap-gutter-xs px-gutter-md py-1.5 rounded-full bg-dark-safe-container text-dark-on-safe-container shadow-sm">\n          <span class="w-5 h-5 rounded-full bg-safe-emerald text-light-on-primary inline-flex items-center justify-center shrink-0">\n            <span class="material-symbols-outlined text-body-sm" aria-hidden="true">check</span>\n          </span>\n          <span class="font-label text-label-sm" data-design-text-token="label-sm">Safe status pinged to 3 contacts</span>\n        </div>\n      </section>\n\n      <!-- Compact Live Telemetry Strip (Mini Vector Map + Live Metrics) -->\n      <article aria-label="Live Location Telemetry" class="animate-enter-delay-1 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-stretch gap-gutter-md shadow-sm">\n        <!-- Mini Vector Map Thumbnail -->\n        <a href="../live_tracking_responder_map/code.html" aria-label="Open Live Responder Map" class="relative w-28 rounded-lg bg-light-surface-container-low dark:bg-dark-surface-container-low overflow-hidden shrink-0 flex items-center justify-center">\n          <svg class="w-full h-full" viewBox="0 0 112 112" fill="none" aria-hidden="true">\n            <rect x="8" y="8" width="32" height="20" rx="4" fill="#16A34A" fill-opacity="0.14"></rect>\n            <path d="M0 36H112M0 74H112M36 0V112M76 0V112" stroke="currentColor" stroke-width="1" class="text-light-outline-variant dark:text-dark-outline-variant"></path>\n            <path d="M-4 44L116 70" stroke="currentColor" stroke-width="5" class="text-light-surface-container dark:text-dark-surface-container-high"></path>\n            <path d="M44 -4L66 116" stroke="currentColor" stroke-width="4" class="text-light-surface-container dark:text-dark-surface-container-high"></path>\n            <circle cx="56" cy="56" r="18" fill="#DC2626" fill-opacity="0.16"></circle>\n            <circle cx="56" cy="56" r="6" fill="#DC2626" stroke="#FFFFFF" stroke-width="2"></circle>\n          </svg>\n          <span class="absolute bottom-1.5 left-1.5 px-1.5 py-0.5 rounded-full bg-brand-navy text-light-on-primary font-mono text-label-sm tabular-nums" data-design-text-token="label-sm">±4m</span>\n        </a>\n\n        <!-- Stacked Live Metrics -->\n        <div class="flex-1 min-w-0 flex flex-col justify-between gap-gutter-sm">\n          <div>\n            <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong truncate" data-design-text-token="title-md">Sector F-7/2, Islamabad</h2>\n            <p class="font-mono text-mono-md text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums" data-design-text-token="mono-md">33.7215° N, 73.0433° E</p>\n          </div>\n\n          <div class="flex items-center justify-between gap-gutter-xs">\n            <div class="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container">\n              <span class="w-2 h-2 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n              <span class="font-label text-label-sm" data-design-text-token="label-sm">Offline SMS Ready</span>\n            </div>\n            <div class="inline-flex items-center gap-1">\n              <svg class="w-6 h-6 -rotate-90" viewBox="0 0 28 28" aria-hidden="true">\n                <circle cx="14" cy="14" r="10" fill="none" stroke="currentColor" stroke-width="3" class="text-light-outline-variant dark:text-dark-outline-variant"></circle>\n                <circle cx="14" cy="14" r="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-dasharray="62.83" stroke-dashoffset="10.05" class="text-safe-emerald"></circle>\n              </svg>\n              <span class="font-mono text-mono-md text-light-on-surface-strong dark:text-dark-on-surface-strong tabular-nums" data-design-text-token="mono-md">84%</span>\n            </div>\n          </div>\n        </div>\n      </article>\n\n      <!-- Automated Sensors (2x2 Tactile Cards) -->\n      <section aria-label="Automated Sensors" class="animate-enter-delay-2 flex flex-col gap-gutter-sm">\n        <div class="flex items-center justify-between px-1">\n          <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Automated Sensors</h2>\n          <span id="armed-count" class="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded-full bg-light-safe-container dark:bg-dark-safe-container font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container tabular-nums" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald animate-status-dot" aria-hidden="true"></span>\n            <span id="armed-count-text">4 / 4 Armed</span>\n          </span>\n        </div>\n\n        <div class="grid grid-cols-1 min-[340px]:grid-cols-2 gap-gutter-md items-stretch">\n          <!-- Sensor 1 -->\n          <div class="sensor-card h-full rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col justify-between gap-gutter-md shadow-sm transition-transform duration-state-change hover:-translate-y-0.5">\n            <div class="flex items-center justify-between gap-gutter-xs">\n              <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">car_crash</span>\n              </div>\n              <button type="button" role="switch" aria-checked="true" aria-label="Toggle Accident Detection" class="sensor-toggle w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change active:scale-95">\n                <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n              </button>\n            </div>\n            <div class="flex flex-col gap-0.5">\n              <h3 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Accident</h3>\n              <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Impact &amp; G-force</p>\n            </div>\n            <div class="flex items-center justify-between gap-1">\n              <span class="sensor-pill px-gutter-sm py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container" data-design-text-token="label-sm">ARMED</span>\n              <a href="../settings_earthquake_center/code.html" aria-label="Configure Accident Sensor" class="w-8 h-8 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-primary dark:text-dark-primary inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">chevron_right</span>\n              </a>\n            </div>\n          </div>\n\n          <!-- Sensor 2 -->\n          <div class="sensor-card h-full rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col justify-between gap-gutter-md shadow-sm transition-transform duration-state-change hover:-translate-y-0.5">\n            <div class="flex items-center justify-between gap-gutter-xs">\n              <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">waves</span>\n              </div>\n              <button type="button" role="switch" aria-checked="true" aria-label="Toggle Earthquake Feed" class="sensor-toggle w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change active:scale-95">\n                <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n              </button>\n            </div>\n            <div class="flex flex-col gap-0.5">\n              <h3 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Earthquake</h3>\n              <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">USGS Live · 50 km</p>\n            </div>\n            <div class="flex items-center justify-between gap-1">\n              <span class="sensor-pill px-gutter-sm py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container" data-design-text-token="label-sm">ARMED</span>\n              <a href="../settings_earthquake_center/code.html" aria-label="Open Earthquake Center" class="w-8 h-8 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-primary dark:text-dark-primary inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">chevron_right</span>\n              </a>\n            </div>\n          </div>\n\n          <!-- Sensor 3 -->\n          <div class="sensor-card h-full rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col justify-between gap-gutter-md shadow-sm transition-transform duration-state-change hover:-translate-y-0.5">\n            <div class="flex items-center justify-between gap-gutter-xs">\n              <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">record_voice_over</span>\n              </div>\n              <button type="button" role="switch" aria-checked="true" aria-label="Toggle Voice and Shake Trigger" class="sensor-toggle w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change active:scale-95">\n                <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n              </button>\n            </div>\n            <div class="flex flex-col gap-0.5">\n              <h3 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Voice &amp; Shake</h3>\n              <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Hands-free trigger</p>\n            </div>\n            <div class="flex items-center justify-between gap-1">\n              <span class="sensor-pill px-gutter-sm py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container" data-design-text-token="label-sm">ARMED</span>\n              <a href="../settings_earthquake_center/code.html" aria-label="Configure Voice Trigger" class="w-8 h-8 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-primary dark:text-dark-primary inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">chevron_right</span>\n              </a>\n            </div>\n          </div>\n\n          <!-- Sensor 4 -->\n          <div class="sensor-card h-full rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col justify-between gap-gutter-md shadow-sm transition-transform duration-state-change hover:-translate-y-0.5">\n            <div class="flex items-center justify-between gap-gutter-xs">\n              <div class="w-10 h-10 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container flex items-center justify-center shrink-0">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">phonelink_lock</span>\n              </div>\n              <button type="button" role="switch" aria-checked="true" aria-label="Toggle Anti-Snatch Shield" class="sensor-toggle w-12 h-7 p-1 rounded-full bg-safe-emerald flex items-center justify-end shadow-inner transition-colors duration-state-change active:scale-95">\n                <span class="w-5 h-5 rounded-full bg-light-on-primary shadow-md flex items-center justify-center"><span class="toggle-dot w-2 h-2 rounded-full bg-safe-emerald"></span></span>\n              </button>\n            </div>\n            <div class="flex flex-col gap-0.5">\n              <h3 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Anti-Snatch</h3>\n              <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Jerk &amp; decoy lock</p>\n            </div>\n            <div class="flex items-center justify-between gap-1">\n              <span class="sensor-pill px-gutter-sm py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container font-label text-label-sm text-light-on-safe-container dark:text-dark-on-safe-container" data-design-text-token="label-sm">ARMED</span>\n              <a href="../anti_snatch_power_off_shield/code.html" aria-label="Open Anti-Snatch Shield" class="w-8 h-8 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-primary dark:text-dark-primary inline-flex items-center justify-center transition-transform duration-state-change active:scale-95">\n                <span class="material-symbols-outlined text-title-md" aria-hidden="true">chevron_right</span>\n              </a>\n            </div>\n          </div>\n        </div>\n      </section>\n\n      <!-- Recent Safety Pulse Feed -->\n      <section aria-label="Recent Safety Pulse" class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex items-center justify-between gap-gutter-sm shadow-sm">\n        <div class="flex items-center gap-gutter-sm min-w-0">\n          <span class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-safe-emerald inline-flex items-center justify-center shrink-0">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">shield</span>\n          </span>\n          <div class="min-w-0">\n            <p class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong truncate" data-design-text-token="title-md">All clear · Ping 12s ago</p>\n            <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">Kohsar Police · 1.2 km</p>\n          </div>\n        </div>\n        <a href="../live_tracking_responder_map/code.html" class="shrink-0 min-h-[44px] px-gutter-md rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary inline-flex items-center gap-1 font-label text-label-sm shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_6px_14px_rgba(11,27,59,0.25)] transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-body-md" aria-hidden="true">share_location</span>\n          <span>Share Trip</span>\n        </a>\n      </section>\n    </main>\n\n    <!-- Floating Rounded Pill Bottom Navigation -->\n    <nav aria-label="Primary Navigation" class="fixed bottom-3 left-1/2 -translate-x-1/2 w-[calc(100%-32px)] max-w-[358px] md:max-w-[480px] z-30 rounded-full bg-light-surface-container/95 dark:bg-dark-surface-container/95 px-gutter-sm py-1.5 shadow-[0_10px_30px_rgba(11,27,59,0.14)] dark:shadow-[0_10px_30px_rgba(0,0,0,0.45)] grid grid-cols-5 gap-1">\n      <a href="../home_protection_dashboard/code.html" aria-current="page" class="min-h-[44px] rounded-full bg-brand-navy text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong flex flex-col items-center justify-center gap-0.5 shadow-sm">\n        <span class="material-symbols-outlined text-title-md" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">home</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Home</span>\n      </a>\n      <a href="../live_tracking_responder_map/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">map</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Map</span>\n      </a>\n      <a href="../emergency_contacts_medical_id/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">group</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Contacts</span>\n      </a>\n      <a href="../anti_snatch_power_off_shield/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">security</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Shield</span>\n      </a>\n      <a href="../settings_earthquake_center/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">settings</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Settings</span>\n      </a>\n    </nav>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      const armedCountText = document.getElementById(\'armed-count-text\');\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      const toggles = document.querySelectorAll(\'.sensor-toggle\');\n      toggles.forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          const isChecked = btn.getAttribute(\'aria-checked\') === \'true\';\n          const card = btn.closest(\'.sensor-card\');\n          const pill = card ? card.querySelector(\'.sensor-pill\') : null;\n          const dot = btn.querySelector(\'.toggle-dot\');\n          btn.setAttribute(\'aria-checked\', String(!isChecked));\n          if (isChecked) {\n            btn.classList.remove(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.add(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (dot) {\n              dot.classList.remove(\'bg-safe-emerald\');\n              dot.classList.add(\'bg-light-outline\', \'dark:bg-dark-outline\');\n            }\n            if (pill) {\n              pill.classList.remove(\'bg-light-safe-container\', \'dark:bg-dark-safe-container\', \'text-light-on-safe-container\', \'dark:text-dark-on-safe-container\');\n              pill.classList.add(\'bg-light-surface-container-low\', \'dark:bg-dark-surface-container-high\', \'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n              pill.textContent = \'PAUSED\';\n            }\n          } else {\n            btn.classList.add(\'bg-safe-emerald\', \'justify-end\');\n            btn.classList.remove(\'bg-light-outline-variant\', \'dark:bg-dark-outline-variant\', \'justify-start\');\n            if (dot) {\n              dot.classList.add(\'bg-safe-emerald\');\n              dot.classList.remove(\'bg-light-outline\', \'dark:bg-dark-outline\');\n            }\n            if (pill) {\n              pill.classList.add(\'bg-light-safe-container\', \'dark:bg-dark-safe-container\', \'text-light-on-safe-container\', \'dark:text-dark-on-safe-container\');\n              pill.classList.remove(\'bg-light-surface-container-low\', \'dark:bg-dark-surface-container-high\', \'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n              pill.textContent = \'ARMED\';\n            }\n          }\n          if (armedCountText) {\n            const active = Array.from(toggles).filter(t => t.getAttribute(\'aria-checked\') === \'true\').length;\n            armedCountText.textContent = active + \' / 4 Armed\';\n          }\n        });\n      });\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'live_tracking_responder_map': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Live Tracking &amp; Responder Map</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes mapPulse {\n      0% { transform: scale(0.8); opacity: 0.6; }\n      100% { transform: scale(1.85); opacity: 0; }\n    }\n    @keyframes routeFlow {\n      to { stroke-dashoffset: -20; }\n    }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    @keyframes statusPulse {\n      0%, 100% { transform: scale(1); opacity: 1; }\n      50% { transform: scale(1.45); opacity: 0.55; }\n    }\n    .animate-map-pulse { animation: mapPulse 2.2s cubic-bezier(0.4, 0, 0.2, 1) infinite; transform-box: fill-box; transform-origin: center; }\n    .animate-route-flow { animation: routeFlow 1.4s linear infinite; }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-status-dot { animation: statusPulse 2s ease-in-out infinite; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-map-pulse, .animate-route-flow, .animate-enter, .animate-status-dot { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <h1 class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">Live Responder Map</h1>\n          <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start leading-none" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald animate-status-dot" aria-hidden="true"></span>\n            <span class="font-mono tabular-nums">F-7/2 · 33.72°N</span>\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Protection alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Edge-to-Edge Vector Map Stage -->\n    <section aria-label="Live Responder Vector Map" class="relative h-72 w-full bg-light-surface-container-low dark:bg-dark-surface-container-low overflow-hidden">\n      <svg class="w-full h-full" viewBox="0 0 390 288" preserveAspectRatio="xMidYMid slice" fill="none" aria-label="Map of Sector F-7/2 Islamabad showing user GPS and nearby Police and Ambulance responders">\n        <rect x="20" y="34" width="90" height="44" rx="8" fill="#16A34A" fill-opacity="0.12"></rect>\n        <rect x="255" y="190" width="110" height="65" rx="8" fill="#16A34A" fill-opacity="0.12"></rect>\n        <path d="M0 72H390M0 144H390M0 216H390M95 0V288M195 0V288M295 0V288" stroke="currentColor" stroke-width="1" class="text-light-outline-variant dark:text-dark-outline-variant"></path>\n        <path d="M-10 92L400 182" stroke="currentColor" stroke-width="12" class="text-light-surface-container dark:text-dark-surface-container-high"></path>\n        <path d="M125 -10L235 298" stroke="currentColor" stroke-width="9" class="text-light-surface-container dark:text-dark-surface-container-high"></path>\n        <path d="M-10 205L400 125" stroke="currentColor" stroke-width="6" class="text-light-surface-container dark:text-dark-surface-container"></path>\n        <text x="26" y="122" fill="currentColor" font-size="8" font-family="Plus Jakarta Sans, sans-serif" font-weight="700" letter-spacing="0.8" class="text-light-on-surface-variant dark:text-dark-on-surface-variant">JINNAH AVE</text>\n        <text x="245" y="164" fill="currentColor" font-size="8" font-family="Plus Jakarta Sans, sans-serif" font-weight="700" letter-spacing="0.8" class="text-light-on-surface-variant dark:text-dark-on-surface-variant">MARGALLA RD</text>\n\n        <path d="M195 152L295 92" stroke="#DC2626" stroke-width="2.5" stroke-dasharray="5 5" class="animate-route-flow"></path>\n        <path d="M195 152L88 96" stroke="#1E3A5F" stroke-width="2.5" stroke-dasharray="5 5" class="animate-route-flow"></path>\n\n        <circle cx="195" cy="152" r="36" fill="#DC2626" fill-opacity="0.14" class="animate-map-pulse"></circle>\n        <circle cx="195" cy="152" r="22" fill="#0B1B3B" fill-opacity="0.16"></circle>\n        <circle cx="195" cy="152" r="9" fill="#DC2626" stroke="#FFFFFF" stroke-width="3"></circle>\n      </svg>\n\n      <!-- Floating Filter Chips + Map Controls -->\n      <div class="absolute top-3 inset-x-0 px-page-margin flex items-center justify-between gap-gutter-xs">\n        <div class="flex items-center gap-gutter-xs overflow-x-auto pb-1">\n          <button type="button" class="map-chip shrink-0 px-gutter-md py-1.5 rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-sm shadow-sm">All</button>\n          <button type="button" class="map-chip shrink-0 px-gutter-md py-1.5 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-label text-label-sm shadow-sm">Police</button>\n          <button type="button" class="map-chip shrink-0 px-gutter-md py-1.5 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-label text-label-sm shadow-sm">Ambulance</button>\n        </div>\n        <button type="button" onclick="this.classList.add(&#39;ring-2&#39;,&#39;ring-light-primary&#39;); setTimeout(() =&gt; this.classList.remove(&#39;ring-2&#39;,&#39;ring-light-primary&#39;), 600);" aria-label="Recenter map" class="w-10 h-10 rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary inline-flex items-center justify-center shadow-md active:scale-95 shrink-0">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">my_location</span>\n        </button>\n      </div>\n\n      <!-- Responder Markers -->\n      <div class="absolute top-20 left-4 flex items-center gap-1.5 px-gutter-sm py-1 rounded-full bg-brand-navy text-light-on-primary shadow-md">\n        <span class="material-symbols-outlined text-body-sm" aria-hidden="true">local_police</span>\n        <span class="font-label text-label-sm tabular-nums" data-design-text-token="label-sm">Police 15 · 0.8 km</span>\n      </div>\n      <div class="absolute top-16 right-4 flex items-center gap-1.5 px-gutter-sm py-1 rounded-full bg-light-sos text-light-on-sos shadow-md">\n        <span class="material-symbols-outlined text-body-sm" aria-hidden="true">ambulance</span>\n        <span class="font-label text-label-sm tabular-nums" data-design-text-token="label-sm">Rescue 1122 · 4m</span>\n      </div>\n    </section>\n\n    <!-- Rich Elevated Bottom Sheet -->\n    <main class="animate-enter flex-1 -mt-5 relative z-10 rounded-t-xl bg-light-surface dark:bg-dark-surface px-page-margin pt-gutter-md pb-32 flex flex-col gap-gutter-md shadow-lg">\n      <div class="w-10 h-1 rounded-full bg-light-outline-variant dark:bg-dark-outline-variant mx-auto" aria-hidden="true"></div>\n\n      <div class="flex items-center justify-between gap-gutter-sm">\n        <h2 class="font-headline text-headline-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="headline-md">Responder En Route</h2>\n        <span class="inline-flex items-center gap-1.5 px-gutter-sm py-1 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm" data-design-text-token="label-sm">\n          <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald animate-status-dot" aria-hidden="true"></span>\n          <span>Live Tracking</span>\n        </span>\n      </div>\n\n      <!-- Visual Step Timeline Card -->\n      <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col gap-gutter-sm shadow-sm">\n        <div class="flex items-center justify-between gap-gutter-sm">\n          <div class="flex items-center gap-gutter-sm">\n            <span class="w-6 h-6 rounded-full bg-safe-emerald text-light-on-primary inline-flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-body-sm" aria-hidden="true">check</span>\n            </span>\n            <span class="font-label text-label-lg text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-lg">Alert Sent</span>\n          </div>\n          <span class="font-mono text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums" data-design-text-token="label-sm">09:42:10</span>\n        </div>\n\n        <div class="flex items-center justify-between gap-gutter-sm">\n          <div class="flex items-center gap-gutter-sm">\n            <span class="w-6 h-6 rounded-full bg-safe-emerald text-light-on-primary inline-flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-body-sm" aria-hidden="true">check</span>\n            </span>\n            <span class="font-label text-label-lg text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-lg">SMS Delivered (3)</span>\n          </div>\n          <span class="font-mono text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums" data-design-text-token="label-sm">09:42:14</span>\n        </div>\n\n        <div class="flex items-center justify-between gap-gutter-sm">\n          <div class="flex items-center gap-gutter-sm">\n            <span class="w-6 h-6 rounded-full bg-light-sos text-light-on-sos inline-flex items-center justify-center shrink-0">\n              <span class="material-symbols-outlined text-body-sm" aria-hidden="true">directions_car</span>\n            </span>\n            <span class="font-label text-label-lg text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-lg">Responder En Route</span>\n          </div>\n          <span class="px-gutter-sm py-0.5 rounded-full bg-light-sos-container dark:bg-dark-sos-container font-mono text-label-sm text-light-on-sos-container dark:text-dark-on-sos-container tabular-nums" data-design-text-token="label-sm">ETA 4 min</span>\n        </div>\n      </div>\n\n      <!-- Shared Medical ID Payload Strip -->\n      <div class="grid grid-cols-3 gap-gutter-sm">\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col gap-1.5 shadow-sm">\n          <div class="flex items-center justify-between">\n            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">Blood</span>\n            <span class="w-6 h-6 rounded-full bg-light-sos-container dark:bg-dark-sos-container text-light-sos dark:text-sos-crimson-bright inline-flex items-center justify-center">\n              <span class="material-symbols-outlined text-body-sm" aria-hidden="true">bloodtype</span>\n            </span>\n          </div>\n          <span class="font-title text-title-md text-light-sos dark:text-sos-crimson-bright" data-design-text-token="title-md">O+</span>\n        </div>\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col gap-1.5 shadow-sm">\n          <div class="flex items-center justify-between">\n            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">Battery</span>\n            <svg class="w-6 h-6 -rotate-90" viewBox="0 0 28 28" aria-hidden="true">\n              <circle cx="14" cy="14" r="10" fill="none" stroke="currentColor" stroke-width="3" class="text-light-outline-variant dark:text-dark-outline-variant"></circle>\n              <circle cx="14" cy="14" r="10" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-dasharray="62.83" stroke-dashoffset="10.05" class="text-safe-emerald"></circle>\n            </svg>\n          </div>\n          <span class="font-mono text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong tabular-nums" data-design-text-token="title-md">84%</span>\n        </div>\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md flex flex-col gap-1.5 shadow-sm">\n          <div class="flex items-center justify-between">\n            <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">GPS</span>\n            <span class="w-6 h-6 rounded-full bg-light-primary-container dark:bg-dark-primary-container text-light-on-primary-container dark:text-dark-on-primary-container inline-flex items-center justify-center">\n              <span class="material-symbols-outlined text-body-sm" aria-hidden="true">my_location</span>\n            </span>\n          </div>\n          <span class="font-mono text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong tabular-nums" data-design-text-token="title-md">±4m</span>\n        </div>\n      </div>\n\n      <!-- Upgraded Primary Safety & Quick Emergency Call Actions -->\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" data-component-id="button-safe" data-component-type="button" data-component-variant="safe" role="button" class="flex-1 min-h-[52px] px-gutter-lg rounded-full bg-gradient-to-b from-light-safe to-light-on-safe-container text-light-on-safe shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_8px_18px_rgba(21,128,61,0.3)] inline-flex items-center justify-center gap-gutter-xs transition-transform duration-state-change active:scale-[0.98]">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">check_circle</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">Mark Myself Safe</span>\n        </a>\n        <a href="tel:15" aria-label="Call Police 15" class="min-h-[52px] px-gutter-lg rounded-full bg-gradient-to-b from-sos-crimson to-light-on-sos-container text-light-on-sos ring-2 ring-sos-crimson/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_8px_18px_rgba(220,38,38,0.32)] inline-flex items-center justify-center gap-1.5 transition-transform duration-state-change active:scale-95 shrink-0">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">call</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">15</span>\n        </a>\n      </div>\n    </main>\n\n    <!-- Floating Rounded Pill Bottom Navigation -->\n    <nav aria-label="Primary Navigation" class="fixed bottom-3 left-1/2 -translate-x-1/2 w-[calc(100%-32px)] max-w-[358px] md:max-w-[480px] z-30 rounded-full bg-light-surface-container/95 dark:bg-dark-surface-container/95 px-gutter-sm py-1.5 shadow-[0_10px_30px_rgba(11,27,59,0.14)] dark:shadow-[0_10px_30px_rgba(0,0,0,0.45)] grid grid-cols-5 gap-1">\n      <a href="../home_protection_dashboard/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">home</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Home</span>\n      </a>\n      <a href="../live_tracking_responder_map/code.html" aria-current="page" class="min-h-[44px] rounded-full bg-brand-navy text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong flex flex-col items-center justify-center gap-0.5 shadow-sm">\n        <span class="material-symbols-outlined text-title-md" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">map</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Map</span>\n      </a>\n      <a href="../emergency_contacts_medical_id/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">group</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Contacts</span>\n      </a>\n      <a href="../anti_snatch_power_off_shield/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">security</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Shield</span>\n      </a>\n      <a href="../settings_earthquake_center/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">settings</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Settings</span>\n      </a>\n    </nav>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n      const chips = document.querySelectorAll(\'.map-chip\');\n      chips.forEach(function (chip) {\n        chip.addEventListener(\'click\', function () {\n          chips.forEach(function (c) {\n            c.classList.remove(\'bg-light-primary\', \'text-light-on-primary\', \'dark:bg-brand-navy-mid\', \'dark:text-dark-on-surface-strong\');\n            c.classList.add(\'bg-light-surface-container\', \'dark:bg-dark-surface-container\', \'text-light-on-surface-strong\', \'dark:text-dark-on-surface-strong\');\n          });\n          chip.classList.add(\'bg-light-primary\', \'text-light-on-primary\', \'dark:bg-brand-navy-mid\', \'dark:text-dark-on-surface-strong\');\n          chip.classList.remove(\'bg-light-surface-container\', \'dark:bg-dark-surface-container\');\n        });\n      });\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'loading_navigation_transition': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Loading &amp; Navigation Transition</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes radarPing {\n      0% { transform: scale(0.82); opacity: 0.7; }\n      75% { transform: scale(1.38); opacity: 0; }\n      100% { transform: scale(1.38); opacity: 0; }\n    }\n    @keyframes sweepSpin {\n      from { transform: rotate(0deg); }\n      to { transform: rotate(360deg); }\n    }\n    @keyframes shimmerSlide {\n      0% { opacity: 0.45; }\n      50% { opacity: 0.85; }\n      100% { opacity: 0.45; }\n    }\n    .animate-radar-1 { animation: radarPing 2.2s cubic-bezier(0.4, 0, 0.2, 1) infinite; }\n    .animate-radar-2 { animation: radarPing 2.2s cubic-bezier(0.4, 0, 0.2, 1) 1.1s infinite; }\n    .animate-sweep { animation: sweepSpin 1.8s linear infinite; transform-origin: center; }\n    .animate-sweep-reverse { animation: sweepSpin 3.2s linear infinite reverse; transform-origin: center; }\n    .animate-shimmer { animation: shimmerSlide 1.6s ease-in-out infinite; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-radar-1, .animate-radar-2, .animate-sweep, .animate-sweep-reverse, .animate-shimmer { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <span class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">PulseShield Sync</span>\n          <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start leading-none" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            <span>Encrypted Tunnel</span>\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Notifications and alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Main Branded Radar Loader + Shimmer Skeleton Preview -->\n    <main class="flex-1 px-page-margin py-gutter-lg flex flex-col justify-between gap-gutter-lg">\n\n      <!-- Centered Emblem + Double Concentric Radar Rings + Rotating Progress Arc -->\n      <section aria-label="Securing Live Connection" class="flex-1 flex flex-col items-center justify-center gap-gutter-lg py-gutter-md">\n        <div class="relative w-44 h-44 flex items-center justify-center">\n          <!-- Double Concentric Animated Radar Pulse Rings -->\n          <span class="absolute inset-2 rounded-full border-2 border-brand-navy/25 dark:border-dark-primary/30 animate-radar-1 pointer-events-none" aria-hidden="true"></span>\n          <span class="absolute inset-6 rounded-full border border-sos-crimson/35 animate-radar-2 pointer-events-none" aria-hidden="true"></span>\n\n          <!-- Compact Rotating Circular Progress Indicator with Rounded Stroke Caps -->\n          <svg class="w-36 h-36 relative z-10" viewBox="0 0 144 144" fill="none" aria-hidden="true">\n            <circle cx="72" cy="72" r="60" stroke="currentColor" stroke-width="4" class="text-light-outline-variant/50 dark:text-dark-outline-variant/60"></circle>\n            <!-- Deep Navy + Emerald Sweep Arc -->\n            <circle cx="72" cy="72" r="60" stroke="#16A34A" stroke-width="5" stroke-linecap="round" stroke-dasharray="110 267" class="animate-sweep"></circle>\n            <!-- Subtle Crimson Counter-Sweep Arc -->\n            <circle cx="72" cy="72" r="50" stroke="#DC2626" stroke-width="3" stroke-linecap="round" stroke-dasharray="55 260" class="animate-sweep-reverse"></circle>\n          </svg>\n\n          <!-- Centered PulseShield Shield-and-GPS Emblem -->\n          <div class="absolute w-20 h-20 rounded-xl bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary flex items-center justify-center shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_10px_24px_rgba(11,27,59,0.3)] z-20">\n            <svg class="w-10 h-10" viewBox="0 0 24 24" fill="none" aria-hidden="true">\n              <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" stroke="#FFFFFF" stroke-width="2" stroke-linejoin="round"></path>\n              <path d="M7.5 12.5H10L11.5 9.5L13 15L14.5 12.5H16.5" stroke="#EF4444" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"></path>\n            </svg>\n            <span class="w-3 h-3 rounded-full bg-safe-emerald border-2 border-brand-navy absolute -bottom-1 -right-1" aria-hidden="true"></span>\n          </div>\n        </div>\n\n        <!-- Rotating Reassuring Status Caption -->\n        <div class="flex flex-col items-center gap-1.5 text-center">\n          <h1 class="font-headline text-headline-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="headline-md">PulseShield Active</h1>\n          <div class="inline-flex items-center gap-gutter-xs px-gutter-md py-1.5 rounded-full bg-light-surface-container dark:bg-dark-surface-container shadow-sm">\n            <span class="w-2 h-2 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            <p id="loading-status-caption" class="font-label text-label-lg text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="label-lg">Securing live GPS lock...</p>\n          </div>\n          <span class="font-mono text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant tabular-nums" data-design-text-token="body-sm">TLS 1.3 · ±4m Accuracy · 84% Battery</span>\n        </div>\n      </section>\n\n      <!-- Soft Shimmer Skeleton Placeholder Cards (Subtle Data-Heavy Screen Preview) -->\n      <section aria-label="Preparing Live Data" class="flex flex-col gap-gutter-sm">\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md shadow-sm flex items-center gap-gutter-md animate-shimmer">\n          <div class="w-12 h-12 rounded-lg bg-light-surface-container-low dark:bg-dark-surface-container-high shrink-0"></div>\n          <div class="flex-1 flex flex-col gap-2">\n            <div class="h-3.5 w-3/5 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high"></div>\n            <div class="h-2.5 w-2/5 rounded-full bg-light-surface-container-high dark:bg-dark-outline-variant/50"></div>\n          </div>\n          <div class="w-16 h-7 rounded-full bg-light-safe-container dark:bg-dark-safe-container shrink-0"></div>\n        </div>\n\n        <div class="rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md shadow-sm flex items-center gap-gutter-md animate-shimmer">\n          <div class="w-12 h-12 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high shrink-0"></div>\n          <div class="flex-1 flex flex-col gap-2">\n            <div class="h-3.5 w-2/3 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high"></div>\n            <div class="h-2.5 w-1/2 rounded-full bg-light-surface-container-high dark:bg-dark-outline-variant/50"></div>\n          </div>\n          <div class="w-10 h-10 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high shrink-0"></div>\n        </div>\n      </section>\n\n      <!-- Quick Destination Pills -->\n      <div class="grid grid-cols-2 gap-gutter-sm pb-[max(12px,env(safe-area-inset-bottom))]">\n        <a href="../live_tracking_responder_map/code.html" role="button" class="min-h-[52px] px-gutter-md rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary shadow-[inset_0_1px_0_rgba(255,255,255,0.22),0_8px_18px_rgba(11,27,59,0.28)] inline-flex items-center justify-center gap-1.5 transition-transform duration-state-change active:scale-[0.98]">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">map</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">Open Live Map</span>\n        </a>\n        <a href="../home_protection_dashboard/code.html" role="button" class="min-h-[52px] px-gutter-md rounded-full bg-gradient-to-b from-light-safe to-light-on-safe-container text-light-on-safe shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_8px_18px_rgba(21,128,61,0.28)] inline-flex items-center justify-center gap-1.5 transition-transform duration-state-change active:scale-[0.98]">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">shield</span>\n          <span class="font-label text-label-lg" data-design-text-token="label-lg">Dashboard</span>\n        </a>\n      </div>\n    </main>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n      const captionEl = document.getElementById(\'loading-status-caption\');\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      const captions = [\n        \'Securing live GPS lock...\',\n        \'Connecting to Responder Network...\',\n        \'Syncing Earthquake Feed...\',\n        \'Verifying Offline SMS Relay...\'\n      ];\n      let idx = 0;\n      if (captionEl) {\n        setInterval(function () {\n          idx = (idx + 1) % captions.length;\n          captionEl.textContent = captions[idx];\n        }, 1800);\n      }\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'settings_earthquake_center': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield — Settings &amp; Earthquake Center</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 70ms both; }\n    .animate-enter-delay-2 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 140ms both; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-enter, .animate-enter-delay-1, .animate-enter-delay-2 { animation: none !important; }\n    }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n  <div class="min-h-[884px] w-full max-w-md md:max-w-lg mx-auto bg-light-surface dark:bg-dark-surface flex flex-col justify-between relative" data-stitch-vh="min-h-[884px]===min-h-screen">\n\n    <!-- Polished Global Header -->\n    <header class="sticky top-0 z-30 bg-light-surface/95 dark:bg-dark-surface/95 px-page-margin pt-[max(12px,env(safe-area-inset-top))] pb-gutter-sm flex items-center justify-between gap-gutter-sm shadow-sm">\n      <div class="flex items-center gap-gutter-sm">\n        <a href="../home_protection_dashboard/code.html" aria-label="Back to Home Dashboard" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">arrow_back</span>\n        </a>\n        <div class="flex flex-col gap-0.5">\n          <h1 class="font-headline text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-none" data-design-text-token="title-md">Settings &amp; Quake Center</h1>\n          <span class="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container font-label text-label-sm self-start leading-none" data-design-text-token="label-sm">\n            <span class="w-1.5 h-1.5 rounded-full bg-safe-emerald" aria-hidden="true"></span>\n            USGS Live Telemetry\n          </span>\n        </div>\n      </div>\n\n      <div class="flex items-center gap-gutter-xs">\n        <button id="theme-toggle" data-component-id="button-icon" data-component-type="button" data-component-variant="icon" type="button" aria-label="Toggle dark mode" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95">\n          <span id="theme-icon" class="material-symbols-outlined text-title-md" aria-hidden="true">dark_mode</span>\n        </button>\n        <a href="../emergency_onboarding_permissions/code.html" aria-label="Protection alerts" class="w-10 h-10 rounded-full bg-light-surface-container dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0 shadow-sm transition-transform duration-state-change active:scale-95 relative">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">notifications</span>\n          <span class="w-2 h-2 rounded-full bg-sos-crimson absolute top-2 right-2" aria-hidden="true"></span>\n        </a>\n      </div>\n    </header>\n\n    <!-- Main Content -->\n    <main class="flex-1 px-page-margin pt-gutter-sm pb-32 flex flex-col gap-gutter-md">\n\n      <!-- Regional Seismic Monitor Card (Deep Navy Gradient Card) -->\n      <section aria-label="Regional Seismic Monitor" class="animate-enter rounded-xl bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary p-gutter-lg flex flex-col gap-gutter-md shadow-lg">\n        <div class="flex items-start justify-between gap-gutter-sm">\n          <div class="flex flex-col gap-1">\n            <span class="px-2.5 py-0.5 rounded-full bg-dark-safe-container text-dark-on-safe-container font-label text-label-sm self-start" data-design-text-token="label-sm">USGS Live Feed</span>\n            <h2 class="font-headline text-headline-md text-light-on-primary leading-tight" data-design-text-token="headline-md">Regional Seismic Monitor</h2>\n            <span class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Hindu Kush &amp; Potohar Fault · Auto-SOS ≥ M5.5</span>\n          </div>\n          <!-- Mini Magnitude Trend SVG Sparkline -->\n          <div class="w-24 h-12 rounded-lg bg-dark-surface-container-high/70 p-1.5 flex items-center justify-center shrink-0" aria-hidden="true">\n            <svg class="w-full h-full" viewBox="0 0 80 32" fill="none">\n              <polyline points="2,24 16,20 28,25 40,12 52,18 64,8 78,16" stroke="#16A34A" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"></polyline>\n              <circle cx="64" cy="8" r="3" fill="#EF4444"></circle>\n            </svg>\n          </div>\n        </div>\n\n        <!-- Radius Segmented Pill Selector -->\n        <div class="flex items-center justify-between gap-gutter-sm">\n          <span class="font-label text-label-sm text-dark-on-surface-variant" data-design-text-token="label-sm">Alert Radius</span>\n          <div class="inline-flex rounded-full bg-dark-surface-container-low p-1 gap-1" role="group" aria-label="Earthquake alert radius">\n            <button type="button" class="radius-btn px-3 py-1 rounded-full font-label text-label-sm text-dark-on-surface-variant transition-colors duration-state-change">25 km</button>\n            <button type="button" aria-pressed="true" class="radius-btn px-3 py-1 rounded-full font-label text-label-sm bg-dark-primary text-dark-on-primary transition-colors duration-state-change">50 km</button>\n            <button type="button" class="radius-btn px-3 py-1 rounded-full font-label text-label-sm text-dark-on-surface-variant transition-colors duration-state-change">100 km</button>\n          </div>\n        </div>\n\n        <!-- Recent Regional Quake Rows -->\n        <div class="flex flex-col gap-gutter-xs">\n          <div class="rounded-lg bg-dark-surface-container-high/75 p-gutter-sm flex items-center justify-between gap-gutter-sm">\n            <div class="flex items-center gap-gutter-sm min-w-0">\n              <span class="w-10 h-10 rounded-full bg-dark-warning-container text-dark-on-warning-container font-mono text-label-sm flex items-center justify-center shrink-0">M4.6</span>\n              <div class="flex flex-col min-w-0">\n                <span class="font-title text-body-md text-light-on-primary leading-tight truncate" data-design-text-token="body-md">42 km NNE of Islamabad</span>\n                <span class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Depth 18 km · 2h ago</span>\n              </div>\n            </div>\n            <span class="px-2 py-0.5 rounded-full bg-dark-surface-container text-dark-on-surface-variant font-label text-label-sm shrink-0" data-design-text-token="label-sm">Felt</span>\n          </div>\n\n          <div class="rounded-lg bg-dark-surface-container-high/75 p-gutter-sm flex items-center justify-between gap-gutter-sm">\n            <div class="flex items-center gap-gutter-sm min-w-0">\n              <span class="w-10 h-10 rounded-full bg-dark-safe-container text-dark-on-safe-container font-mono text-label-sm flex items-center justify-center shrink-0">M3.4</span>\n              <div class="flex flex-col min-w-0">\n                <span class="font-title text-body-md text-light-on-primary leading-tight truncate" data-design-text-token="body-md">19 km W of Rawalpindi</span>\n                <span class="font-body text-body-sm text-dark-on-surface-variant" data-design-text-token="body-sm">Depth 12 km · 9h ago</span>\n              </div>\n            </div>\n            <span class="px-2 py-0.5 rounded-full bg-dark-surface-container text-dark-on-surface-variant font-label text-label-sm shrink-0" data-design-text-token="label-sm">Minor</span>\n          </div>\n        </div>\n      </section>\n\n      <!-- Sensor Calibration Panel -->\n      <section aria-label="Sensor Calibration" class="animate-enter-delay-1 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-lg shadow-sm flex flex-col gap-gutter-md">\n        <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Sensor Calibration &amp; Theme</h2>\n\n        <!-- Sensitivity Segmented Pill Switch -->\n        <div class="flex flex-col gap-1.5">\n          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">Crash &amp; Snatch IMU Sensitivity</span>\n          <div class="grid grid-cols-3 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high p-1 gap-1" role="group" aria-label="IMU Sensitivity">\n            <button type="button" class="sens-btn min-h-[40px] rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors duration-state-change">Low</button>\n            <button type="button" aria-pressed="true" class="sens-btn min-h-[40px] rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong shadow-sm transition-colors duration-state-change">Balanced</button>\n            <button type="button" class="sens-btn min-h-[40px] rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors duration-state-change">High</button>\n          </div>\n        </div>\n\n        <!-- Appearance Segmented Pill Switch -->\n        <div class="flex flex-col gap-1.5">\n          <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="label-sm">App Appearance</span>\n          <div class="grid grid-cols-3 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high p-1 gap-1" role="group" aria-label="App Appearance">\n            <button type="button" data-theme-choice="light" class="theme-choice-btn min-h-[40px] rounded-full font-label text-label-sm bg-light-primary text-light-on-primary dark:bg-transparent dark:text-dark-on-surface-variant shadow-sm transition-colors duration-state-change">Light</button>\n            <button type="button" data-theme-choice="dark" class="theme-choice-btn min-h-[40px] rounded-full font-label text-label-sm bg-transparent text-light-on-surface-variant dark:bg-brand-navy-mid dark:text-dark-on-surface-strong transition-colors duration-state-change">Dark</button>\n            <button type="button" data-theme-choice="system" class="theme-choice-btn min-h-[40px] rounded-full font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant transition-colors duration-state-change">System</button>\n          </div>\n        </div>\n      </section>\n\n      <!-- Compact Hackathon Demo Mode Drawer -->\n      <section aria-label="Hackathon Demo Mode" class="animate-enter-delay-2 rounded-xl bg-light-surface-container dark:bg-dark-surface-container border border-light-sos/30 dark:border-sos-crimson/40 p-gutter-lg shadow-sm flex flex-col gap-gutter-sm">\n        <div class="flex items-center justify-between">\n          <div class="flex items-center gap-gutter-xs">\n            <span class="material-symbols-outlined text-title-md text-light-sos dark:text-sos-crimson-bright" aria-hidden="true">science</span>\n            <h2 class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong" data-design-text-token="title-md">Live Demo Triggers</h2>\n          </div>\n          <span class="px-2 py-0.5 rounded-full bg-light-sos-container dark:bg-dark-sos-container text-light-on-sos-container dark:text-dark-on-sos-container font-label text-label-sm" data-design-text-token="label-sm">Instant Test</span>\n        </div>\n\n        <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">\n          Simulate real-time sensor triggers to preview the 15s SOS countdown.\n        </p>\n\n        <div class="grid grid-cols-3 gap-gutter-xs pt-1">\n          <a href="../active_alert_15s_countdown/code.html" class="min-h-[44px] px-2 rounded-full bg-gradient-to-b from-sos-crimson to-light-on-sos-container text-light-on-sos font-label text-label-sm inline-flex items-center justify-center gap-1 shadow-sm transition-transform duration-state-change active:scale-95">\n            <span class="material-symbols-outlined text-body-md" aria-hidden="true">car_crash</span>\n            <span>Accident</span>\n          </a>\n          <a href="../active_alert_15s_countdown/code.html" class="min-h-[44px] px-2 rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-sm inline-flex items-center justify-center gap-1 shadow-sm transition-transform duration-state-change active:scale-95">\n            <span class="material-symbols-outlined text-body-md" aria-hidden="true">earthquake</span>\n            <span>Quake</span>\n          </a>\n          <a href="../anti_snatch_power_off_shield/code.html" class="min-h-[44px] px-2 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong font-label text-label-sm inline-flex items-center justify-center gap-1 transition-transform duration-state-change active:scale-95">\n            <span class="material-symbols-outlined text-body-md" aria-hidden="true">phonelink_lock</span>\n            <span>Snatch</span>\n          </a>\n        </div>\n      </section>\n\n      <!-- Protection Permissions Link Card -->\n      <a href="../emergency_onboarding_permissions/code.html" class="animate-enter-delay-2 rounded-xl bg-light-surface-container dark:bg-dark-surface-container p-gutter-md shadow-sm flex items-center justify-between gap-gutter-sm transition-transform duration-state-change active:scale-[0.99]">\n        <div class="flex items-center gap-gutter-md">\n          <div class="w-10 h-10 rounded-full bg-light-safe-container dark:bg-dark-safe-container text-light-on-safe-container dark:text-dark-on-safe-container flex items-center justify-center shrink-0">\n            <span class="material-symbols-outlined text-title-md" aria-hidden="true">verified_user</span>\n          </div>\n          <div class="flex flex-col">\n            <span class="font-title text-title-md text-light-on-surface-strong dark:text-dark-on-surface-strong leading-snug" data-design-text-token="title-md">Protection Permissions</span>\n            <span class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant" data-design-text-token="body-sm">GPS, Mic, IMU &amp; Offline SMS setup</span>\n          </div>\n        </div>\n        <span class="w-9 h-9 rounded-full bg-light-surface-container-low dark:bg-dark-surface-container-high text-light-on-surface-strong dark:text-dark-on-surface-strong inline-flex items-center justify-center shrink-0">\n          <span class="material-symbols-outlined text-title-md" aria-hidden="true">chevron_right</span>\n        </span>\n      </a>\n    </main>\n\n    <!-- Floating Rounded Pill Bottom Navigation -->\n    <nav aria-label="Primary Navigation" class="fixed bottom-3 left-1/2 -translate-x-1/2 w-[calc(100%-32px)] max-w-[358px] md:max-w-[480px] z-30 rounded-full bg-light-surface-container/95 dark:bg-dark-surface-container/95 px-gutter-sm py-1.5 shadow-[0_10px_30px_rgba(11,27,59,0.14)] dark:shadow-[0_10px_30px_rgba(0,0,0,0.45)] grid grid-cols-5 gap-1">\n      <a href="../home_protection_dashboard/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">home</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Home</span>\n      </a>\n      <a href="../live_tracking_responder_map/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">map</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Map</span>\n      </a>\n      <a href="../emergency_contacts_medical_id/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">group</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Contacts</span>\n      </a>\n      <a href="../anti_snatch_power_off_shield/code.html" class="min-h-[44px] rounded-full flex flex-col items-center justify-center gap-0.5 text-light-on-surface-variant dark:text-dark-on-surface-variant">\n        <span class="material-symbols-outlined text-title-md" aria-hidden="true">security</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Shield</span>\n      </a>\n      <a href="../settings_earthquake_center/code.html" aria-current="page" class="min-h-[44px] rounded-full bg-brand-navy text-light-on-primary dark:bg-brand-navy-mid dark:text-dark-on-surface-strong flex flex-col items-center justify-center gap-0.5 shadow-sm">\n        <span class="material-symbols-outlined text-title-md" style="font-variation-settings: &#39;FILL&#39; 1;" aria-hidden="true">settings</span>\n        <span class="font-label text-label-sm" data-design-text-token="label-sm">Settings</span>\n      </a>\n    </nav>\n  </div>\n\n  <script>\n    (function () {\n      const root = document.documentElement;\n      const toggleBtn = document.getElementById(\'theme-toggle\');\n      const themeIcon = document.getElementById(\'theme-icon\');\n\n      function applyTheme(mode) {\n        if (mode === \'dark\') {\n          root.classList.add(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'light_mode\';\n        } else {\n          root.classList.remove(\'dark\');\n          if (themeIcon) themeIcon.textContent = \'dark_mode\';\n        }\n      }\n\n      try {\n        const saved = localStorage.getItem(\'pulseshield-theme\');\n        if (saved) applyTheme(saved);\n      } catch (e) {}\n\n      if (toggleBtn) {\n        toggleBtn.addEventListener(\'click\', function () {\n          const next = root.classList.contains(\'dark\') ? \'light\' : \'dark\';\n          applyTheme(next);\n          try { localStorage.setItem(\'pulseshield-theme\', next); } catch (e) {}\n        });\n      }\n\n      document.querySelectorAll(\'.radius-btn\').forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          document.querySelectorAll(\'.radius-btn\').forEach(function (b) {\n            b.setAttribute(\'aria-pressed\', \'false\');\n            b.classList.remove(\'bg-dark-primary\', \'text-dark-on-primary\');\n            b.classList.add(\'text-dark-on-surface-variant\');\n          });\n          btn.setAttribute(\'aria-pressed\', \'true\');\n          btn.classList.add(\'bg-dark-primary\', \'text-dark-on-primary\');\n          btn.classList.remove(\'text-dark-on-surface-variant\');\n        });\n      });\n\n      document.querySelectorAll(\'.sens-btn\').forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          document.querySelectorAll(\'.sens-btn\').forEach(function (b) {\n            b.setAttribute(\'aria-pressed\', \'false\');\n            b.classList.remove(\'bg-light-primary\', \'text-light-on-primary\', \'dark:bg-brand-navy-mid\', \'dark:text-dark-on-surface-strong\', \'shadow-sm\');\n            b.classList.add(\'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n          });\n          btn.setAttribute(\'aria-pressed\', \'true\');\n          btn.classList.add(\'bg-light-primary\', \'text-light-on-primary\', \'dark:bg-brand-navy-mid\', \'dark:text-dark-on-surface-strong\', \'shadow-sm\');\n          btn.classList.remove(\'text-light-on-surface-variant\', \'dark:text-dark-on-surface-variant\');\n        });\n      });\n\n      document.querySelectorAll(\'.theme-choice-btn\').forEach(function (btn) {\n        btn.addEventListener(\'click\', function () {\n          const choice = btn.getAttribute(\'data-theme-choice\');\n          if (choice === \'light\' || choice === \'dark\') {\n            applyTheme(choice);\n            try { localStorage.setItem(\'pulseshield-theme\', choice); } catch (e) {}\n          }\n        });\n      });\n    })();\n  </script>\n\n\n\n<script src="../app.js"></script>\n</body></html>',

    'register': '<!DOCTYPE html><html lang="en"><head>\n  <meta charset="UTF-8">\n  <meta name="viewport" content="width=device-width, initial-scale=1.0">\n  <title>PulseShield - Register</title>\n  <script src="https://cdn.tailwindcss.com?plugins=forms,container-queries"></script>\n  <script id="tailwind-config">/** @type {import(\'tailwindcss\').Config} */\nglobalThis.tailwind = globalThis.tailwind || {};\nglobalThis.tailwind.config = {\n  darkMode: \'class\',\n  theme: {\n    extend: {\n      colors: {\n        \'brand-navy\': \'#0B1B3B\',\n        \'brand-navy-mid\': \'#1E3A5F\',\n        \'sos-crimson\': \'#DC2626\',\n        \'sos-crimson-bright\': \'#EF4444\',\n        \'safe-emerald\': \'#16A34A\',\n        \'light-primary\': \'#0B1B3B\',\n        \'light-on-primary\': \'#FFFFFF\',\n        \'light-primary-container\': \'#E6EEF8\',\n        \'light-on-primary-container\': \'#0B1B3B\',\n        \'light-secondary\': \'#1E3A5F\',\n        \'light-on-secondary\': \'#FFFFFF\',\n        \'light-secondary-container\': \'#D8E2EF\',\n        \'light-on-secondary-container\': \'#0B1B3B\',\n        \'light-surface\': \'#EEF2F7\',\n        \'light-surface-container\': \'#FFFFFF\',\n        \'light-surface-container-low\': \'#E5EBF3\',\n        \'light-surface-container-high\': \'#DCE4EF\',\n        \'light-on-surface\': \'#1F2937\',\n        \'light-on-surface-strong\': \'#0B1B3B\',\n        \'light-on-surface-variant\': \'#475569\',\n        \'light-outline\': \'#94A3B8\',\n        \'light-outline-variant\': \'#D8E2EF\',\n        \'light-sos\': \'#DC2626\',\n        \'light-on-sos\': \'#FFFFFF\',\n        \'light-sos-container\': \'#FEE2E2\',\n        \'light-on-sos-container\': \'#991B1B\',\n        \'light-safe\': \'#15803D\',\n        \'light-on-safe\': \'#FFFFFF\',\n        \'light-safe-container\': \'#DCFCE7\',\n        \'light-on-safe-container\': \'#14532D\',\n        \'light-warning\': \'#D97706\',\n        \'light-on-warning\': \'#2A2A2A\',\n        \'light-warning-container\': \'#FEF3C7\',\n        \'light-on-warning-container\': \'#78350F\',\n        \'dark-primary\': \'#93C5FD\',\n        \'dark-on-primary\': \'#060C18\',\n        \'dark-primary-container\': \'#1E3A5F\',\n        \'dark-on-primary-container\': \'#F8FAFC\',\n        \'dark-secondary\': \'#60A5FA\',\n        \'dark-on-secondary\': \'#060C18\',\n        \'dark-secondary-container\': \'#162A4A\',\n        \'dark-on-secondary-container\': \'#E2E8F0\',\n        \'dark-surface\': \'#060C18\',\n        \'dark-surface-container\': \'#0F1C33\',\n        \'dark-surface-container-low\': \'#0B1528\',\n        \'dark-surface-container-high\': \'#162745\',\n        \'dark-on-surface\': \'#F8FAFC\',\n        \'dark-on-surface-strong\': \'#FFFFFF\',\n        \'dark-on-surface-variant\': \'#94A3B8\',\n        \'dark-outline\': \'#475569\',\n        \'dark-outline-variant\': \'#1E3A5F\',\n        \'dark-sos\': \'#DC2626\',\n        \'dark-on-sos\': \'#FFFFFF\',\n        \'dark-sos-container\': \'#450A0A\',\n        \'dark-on-sos-container\': \'#FECACA\',\n        \'dark-safe\': \'#16A34A\',\n        \'dark-on-safe\': \'#052E16\',\n        \'dark-safe-container\': \'#052E16\',\n        \'dark-on-safe-container\': \'#86EFAC\',\n        \'dark-warning\': \'#F59E0B\',\n        \'dark-on-warning\': \'#070F1F\',\n        \'dark-warning-container\': \'#451A03\',\n        \'dark-on-warning-container\': \'#FDE68A\',\n      },\n      borderRadius: {\n        \'sm\': \'8px\',\n        \'DEFAULT\': \'12px\',\n        \'md\': \'16px\',\n        \'lg\': \'20px\',\n        \'xl\': \'24px\',\n        \'full\': \'9999px\',\n      },\n      spacing: {\n        \'gutter-xs\': \'4px\',\n        \'gutter-sm\': \'8px\',\n        \'gutter-md\': \'12px\',\n        \'gutter-lg\': \'16px\',\n        \'gutter-xl\': \'24px\',\n        \'section\': \'24px\',\n        \'page-margin\': \'16px\',\n      },\n      fontFamily: {\n        \'display\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'headline\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'title\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'body\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'label\': [\'"Plus Jakarta Sans"\', \'sans-serif\'],\n        \'mono\': [\'"Geist Mono"\', \'monospace\'],\n      },\n      fontSize: {\n        \'display-lg\': [\'40px\', { lineHeight: \'44px\', letterSpacing: \'-0.75px\', fontWeight: \'800\' }],\n        \'display-lg-mobile\': [\'32px\', { lineHeight: \'36px\', letterSpacing: \'-0.5px\', fontWeight: \'800\' }],\n        \'headline-lg\': [\'24px\', { lineHeight: \'30px\', letterSpacing: \'-0.3px\', fontWeight: \'700\' }],\n        \'headline-md\': [\'20px\', { lineHeight: \'26px\', letterSpacing: \'-0.2px\', fontWeight: \'700\' }],\n        \'title-md\': [\'16px\', { lineHeight: \'22px\', letterSpacing: \'0px\', fontWeight: \'700\' }],\n        \'body-md\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0px\', fontWeight: \'500\' }],\n        \'body-sm\': [\'12px\', { lineHeight: \'16px\', letterSpacing: \'0.1px\', fontWeight: \'500\' }],\n        \'label-lg\': [\'14px\', { lineHeight: \'20px\', letterSpacing: \'0.1px\', fontWeight: \'700\' }],\n        \'label-sm\': [\'12px\', { lineHeight: \'14px\', letterSpacing: \'0.4px\', fontWeight: \'700\' }],\n        \'mono-md\': [\'13px\', { lineHeight: \'18px\', letterSpacing: \'0px\', fontWeight: \'600\' }],\n        \'mono-lg\': [\'28px\', { lineHeight: \'32px\', letterSpacing: \'-0.5px\', fontWeight: \'700\' }],\n      },\n      transitionDuration: {\n        \'state-change\': \'120ms\',\n        \'surface-enter\': \'240ms\',\n        \'sos-pulse\': \'1800ms\',\n      },\n      transitionDelay: {\n        \'state-change\': \'0ms\',\n        \'surface-enter\': \'0ms\',\n        \'sos-pulse\': \'0ms\',\n      },\n      transitionTimingFunction: {\n        \'state-change\': \'ease-out\',\n        \'surface-enter\': \'cubic-bezier(0.2, 0, 0, 1)\',\n        \'sos-pulse\': \'cubic-bezier(0.4, 0, 0.2, 1)\',\n      },\n    },\n  },\n};\nif (typeof module !== \'undefined\') module.exports = globalThis.tailwind.config;\n</script>\n  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Geist+Mono:wght@600;700&amp;display=swap" rel="stylesheet">\n  <link href="https://fonts.googleapis.com/css2?family=Material+Symbols+Outlined:wght,FILL@100..700,0..1&amp;display=block" rel="stylesheet">\n  <style>\n    .material-symbols-outlined { display: inline-block; width: 1em; height: 1em; line-height: 1 !important; box-sizing: content-box; overflow: hidden; white-space: nowrap; direction: ltr; vertical-align: middle; }\n    [hidden] { display: none !important; }\n    @keyframes fadeSlideUp {\n      from { opacity: 0; transform: translateY(10px); }\n      to { opacity: 1; transform: translateY(0); }\n    }\n    .animate-enter { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) both; }\n    .animate-enter-delay-1 { animation: fadeSlideUp 0.35s cubic-bezier(0.2, 0, 0, 1) 80ms both; }\n    @media (prefers-reduced-motion: reduce) {\n      .animate-enter, .animate-enter-delay-1 { animation: none !important; }\n    }\n  </style>\n  <style>\n    .sp-tab-on { background: linear-gradient(180deg, #1e3a8a, #0b1f4d); color: #fff !important; }\n  </style>\n</head>\n<body class="bg-light-surface text-light-on-surface dark:bg-dark-surface dark:text-dark-on-surface font-body antialiased">\n<script>try{if(localStorage.getItem(\'pulseshield-theme\')===\'dark\')document.documentElement.classList.add(\'dark\')}catch(e){}</script>\n<div class="min-h-screen w-full max-w-md md:max-w-lg mx-auto flex flex-col">\n  <header class="bg-gradient-to-br from-brand-navy to-brand-navy-mid text-light-on-primary px-page-margin pt-[max(24px,env(safe-area-inset-top))] pb-gutter-lg rounded-b-xl shadow-lg">\n    <div class="flex items-center gap-gutter-sm">\n      <span class="material-symbols-outlined text-headline-md" aria-hidden="true">shield</span>\n      <h1 class="font-headline text-headline-md">PulseShield</h1>\n    </div>\n    <p class="font-body text-body-md mt-2 opacity-90">Apna account banayein. Emergency mein aap ka naam, number aur live location aap ke apne logon ko jayegi.</p>\n  </header>\n  <main class="flex-1 px-page-margin py-gutter-md flex flex-col gap-gutter-md pb-[max(24px,env(safe-area-inset-bottom))]">\n    <div role="tablist" class="flex rounded-full bg-light-surface-container dark:bg-dark-surface-container p-1">\n      <button id="tab-reg" type="button" role="tab" class="flex-1 min-h-[44px] rounded-full font-label text-label-lg">Naya account</button>\n      <button id="tab-log" type="button" role="tab" class="flex-1 min-h-[44px] rounded-full font-label text-label-lg">Login</button>\n    </div>\n    <p id="form-error" role="alert" hidden class="rounded-xl bg-red-100 text-red-800 px-4 py-3 font-body text-body-md"></p>\n\n    <form id="reg-form" class="flex flex-col gap-gutter-sm" autocomplete="on">\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Poora naam</span><input id="reg-name" type="text" placeholder="Aap ka naam" required autocomplete="name" minlength="2" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <input id="reg-website" type="text" tabindex="-1" autocomplete="off" style="position:absolute;left:-9999px;opacity:0" aria-hidden="true">\n      <div class="flex flex-col gap-1">\n        <span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Mobile number (OTP verification required)</span>\n        <div class="flex gap-2">\n          <input id="reg-phone" type="tel" placeholder="0300 4829173" required autocomplete="tel" inputmode="tel" class="flex-1 min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid">\n          <button id="send-otp-btn" type="button" class="px-4 min-h-[48px] rounded-full bg-brand-navy text-light-on-primary font-label text-label-sm whitespace-nowrap disabled:opacity-60">Send OTP</button>\n        </div>\n      </div>\n      <p id="otp-info" hidden class="rounded-xl bg-emerald-100 text-emerald-900 px-4 py-2 font-body text-body-sm"></p>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">6-digit OTP code</span><input id="reg-otp" type="text" placeholder="123456" required inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">4 ankon ka PIN (login ke liye)</span><input id="reg-pin" type="password" placeholder="****" required inputmode="numeric" pattern="[0-9]{4}" maxlength="4" autocomplete="new-password" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Blood type (optional)</span>\n        <select id="reg-blood" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"><option value="">Pata nahi / baad mein</option><option value="A+">A+</option><option value="A-">A-</option><option value="B+">B+</option><option value="B-">B-</option><option value="AB+">AB+</option><option value="AB-">AB-</option><option value="O+">O+</option><option value="O-">O-</option></select></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Allergies / bimari (optional)</span><input id="reg-allergies" type="text" placeholder="Jaise Penicillin"   class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <h2 class="font-headline text-title-md mt-gutter-sm">Pehla emergency contact</h2>\n      <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant -mt-2">Emergency mein sab se pehle isi ko aap ki location SMS hogi.</p>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Contact ka naam</span><input id="reg-c-name" type="text" placeholder="Jaise Ammi / Bhai" required  class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Contact ka mobile number</span><input id="reg-c-phone" type="tel" placeholder="0321 1234567" required inputmode="tel" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Rishta</span><input id="reg-c-rel" type="text" placeholder="Maa, Bhai, Dost..."   class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <button id="reg-submit" type="submit" class="w-full min-h-[52px] rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-lg shadow-md disabled:opacity-60 mt-gutter-sm">Account banayein</button>\n      <p class="font-body text-body-sm text-light-on-surface-variant dark:text-dark-on-surface-variant text-center">PIN yaad rakhein. Dusre phone par isi number aur PIN se login hoga.</p>\n    </form>\n\n    <form id="log-form" hidden class="flex flex-col gap-gutter-sm">\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">Mobile number</span><input id="log-phone" type="tel" placeholder="0300 1234567" required autocomplete="tel" inputmode="tel" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <label class="flex flex-col gap-1"><span class="font-label text-label-sm text-light-on-surface-variant dark:text-dark-on-surface-variant px-2">PIN</span><input id="log-pin" type="password" placeholder="****" required inputmode="numeric" maxlength="4" autocomplete="current-password" class="w-full min-h-[48px] px-4 rounded-full bg-light-surface-container dark:bg-dark-surface-container text-light-on-surface-strong dark:text-dark-on-surface-strong font-body text-body-md outline-none focus:ring-2 focus:ring-brand-navy-mid"></label>\n      <button id="log-submit" type="submit" class="w-full min-h-[52px] rounded-full bg-gradient-to-b from-brand-navy-mid to-brand-navy text-light-on-primary font-label text-label-lg shadow-md disabled:opacity-60">Login</button>\n    </form>\n  </main>\n</div>\n<script src="../app.js"></script>\n</body>\n</html>\n',

}
