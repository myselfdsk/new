# ===========================================================
# Ashish Yadav — Free Fire Player Info API
#  Vercel-ready / BD-focused / Extended Player Details
#  Branding: URxFF
#  Channel: https://t.me/Unknown_Reason 
#  Group:   https://t.me/Unknown_Reason 
#  Owner:   @M0vie_C0pyRight
# ===========================================================

import asyncio
import json
import uuid
import time
import sys
from datetime import datetime, timedelta, timezone

import httpx
from flask import Flask, request, jsonify, Response
from flask_cors import CORS
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from google.protobuf import json_format
from google.protobuf.internal.decoder import _DecodeVarint, _DecodeVarint32

# ---------- Proto imports ----------
try:
    import FreeFire_pb2, main_pb2, AccountPersonalShow_pb2
    import GetOutfit_pb2
    print("✅ Proto files imported successfully")
except ImportError as e:
    print(f"❌ Proto import error: {e}")
    sys.exit(1)

try:
    import jwt as pyjwt
    HAS_JWT = True
except ImportError:
    HAS_JWT = False

# ---------- JSON output (SORTED KEYS → same as Flask jsonify) ----------
try:
    import orjson
    def _jsonify(data, status=200):
        return Response(
            orjson.dumps(data, option=orjson.OPT_SORT_KEYS),
            status=status,
            mimetype='application/json'
        )
except ImportError:
    def _jsonify(data, status=200):
        return Response(
            json.dumps(data, separators=(',', ':'), ensure_ascii=False, sort_keys=True),
            status=status,
            mimetype='application/json'
        )


app = Flask(__name__)
CORS(app)

# ===========================================================
# Ashish Yadav
# ===========================================================
BRAND_NAME = "URxFF"
OWNER_HANDLE = "@M0vie_C0pyRight"
CHANNEL_URL = "https://instagram.com/6_hf0"
GROUP_URL = "https://t.me/Unknown_Reason"

# ===========================================================
# CONFIG
# ===========================================================
MAIN_KEY = b"4>!?DMF*4U+:T$.4"
MAIN_IV  = b"tru1*eN!tIC.b}j~"

USERAGENT = "Dalvik/2.1.0 (Linux; U; Android 14; CPH2095 Build/RKQ1.211119.001)"
LOGIN_URL = "https://loginbp.ppmainecoonghj.com"
OB_VERSION     = "OB56"
CLIENT_VERSION = "1.135.3"

# ===========================================================
# CREDENTIALS
# ===========================================================
ACCOUNT_CREDENTIALS = {
    "BD": {
        "uid": "BD-UID",
        "password": "BD-PASS",
    },
    "IND": {
        "uid": "8642663136",
        "password": "AD23F2F78E144D766802313EB9ED115E6829F508E6424DFBAFEC1FAF6202D41F",
    },
    "BR": {
        "uid": "BR-UID",
        "password": "BR-PASS",
    },
}

REGION_CONFIG = {
    "BD":  {"server_url": "https://clientbp.ppmainecoonghj.com",   "release_version": "OB56"},
    "IND": {"server_url": "https://client.ind.freefiremobile.com", "release_version": "OB56"},
    "BR":  {"server_url": "https://client.us.freefiremobile.com",  "release_version": "OB56"},
}

REGION_PRIORITY = ["BD", "IND", "BR"]

# in-memory token cache (per serverless warm container)
_token_cache = {}

# negative cache: region -> (retry_after_ts, consecutive_failures)
_token_failures = {}
_last_auth_error = {}
_last_lookup_error = {}
AUTH_COOLDOWN_BASE = 60
AUTH_COOLDOWN_MAX = 600


def has_valid_credentials(region):
    """Ignore placeholder credentials (e.g. BD-UID / BD-PASS)."""
    cred = ACCOUNT_CREDENTIALS.get(region)
    if not cred:
        return False
    uid = str(cred.get("uid", "")).strip()
    password = str(cred.get("password", "")).strip()
    return uid.isdigit() and bool(password) and "PASS" not in password.upper()

# ===========================================================
# AES HELPERS
# ===========================================================
def pad_text(text: bytes) -> bytes:
    padding_length = AES.block_size - (len(text) % AES.block_size)
    return text + bytes([padding_length] * padding_length)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad_text(plaintext))


def encrypt_message(plaintext: bytes) -> bytes:
    return aes_cbc_encrypt(MAIN_KEY, MAIN_IV, plaintext)


# ===========================================================
# MANUAL PROTOBUF (MajorLogin payload)
# ===========================================================
def encode_varint(value):
    out = []
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def build_payload_from_dict(fields_dict):
    payload = b''
    for key, value in sorted(fields_dict.items()):
        field_num = int(key)
        if isinstance(value, bool):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(1 if value else 0)
        elif isinstance(value, int):
            payload += encode_varint((field_num << 3) | 0) + encode_varint(value)
        elif isinstance(value, str):
            data = value.encode('utf-8')
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data
        elif isinstance(value, bytes):
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(value)) + value
        elif isinstance(value, dict):
            sub = build_payload_from_dict(value)
            payload += encode_varint((field_num << 3) | 2) + encode_varint(len(sub)) + sub
        else:
            raise TypeError(f"Unsupported type for field {field_num}")
    return payload


def decode_protobuf(data):
    pos = 0
    length = len(data)
    fields = {}
    while pos < length:
        key, pos = _DecodeVarint(data, pos)
        field_number = key >> 3
        wire_type = key & 7
        if wire_type == 0:
            value, pos = _DecodeVarint(data, pos)
        elif wire_type == 2:
            size, pos = _DecodeVarint32(data, pos)
            raw = data[pos:pos + size]
            pos += size
            try:
                value = decode_protobuf(raw)
            except Exception:
                value = raw
        elif wire_type == 5:
            value = int.from_bytes(data[pos:pos + 4], 'little')
            pos += 4
        elif wire_type == 1:
            value = int.from_bytes(data[pos:pos + 8], 'little')
            pos += 8
        else:
            raise ValueError(f"Unsupported wire type {wire_type}")

        if field_number in fields:
            if not isinstance(fields[field_number], list):
                fields[field_number] = [fields[field_number]]
            fields[field_number].append(value)
        else:
            fields[field_number] = value
    return fields


def build_major_login_payload(open_id, access_token):
    fields = {
        3: str(datetime.now())[:-7],
        4: "free fire",
        5: 2,
        7: f"{CLIENT_VERSION}",
        8: "Android OS 11 / API-30 (RQ3A.210805.001)",
        9: "Handheld",
        10: "Verizon",
        11: "WIFI",
        12: 1080,
        13: 2400,
        14: "440",
        15: "ARMv8",
        16: 6144,
        17: "Adreno (TM) 650",
        18: "OpenGL ES 3.2 V@1.50",
        19: f"Google|{uuid.uuid4()}",
        20: "",
        21: "en",
        22: open_id,
        23: "4",
        24: "Handheld",
        25: {6: 55, 8: 81},
        29: access_token,
        30: 2,
        41: "Verizon",
        42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 128512, 61: 38000, 62: 110731, 63: 18000, 64: 18000, 65: 26628,
        66: 25000, 67: 119234, 73: 3,
        74: "/data/app/~~random/base.apk",
        76: 1, 77: "hash|base.apk", 78: 3, 79: 2, 81: "64", 83: "2024010012",
        86: "OpenGLES3", 87: 16383, 88: 4,
        89: b"FwQVTgUPX1UaUllDDwcWCRBpWAUOUgsvA1snWlBaO1kFYg==",
        92: 9000, 93: "android", 94: "", 95: 110009, 97: 1, 98: 0, 99: "4", 100: "4",
    }
    return build_payload_from_dict(fields)


# ===========================================================
# OAUTH
# ===========================================================
OAUTH_HEADERS = {
    "User-Agent": "GarenaMSDK/5.5.0P1(SM-G998B;Android 13;en-US;USA;)",
    "Content-Type": "application/x-www-form-urlencoded",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "close",
}
OAUTH_PAYLOAD_TEMPLATE = {
    "response_type": "token",
    "client_type": "2",
    "client_secret": "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3",
    "client_id": "100067",
}


OAUTH_RETRY_DELAYS = (2.0, 4.0)


async def oauth_guest(uid, password):
    payload = OAUTH_PAYLOAD_TEMPLATE.copy()
    payload["uid"] = uid
    payload["password"] = password

    last_error = "OAuth request failed"
    for attempt in range(len(OAUTH_RETRY_DELAYS) + 1):
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                r = await client.post(
                    "https://100067.connect.garena.com/oauth/guest/token/grant",
                    data=payload, headers=OAUTH_HEADERS
                )
        except Exception as e:
            last_error = f"OAuth request error: {e}"
            if attempt < len(OAUTH_RETRY_DELAYS):
                await asyncio.sleep(OAUTH_RETRY_DELAYS[attempt])
                continue
            return None, last_error

        if r.status_code == 200:
            try:
                j = r.json()
            except ValueError:
                return None, "OAuth invalid JSON"
            open_id = j.get("open_id")
            access_token = j.get("access_token")
            if not open_id or not access_token:
                return None, f"OAuth missing fields: keys={list(j.keys())}"
            return (open_id, access_token), None

        if r.status_code == 429:
            # Garena rate limit: retry a couple of times with backoff
            last_error = f"OAuth HTTP 429: {r.text[:200]}"
            if attempt < len(OAUTH_RETRY_DELAYS):
                await asyncio.sleep(OAUTH_RETRY_DELAYS[attempt])
                continue
            return None, last_error

        # Non-retryable (e.g. 400 invalid params/credentials)
        return None, f"OAuth HTTP {r.status_code}: {r.text[:200]}"

    return None, last_error


# ===========================================================
# MAJOR LOGIN
# ===========================================================
MAJORLOGIN_HEADERS = {
    "User-Agent": "UnityPlayer/2021.3.14f1 (UnityWebRequest/1.0, libcurl/7.84.0-DEV)",
    "Accept": "*/*",
    "Accept-Encoding": "deflate, gzip",
    "X-Ga-Sv": "1789534056",
    "Authorization": "Bearer ",
    "X-Ga": "v1 1",
    "ReleaseVersion": f"{OB_VERSION}",
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Unity-Version": "2021.3.14f1",
}


async def major_login_full(open_id, access_token):
    if not access_token or not access_token.strip():
        return None, "Missing access_token for MajorLogin"

    plain = build_major_login_payload(open_id, access_token)
    encrypted = encrypt_message(plain)

    headers = MAJORLOGIN_HEADERS.copy()
    headers["Authorization"] = f"Bearer {access_token.strip()}"

    url = LOGIN_URL.rstrip('/') + "/MajorLogin"
    last_error = ""

    for attempt in range(3):
        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False) as client:
                r = await client.post(url, content=encrypted, headers=headers)

            if r.status_code == 200:
                body = r.content
                if len(body) > 64:
                    try:
                        d0 = decode_protobuf(body)
                        if 8 not in d0:
                            body = body[64:]
                    except Exception:
                        body = body[64:]

                decoded = decode_protobuf(body)

                jwt_token = decoded.get(8)
                if isinstance(jwt_token, bytes):
                    jwt_token = jwt_token.decode('utf-8', errors='replace')

                client_url = decoded.get(10)
                if isinstance(client_url, bytes):
                    client_url = client_url.decode('utf-8', errors='replace')
                if client_url and not client_url.startswith(('http://', 'https://')):
                    client_url = 'https://' + client_url

                if jwt_token and client_url:
                    lock_region = None
                    if HAS_JWT:
                        try:
                            payload_dec = pyjwt.decode(jwt_token,
                                                       options={"verify_signature": False})
                            lock_region = payload_dec.get("lock_region")
                        except Exception:
                            pass

                    return {
                        "token":      jwt_token,
                        "lockRegion": lock_region,
                        "serverUrl":  client_url,
                    }, None

                last_error = "Missing JWT or client URL (Field 8/10)"
            else:
                last_error = f"HTTP {r.status_code}: {r.content[:150]!r}"
        except Exception as e:
            last_error = f"Request error: {e}"

        print(f"[!] MajorLogin Attempt {attempt+1} failed: {last_error}")
        await asyncio.sleep(1)

    return None, f"MajorLogin failed after 3 attempts: {last_error}"


def decode_jwt(token):
    if not HAS_JWT or not token:
        return {}
    try:
        return pyjwt.decode(token, options={"verify_signature": False})
    except Exception:
        return {}


# ===========================================================
# TOKEN MANAGER (cache)
# ===========================================================
async def generate_token_direct(region):
    if not has_valid_credentials(region):
        return None
    cred = ACCOUNT_CREDENTIALS[region]

    creds, err = await oauth_guest(cred['uid'], cred['password'])
    if err:
        _last_auth_error[region] = f"OAuth: {err}"
        print(f"❌ OAuth error ({region}): {err}")
        return None
    open_id, access_token = creds

    ml, err = await major_login_full(open_id, access_token)
    if err:
        _last_auth_error[region] = f"MajorLogin: {err}"
        print(f"❌ MajorLogin error ({region}): {err}")
        return None
    _last_auth_error.pop(region, None)

    return {
        'token':      f"Bearer {ml['token']}",
        'region':     ml.get('lockRegion') or region,
        'server_url': ml.get('serverUrl') or REGION_CONFIG[region]['server_url'],
        'expires_at': time.time() + 25200,   # 7 hours
    }


async def get_token(region):
    if not has_valid_credentials(region):
        return None

    cached = _token_cache.get(region)
    if cached and cached.get('expires_at', 0) > time.time():
        return cached

    # Respect cooldown after a failed login (prevents hammering OAuth on every request)
    failure = _token_failures.get(region)
    if failure and failure[0] > time.time():
        return None

    token_info = await generate_token_direct(region)
    if token_info:
        _token_cache[region] = token_info
        _token_failures.pop(region, None)
        return token_info

    prev = failure[1] if failure else 0
    cooldown = min(AUTH_COOLDOWN_MAX, AUTH_COOLDOWN_BASE * (2 ** prev))
    _token_failures[region] = (time.time() + cooldown, prev + 1)
    print(f"[!] {region} login failed, cooling down for {cooldown}s")
    return None


# ===========================================================
# ACCOUNT INFO FETCH
# ===========================================================
async def GetAccountInformation(uid, region):
    try:
        token_info = await get_token(region)
        if not token_info:
            return None

        actual_region = token_info.get('region', region)
        token = token_info['token']
        server_url = token_info['server_url']
        config = REGION_CONFIG.get(actual_region, REGION_CONFIG["BD"])

        req_msg = main_pb2.GetPlayerPersonalShow()
        json_format.ParseDict({'a': uid, 'b': '7'}, req_msg)
        data_enc = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, req_msg.SerializeToString())

        headers = {
            'User-Agent': USERAGENT,
            'Connection': "Keep-Alive",
            'Accept-Encoding': "gzip",
            'Content-Type': "application/octet-stream",
            'Authorization': token,
            'X-Unity-Version': "2018.4.11f1",
            'X-GA': "v1 1",
            'ReleaseVersion': config['release_version'],
        }

        async with httpx.AsyncClient(timeout=15.0, verify=False) as client:
            resp = await client.post(server_url + '/GetPlayerPersonalShow',
                                     content=data_enc, headers=headers)

        if resp.status_code != 200:
            _last_lookup_error[region] = (
                f"GetPlayerPersonalShow HTTP {resp.status_code}: {resp.content[:120]!r}"
            )
            return None

        account_info = AccountPersonalShow_pb2.AccountPersonalShowInfo()
        account_info.ParseFromString(resp.content)
        result = json.loads(json_format.MessageToJson(account_info))

        is_banned = result.get("isBanned", False)
        if isinstance(is_banned, bool):
            result["ban_status"] = "🔴 BANNED" if is_banned else "🟢 UNBANNED"
        else:
            result["ban_status"] = "❓ UNKNOWN"

        result["region"] = actual_region
        _last_lookup_error.pop(region, None)
        return result
    except Exception as e:
        _last_lookup_error[region] = f"{type(e).__name__}: {e}"
        print(f"❌ GetAccountInformation error ({region}): {e}")
        return None


# ===========================================================
# HELPERS
# ===========================================================
_ITEM_NAME_CACHE = {}

def get_item_name(item_id):
    if not item_id or item_id == "0" or item_id == 0:
        return "N/A"
    key = str(item_id)
    if key in _ITEM_NAME_CACHE:
        return _ITEM_NAME_CACHE[key]
    try:
        with httpx.Client(timeout=3.0) as client:
            r = client.get(f"https://api.danger.workers.dev/item/{key}")
            if r.status_code == 200:
                data = r.json()
                name = data.get("name", key)
            else:
                name = key
    except Exception:
        name = key
    _ITEM_NAME_CACHE[key] = name
    return name


def get_item_details(item_id):
    if not item_id or item_id == "0" or item_id == 0:
        return {"id": "0", "name": "N/A"}
    return {"id": str(item_id), "name": get_item_name(item_id)}


def get_rank_name(rp):
    try:
        rp = int(rp)
    except Exception:
        return "N/A"
    if rp == 0: return "Bronze I"
    if rp < 100: return "Bronze II"
    if rp < 200: return "Bronze III"
    if rp < 300: return "Silver I"
    if rp < 400: return "Silver II"
    if rp < 500: return "Silver III"
    if rp < 600: return "Gold I"
    if rp < 700: return "Gold II"
    if rp < 800: return "Gold III"
    if rp < 900: return "Platinum I"
    if rp < 1000: return "Platinum II"
    if rp < 1100: return "Platinum III"
    if rp < 1200: return "Diamond I"
    if rp < 1300: return "Diamond II"
    if rp < 1400: return "Diamond III"
    if rp < 1500: return "Heroic"
    if rp < 2000: return "Master"
    return "Grandmaster"


def ts_to_bst(ts):
    try:
        dt = datetime.fromtimestamp(int(ts), tz=timezone.utc).astimezone(
            timezone(timedelta(hours=6))
        )
        return dt.strftime("%d %B %Y at %I:%M:%S %p") + " (BST)"
    except Exception:
        return "N/A"


def relative_time(ts):
    try:
        ts = int(ts)
        if ts <= 0:
            return "N/A"
        now = datetime.now(timezone.utc)
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        seconds = max(0, int((now - dt).total_seconds()))
        if seconds < 60:
            return f"{seconds} second(s) ago"
        minutes = seconds // 60
        if minutes < 60:
            return f"{minutes} minute(s) ago"
        hours = minutes // 60
        if hours < 24:
            return f"{hours} hour(s) ago"
        days = hours // 24
        if days < 365:
            return f"{days} day(s) ago"
        years = days // 365
        rem_days = days % 365
        return f"{years} year(s), {rem_days} day(s) ago"
    except Exception:
        return "N/A"


def resolve_id_list(values):
    result = []
    for value in values or []:
        result.append(get_item_details(value))
    return result


# ===========================================================
# /info  —  SAME OUTPUT AS BEFORE (SORTED KEYS)
# ===========================================================
@app.route('/info')
def get_full_info():
    uid = request.args.get('uid')
    if not uid:
        return _jsonify({"error": "UID required"}, 400)
    try:
        uid_int = int(uid)
    except Exception:
        return _jsonify({"error": "Invalid UID"}, 400)

    async def try_all_regions_parallel():
        tasks = [asyncio.create_task(GetAccountInformation(uid_int, r))
                 for r in REGION_PRIORITY]
        try:
            for coro in asyncio.as_completed(tasks, timeout=20):
                try:
                    data = await coro
                    if data:
                        for t in tasks:
                            if not t.done():
                                t.cancel()
                        return data
                except Exception:
                    continue
        except asyncio.TimeoutError:
            pass

        for t in tasks:
            if not t.done():
                t.cancel()
        return None

    try:
        account_data = asyncio.run(try_all_regions_parallel())
    except Exception as e:
        print(f"❌ Global error: {e}")
        account_data = None

    if not account_data:
        now = time.time()
        valid_regions = [r for r in REGION_PRIORITY if has_valid_credentials(r)]
        diagnostics = {}
        for r in valid_regions:
            fail = _token_failures.get(r)
            diagnostics[r] = {
                "has_token": r in _token_cache,
                "cooldown_remaining": max(0, int(fail[0] - now)) if fail else 0,
                "last_auth_error": _last_auth_error.get(r),
                "last_lookup_error": _last_lookup_error.get(r),
            }
        auth_broken = valid_regions and all(
            (not d["has_token"]) and (d["last_auth_error"] or d["cooldown_remaining"] > 0)
            for d in diagnostics.values()
        )
        if auth_broken:
            return _jsonify({
                "error": "Login to game server failed (auth/rate limit). Try again shortly.",
                "diagnostics": diagnostics,
            }, 503)
        return _jsonify({"error": "Player not found", "diagnostics": diagnostics}, 404)

    used_region = account_data.get("region", "Unknown")

    basic   = account_data.get("basicInfo", {})
    clan    = account_data.get("clanBasicInfo", {})
    social  = account_data.get("socialInfo", {})
    pet     = account_data.get("petInfo", {})
    captain = account_data.get("captainBasicInfo", {})
    credit  = account_data.get("creditScoreInfo", {})

    prime_level = "N/A"
    try:
        prime_data = basic.get("primeLevel")
        if isinstance(prime_data, dict):
            prime_level = prime_data.get("level", "N/A")
        elif prime_data is not None:
            prime_level = str(prime_data)
    except Exception:
        prime_level = "N/A"

    profile = account_data.get("profileInfo", {})
    weapon_shows = basic.get("weaponSkinShows", [])
    selected_slots = basic.get("selectedItemSlots", [])
    clothes = profile.get("clothes", [])
    equipped_skills = profile.get("equipedSkills", [])
    created_at = basic.get("createAt", 0)
    last_login = basic.get("lastLoginAt", 0)

    response = {
        "status": "success",
        "brand": {
            "name": BRAND_NAME,
            "owner": OWNER_HANDLE,
            "channel": CHANNEL_URL,
            "group": GROUP_URL,
        },
        "server_used": used_region,
        "BanStatus": account_data.get("ban_status", "❓ UNKNOWN"),
        "BasicInformation": {
            "PrimeLevel": prime_level,
            "Name": basic.get("nickname", "N/A"),
            "UID": uid,
            "Level": basic.get("level", "N/A"),
            "Exp": basic.get("exp", "N/A"),
            "Region": basic.get("region", used_region),
            "Likes": basic.get("liked", "N/A"),
            "HonorScore": credit.get("creditScore", "N/A"),
            "CelebrityStatus": "Yes" if basic.get("showBrRank") else "No",
            "Title": get_item_name(basic.get("title", "0")),
            "TitleID": basic.get("title", "0"),
            "Signature": social.get("signature", "N/A"),
            "Banner": get_item_details(basic.get("bannerId", "0")),
            "Avatar": get_item_details(basic.get("headPic", "0")),
            "ClanName": basic.get("clanName", clan.get("clanName", "No Guild")),
            "ClanID": basic.get("clanId", clan.get("clanId", "N/A")),
        },
        "ActivityInformation": {
            "MostRecentOB": basic.get("releaseVersion", "N/A"),
            "BooyahPass": "Yes" if basic.get("hasElitePass") else "No",
            "CurrentBpBadges": basic.get("badgeCnt", "N/A"),
            "BRRank": get_rank_name(basic.get("rankingPoints", 0)),
            "BRPoints": basic.get("rankingPoints", 0),
            "CSRank": basic.get("csRank", "N/A"),
            "CSPoints": basic.get("csRankingPoints", "N/A"),
            "ShowBRRank": "True" if basic.get("showBrRank") else "False",
            "ShowCSRank": "True" if basic.get("showCsRank") else "False",
            "CreatedAt": ts_to_bst(created_at),
            "CreatedAgo": relative_time(created_at),
            "AccountAge": relative_time(created_at),
            "LastLogin": ts_to_bst(last_login),
            "LastLoginAgo": relative_time(last_login),
        },
        "EquipmentAndItems": {
            "Character": {
                "CharacterID": profile.get("avatarId", "0"),
                "SkinColor": profile.get("skinColor", "N/A"),
                "Selected": profile.get("isSelected", False),
                "AwakenSelected": profile.get("isSelectedAwaken", False),
            },
            "Outfit": {
                "Equipped": resolve_id_list(clothes),
                "EquippedCount": len(clothes),
            },
            "EquippedSkills": resolve_id_list(equipped_skills),
            "WeaponSkins": resolve_id_list(weapon_shows),
            "SelectedItemSlots": resolve_id_list(selected_slots),
            "Banner": get_item_details(basic.get("bannerId", "0")),
            "Avatar": get_item_details(basic.get("headPic", "0")),
            "Title": get_item_details(basic.get("title", "0")),
        },
        "PetDetails": {
            "Equipped": "Yes" if pet.get("isSelected") else "No",
            "PetID": pet.get("id", "N/A"),
            "PetNick": pet.get("name", "N/A"),
            "PetType": get_item_name(pet.get("id", "0")),
            "PetSkill": get_item_name(pet.get("selectedSkillId", "0")),
            "PetSkillID": pet.get("selectedSkillId", "0"),
            "PetSkin": get_item_name(pet.get("skinId", "0")),
            "PetSkinID": pet.get("skinId", "0"),
            "PetExp": pet.get("exp", "N/A"),
            "PetLevel": pet.get("level", "N/A"),
            "PetActions": pet.get("actions", []),
            "PetSkills": pet.get("skills", []),
        },
        "GuildInformation": {
            "GuildName": clan.get("clanName", "No Guild"),
            "GuildID": clan.get("clanId", "N/A"),
            "GuildLevel": clan.get("clanLevel", "N/A"),
            "LiveMembers": clan.get("memberNum", "N/A"),
            "MaxMembers": clan.get("capacity", "N/A"),
            "CaptainID": clan.get("captainId", "N/A"),
            "HonorPoint": clan.get("honorPoint", "N/A"),
        },
        "LeaderInformation": {
            "Name": captain.get("nickname", "N/A"),
            "UID": captain.get("accountId", "N/A"),
            "Level": captain.get("level", "N/A"),
            "Region": captain.get("region", "N/A"),
            "BooyahPass": "Yes" if captain.get("hasElitePass") else "No",
            "CreatedAt": ts_to_bst(captain.get("createAt", 0)),
            "CreatedAgo": relative_time(captain.get("createAt", 0)),
            "LastLogin": ts_to_bst(captain.get("lastLoginAt", 0)),
            "LastLoginAgo": relative_time(captain.get("lastLoginAt", 0)),
            "MostRecentOB": captain.get("releaseVersion", "N/A"),
            "Title": get_item_name(captain.get("title", "0")),
            "BpBadges": captain.get("badgeCnt", "N/A"),
            "BRRank": get_rank_name(captain.get("rankingPoints", 0)),
            "BRPoints": captain.get("rankingPoints", 0),
            "CSRank": captain.get("csRank", "N/A"),
            "CSPoints": captain.get("csRankingPoints", "N/A"),
        },
        "SocialInformation": {
            "Language": social.get("language", "N/A"),
            "Signature": social.get("signature", "N/A"),
            "Gender": social.get("gender", "N/A"),
            "TimeOnline": social.get("timeOnline", "N/A"),
            "TimeActive": social.get("timeActive", "N/A"),
        },
    }

    # Return the assembled response. Without this, Flask returns HTTP 500.
    return _jsonify(response)


# ===========================================================
# /token  —  SAME OUTPUT AS OLD EXTERNAL API
# ===========================================================
def _build_token_response(open_id, access_token, jwt_token):
    decoded = decode_jwt(jwt_token)
    platform_raw = decoded.get("external_type")
    try:
        platform = int(platform_raw) if platform_raw is not None else None
    except (TypeError, ValueError):
        platform = platform_raw

    return {
        "account_id":   decoded.get("account_id"),
        "account_name": decoded.get("nickname"),
        "open_id":      open_id,
        "access_token": access_token,
        "platform":     platform,
        "region":       decoded.get("lock_region"),
        "status":       "success",
        "token":        jwt_token,
    }


async def full_login(uid, password):
    creds, err = await oauth_guest(uid, password)
    if err:
        return None, err
    open_id, access_token = creds

    ml, err = await major_login_full(open_id, access_token)
    if err:
        return None, err

    return _build_token_response(open_id, access_token, ml["token"]), None


@app.route('/token', methods=['GET'])
@app.route('/login', methods=['GET'])
def route_login():
    uid = request.args.get('uid')
    password = request.args.get('password')
    if not uid or not password:
        return _jsonify({"status": "failed", "message": "Missing uid or password"}, 400)
    result, err = asyncio.run(full_login(uid, password))
    if err:
        return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(result)


@app.route('/access-jwt', methods=['GET'])
def route_access_jwt():
    access_token = request.args.get('access_token')
    open_id = request.args.get('open_id')
    if not access_token:
        return _jsonify({"status": "failed", "message": "Missing access_token"}, 400)
    if not open_id:
        return _jsonify({"status": "failed", "message": "Missing open_id"}, 400)
    ml, err = asyncio.run(major_login_full(open_id, access_token))
    if err:
        return _jsonify({"status": "failed", "message": err}, 400)
    return _jsonify(_build_token_response(open_id, access_token, ml["token"]))


# ===========================================================
# MISC ROUTES
# ===========================================================
@app.route('/')
def home():
    return _jsonify({
        "status": "running",
        "version": "OB56",
        "endpoint": "/info?uid=UID",
        "example": "/info?uid=1844109412",
        "priority": "BD",
        "brand": BRAND_NAME,
        "owner": OWNER_HANDLE,
        "channel": CHANNEL_URL,
        "group": GROUP_URL,
        "credit": BRAND_NAME
    })


@app.route('/status')
def token_status():
    now = time.time()
    status = {}
    for region, info in _token_cache.items():
        expires_in = info['expires_at'] - now
        status[region] = {"has_token": True, "expires_in": f"{expires_in/3600:.1f} hours"}
    failures = {}
    for region, (retry_after, count) in _token_failures.items():
        failures[region] = {
            "cooldown_remaining": max(0, int(retry_after - now)),
            "consecutive_failures": count,
            "last_auth_error": _last_auth_error.get(region),
        }
    return _jsonify({
        "total_tokens": len(_token_cache),
        "tokens": status,
        "failures": failures,
        "last_auth_errors": _last_auth_error,
        "last_lookup_errors": _last_lookup_error,
        "valid_credential_regions": [r for r in REGION_PRIORITY if has_valid_credentials(r)],
    })


# ===========================================================
# Vercel entry point
# ===========================================================
handler = app

if __name__ == '__main__':
    import os
    port = int(os.environ.get('PORT', 5004))
    app.run(host='0.0.0.0', port=port, debug=False)