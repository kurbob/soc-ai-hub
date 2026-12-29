import os
import re
import io
import hmac
import time
import json
import base64
import struct
import hashlib
import secrets
import shutil
import asyncio
import threading
import logging
import logging.handlers
import datetime
import urllib.parse
from collections import defaultdict
from contextlib import asynccontextmanager
from typing import Optional, List, Dict, Any

import db

import requests
from fastapi import (
    FastAPI,
    WebSocket,
    WebSocketDisconnect,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    Depends,
)
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from anonymizer import AnonymizerEngine
from notifier import NotificationDispatcher, DEFAULT_NOTIFY_VERDICTS
from verdict_engine import VerdictEngine, VALID_CLASSIFICATIONS
import passkeys
from isolation import (
    ISOLATION_STATUS_LABELS,
    ISOLATED_STATUSES,
    FREE_STATUSES,
    ISOLATION_TIMEOUT_MIN_SEC,
    ISOLATION_TIMEOUT_MAX_SEC,
    net_isolate_on,
    net_isolate_off,
    net_isolate_list,
    search_kuma_assets,
    normalize_asset,
    normalize_host_token,
    upsert_edr_hosts,
    resolve_host_tokens,
    search_edr_registry,
    verdict_isolation_targets,
    group_targets_by_server,
    _row_to_match,
)

try:
    import qrcode
    import qrcode.image.svg
    HAS_QRCODE = True
except ImportError:
    HAS_QRCODE = False

DATA_DIR = os.getenv("DATA_DIR", "/app/data")
SHARED_DIR = os.getenv("SHARED_DIR", "/app/shared")
LOGS_DIR = os.path.join(SHARED_DIR, "logs")
HUB_KEY_FILE = os.path.join(SHARED_DIR, ".hub_api_key")
INITIAL_ADMIN_FILE = os.path.join(DATA_DIR, "initial_admin.txt")

SESSION_COOKIE_NAME = "soc_session"
SESSION_TTL_HOURS = 24
MFA_CHALLENGE_TTL_SEC = 300

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

HUB_LOG_PATH = os.path.join(LOGS_DIR, "hub.log")

LOG_FORMAT = "%(asctime)s [%(levelname)s] [hub] %(message)s"
_file_handler = logging.handlers.RotatingFileHandler(
    HUB_LOG_PATH, maxBytes=10_000_000, backupCount=2, encoding="utf-8"
)
_file_handler.setFormatter(logging.Formatter(LOG_FORMAT))
_stream_handler = logging.StreamHandler()
_stream_handler.setFormatter(logging.Formatter(LOG_FORMAT))

root_logger = logging.getLogger()
root_logger.setLevel(logging.INFO)
root_logger.handlers = [_file_handler, _stream_handler]

for uv_logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
    uv_logger = logging.getLogger(uv_logger_name)
    uv_logger.handlers = [_file_handler, _stream_handler]
    uv_logger.propagate = False

logger = logging.getLogger("soc-hub")

DEFAULT_SYSTEM_PROMPT = (
    "Ты SOC-аналитик. Проанализируй события инцидента/алерта безопасности и вынеси вердикт.\n"
    "ПЕРВОЙ строкой ответа строго укажи одно из значений:\n"
    "VERDICT: TP (подтвержденная угроза)\n"
    "VERDICT: SUSPICIOUS (подозрительно, требует проверки)\n"
    "VERDICT: FP (ложное срабатывание)\n\n"
    "Далее кратко и по делу в Markdown:\n"
    "1. Что произошло (хост, пользователь, процесс/источник).\n"
    "2. Почему вынесен такой вердикт.\n"
    "3. Рекомендуемые действия."
)

ALLOWED_LOG_SERVICES = {
    "hub": os.path.join(LOGS_DIR, "hub.log"),
    "siem-collector": os.path.join(LOGS_DIR, "siem-collector.log"),
    "edr-collector": os.path.join(LOGS_DIR, "edr-collector.log"),
}

VALID_VERDICTS = ("TP", "BTP", "SUSPICIOUS", "FP", "PENDING", "PROCESSING", "ERROR")
VALID_ROLES = ("admin", "analyst")
VALID_LLM_PROVIDERS = ("lmstudio", "ollama", "openai")

# v15.0: сетевая изоляция — настраиваемая система прав
ISOLATION_PERMISSION = "isolation.execute"
AVAILABLE_PERMISSIONS = (ISOLATION_PERMISSION,)
DEFAULT_ROLE_PERMISSIONS: Dict[str, List[str]] = {"admin": ["*"], "analyst": []}
ISOLATION_CONFIRM_WINDOW_SEC = 600   # сколько секунд подтверждать статус SENT через netIsolate/list
ISOLATION_PENDING_STALE_SEC = 300    # PENDING старше этого — считать зависшим (край хаба)
ISOLATION_ACTION_WINDOW_H = 24       # горизонт подтверждения статусов в isolation_actions

LOG_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")


# --- Security & Cryptography Helpers ---

def parse_bool(value: Any) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "y")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 310_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = base64.b64decode(parts[2])
        expected = base64.b64decode(parts[3])
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.strip().upper().replace(" ", "")
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code_int).zfill(digits)


def verify_totp_code(secret_b32: str, code: str, window: int = 1) -> bool:
    if not secret_b32 or not code:
        return False
    clean_code = re.sub(r"\s+", "", str(code))
    if not clean_code.isdigit() or len(clean_code) != 6:
        return False
    try:
        counter = int(time.time() // 30)
        for delta in range(-window, window + 1):
            if hmac.compare_digest(_hotp(secret_b32, counter + delta, 6), clean_code):
                return True
    except Exception:
        return False
    return False


def build_totp_uri(username: str, secret_b32: str, issuer: str = "SOC AI Hub") -> str:
    label = urllib.parse.quote(f"{issuer}:{username}")
    q_issuer = urllib.parse.quote(issuer)
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer={q_issuer}&algorithm=SHA1&digits=6&period=30"


def generate_totp_qr_svg(uri: str) -> str:
    if not HAS_QRCODE:
        return ""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=6,
        border=2,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


_auth_attempts: Dict[str, List[float]] = defaultdict(list)


def check_rate_limit(key: str, max_attempts: int = 10, window_sec: int = 300):
    now = time.time()
    recent = [ts for ts in _auth_attempts[key] if now - ts < window_sec]
    _auth_attempts[key] = recent
    if len(recent) >= max_attempts:
        raise HTTPException(
            status_code=429,
            detail="Слишком много неудачных попыток входа. Повторите через 5 минут.",
        )


def record_failed_attempt(key: str):
    _auth_attempts[key].append(time.time())


def clear_failed_attempts(key: str):
    _auth_attempts.pop(key, None)


# --- Database (PostgreSQL via hub/db.py ConnectionPool) ---

_settings_cache: Dict[str, str] = {}
_settings_cache_ts: float = 0.0
_settings_cache_lock = threading.Lock()
SETTINGS_CACHE_TTL_SEC = 5.0


def get_db():
    return db.get_conn()


def sync_hub_key_file(api_key: str):
    try:
        os.makedirs(SHARED_DIR, exist_ok=True)
        with open(HUB_KEY_FILE, "w", encoding="utf-8") as f:
            f.write(api_key.strip())
    except Exception as e:
        logger.warning(f"Failed to sync hub key file: {e}")


def init_db():
    """Быстрая инициализация схемы PostgreSQL и начальных записей."""
    db.init_pool()
    db.init_schema()

    defaults = {
        "hub_api_key": os.getenv("HUB_API_KEY", "change-me-super-secret-key"),
        "session_idle_timeout_min": os.getenv("SESSION_IDLE_TIMEOUT_MIN", "30"),
        "webauthn_enabled": "True",
        "webauthn_rp_id": os.getenv("WEBAUTHN_RP_ID", ""),
        "webauthn_rp_name": "SOC AI Hub",
        "webauthn_require_uv": "True",
        "webauthn_bypass_totp": "True",
        "verdict_retention_days": "30",
        "log_retention_days": "14",
        "lm_provider": "lmstudio",
        "lm_url": os.getenv("LM_STUDIO_URL", "http://host.docker.internal:1234"),
        "lm_api_key": "",
        "lm_model": os.getenv("LM_STUDIO_MODEL", ""),
        "lm_temperature": "0.2",
        "lm_concurrency": os.getenv("LM_CONCURRENCY", "1"),
        "lm_max_context_tokens": os.getenv("LM_MAX_CONTEXT_TOKENS", "128000"),
        "lm_request_interval_sec": os.getenv("LM_REQUEST_INTERVAL_SEC", "0"),
        "lm_use_system_prompt": os.getenv("LM_USE_SYSTEM_PROMPT", "True"),
        "lm_system_prompt": DEFAULT_SYSTEM_PROMPT,
        "tg_enabled": os.getenv("TG_ENABLED", "False"),
        "tg_token": os.getenv("TG_TOKEN", ""),
        "tg_chat_id": os.getenv("CHAT_ID", ""),
        "tg_verdicts": DEFAULT_NOTIFY_VERDICTS,
        "ntfy_enabled": os.getenv("NTFY_ENABLED", "False"),
        "ntfy_url": os.getenv("NTFY_URL", "https://ntfy.sh"),
        "ntfy_topic": os.getenv("NTFY_TOPIC", ""),
        "ntfy_token": os.getenv("NTFY_TOKEN", ""),
        "ntfy_username": os.getenv("NTFY_USERNAME", ""),
        "ntfy_password": os.getenv("NTFY_PASSWORD", ""),
        "ntfy_verdicts": DEFAULT_NOTIFY_VERDICTS,
        "ntfy_verify_ssl": "False",
        "siem_enabled": "True",
        "edr_enabled": "True",
        "siem_clear_queue_at": "",
        "edr_clear_queue_at": "",
    }
    with get_db() as conn:
        with conn.cursor() as cur:
            cur.executemany(
                "INSERT INTO app_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING",
                [(k, str(v)) for k, v in defaults.items()],
            )

        row = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'hub_api_key'"
        ).fetchone()
        if row:
            sync_hub_key_file(row["value"])

        user_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
        if user_cnt == 0:
            admin_user = (os.getenv("ADMIN_USERNAME") or "admin").strip() or "admin"
            env_pass = (os.getenv("ADMIN_PASSWORD") or "").strip()
            generated = False
            if not env_pass:
                env_pass = f"SocAdmin_{secrets.token_urlsafe(10)}"
                generated = True

            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO users (username, password_hash, role, totp_secret, totp_enabled, is_active, created_at)
                VALUES (%s, %s, 'admin', '', 0, 1, %s)
                ON CONFLICT (username) DO NOTHING
                """,
                (admin_user, hash_password(env_pass), now),
            )
            if generated:
                try:
                    with open(INITIAL_ADMIN_FILE, "w", encoding="utf-8") as f:
                        f.write(f"username={admin_user}\npassword={env_pass}\n")
                    os.chmod(INITIAL_ADMIN_FILE, 0o600)
                except Exception:
                    pass
                logger.warning(
                    f"Initial admin user '{admin_user}' created with auto-generated password: {env_pass} (also saved in {INITIAL_ADMIN_FILE})"
                )
            else:
                logger.info(f"Initial admin user '{admin_user}' created from environment configuration")


def run_slow_startup_migrations():
    """Фоновые миграции и создание индексов на verdicts после старта Uvicorn."""
    t0 = time.monotonic()
    with get_db() as conn:
        mig = conn.execute(
            "SELECT value FROM app_settings WHERE key = 'migration_verdicts_backfill_v1'"
        ).fetchone()
        if not mig or mig["value"] != "1":
            t1 = time.monotonic()
            conn.execute(
                "UPDATE verdicts SET ai_verdict = verdict, ai_raw_verdict = verdict "
                "WHERE (ai_verdict IS NULL OR ai_verdict = '') "
                "AND verdict IN ('TP', 'BTP', 'FP', 'SUSPICIOUS', 'ERROR')"
            )
            conn.execute(
                "UPDATE verdicts SET rule_name = title WHERE rule_name IS NULL OR rule_name = ''"
            )
            logger.info(f"Backfill of verdicts completed (took {time.monotonic() - t1:.1f}s)")
            conn.execute(
                "INSERT INTO app_settings (key, value) VALUES ('migration_verdicts_backfill_v1', '1') "
                "ON CONFLICT (key) DO UPDATE SET value = '1'"
            )
    t2 = time.monotonic()
    db.ensure_verdict_indexes()
    logger.info(f"Verdicts indexes ready (took {time.monotonic() - t2:.1f}s)")
    logger.info(f"Slow startup migrations completed in {time.monotonic() - t0:.1f}s")



async def startup_background_init():
    """Фоновая инициализация после бинда порта: кэш анонимайзера и
    подготовка схемы PostgreSQL — всё через asyncio.to_thread, чтобы
    event loop не блокировался."""
    global _bg_init_done
    try:
        t0 = time.monotonic()
        await asyncio.to_thread(anonymizer.reload_cache)
        logger.info(f"Anonymizer cache preloaded in {time.monotonic() - t0:.1f}s")
    except Exception as e:
        logger.warning(f"Anonymizer cache preload failed (lazy load will recover): {e}")
    try:
        t1 = time.monotonic()
        await asyncio.to_thread(anonymizer.init_audit_storage)
        logger.info(f"Audit storage migration completed in {time.monotonic() - t1:.1f}s")
    except Exception as e:
        logger.warning(f"Audit storage migration failed: {e}")
    try:
        t2 = time.monotonic()
        await asyncio.to_thread(run_slow_startup_migrations)
        logger.info(f"Slow migrations completed in {time.monotonic() - t2:.1f}s")
    except Exception as e:
        logger.error(f"Slow startup migrations failed: {e}")
    _bg_init_done = True


init_db()

# v15.3: кумулятивный счётчик всех вердиктов за историю наблюдений.
# Стартует с текущего COUNT(*); далее только инкремент при ingest новых
# карточек (ingest_verdict). Retention-очистка и bulk-delete счётчик не
# уменьшают — считаем, сколько вердиктов вообще побывало в системе.
with get_db() as conn:
    _verdicts_total_ever = conn.execute("SELECT COUNT(*) AS cnt FROM verdicts").fetchone()["cnt"]
    conn.execute(
        "INSERT INTO app_settings (key, value) VALUES ('verdicts_total_ever', %s) "
        "ON CONFLICT (key) DO NOTHING",
        (str(_verdicts_total_ever),),
    )

anonymizer = AnonymizerEngine()
notifier = NotificationDispatcher()
verdict_engine = VerdictEngine()


def get_all_settings() -> Dict[str, str]:
    global _settings_cache, _settings_cache_ts
    now = time.monotonic()
    if _settings_cache and (now - _settings_cache_ts) < SETTINGS_CACHE_TTL_SEC:
        return dict(_settings_cache)
    with get_db() as conn:
        rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
    data = {r["key"]: r["value"] for r in rows}
    with _settings_cache_lock:
        _settings_cache = data
        _settings_cache_ts = now
    return dict(data)


def set_setting(key: str, value: Any):
    global _settings_cache_ts
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO app_settings (key, value) VALUES (%s, %s)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, str(value)),
        )
    with _settings_cache_lock:
        _settings_cache[key] = str(value)
        _settings_cache_ts = 0.0


def get_current_api_key() -> str:
    return get_all_settings().get("hub_api_key", "")


def verify_key(x_api_key: Optional[str]):
    current = get_current_api_key()
    if current and x_api_key != current:
        raise HTTPException(status_code=401, detail="Invalid API key")


def mask_token(token: str) -> str:
    if not token:
        return ""
    if len(token) <= 8:
        return "••••••••"
    return f"{token[:3]}••••••{token[-4:]}"


# --- Retention & Housekeeping (Verdicts + Logs) ---

def cleanup_expired_verdicts() -> int:
    s = get_all_settings()
    try:
        days = int(s.get("verdict_retention_days", "30"))
    except Exception:
        days = 30
    if days <= 0:
        return 0

    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()
    deleted = 0
    while True:
        with get_db() as conn:
            cur = conn.execute(
                """
                WITH victims AS (
                    SELECT id FROM verdicts
                    WHERE analyzed_at < %s AND verdict NOT IN ('PENDING', 'PROCESSING')
                    LIMIT 2000
                )
                DELETE FROM verdicts USING victims
                WHERE verdicts.id = victims.id
                """,
                (cutoff,),
            )
            n = int(cur.rowcount or 0)
        deleted += n
        if n < 2000:
            break
    if deleted > 0:
        logger.info(f"Retention cleanup: deleted {deleted} verdicts older than {days} days")
    return deleted


def _prune_single_log_file(path: str, cutoff_naive_utc: datetime.datetime, cutoff_ts: float) -> int:
    """Streaming prune (v14.4): reads the log line-by-line instead of loading
    the whole file into memory, so startup/pruning stays fast on huge logs."""
    if not os.path.exists(path):
        return 0

    tmp_path = path + ".prune.tmp"
    total = 0
    removed = 0
    keep_current_entry = True
    found_any_ts = False
    try:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f, \
                 open(tmp_path, "w", encoding="utf-8") as out:
                for line in f:
                    total += 1
                    m = LOG_TS_RE.match(line)
                    if m:
                        found_any_ts = True
                        try:
                            dt = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
                            keep_current_entry = dt >= cutoff_naive_utc
                        except Exception:
                            keep_current_entry = True
                    if keep_current_entry:
                        out.write(line)
                    else:
                        removed += 1

            # Если в файле вообще не было стандартных меток времени, проверяем mtime всего файла
            if not found_any_ts:
                try:
                    if os.stat(path).st_mtime < cutoff_ts:
                        os.remove(path)
                        return total
                except Exception:
                    pass
                return 0

            if removed > 0:
                # v14.7 fix: rewrite in place (preserve inode). os.replace()
                # creates a new inode and orphans the writer's open fd — the
                # collector's RotatingFileHandler keeps writing to the deleted
                # file, so new log lines stop appearing in the hub UI.
                with open(tmp_path, "rb") as src, open(path, "r+b") as dst:
                    shutil.copyfileobj(src, dst)
                    dst.truncate()
            else:
                os.remove(tmp_path)
            return removed
        except Exception as e:
            logger.warning(f"Failed to prune log {path}: {e}")
            return 0
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass


def cleanup_expired_logs() -> Dict[str, int]:
    s = get_all_settings()
    try:
        days = int(s.get("log_retention_days", "14"))
    except Exception:
        days = 14
    if days <= 0:
        return {"files_deleted": 0, "lines_pruned": 0}

    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cutoff_dt = (now_utc - datetime.timedelta(days=days)).replace(tzinfo=None)
    cutoff_ts = now_utc.timestamp() - (days * 86400)

    files_deleted = 0
    lines_pruned = 0

    if os.path.isdir(LOGS_DIR):
        for fname in os.listdir(LOGS_DIR):
            fpath = os.path.join(LOGS_DIR, fname)
            if not os.path.isfile(fpath):
                continue
            # Ротированные архивы (.log.1, .log.2 и т.д.) удаляем целиком по mtime
            if not fname.endswith(".log"):
                try:
                    if os.stat(fpath).st_mtime < cutoff_ts:
                        os.remove(fpath)
                        files_deleted += 1
                except Exception:
                    pass
            else:
                lines_pruned += _prune_single_log_file(fpath, cutoff_dt, cutoff_ts)

    if files_deleted > 0 or lines_pruned > 0:
        logger.info(
            f"Log retention cleanup ({days}d): removed {lines_pruned} old lines and {files_deleted} rotated files"
        )
    return {"files_deleted": files_deleted, "lines_pruned": lines_pruned}


def run_db_maintenance() -> None:
    """Periodic PostgreSQL housekeeping log (autovacuum/WAL управляются самой СУБД)."""
    try:
        size_mb = db.db_size_mb()
        logger.info(f"DB maintenance done: postgres_size={size_mb:.1f} MB")
    except Exception as e:
        logger.warning(f"DB maintenance failed: {e}")


class ConnectionManager:
    def __init__(self):
        self.active: List[WebSocket] = []

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.append(ws)

    def disconnect(self, ws: WebSocket):
        if ws in self.active:
            self.active.remove(ws)

    async def broadcast(self, event_type: str, payload: Optional[dict] = None):
        msg = json.dumps({"type": event_type, "data": payload or {}}, ensure_ascii=False)
        dead = []
        for ws in list(self.active):
            try:
                await ws.send_text(msg)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)


manager = ConnectionManager()


def maybe_run_scheduled_ad_sync():
    if not _bg_init_done:
        return  # v14.8: не запускать долгий обход DC до завершения фоновых миграций
    s = get_all_settings()
    if not parse_bool(s.get("ad_enabled", "False")):
        return
    if not s.get("ad_server", "").strip() or not s.get("ad_bind_dn", "").strip():
        return
    try:
        interval_h = int(s.get("ad_sync_interval_hours", "6"))
    except Exception:
        interval_h = 6
    if interval_h <= 0:
        return

    last_sync_raw = (s.get("ad_last_sync_at") or "").strip()
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    if last_sync_raw:
        try:
            last_dt = datetime.datetime.fromisoformat(last_sync_raw.replace("Z", "+00:00"))
            if (now_utc - last_dt).total_seconds() < interval_h * 3600:
                return
        except Exception:
            pass

    # v15.4: после сбоя синка не дёргать DC чаще, чем раз в час
    # (маркер ad_next_retry_at ставит обработчик исключений sync_from_ad)
    retry_raw = (s.get("ad_next_retry_at") or "").strip()
    if retry_raw:
        try:
            retry_dt = datetime.datetime.fromisoformat(retry_raw.replace("Z", "+00:00"))
            if now_utc < retry_dt:
                return
        except Exception:
            pass

    logger.info("Running scheduled Active Directory (DC) sync...")
    anonymizer.sync_from_ad()


def cleanup_retry_requests() -> None:
    """Requeue stale CLAIMED retry requests and purge old finished ones."""
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cutoff_claim = (now_utc - datetime.timedelta(minutes=10)).isoformat()
    cutoff_done = (now_utc - datetime.timedelta(days=30)).isoformat()
    with get_db() as conn:
        conn.execute(
            "UPDATE retry_requests SET status = 'PENDING', claimed_at = '' "
            "WHERE status = 'CLAIMED' AND claimed_at != '' AND claimed_at < %s",
            (cutoff_claim,),
        )
        conn.execute(
            "DELETE FROM retry_requests WHERE status IN ('DONE', 'FAILED') AND created_at < %s",
            (cutoff_done,),
        )


# --- Network Isolation: retention + status confirmation (v15.0) ---

def cleanup_isolation_actions() -> int:
    """v15.0: ретенция журнала изоляции (isolation_log_retention_days, 0 = не чистить)."""
    days = int(isolation_config().get("retention_days") or 0)
    if days <= 0:
        return 0
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()
    deleted = 0
    while True:
        with get_db() as conn:
            cur = conn.execute(
                """
                WITH victims AS (
                    SELECT id FROM isolation_actions
                    WHERE status IN ('CONFIRMED', 'FAILED') AND updated_at < %s
                    LIMIT 2000
                )
                DELETE FROM isolation_actions USING victims
                WHERE isolation_actions.id = victims.id
                """,
                (cutoff,),
            )
            n = int(cur.rowcount or 0)
        deleted += n
        if n < 2000:
            break
    if deleted > 0:
        logger.info(f"Isolation log retention: deleted {deleted} records older than {days} days")
    return deleted


def _edr_server_row(server_id: int):
    """EDR-сервер по id (dict с address/api_token/tenant_id) или None."""
    if not server_id:
        return None
    with get_db() as conn:
        row = conn.execute("SELECT * FROM edr_servers WHERE id = %s", (int(server_id),)).fetchone()
    return dict(row) if row else None


def _confirm_one_isolation(act: dict) -> Optional[str]:
    """Новый статус одного действия изоляции по netIsolate/list, либо None
    (ещё применяется / API EDR недоступен — повторим в следующем цикле).

    Для каждой цели подбирается первый рабочий ID-кандидат: спека не гарантирует,
    какой из Asset.ID / HostInfo.ID / ExternalIDs является OSPM ID.
    """
    assets = json.loads(act.get("assets_json") or "[]")
    server = _edr_server_row(int(act.get("edr_server_id") or 0))
    if not server or not (server.get("address") or "").strip():
        return "FAILED"  # сервер удалён/без адреса — подтвердить нельзя

    target_cands: List[List[str]] = []
    all_ids: List[str] = []
    for a in assets:
        if not isinstance(a, dict):
            continue
        cands = [str(x).strip() for x in (a.get("candidates") or []) if str(x).strip()]
        if not cands:
            aid = str(a.get("asset_id") or "").strip()
            if aid:
                cands = [aid]
        if not cands:
            continue
        target_cands.append(cands)
        for c in cands:
            if c not in all_ids:
                all_ids.append(c)
    if not target_cands:
        return "FAILED"

    action = (act.get("action") or "isolate").lower()
    status_code, statuses, _text = net_isolate_list(server, host_ids=all_ids)
    if status_code >= 400:
        return None  # EDR API недоступен — попробуем в следующем цикле

    states: List[str] = []
    for cands in target_cands:
        st = "notFound"
        for cand in cands:
            info = statuses.get(cand)
            if info and str(info.get("status") or "") not in ("", "notFound"):
                st = str(info.get("status") or "")
                break
        states.append(st)

    if action == "deisolate":
        if all(s in FREE_STATUSES for s in states):
            return "CONFIRMED"
        return None  # disabling — ждём завершения
    # isolate
    if any(s == "failed" for s in states):
        return "FAILED"
    if any(s in ISOLATED_STATUSES for s in states):
        return "CONFIRMED"
    return None  # enabling/noData — ждём, пока хост выйдет на связь


def confirm_pending_isolations() -> List[dict]:
    """v15.0: подтверждение статуса PENDING/SENT-действий через netIsolate/list.

    Возвращает список обновлённых записей журнала (для WS-рассылки).
    """
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    cutoff = (now_utc - datetime.timedelta(seconds=ISOLATION_CONFIRM_WINDOW_SEC)).isoformat()
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT * FROM isolation_actions
            WHERE status IN ('PENDING', 'SENT') AND updated_at >= %s
            ORDER BY id ASC LIMIT 50
            """,
            (cutoff,),
        ).fetchall()

    updated: List[dict] = []
    for r in rows:
        act = dict(r)
        try:
            new_status = _confirm_one_isolation(act)
        except Exception as e:
            logger.warning(f"Isolation confirm failed for action #{act.get('id')}: {e}")
            continue
        if not new_status or new_status == act.get("status"):
            continue
        now_iso = now_utc.isoformat()
        with get_db() as conn:
            row = conn.execute(
                "UPDATE isolation_actions SET status = %s, updated_at = %s WHERE id = %s RETURNING *",
                (new_status, now_iso, int(act["id"])),
            ).fetchone()
        if row is not None:
            updated.append(_serialize_isolation_action(row))
            logger.info(
                f"Isolation action #{act['id']} ({act.get('action')}) status "
                f"{act.get('status')} -> {new_status}"
            )
    return updated


async def isolation_status_loop():
    """v15.0: фоновый цикл подтверждения статусов изоляции + ретенция журнала."""
    await asyncio.sleep(45)
    while True:
        try:
            updated = await asyncio.to_thread(confirm_pending_isolations)
            for rec in updated:
                await manager.broadcast("isolation", rec)
                asyncio.create_task(
                    asyncio.to_thread(notifier.dispatch_isolation, rec, get_all_settings())
                )
            await asyncio.to_thread(cleanup_isolation_actions)
        except Exception as e:
            logger.error(f"Isolation status loop error: {e}")
        await asyncio.sleep(30)


async def housekeeping_loop():
    # v14.8: первый цикл — с задержкой, чтобы не конкурировать за блокировки БД
    # со startup_maintenance и фоновыми миграциями сразу после бинда порта
    await asyncio.sleep(60)
    while True:
        try:
            deleted = await asyncio.to_thread(cleanup_expired_verdicts)
            await asyncio.to_thread(cleanup_expired_logs)
            await asyncio.to_thread(run_db_maintenance)
            await asyncio.to_thread(cleanup_retry_requests)
            await asyncio.to_thread(cleanup_isolation_actions)
            await asyncio.to_thread(anonymizer.trim_audit_log)
            if deleted > 0:
                await manager.broadcast("verdicts_refresh")
            await asyncio.to_thread(maybe_run_scheduled_ad_sync)
        except Exception as e:
            logger.error(f"Housekeeping loop error: {e}")
        await asyncio.sleep(1800)


async def startup_maintenance():
    """Runs retention cleanup in the background so the API becomes available
    immediately on startup, even when log files are large (v14.4)."""
    try:
        await asyncio.to_thread(cleanup_expired_verdicts)
        await asyncio.to_thread(cleanup_expired_logs)
        logger.info("Startup maintenance finished")
    except Exception as e:
        logger.error(f"Startup maintenance error: {e}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup and periodic maintenance run as background tasks: Uvicorn no
    # longer waits for log pruning before accepting requests (was the cause
    # of 20-45s "empty settings" delays after container restarts).
    task = asyncio.create_task(housekeeping_loop())
    startup_task = asyncio.create_task(startup_maintenance())
    bg_init_task = asyncio.create_task(startup_background_init())  # v14.8: тяжёлые миграции/кэш — в фоне
    iso_task = asyncio.create_task(isolation_status_loop())  # v15.0: подтверждение статусов изоляции
    logger.info("SOC Hub initialized successfully")
    try:
        yield
    finally:
        task.cancel()
        startup_task.cancel()
        bg_init_task.cancel()
        iso_task.cancel()
        db.close_pool()


app = FastAPI(title="SOC AI Verdicts Hub", lifespan=lifespan)
app.mount("/static", StaticFiles(directory="static"), name="static")


# --- Session & Auth Dependencies ---

def get_idle_timeout_minutes() -> int:
    try:
        val = int(get_all_settings().get("session_idle_timeout_min", "30"))
        return max(0, val)
    except Exception:
        return 30


def get_user_by_session_token(raw_token: Optional[str], touch_activity: bool = False) -> Optional[dict]:
    if not raw_token:
        return None
    token_hash = sha256_hex(raw_token)
    now = datetime.datetime.now(datetime.timezone.utc)
    idle_min = get_idle_timeout_minutes()

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT u.id, u.username, u.role, u.totp_enabled, u.is_active, u.last_login_at,
                   s.expires_at, s.created_at AS session_created_at, s.last_activity_at
            FROM user_sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = %s
            """,
            (token_hash,),
        ).fetchone()
        if not row:
            return None
        try:
            exp_dt = datetime.datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        except Exception:
            exp_dt = now - datetime.timedelta(seconds=1)

        if exp_dt <= now or not row["is_active"]:
            try:
                conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (token_hash,))
            except (db.OperationalError, db.PoolTimeout) as e:
                logger.warning(f"Session cleanup skipped (db error): {e}")
            return None

        last_act_raw = (row["last_activity_at"] or row["session_created_at"] or "").strip()
        last_act_dt = None
        if last_act_raw:
            try:
                last_act_dt = datetime.datetime.fromisoformat(last_act_raw.replace("Z", "+00:00"))
            except Exception:
                last_act_dt = None

        if idle_min > 0 and last_act_dt is not None:
            if (now - last_act_dt).total_seconds() > idle_min * 60:
                try:
                    conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (token_hash,))
                except (db.OperationalError, db.PoolTimeout) as e:
                    logger.warning(f"Inactivity cleanup skipped (db error): {e}")
                logger.info(f"Session expired due to inactivity ({idle_min}m) for user '{row['username']}'")
                return None

        if touch_activity:
            # Обновляем last_activity_at не чаще раза в 60 секунд (снижение нагрузки на БД)
            if last_act_dt is None or (now - last_act_dt).total_seconds() >= 60:
                try:
                    conn.execute(
                        "UPDATE user_sessions SET last_activity_at = %s WHERE token_hash = %s",
                        (now.isoformat(), token_hash),
                    )
                except (db.OperationalError, db.PoolTimeout) as e:
                    logger.warning(f"Session touch skipped (db error): {e}")

    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "totp_enabled": bool(row["totp_enabled"]),
        "is_active": bool(row["is_active"]),
        "last_login_at": row["last_login_at"],
    }


def require_user(request: Request) -> dict:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            raw_token = auth_hdr[7:].strip()
    is_bg_poll = request.headers.get("X-Background-Poll") == "1"
    user = get_user_by_session_token(raw_token, touch_activity=(not is_bg_poll))
    if not user:
        raise HTTPException(status_code=401, detail="Сессия истекла или требуется авторизация")
    return user


def require_admin(user: dict = Depends(require_user)) -> dict:
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Недостаточно прав (требуется роль Администратор)")
    return user


def get_role_permissions() -> Dict[str, List[str]]:
    """v15.0: роль -> список прав. Настройка role_permissions (JSON) имеет
    приоритет над DEFAULT_ROLE_PERMISSIONS; '*' означает все права."""
    raw = (get_all_settings().get("role_permissions") or "").strip()
    data = None
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                data = parsed
        except Exception:
            data = None
    if not data:
        return {k: list(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}
    out: Dict[str, List[str]] = {}
    for role, perms in data.items():
        if isinstance(perms, list):
            out[str(role)] = [str(p) for p in perms]
    return out or {k: list(v) for k, v in DEFAULT_ROLE_PERMISSIONS.items()}


def user_has_permission(user: dict, permission: str) -> bool:
    perms = get_role_permissions().get(user.get("role") or "", [])
    return "*" in perms or permission in perms


def effective_permissions(user: dict) -> List[str]:
    """v15.0: эффективный список прав пользователя («*» раскрыт в конкретные).

    Возвращается в UI (/auth/context), чтобы карточка вердикта знала, показывать
    ли кнопки изоляции, без дополнительных запросов.
    """
    perms = get_role_permissions().get(user.get("role") or "", [])
    if "*" in perms:
        return list(AVAILABLE_PERMISSIONS)
    return [p for p in perms if p in AVAILABLE_PERMISSIONS]


def require_permission(permission: str):
    """FastAPI-зависимость: пользователю нужно указанное право (настраивается по ролям)."""

    def _checker(user: dict = Depends(require_user)) -> dict:
        if not user_has_permission(user, permission):
            raise HTTPException(
                status_code=403,
                detail=f"Недостаточно прав (требуется разрешение «{permission}»)",
            )
        return user

    return _checker


def isolation_config() -> Dict[str, Any]:
    """Настройки изоляции: мастер-тумблер, тайм-аут по умолчанию, ретенция журнала."""
    s = get_all_settings()
    try:
        timeout_sec = int(s.get("isolation_timeout_sec", "3600"))
    except Exception:
        timeout_sec = 3600
    timeout_sec = max(ISOLATION_TIMEOUT_MIN_SEC, min(timeout_sec, ISOLATION_TIMEOUT_MAX_SEC))
    try:
        retention_days = int(s.get("isolation_log_retention_days", "365"))
    except Exception:
        retention_days = 365
    return {
        "enabled": parse_bool(s.get("isolation_enabled", "True")),
        "timeout_sec": timeout_sec,
        "retention_days": max(0, retention_days),
    }


def issue_session_cookie(response: Response, user_id: int, request: Request):
    raw_token = secrets.token_urlsafe(32)
    token_hash = sha256_hex(raw_token)
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(hours=SESSION_TTL_HOURS)
    ip_addr = request.client.host if request.client else ""
    ua = request.headers.get("User-Agent", "")[:250]

    with get_db() as conn:
        conn.execute("DELETE FROM user_sessions WHERE expires_at <= %s", (now.isoformat(),))
        conn.execute(
            """
            INSERT INTO user_sessions (token_hash, user_id, created_at, expires_at, last_activity_at, ip_addr, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (token_hash, user_id, now.isoformat(), expires.isoformat(), now.isoformat(), ip_addr, ua),
        )
        conn.execute(
            "UPDATE users SET last_login_at = %s WHERE id = %s",
            (now.isoformat(), user_id),
        )

    is_https = request.headers.get("X-Forwarded-Proto", request.url.scheme) == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        secure=is_https,
        samesite="lax",
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )


# --- Pydantic Models ---

class LoginIn(BaseModel):
    username: str
    password: str


class VerifyTotpIn(BaseModel):
    mfa_token: str
    code: str


class TotpGenerateIn(BaseModel):
    username: str


class TotpVerifySetupIn(BaseModel):
    secret: str
    code: str


class UserCreateIn(BaseModel):
    username: str
    password: str
    role: str = "admin"
    is_active: bool = True
    totp_enabled: bool = False
    totp_secret: str = ""


class UserUpdateIn(BaseModel):
    username: str
    password: str = ""
    role: str = "admin"
    is_active: bool = True
    totp_enabled: bool = False
    totp_secret: str = ""


class VerdictIn(BaseModel):
    source: str = "SIEM"
    server_name: str = ""
    server_id: int = 0  # v15.0: ID источника (SIEM/EDR) — маршрутизация изоляции
    external_id: str
    inc_key: str
    title: str
    severity: str = "Medium"
    verdict: str = "SUSPICIOUS"
    analysis: str = ""
    events_analyzed: int = 0
    created_at: str
    inc_url: str = ""
    rule_name: str = ""
    ai_verdict: str = ""
    ai_raw_verdict: str = ""
    ai_confidence: int = -1
    verdict_category: str = ""
    verdict_reason: str = ""
    evidence: List[str] = []
    missing_data: List[str] = []
    assets: List[Dict[str, Any]] = []  # v15.0: активы EDR (Alert.Assets[])
    hosts: List[str] = []              # v15.0: токены хостов SIEM (event_src.host)


class VerdictClassifyIn(BaseModel):
    verdict: str = ""
    note: str = ""
    category: str = ""


class IsolateIn(BaseModel):
    # v15.0: изоляция/снятие изоляции хостов по вердикту
    asset_ids: List[str] = []  # пусто = все цели вердикта
    timeout_sec: int = 0       # 0 = значение из настроек
    note: str = ""


class DeisolateIn(BaseModel):
    asset_ids: List[str] = []
    note: str = ""


class ManualIsolateIn(BaseModel):
    # ручная изоляция / снятие изоляции произвольного хоста (не привязано к вердикту)
    asset_id: str
    edr_server_id: int = 0
    timeout_sec: int = 0
    note: str = ""
    action: str = "isolate"  # "isolate" | "deisolate"


class IsolationSettingsIn(BaseModel):
    enabled: bool = True
    timeout_sec: int = 3600
    log_retention_days: int = 365


class RolePermissionsIn(BaseModel):
    role_permissions: Dict[str, List[str]] = {}


class VerdictLogicSettingsIn(BaseModel):
    btp_enabled: bool = True
    structured_json: bool = True
    json_mode_api: bool = True
    tp_threshold: int = 75
    fp_threshold: int = 80
    require_evidence: bool = True
    block_fp_no_events: bool = True
    block_fp_critical: bool = True
    critical_patterns: str = ""
    few_shot_enabled: bool = True
    few_shot_limit: int = 3


class RuleHintIn(BaseModel):
    source: str = "ALL"
    rule_pattern: str
    hint_text: str
    allow_auto_fp: str = "default"
    suggested_verdict: str = ""
    enabled: bool = True


class VerdictExclusionIn(BaseModel):
    name: str
    source: str = "ALL"
    rule_pattern: str = ""
    match_text: str = ""
    target_verdict: str = "FP"
    category: str = "rule_noise"
    reason_note: str = ""
    enabled: bool = True


class VerdictTestMatrixIn(BaseModel):
    raw_verdict: str = "FP"
    confidence: Optional[int] = 75
    events_count: int = 0
    critical_hit: bool = False
    allow_auto_fp: str = "default"
    evidence_count: int = 1


class InternalVerdictPrepareIn(BaseModel):
    source: str = "SIEM"
    server_name: str = ""
    inc_key: str = ""
    title: str = ""
    rule_name: str = ""
    text: str
    events_count: int = 0


class InternalVerdictFinalizeIn(BaseModel):
    request_id: str = ""
    raw_llm_text: str
    events_count: int = 0
    critical_hit: bool = False
    allow_auto_fp: str = "default"
    title: str = ""
    source: str = "SIEM"


class VerdictReadIn(BaseModel):
    is_read: bool = True


class MarkAllReadIn(BaseModel):
    source: str = "ALL"


class BulkDeleteVerdictsIn(BaseModel):
    mode: str = "read"  # read | all
    source: str = "ALL"


class PasskeyRegisterOptionsIn(BaseModel):
    authenticator_attachment: str = "platform"  # platform | any


class PasskeyRegisterVerifyIn(BaseModel):
    credential: Dict[str, Any]
    device_name: str = ""


class PasskeyLoginOptionsIn(BaseModel):
    username: str = ""


class PasskeyLoginVerifyIn(BaseModel):
    credential: Dict[str, Any]


class GeneralSettingsIn(BaseModel):
    hub_api_key: str
    session_idle_timeout_min: int = 30
    verdict_retention_days: int = 30
    log_retention_days: int = 14
    webauthn_enabled: bool = True
    webauthn_rp_id: str = ""
    webauthn_require_uv: bool = True
    webauthn_bypass_totp: bool = True


class NotificationsSettingsIn(BaseModel):
    tg_enabled: bool = False
    tg_token: str = ""
    tg_chat_id: str = ""
    tg_verdicts: str = DEFAULT_NOTIFY_VERDICTS
    ntfy_enabled: bool = False
    ntfy_url: str = "https://ntfy.sh"
    ntfy_topic: str = ""
    ntfy_token: str = ""
    ntfy_username: str = ""
    ntfy_password: str = ""
    ntfy_verdicts: str = DEFAULT_NOTIFY_VERDICTS
    ntfy_verify_ssl: bool = False


class NotificationTestIn(BaseModel):
    channel: str
    config: Dict[str, Any] = {}


class LlmSettingsIn(BaseModel):
    provider: str = "lmstudio"
    url: str
    api_key: str = ""
    model: str = ""
    temperature: float = 0.2
    concurrency: int = 1
    max_context_tokens: int = 128000  # v14.9: окно контекста модели в токенах
    request_interval_sec: int = 0     # минимальный интервал между запросами к LLM (0..600 сек)
    use_system_prompt: bool = True
    system_prompt: str = DEFAULT_SYSTEM_PROMPT


class LlmTestIn(BaseModel):
    provider: str = "lmstudio"
    url: str
    api_key: str = ""


class ModuleToggleIn(BaseModel):
    enabled: bool
    reset_savepoint: bool = True


class HeartbeatIn(BaseModel):
    module_name: str
    state: str
    details: str = ""


class RetryAckIn(BaseModel):
    request_id: int
    ok: bool
    note: str = ""


class SiemServerIn(BaseModel):
    name: str
    address: str
    api_token: str = ""
    poll_interval_sec: int = 60
    initial_lookback_min: int = 10
    filter_type: str = ""
    table_list_name: str = ""
    enabled: bool = True


class EdrServerIn(BaseModel):
    name: str
    address: str
    api_token: str = ""
    tenant_id: str = ""
    status_filter: str = ""
    poll_interval_sec: int = 30
    initial_lookback_min: int = 10
    enabled: bool = True


# --- Core Public Routes ---

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
async def index():
    return FileResponse("static/index.html")


@app.get("/manifest.json")
async def pwa_manifest():
    return FileResponse("static/manifest.json", media_type="application/manifest+json")


# --- Auth Routes ---

@app.get("/api/v1/auth/me")
def auth_me(user: dict = Depends(require_user)):
    return {"user": user, "idle_timeout_min": get_idle_timeout_minutes()}


@app.get("/api/v1/auth/context")
def auth_context(user: dict = Depends(require_user)):
    """v15.0: лёгкий контекст для UI — права пользователя + конфиг изоляции.

    Вызывается после любой аутентификации (showAppShell), чтобы карточка
    вердикта знала, показывать ли кнопки изоляции и какой тайм-аут по умолчанию.
    """
    iso_cfg = isolation_config()
    return {
        "permissions": effective_permissions(user),
        "isolation_enabled": iso_cfg["enabled"],
        "isolation_timeout_sec": iso_cfg["timeout_sec"],
        "isolation_status_labels": ISOLATION_STATUS_LABELS,
    }


@app.post("/api/v1/auth/ping")
def auth_ping(user: dict = Depends(require_user)):
    return {"ok": True, "idle_timeout_min": get_idle_timeout_minutes()}


@app.post("/api/v1/auth/login")
def auth_login(body: LoginIn, request: Request, response: Response):
    ip_addr = request.client.host if request.client else "unknown"
    rate_key = f"login:{ip_addr}"
    check_rate_limit(rate_key)

    uname = body.username.strip()
    if not uname or not body.password:
        raise HTTPException(status_code=400, detail="Введите логин и пароль")

    with get_db() as conn:
        user_row = conn.execute(
            "SELECT * FROM users WHERE username = %s", (uname,)
        ).fetchone()

    if not user_row or not verify_password(body.password, user_row["password_hash"]):
        record_failed_attempt(rate_key)
        logger.warning(f"Failed login attempt for username='{uname}' from {ip_addr}")
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    if not user_row["is_active"]:
        logger.warning(f"Disabled user '{uname}' tried to log in from {ip_addr}")
        raise HTTPException(status_code=403, detail="Учетная запись заблокирована администратором")

    clear_failed_attempts(rate_key)

    if user_row["totp_enabled"] and user_row["totp_secret"]:
        raw_challenge = secrets.token_urlsafe(32)
        ch_hash = sha256_hex(raw_challenge)
        now = datetime.datetime.now(datetime.timezone.utc)
        expires = now + datetime.timedelta(seconds=MFA_CHALLENGE_TTL_SEC)
        with get_db() as conn:
            conn.execute("DELETE FROM mfa_challenges WHERE expires_at <= %s", (now.isoformat(),))
            conn.execute(
                "INSERT INTO mfa_challenges (challenge_hash, user_id, expires_at, ip_addr) VALUES (%s, %s, %s, %s)",
                (ch_hash, user_row["id"], expires.isoformat(), ip_addr),
            )
        logger.info(f"Password verified for '{uname}', awaiting TOTP code")
        return {
            "requires_totp": True,
            "mfa_token": raw_challenge,
            "username": user_row["username"],
        }

    issue_session_cookie(response, user_row["id"], request)
    logger.info(f"User '{uname}' logged in successfully (no TOTP)")
    return {
        "requires_totp": False,
        "idle_timeout_min": get_idle_timeout_minutes(),
        "user": {
            "id": user_row["id"],
            "username": user_row["username"],
            "role": user_row["role"],
            "totp_enabled": bool(user_row["totp_enabled"]),
        },
    }


@app.post("/api/v1/auth/verify-totp")
def auth_verify_totp(body: VerifyTotpIn, request: Request, response: Response):
    ip_addr = request.client.host if request.client else "unknown"
    rate_key = f"totp:{ip_addr}"
    check_rate_limit(rate_key)

    if not body.mfa_token or not body.code:
        raise HTTPException(status_code=400, detail="Введите код аутентификации")

    ch_hash = sha256_hex(body.mfa_token.strip())
    now = datetime.datetime.now(datetime.timezone.utc)

    with get_db() as conn:
        row = conn.execute(
            """
            SELECT c.challenge_hash, c.expires_at, u.*
            FROM mfa_challenges c
            JOIN users u ON u.id = c.user_id
            WHERE c.challenge_hash = %s
            """,
            (ch_hash,),
        ).fetchone()

        if not row:
            raise HTTPException(status_code=401, detail="Сессия 2FA истекла, войдите заново")

        exp_dt = datetime.datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if exp_dt <= now or not row["is_active"]:
            conn.execute("DELETE FROM mfa_challenges WHERE challenge_hash = %s", (ch_hash,))
            raise HTTPException(status_code=401, detail="Сессия 2FA истекла, войдите заново")

        if not verify_totp_code(row["totp_secret"], body.code):
            record_failed_attempt(rate_key)
            logger.warning(f"Invalid TOTP code for user '{row['username']}' from {ip_addr}")
            raise HTTPException(status_code=401, detail="Неверный код TOTP")

        conn.execute("DELETE FROM mfa_challenges WHERE challenge_hash = %s", (ch_hash,))

    clear_failed_attempts(rate_key)
    issue_session_cookie(response, row["id"], request)
    logger.info(f"User '{row['username']}' logged in successfully with TOTP")
    return {
        "ok": True,
        "idle_timeout_min": get_idle_timeout_minutes(),
        "user": {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
            "totp_enabled": bool(row["totp_enabled"]),
        },
    }


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str


@app.post("/api/v1/auth/change-password")
def auth_change_password(
    body: ChangePasswordIn,
    request: Request,
    response: Response,
    user: dict = Depends(require_user),
):
    if not body.current_password or not body.new_password:
        raise HTTPException(status_code=400, detail="Заполните текущий и новый пароль")
    if len(body.new_password) < 6:
        raise HTTPException(status_code=400, detail="Новый пароль должен содержать минимум 6 символов")
    if body.current_password == body.new_password:
        raise HTTPException(status_code=400, detail="Новый пароль должен отличаться от текущего")

    with get_db() as conn:
        row = conn.execute("SELECT * FROM users WHERE id = %s", (user["id"],)).fetchone()
        if not row or not verify_password(body.current_password, row["password_hash"]):
            raise HTTPException(status_code=400, detail="Неверный текущий пароль")

        new_hash = hash_password(body.new_password)
        conn.execute("UPDATE users SET password_hash = %s WHERE id = %s", (new_hash, user["id"]))
        cur_raw = request.cookies.get(SESSION_COOKIE_NAME)
        if cur_raw:
            conn.execute(
                "DELETE FROM user_sessions WHERE user_id = %s AND token_hash != %s",
                (user["id"], sha256_hex(cur_raw)),
            )
        else:
            conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (user["id"],))

    logger.info(f"User '{user['username']}' changed their own password")
    return {"ok": True, "message": "Пароль успешно изменен"}



# --- WebAuthn / Passkey (Fingerprint / Face ID / Touch ID) Routes ---

def _extract_webauthn_rp(request: Request, s: Dict[str, str]):
    return passkeys.resolve_rp_and_origin(
        origin_header=request.headers.get("Origin", ""),
        forwarded_host=request.headers.get("X-Forwarded-Host", ""),
        host_header=request.headers.get("Host", ""),
        forwarded_proto=request.headers.get("X-Forwarded-Proto", ""),
        url_scheme=request.url.scheme,
        configured_rp_id=s.get("webauthn_rp_id", ""),
    )


def _alg_label(alg: int) -> str:
    return {-7: "ES256 (P-256)", -257: "RS256 (RSA)", -8: "Ed25519"}.get(int(alg), f"alg {alg}")


@app.get("/api/v1/auth/passkey/status")
def passkey_status():
    s = get_all_settings()
    return {
        "enabled": parse_bool(s.get("webauthn_enabled", "True")),
        "rp_id_configured": (s.get("webauthn_rp_id") or "").strip(),
    }


@app.get("/api/v1/auth/passkey/list")
def passkey_list(user: dict = Depends(require_user)):
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, device_name, alg, sign_count, backup_eligible, backup_state, created_at, last_used_at
            FROM webauthn_credentials
            WHERE user_id = %s
            ORDER BY id DESC
            """,
            (user["id"],),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "device_name": r["device_name"],
            "alg_label": _alg_label(r["alg"]),
            "backup_eligible": bool(r["backup_eligible"]),
            "created_at": r["created_at"],
            "last_used_at": r["last_used_at"] or "",
        }
        for r in rows
    ]


@app.delete("/api/v1/auth/passkey/{cred_row_id}")
def passkey_delete_own(cred_row_id: int, user: dict = Depends(require_user)):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, device_name FROM webauthn_credentials WHERE id = %s AND user_id = %s",
            (cred_row_id, user["id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Ключ не найден")
        conn.execute("DELETE FROM webauthn_credentials WHERE id = %s", (cred_row_id,))
    logger.info(f"User '{user['username']}' deleted passkey #{cred_row_id} ('{row['device_name']}')")
    return {"ok": True}


@app.post("/api/v1/auth/passkey/register/options")
def passkey_register_options(
    body: PasskeyRegisterOptionsIn,
    request: Request,
    user: dict = Depends(require_user),
):
    s = get_all_settings()
    if not parse_bool(s.get("webauthn_enabled", "True")):
        raise HTTPException(status_code=403, detail="Вход по отпечатку (Passkey) отключен администратором")
    try:
        rp_id, origin = _extract_webauthn_rp(request, s)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    require_uv = parse_bool(s.get("webauthn_require_uv", "True"))
    rp_name = (s.get("webauthn_rp_name") or "SOC AI Hub").strip() or "SOC AI Hub"

    challenge_b64 = passkeys.generate_challenge()
    ch_hash = sha256_hex(challenge_b64)
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(seconds=MFA_CHALLENGE_TTL_SEC)

    with get_db() as conn:
        conn.execute("DELETE FROM webauthn_challenges WHERE expires_at <= %s", (now.isoformat(),))
        conn.execute(
            """
            INSERT INTO webauthn_challenges (challenge_hash, challenge_b64, kind, user_id, rp_id, origin, expires_at)
            VALUES (%s, %s, 'register', %s, %s, %s, %s)
            """,
            (ch_hash, challenge_b64, user["id"], rp_id, origin, expires.isoformat()),
        )
        existing_rows = conn.execute(
            "SELECT credential_id, transports_json FROM webauthn_credentials WHERE user_id = %s",
            (user["id"],),
        ).fetchall()

    exclude_creds = []
    for r in existing_rows:
        try:
            transports = json.loads(r["transports_json"] or "[]")
        except Exception:
            transports = []
        item: Dict[str, Any] = {"type": "public-key", "id": r["credential_id"]}
        if transports:
            item["transports"] = transports
        exclude_creds.append(item)

    user_handle_b64 = passkeys.b64url_encode(f"soc-user-{user['id']}".encode("utf-8"))
    auth_sel: Dict[str, Any] = {
        "residentKey": "preferred",
        "requireResidentKey": False,
        "userVerification": "required" if require_uv else "preferred",
    }
    if body.authenticator_attachment == "platform":
        auth_sel["authenticatorAttachment"] = "platform"

    options = {
        "rp": {"name": rp_name, "id": rp_id},
        "user": {
            "id": user_handle_b64,
            "name": user["username"],
            "displayName": user["username"],
        },
        "challenge": challenge_b64,
        "pubKeyCredParams": [
            {"type": "public-key", "alg": passkeys.COSE_ALG_ES256},
            {"type": "public-key", "alg": passkeys.COSE_ALG_RS256},
            {"type": "public-key", "alg": passkeys.COSE_ALG_EDDSA},
        ],
        "timeout": 120000,
        "attestation": "none",
        "excludeCredentials": exclude_creds,
        "authenticatorSelection": auth_sel,
    }
    return {"publicKey": options}


@app.post("/api/v1/auth/passkey/register/verify")
def passkey_register_verify(
    body: PasskeyRegisterVerifyIn,
    request: Request,
    user: dict = Depends(require_user),
):
    s = get_all_settings()
    if not parse_bool(s.get("webauthn_enabled", "True")):
        raise HTTPException(status_code=403, detail="Вход по отпечатку (Passkey) отключен администратором")
    require_uv = parse_bool(s.get("webauthn_require_uv", "True"))

    resp = body.credential.get("response") or {}
    cd_b64 = resp.get("clientDataJSON") or ""
    if not cd_b64:
        raise HTTPException(status_code=400, detail="Отсутствует clientDataJSON")
    try:
        cd = json.loads(passkeys.b64url_decode(cd_b64).decode("utf-8"))
        got_challenge = str(cd.get("challenge") or "")
    except Exception:
        raise HTTPException(status_code=400, detail="Некорректный формат clientDataJSON")

    ch_hash = sha256_hex(got_challenge)
    now = datetime.datetime.now(datetime.timezone.utc)

    with get_db() as conn:
        ch_row = conn.execute(
            "SELECT * FROM webauthn_challenges WHERE challenge_hash = %s AND kind = 'register' AND user_id = %s",
            (ch_hash, user["id"]),
        ).fetchone()
        if not ch_row:
            raise HTTPException(status_code=400, detail="Запрос привязки устарел, попробуйте снова")
        conn.execute("DELETE FROM webauthn_challenges WHERE challenge_hash = %s", (ch_hash,))

    exp_dt = datetime.datetime.fromisoformat(ch_row["expires_at"].replace("Z", "+00:00"))
    if exp_dt <= now:
        raise HTTPException(status_code=400, detail="Время ожидания подтверждения истекло")

    try:
        verified = passkeys.verify_registration_response(
            credential=body.credential,
            expected_challenge_b64=ch_row["challenge_b64"],
            expected_origin=ch_row["origin"],
            expected_rp_id=ch_row["rp_id"],
            require_uv=require_uv,
        )
    except Exception as e:
        logger.warning(f"Passkey registration failed for '{user['username']}': {e}")
        raise HTTPException(status_code=400, detail=str(e))

    dev_name = (body.device_name or "").strip()[:80] or "Мобильное устройство"
    try:
        with get_db() as conn:
            row = conn.execute(
                """
                INSERT INTO webauthn_credentials (
                    user_id, credential_id, public_key_pem, alg, sign_count,
                    aaguid, device_name, transports_json, backup_eligible, backup_state, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    user["id"],
                    verified["credential_id"],
                    verified["public_key_pem"],
                    verified["alg"],
                    verified["sign_count"],
                    verified["aaguid"],
                    dev_name,
                    json.dumps(verified["transports"], ensure_ascii=False),
                    1 if verified["backup_eligible"] else 0,
                    1 if verified["backup_state"] else 0,
                    now.isoformat(),
                ),
            ).fetchone()
            new_id = int(row["id"])
    except db.IntegrityError:
        raise HTTPException(status_code=400, detail="Этот ключ / отпечаток уже привязан в системе")

    logger.info(f"User '{user['username']}' registered passkey #{new_id} ('{dev_name}', alg={verified['alg']})")
    return {"ok": True, "id": new_id, "device_name": dev_name}


@app.post("/api/v1/auth/passkey/login/options")
def passkey_login_options(body: PasskeyLoginOptionsIn, request: Request):
    ip_addr = request.client.host if request.client else "unknown"
    check_rate_limit(f"passkey:{ip_addr}", max_attempts=20, window_sec=300)

    s = get_all_settings()
    if not parse_bool(s.get("webauthn_enabled", "True")):
        raise HTTPException(status_code=403, detail="Вход по отпечатку (Passkey) отключен администратором")
    try:
        rp_id, origin = _extract_webauthn_rp(request, s)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    require_uv = parse_bool(s.get("webauthn_require_uv", "True"))
    uname = (body.username or "").strip()

    allow_creds: List[Dict[str, Any]] = []
    target_user_id = None

    if uname:
        with get_db() as conn:
            u_row = conn.execute(
                "SELECT id, is_active FROM users WHERE username = %s", (uname,)
            ).fetchone()
            if u_row and u_row["is_active"]:
                target_user_id = u_row["id"]
                creds = conn.execute(
                    "SELECT credential_id, transports_json FROM webauthn_credentials WHERE user_id = %s",
                    (u_row["id"],),
                ).fetchall()
                for cr in creds:
                    try:
                        transports = json.loads(cr["transports_json"] or "[]")
                    except Exception:
                        transports = []
                    item: Dict[str, Any] = {"type": "public-key", "id": cr["credential_id"]}
                    if transports:
                        item["transports"] = transports
                    allow_creds.append(item)

        if not allow_creds:
            raise HTTPException(
                status_code=404,
                detail="Для этого пользователя не привязан ни один отпечаток / Passkey. Войдите по паролю и привяжите устройство в профиле.",
            )

    challenge_b64 = passkeys.generate_challenge()
    ch_hash = sha256_hex(challenge_b64)
    now = datetime.datetime.now(datetime.timezone.utc)
    expires = now + datetime.timedelta(seconds=MFA_CHALLENGE_TTL_SEC)

    with get_db() as conn:
        conn.execute("DELETE FROM webauthn_challenges WHERE expires_at <= %s", (now.isoformat(),))
        conn.execute(
            """
            INSERT INTO webauthn_challenges (challenge_hash, challenge_b64, kind, user_id, rp_id, origin, expires_at)
            VALUES (%s, %s, 'auth', %s, %s, %s, %s)
            """,
            (ch_hash, challenge_b64, target_user_id, rp_id, origin, expires.isoformat()),
        )

    options: Dict[str, Any] = {
        "challenge": challenge_b64,
        "rpId": rp_id,
        "timeout": 120000,
        "userVerification": "required" if require_uv else "preferred",
    }
    if allow_creds:
        options["allowCredentials"] = allow_creds

    return {"publicKey": options}


@app.post("/api/v1/auth/passkey/login/verify")
def passkey_login_verify(
    body: PasskeyLoginVerifyIn,
    request: Request,
    response: Response,
):
    ip_addr = request.client.host if request.client else "unknown"
    rate_key = f"passkey:{ip_addr}"
    check_rate_limit(rate_key, max_attempts=20, window_sec=300)

    s = get_all_settings()
    if not parse_bool(s.get("webauthn_enabled", "True")):
        raise HTTPException(status_code=403, detail="Вход по отпечатку (Passkey) отключен администратором")
    require_uv = parse_bool(s.get("webauthn_require_uv", "True"))
    bypass_totp = parse_bool(s.get("webauthn_bypass_totp", "True"))

    cred_id = str(body.credential.get("id") or body.credential.get("rawId") or "").strip()
    resp = body.credential.get("response") or {}
    cd_b64 = resp.get("clientDataJSON") or ""
    if not cred_id or not cd_b64:
        record_failed_attempt(rate_key)
        raise HTTPException(status_code=400, detail="Неполный ответ WebAuthn")

    try:
        cd = json.loads(passkeys.b64url_decode(cd_b64).decode("utf-8"))
        got_challenge = str(cd.get("challenge") or "")
    except Exception:
        record_failed_attempt(rate_key)
        raise HTTPException(status_code=400, detail="Некорректный формат clientDataJSON")

    ch_hash = sha256_hex(got_challenge)
    now = datetime.datetime.now(datetime.timezone.utc)

    with get_db() as conn:
        ch_row = conn.execute(
            "SELECT * FROM webauthn_challenges WHERE challenge_hash = %s AND kind = 'auth'",
            (ch_hash,),
        ).fetchone()
        if not ch_row:
            record_failed_attempt(rate_key)
            raise HTTPException(status_code=401, detail="Запрос входа устарел, повторите попытку")
        conn.execute("DELETE FROM webauthn_challenges WHERE challenge_hash = %s", (ch_hash,))

        exp_dt = datetime.datetime.fromisoformat(ch_row["expires_at"].replace("Z", "+00:00"))
        if exp_dt <= now:
            raise HTTPException(status_code=401, detail="Время ожидания подтверждения истекло")

        row = conn.execute(
            """
            SELECT c.*, u.username, u.role, u.totp_enabled, u.totp_secret, u.is_active
            FROM webauthn_credentials c
            JOIN users u ON u.id = c.user_id
            WHERE c.credential_id = %s
            """,
            (cred_id,),
        ).fetchone()

        if not row:
            record_failed_attempt(rate_key)
            logger.warning(f"Unknown passkey credential login attempt from {ip_addr}")
            raise HTTPException(status_code=401, detail="Отпечаток / Passkey не найден в системе")

        if ch_row["user_id"] is not None and int(ch_row["user_id"]) != int(row["user_id"]):
            record_failed_attempt(rate_key)
            raise HTTPException(status_code=401, detail="Ключ не принадлежит указанному пользователю")

        if not row["is_active"]:
            raise HTTPException(status_code=403, detail="Учетная запись заблокирована администратором")

        try:
            verified = passkeys.verify_authentication_response(
                credential=body.credential,
                expected_challenge_b64=ch_row["challenge_b64"],
                expected_origin=ch_row["origin"],
                expected_rp_id=ch_row["rp_id"],
                stored_public_key_pem=row["public_key_pem"],
                stored_alg=int(row["alg"]),
                stored_sign_count=int(row["sign_count"]),
                require_uv=require_uv,
            )
        except Exception as e:
            record_failed_attempt(rate_key)
            logger.warning(f"Passkey verification failed for '{row['username']}' from {ip_addr}: {e}")
            raise HTTPException(status_code=401, detail=str(e))

        conn.execute(
            "UPDATE webauthn_credentials SET sign_count = %s, last_used_at = %s WHERE id = %s",
            (verified["new_sign_count"], now.isoformat(), row["id"]),
        )

    clear_failed_attempts(rate_key)

    if not bypass_totp and row["totp_enabled"] and row["totp_secret"]:
        raw_challenge = secrets.token_urlsafe(32)
        mfa_hash = sha256_hex(raw_challenge)
        expires = now + datetime.timedelta(seconds=MFA_CHALLENGE_TTL_SEC)
        with get_db() as conn:
            conn.execute("DELETE FROM mfa_challenges WHERE expires_at <= %s", (now.isoformat(),))
            conn.execute(
                "INSERT INTO mfa_challenges (challenge_hash, user_id, expires_at, ip_addr) VALUES (%s, %s, %s, %s)",
                (mfa_hash, row["user_id"], expires.isoformat(), ip_addr),
            )
        logger.info(f"Passkey verified for '{row['username']}' ('{row['device_name']}'), awaiting TOTP")
        return {
            "requires_totp": True,
            "mfa_token": raw_challenge,
            "username": row["username"],
        }

    issue_session_cookie(response, row["user_id"], request)
    logger.info(f"User '{row['username']}' logged in via passkey ('{row['device_name']}')")
    return {
        "requires_totp": False,
        "idle_timeout_min": get_idle_timeout_minutes(),
        "user": {
            "id": row["user_id"],
            "username": row["username"],
            "role": row["role"],
            "totp_enabled": bool(row["totp_enabled"]),
        },
    }


@app.post("/api/v1/auth/logout")
def auth_logout(request: Request, response: Response):
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if raw_token:
        with get_db() as conn:
            conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (sha256_hex(raw_token),))
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


# --- Users Management Routes (Settings -> Users, Admin-only) ---

@app.get("/api/v1/settings/users")
def list_users(admin: dict = Depends(require_admin)):
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.role, u.totp_enabled, u.is_active, u.created_at, u.last_login_at,
                   (SELECT COUNT(*) FROM webauthn_credentials wc WHERE wc.user_id = u.id) AS passkeys_count
            FROM users u
            ORDER BY u.id ASC
            """
        ).fetchall()
    return [
        {
            "id": r["id"],
            "username": r["username"],
            "role": r["role"],
            "totp_enabled": bool(r["totp_enabled"]),
            "passkeys_count": int(r["passkeys_count"] or 0),
            "is_active": bool(r["is_active"]),
            "created_at": r["created_at"],
            "last_login_at": r["last_login_at"] or "",
        }
        for r in rows
    ]


@app.delete("/api/v1/settings/users/{user_id}/passkeys")
def admin_revoke_user_passkeys(user_id: int, admin: dict = Depends(require_admin)):
    with get_db() as conn:
        u = conn.execute("SELECT username FROM users WHERE id = %s", (user_id,)).fetchone()
        if not u:
            raise HTTPException(status_code=404, detail="Пользователь не найден")
        cur = conn.execute("DELETE FROM webauthn_credentials WHERE user_id = %s", (user_id,))
        deleted = cur.rowcount
        conn.execute("DELETE FROM webauthn_challenges WHERE user_id = %s", (user_id,))
    logger.info(f"Admin '{admin['username']}' revoked {deleted} passkey(s) for user '{u['username']}'")
    return {"ok": True, "deleted": deleted}


@app.post("/api/v1/settings/users/totp/generate")
def generate_user_totp(body: TotpGenerateIn, admin: dict = Depends(require_admin)):
    uname = (body.username or "user").strip() or "user"
    secret = generate_totp_secret()
    uri = build_totp_uri(uname, secret)
    qr_svg = generate_totp_qr_svg(uri)
    return {
        "secret": secret,
        "otpauth_uri": uri,
        "qr_svg": qr_svg,
    }


@app.post("/api/v1/settings/users/totp/verify-setup")
def verify_user_totp_setup(body: TotpVerifySetupIn, admin: dict = Depends(require_admin)):
    ok = verify_totp_code(body.secret, body.code)
    if not ok:
        raise HTTPException(status_code=400, detail="Код не совпадает. Проверьте время на устройстве и повторите.")
    return {"ok": True}


@app.post("/api/v1/settings/users")
def create_user(data: UserCreateIn, admin: dict = Depends(require_admin)):
    uname = data.username.strip()
    if len(uname) < 3:
        raise HTTPException(status_code=400, detail="Логин должен содержать минимум 3 символа")
    if len(data.password) < 6:
        raise HTTPException(status_code=400, detail="Пароль должен содержать минимум 6 символов")
    role = data.role.strip().lower()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Недопустимая роль пользователя")

    totp_secret = data.totp_secret.strip().upper().replace(" ", "") if data.totp_enabled else ""
    if data.totp_enabled and len(totp_secret) < 16:
        totp_secret = generate_totp_secret()

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        with get_db() as conn:
            row = conn.execute(
                """
                INSERT INTO users (
                    username, password_hash, role, totp_secret, totp_enabled, is_active, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    uname,
                    hash_password(data.password),
                    role,
                    totp_secret,
                    1 if data.totp_enabled else 0,
                    1 if data.is_active else 0,
                    now,
                ),
            ).fetchone()
            new_id = int(row["id"])
    except db.IntegrityError:
        raise HTTPException(status_code=400, detail=f"Пользователь '{uname}' уже существует")

    logger.info(f"Admin '{admin['username']}' created user '{uname}' (role={role}, totp={data.totp_enabled})")
    return {"ok": True, "id": new_id}


@app.put("/api/v1/settings/users/{user_id}")
def update_user(user_id: int, data: UserUpdateIn, admin: dict = Depends(require_admin)):
    uname = data.username.strip()
    if len(uname) < 3:
        raise HTTPException(status_code=400, detail="Логин должен содержать минимум 3 символа")
    if data.password and len(data.password) < 6:
        raise HTTPException(status_code=400, detail="Новый пароль должен содержать минимум 6 символов")
    role = data.role.strip().lower()
    if role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Недопустимая роль пользователя")

    with get_db() as conn:
        existing = conn.execute("SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Пользователь не найден")

        if existing["role"] == "admin" and existing["is_active"] and (role != "admin" or not data.is_active):
            other_admins = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1 AND id != %s",
                (user_id,),
            ).fetchone()["cnt"]
            if other_admins == 0:
                raise HTTPException(
                    status_code=400,
                    detail="Нельзя заблокировать или снять права у единственного активного администратора",
                )

        new_pw_hash = hash_password(data.password) if data.password else existing["password_hash"]

        if data.totp_enabled:
            candidate_secret = data.totp_secret.strip().upper().replace(" ", "")
            if candidate_secret:
                new_totp_secret = candidate_secret
            elif existing["totp_secret"]:
                new_totp_secret = existing["totp_secret"]
            else:
                new_totp_secret = generate_totp_secret()
        else:
            new_totp_secret = ""

        try:
            conn.execute(
                """
                UPDATE users
                SET username=%s, password_hash=%s, role=%s, totp_secret=%s, totp_enabled=%s, is_active=%s
                WHERE id=%s
                """,
                (
                    uname,
                    new_pw_hash,
                    role,
                    new_totp_secret,
                    1 if data.totp_enabled else 0,
                    1 if data.is_active else 0,
                    user_id,
                ),
            )
        except db.IntegrityError:
            raise HTTPException(status_code=400, detail=f"Логин '{uname}' уже занят")

        if data.password or not data.is_active or bool(existing["totp_enabled"]) != bool(data.totp_enabled) or data.totp_secret.strip():
            conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))

    logger.info(f"Admin '{admin['username']}' updated user #{user_id} ('{uname}', role={role}, totp={data.totp_enabled})")
    return {"ok": True}


@app.delete("/api/v1/settings/users/{user_id}")
def delete_user(user_id: int, admin: dict = Depends(require_admin)):
    if user_id == admin["id"]:
        raise HTTPException(status_code=400, detail="Нельзя удалить собственную учетную запись")

    with get_db() as conn:
        existing = conn.execute("SELECT * FROM users WHERE id = %s", (user_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Пользователь не найден")

        if existing["role"] == "admin" and existing["is_active"]:
            other_admins = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin' AND is_active = 1 AND id != %s",
                (user_id,),
            ).fetchone()["cnt"]
            if other_admins == 0:
                raise HTTPException(status_code=400, detail="Нельзя удалить единственного администратора")

        conn.execute("DELETE FROM webauthn_credentials WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM webauthn_challenges WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (user_id,))
        conn.execute("DELETE FROM users WHERE id = %s", (user_id,))

    logger.info(f"Admin '{admin['username']}' deleted user '{existing['username']}' (#{user_id})")
    return {"ok": True}


# --- Verdicts API (List, Ingest, Read Status, Admin Delete, Retention Cleanup) ---

def _serialize_verdict(row) -> dict:
    d = dict(row)
    d["is_read"] = bool(d.get("is_read", 0))
    try:
        d["evidence"] = json.loads(d.pop("evidence_json", "[]") or "[]")
    except Exception:
        d["evidence"] = []
    try:
        d["missing_data"] = json.loads(d.pop("missing_data_json", "[]") or "[]")
    except Exception:
        d["missing_data"] = []
    # v15.0: активы EDR и хосты SIEM для сетевой изоляции
    try:
        d["assets"] = json.loads(d.pop("assets_json", "[]") or "[]")
    except Exception:
        d["assets"] = []
    try:
        d["hosts"] = json.loads(d.pop("hosts_json", "[]") or "[]")
    except Exception:
        d["hosts"] = []
    d["server_id"] = int(d.get("server_id") or 0)
    d["isolation_last"] = None  # заполняется list_verdicts из журнала isolation_actions
    if d.get("ai_confidence") is None:
        d["ai_confidence"] = -1
    if not d.get("ai_verdict") and d.get("verdict") in ("TP", "BTP", "FP", "SUSPICIOUS", "ERROR"):
        d["ai_verdict"] = d["verdict"]
    d["analyst_verdict"] = d.get("analyst_verdict") or ""
    d["analyst_note"] = d.get("analyst_note") or ""
    d["analyst_by"] = d.get("analyst_by") or ""
    d["analyst_at"] = d.get("analyst_at") or ""
    d["verdict_category"] = d.get("verdict_category") or ""
    d["verdict_reason"] = d.get("verdict_reason") or ""
    d["rule_name"] = d.get("rule_name") or d.get("title") or ""
    return d


def _serialize_isolation_action(row) -> dict:
    """Запись журнала изоляции -> dict для API (assets_json -> список)."""
    d = dict(row)
    try:
        d["assets"] = json.loads(d.pop("assets_json", "[]") or "[]")
    except Exception:
        d["assets"] = []
    return d


def _latest_isolation_by_verdict(limit: int = 2000) -> Dict[int, dict]:
    """v15.0: последнее действие изоляции на вердикт (один запрос для списка)."""
    out: Dict[int, dict] = {}
    try:
        with get_db() as conn:
            rows = conn.execute(
                "SELECT * FROM isolation_actions WHERE verdict_id > 0 ORDER BY id DESC LIMIT %s",
                (limit,),
            ).fetchall()
        for r in rows:
            vid = int(r["verdict_id"] or 0)
            if vid and vid not in out:
                out[vid] = _serialize_isolation_action(r)
    except Exception as e:
        logger.warning(f"Failed to load latest isolation actions: {e}")
    return out


@app.get("/api/v1/verdicts")
def list_verdicts(
    source: Optional[str] = Query(default=None),
    limit: int = Query(default=300, le=1000),
    user: dict = Depends(require_user),
):
    with get_db() as conn:
        if source and source != "ALL":
            rows = conn.execute(
                "SELECT * FROM verdicts WHERE source = %s ORDER BY analyzed_at DESC, id DESC LIMIT %s",
                (source.upper(), limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM verdicts ORDER BY analyzed_at DESC, id DESC LIMIT %s",
                (limit,),
            ).fetchall()
    records = [_serialize_verdict(r) for r in rows]
    # v15.0: последний статус изоляции на карточке вердикта
    iso_map = _latest_isolation_by_verdict()
    for rec in records:
        rec["isolation_last"] = iso_map.get(rec["id"])
    return records


@app.get("/api/v1/verdicts/stats")
def verdicts_stats(user: dict = Depends(require_user)):
    """v15.3: агрегированная статистика вердиктов для KPI и чипов статусов."""
    with get_db() as conn:
        total_db = conn.execute("SELECT COUNT(*) AS cnt FROM verdicts").fetchone()["cnt"]
        by_verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM verdicts GROUP BY verdict"
        ).fetchall()
        by_source_rows = conn.execute(
            "SELECT source, COUNT(*) AS cnt FROM verdicts GROUP BY source"
        ).fetchall()
    s = get_all_settings()
    try:
        total_all_time = int(s.get("verdicts_total_ever", total_db))
    except (TypeError, ValueError):
        total_all_time = total_db
    return {
        "total_db": total_db,
        "total_all_time": total_all_time,
        "by_verdict": {r["verdict"]: r["cnt"] for r in by_verdict_rows},
        "by_source": {r["source"]: r["cnt"] for r in by_source_rows},
    }


@app.post("/api/v1/verdicts")
async def ingest_verdict(item: VerdictIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    return await _ingest_verdict_impl(item)


def _ingest_verdict_sync(item: VerdictIn):
    """Синхронная DB-часть ingest_verdict (выполняется в worker-потоке через to_thread)."""
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    verdict_norm = item.verdict.upper()
    if verdict_norm not in VALID_VERDICTS:
        verdict_norm = "SUSPICIOUS"

    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM verdicts WHERE source = %s AND external_id = %s",
            (item.source.upper(), item.external_id),
        ).fetchone()

        if existing and existing["verdict"] in ("TP", "BTP", "SUSPICIOUS", "FP") and verdict_norm in ("PENDING", "PROCESSING"):
            return _serialize_verdict(existing), True, False, verdict_norm

        reset_read = bool(
            existing
            and existing["verdict"] in ("PENDING", "PROCESSING")
            and verdict_norm in ("TP", "BTP", "SUSPICIOUS", "FP", "ERROR")
        )

        existing_analyst_v = (existing.get("analyst_verdict") if existing else "") or ""
        ai_v_val = (item.ai_verdict or "").upper() or verdict_norm
        ai_raw_val = (item.ai_raw_verdict or "").upper() or ai_v_val
        eff_verdict = existing_analyst_v if existing_analyst_v else verdict_norm
        rule_name_val = (item.rule_name or item.title or "").strip()

        analysis_val = item.analysis or ""
        evidence_val = list(item.evidence or [])
        missing_val = list(item.missing_data or [])
        conf_val = int(item.ai_confidence)
        cat_val = (item.verdict_category or "").strip()
        if not evidence_val and not missing_val and '"summary_md"' in analysis_val:
            try:
                obj = verdict_engine._extract_json_dict(analysis_val)
                if isinstance(obj, dict) and ("summary_md" in obj or "verdict" in obj):
                    parsed = verdict_engine.parse_llm_response(analysis_val)
                    summary = (parsed.get("summary_md") or "").strip()
                    if summary and not summary.lstrip().startswith("{"):
                        analysis_val = summary
                        evidence_val = parsed.get("evidence") or []
                        missing_val = parsed.get("missing_data") or []
                        if not cat_val:
                            cat_val = parsed.get("category") or ""
                        if conf_val in (None, -1) and parsed.get("confidence") is not None:
                            conf_val = int(parsed["confidence"])
                        logger.info(
                            f"Repaired raw-JSON analysis on ingest: {item.source}/{item.external_id}"
                        )
            except Exception as e:
                logger.warning(f"Raw-JSON repair failed for {item.source}/{item.external_id}: {e}")

        ev_json = json.dumps(evidence_val, ensure_ascii=False)
        miss_json = json.dumps(missing_val, ensure_ascii=False)

        server_id_val = int(item.server_id or 0)
        if item.source.upper() == "EDR":
            assets_val = [
                normalize_asset(a, server_id_val, item.server_name)
                for a in (item.assets or [])
                if isinstance(a, dict)
            ]
            hosts_val: List[Dict[str, Any]] = []
        else:
            assets_val = []
            tokens = [str(h).strip() for h in (item.hosts or []) if str(h).strip()][:20]
            resolved = resolve_host_tokens(conn, tokens)
            hosts_val = []
            seen_keys = set()
            for tok in tokens:
                matches = resolved.get(tok) or []
                if matches:
                    for m in matches:
                        key = (m["asset_id"], m["edr_server_id"])
                        if key not in seen_keys:
                            seen_keys.add(key)
                            m["host"] = tok
                            hosts_val.append(m)
                else:
                    nkey = ("", "", tok)
                    if nkey not in seen_keys:
                        seen_keys.add(nkey)
                        hosts_val.append(normalize_host_token(tok))
        assets_json_val = json.dumps(assets_val, ensure_ascii=False)
        hosts_json_val = json.dumps(hosts_val, ensure_ascii=False)

        if assets_val:
            upsert_edr_hosts(conn, server_id_val, item.server_name, assets_val)

        row = conn.execute(
            """
            INSERT INTO verdicts (
                source, server_name, server_id, external_id, inc_key, title, severity,
                verdict, analysis, events_analyzed, created_at, analyzed_at, inc_url,
                is_read, read_by, read_at,
                ai_verdict, ai_raw_verdict, ai_confidence, verdict_category, verdict_reason,
                evidence_json, missing_data_json, rule_name, assets_json, hosts_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0, '', '', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT(source, external_id) DO UPDATE SET
                server_name=excluded.server_name,
                server_id=CASE WHEN excluded.server_id != 0 THEN excluded.server_id ELSE verdicts.server_id END,
                title=excluded.title,
                severity=excluded.severity,
                verdict=CASE WHEN verdicts.analyst_verdict != '' THEN verdicts.analyst_verdict ELSE excluded.verdict END,
                analysis=excluded.analysis,
                events_analyzed=excluded.events_analyzed,
                analyzed_at=excluded.analyzed_at,
                inc_url=CASE WHEN excluded.inc_url != '' THEN excluded.inc_url ELSE verdicts.inc_url END,
                is_read=CASE WHEN %s THEN 0 ELSE verdicts.is_read END,
                read_by=CASE WHEN %s THEN '' ELSE verdicts.read_by END,
                read_at=CASE WHEN %s THEN '' ELSE verdicts.read_at END,
                ai_verdict=excluded.ai_verdict,
                ai_raw_verdict=excluded.ai_raw_verdict,
                ai_confidence=excluded.ai_confidence,
                verdict_category=excluded.verdict_category,
                verdict_reason=excluded.verdict_reason,
                evidence_json=excluded.evidence_json,
                missing_data_json=excluded.missing_data_json,
                rule_name=excluded.rule_name,
                assets_json=CASE WHEN excluded.assets_json != '[]' THEN excluded.assets_json ELSE verdicts.assets_json END,
                hosts_json=CASE WHEN excluded.hosts_json != '[]' THEN excluded.hosts_json ELSE verdicts.hosts_json END
            RETURNING *
            """,
            (
                item.source.upper(),
                item.server_name,
                server_id_val,
                item.external_id,
                item.inc_key,
                item.title,
                item.severity,
                eff_verdict,
                analysis_val,
                item.events_analyzed,
                item.created_at,
                now,
                item.inc_url,
                ai_v_val,
                ai_raw_val,
                conf_val,
                cat_val,
                item.verdict_reason or "",
                ev_json,
                miss_json,
                rule_name_val,
                assets_json_val,
                hosts_json_val,
                bool(reset_read),
                bool(reset_read),
                bool(reset_read),
            ),
        ).fetchone()
        if not existing:
            conn.execute(
                """
                INSERT INTO app_settings (key, value) VALUES ('verdicts_total_ever', '1')
                ON CONFLICT (key) DO UPDATE SET value = (CAST(app_settings.value AS INTEGER) + 1)::TEXT
                """
            )

    record = _serialize_verdict(row)
    was_already_final = bool(existing and existing["verdict"] in ("TP", "BTP", "SUSPICIOUS", "FP", "ERROR"))
    return record, False, was_already_final, verdict_norm


async def _ingest_verdict_impl(item: VerdictIn):
    record, skipped, was_already_final, verdict_norm = await asyncio.to_thread(_ingest_verdict_sync, item)
    if skipped:
        await manager.broadcast("verdict", record)
        return {"ok": True, "id": record["id"], "skipped": True}

    is_final = verdict_norm in ("TP", "BTP", "SUSPICIOUS", "FP", "ERROR")
    if is_final:
        logger.info(
            f"Received verdict [{verdict_norm}] from {item.source} ({item.server_name or 'default'}): {item.inc_key}"
        )
        if not was_already_final:
            s_now = await asyncio.to_thread(get_all_settings)
            asyncio.create_task(asyncio.to_thread(notifier.dispatch_verdict, record, s_now))

    await manager.broadcast("verdict", record)
    return {"ok": True, "id": record["id"]}


@app.post("/api/v1/verdicts/{verdict_id}/read")
async def set_verdict_read(
    verdict_id: int,
    body: VerdictReadIn,
    user: dict = Depends(require_user),
):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Вердикт не найден")

        if body.is_read:
            conn.execute(
                "UPDATE verdicts SET is_read = 1, read_by = %s, read_at = %s WHERE id = %s",
                (user["username"], now, verdict_id),
            )
        else:
            conn.execute(
                "UPDATE verdicts SET is_read = 0, read_by = '', read_at = '' WHERE id = %s",
                (verdict_id,),
            )
        row = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()

    record = _serialize_verdict(row)
    await manager.broadcast("verdict_read", record)
    return {"ok": True, "item": record}

@app.post("/api/v1/verdicts/{verdict_id}/classify")
async def classify_verdict(
    verdict_id: int,
    body: VerdictClassifyIn,
    user: dict = Depends(require_user),
):
    new_v = (body.verdict or "").strip().upper()
    if new_v not in ("", "TP", "BTP", "FP", "SUSPICIOUS"):
        raise HTTPException(status_code=400, detail="Допустимые статусы: TP, BTP, FP, SUSPICIOUS или сброс")
    note = (body.note or "").strip()[:1000]
    cat = (body.category or "").strip().lower()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db() as conn:
        existing = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Вердикт не найден")

        ai_v = (existing["ai_verdict"] or existing["verdict"] or "SUSPICIOUS").upper()
        if new_v == "":
            conn.execute(
                """
                UPDATE verdicts
                SET verdict = %s, analyst_verdict = '', analyst_note = '', analyst_by = '', analyst_at = %s
                WHERE id = %s
                """,
                (ai_v, now, verdict_id),
            )
        else:
            new_cat = cat if cat else (existing["verdict_category"] or "")
            conn.execute(
                """
                UPDATE verdicts
                SET verdict = %s, analyst_verdict = %s, analyst_note = %s, analyst_by = %s, analyst_at = %s,
                    verdict_category = %s, is_read = 1,
                    read_by = CASE WHEN read_by = '' THEN %s ELSE read_by END,
                    read_at = CASE WHEN read_at = '' THEN %s ELSE read_at END
                WHERE id = %s
                """,
                (new_v, new_v, note, user["username"], now, new_cat, user["username"], now, verdict_id),
            )

        row = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()

    record = _serialize_verdict(row)
    action_log = f"reset to AI ({ai_v})" if new_v == "" else f"classified as {new_v}"
    logger.info(f"User '{user['username']}' {action_log} on verdict #{verdict_id} ({record['inc_key']})")
    await manager.broadcast("verdict_read", record)
    return {"ok": True, "item": record}


@app.post("/api/v1/verdicts/{verdict_id}/retry")
async def retry_verdict_analysis(
    verdict_id: int,
    user: dict = Depends(require_user),
):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db() as conn:
        row = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Вердикт не найден")
        if (row["verdict"] or "").upper() != "ERROR":
            raise HTTPException(status_code=400, detail="Повторный запрос доступен только для вердиктов ERROR")
        if (row["source"] or "").upper() not in ("SIEM", "EDR"):
            raise HTTPException(status_code=400, detail=f"Повторный запрос недоступен для источника {row['source']}")
        dup = conn.execute(
            "SELECT id FROM retry_requests WHERE external_id = %s AND status IN ('PENDING', 'CLAIMED')",
            (row["external_id"],),
        ).fetchone()
        if dup:
            raise HTTPException(status_code=409, detail="Повторный запрос для этого инцидента уже в очереди")

        conn.execute(
            """
            INSERT INTO retry_requests (source, external_id, verdict_id, prev_verdict, requested_by, created_at, status)
            VALUES (%s, %s, %s, 'ERROR', %s, %s, 'PENDING')
            """,
            (row["source"].upper(), row["external_id"], verdict_id, user["username"], now),
        )
        conn.execute(
            """
            UPDATE verdicts
            SET verdict = 'PROCESSING',
                analysis = 'Повторный запрос из веб-интерфейса: выполняется повторная выгрузка данных из источника и анализ LLM...',
                events_analyzed = 0,
                analyzed_at = %s,
                is_read = 1, read_by = %s, read_at = %s
            WHERE id = %s
            """,
            (now, user["username"], now, verdict_id),
        )
        new_row = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()

    record = _serialize_verdict(new_row)
    logger.info(
        f"User '{user['username']}' requested re-analysis of verdict #{verdict_id} "
        f"({record['source']} {record['inc_key']})"
    )
    await manager.broadcast("verdict", record)
    return {"ok": True, "item": record}


@app.post("/api/v1/verdicts/mark-all-read")
async def mark_all_verdicts_read(
    body: MarkAllReadIn,
    user: dict = Depends(require_user),
):
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    src = (body.source or "ALL").upper()
    with get_db() as conn:
        if src != "ALL":
            cur = conn.execute(
                "UPDATE verdicts SET is_read = 1, read_by = %s, read_at = %s WHERE is_read = 0 AND source = %s",
                (user["username"], now, src),
            )
        else:
            cur = conn.execute(
                "UPDATE verdicts SET is_read = 1, read_by = %s, read_at = %s WHERE is_read = 0",
                (user["username"], now),
            )
        updated = cur.rowcount

    if updated > 0:
        await manager.broadcast("verdicts_refresh")
    return {"ok": True, "updated": updated}


@app.delete("/api/v1/verdicts/{verdict_id}")
async def delete_verdict(verdict_id: int, admin: dict = Depends(require_admin)):
    with get_db() as conn:
        existing = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Вердикт не найден")
        conn.execute("DELETE FROM verdicts WHERE id = %s", (verdict_id,))

    logger.info(
        f"Admin '{admin['username']}' deleted verdict #{verdict_id} ({existing['source']} {existing['inc_key']})"
    )
    await manager.broadcast("verdict_deleted", {"id": verdict_id})
    return {"ok": True}


@app.post("/api/v1/verdicts/bulk-delete")
async def bulk_delete_verdicts(body: BulkDeleteVerdictsIn, admin: dict = Depends(require_admin)):
    mode = (body.mode or "read").lower()
    src = (body.source or "ALL").upper()

    with get_db() as conn:
        if mode == "all":
            if src != "ALL":
                cur = conn.execute("DELETE FROM verdicts WHERE source = %s", (src,))
            else:
                cur = conn.execute("DELETE FROM verdicts")
        else:
            if src != "ALL":
                cur = conn.execute("DELETE FROM verdicts WHERE is_read = 1 AND source = %s", (src,))
            else:
                cur = conn.execute("DELETE FROM verdicts WHERE is_read = 1")
        deleted = cur.rowcount

    if deleted > 0:
        logger.info(
            f"Admin '{admin['username']}' bulk-deleted {deleted} verdicts (mode={mode}, source={src})"
        )
        await manager.broadcast("verdicts_refresh")
    return {"ok": True, "deleted": deleted}


@app.post("/api/v1/verdicts/cleanup")
async def manual_cleanup_verdicts(admin: dict = Depends(require_admin)):
    deleted = await asyncio.to_thread(cleanup_expired_verdicts)
    if deleted > 0:
        await manager.broadcast("verdicts_refresh")
    return {"ok": True, "deleted": deleted}


# --- Settings API: General (Security, Retention, Telegram) ---

@app.get("/api/v1/settings/general")
def get_general_settings(admin: dict = Depends(require_admin)):
    s = get_all_settings()
    return {
        "hub_api_key": s.get("hub_api_key", ""),
        "session_idle_timeout_min": int(s.get("session_idle_timeout_min", "30")),
        "verdict_retention_days": int(s.get("verdict_retention_days", "30")),
        "log_retention_days": int(s.get("log_retention_days", "14")),
        "webauthn_enabled": parse_bool(s.get("webauthn_enabled", "True")),
        "webauthn_rp_id": s.get("webauthn_rp_id", ""),
        "webauthn_require_uv": parse_bool(s.get("webauthn_require_uv", "True")),
        "webauthn_bypass_totp": parse_bool(s.get("webauthn_bypass_totp", "True")),
    }


@app.put("/api/v1/settings/general")
async def update_general_settings(data: GeneralSettingsIn, admin: dict = Depends(require_admin)):
    if not data.hub_api_key.strip():
        raise HTTPException(status_code=400, detail="HUB_API_KEY не может быть пустым")
    if data.session_idle_timeout_min < 0 or data.session_idle_timeout_min > 10080:
        raise HTTPException(status_code=400, detail="Тайм-аут сессии должен быть от 0 до 10080 минут")
    if data.verdict_retention_days < 0 or data.verdict_retention_days > 3650:
        raise HTTPException(status_code=400, detail="Срок хранения вердиктов должен быть от 0 до 3650 дней")
    if data.log_retention_days < 0 or data.log_retention_days > 3650:
        raise HTTPException(status_code=400, detail="Срок хранения логов должен быть от 0 до 3650 дней")

    set_setting("hub_api_key", data.hub_api_key.strip())
    set_setting("session_idle_timeout_min", str(int(data.session_idle_timeout_min)))
    set_setting("verdict_retention_days", str(int(data.verdict_retention_days)))
    set_setting("log_retention_days", str(int(data.log_retention_days)))
    set_setting("webauthn_enabled", str(data.webauthn_enabled))
    set_setting("webauthn_rp_id", data.webauthn_rp_id.strip())
    set_setting("webauthn_require_uv", str(data.webauthn_require_uv))
    set_setting("webauthn_bypass_totp", str(data.webauthn_bypass_totp))

    sync_hub_key_file(data.hub_api_key.strip())
    logger.info(
        f"General settings updated by '{admin['username']}' "
        f"(idle_timeout={data.session_idle_timeout_min}m, verdict_retention={data.verdict_retention_days}d, log_retention={data.log_retention_days}d)"
    )

    deleted = await asyncio.to_thread(cleanup_expired_verdicts)
    await asyncio.to_thread(cleanup_expired_logs)
    if deleted > 0:
        await manager.broadcast("verdicts_refresh")

    return {"ok": True}


@app.get("/api/v1/settings/notifications")
def get_notifications_settings(admin: dict = Depends(require_admin)):
    s = get_all_settings()
    return {
        "tg_enabled": parse_bool(s.get("tg_enabled", "False")),
        "tg_token": s.get("tg_token", ""),
        "tg_chat_id": s.get("tg_chat_id", ""),
        "tg_verdicts": s.get("tg_verdicts", DEFAULT_NOTIFY_VERDICTS),
        "ntfy_enabled": parse_bool(s.get("ntfy_enabled", "False")),
        "ntfy_url": s.get("ntfy_url", "https://ntfy.sh"),
        "ntfy_topic": s.get("ntfy_topic", ""),
        "ntfy_token": s.get("ntfy_token", ""),
        "ntfy_username": s.get("ntfy_username", ""),
        "ntfy_has_password": bool(s.get("ntfy_password", "")),
        "ntfy_verdicts": s.get("ntfy_verdicts", DEFAULT_NOTIFY_VERDICTS),
        "ntfy_verify_ssl": parse_bool(s.get("ntfy_verify_ssl", "False")),
    }


@app.put("/api/v1/settings/notifications")
def update_notifications_settings(data: NotificationsSettingsIn, admin: dict = Depends(require_admin)):
    set_setting("tg_enabled", str(data.tg_enabled))
    set_setting("tg_token", data.tg_token.strip())
    set_setting("tg_chat_id", data.tg_chat_id.strip())
    set_setting("tg_verdicts", data.tg_verdicts.strip() or DEFAULT_NOTIFY_VERDICTS)

    set_setting("ntfy_enabled", str(data.ntfy_enabled))
    set_setting("ntfy_url", data.ntfy_url.strip() or "https://ntfy.sh")
    set_setting("ntfy_topic", data.ntfy_topic.strip())
    set_setting("ntfy_token", data.ntfy_token.strip())
    set_setting("ntfy_username", data.ntfy_username.strip())
    if data.ntfy_password:
        set_setting("ntfy_password", data.ntfy_password)
    set_setting("ntfy_verdicts", data.ntfy_verdicts.strip() or DEFAULT_NOTIFY_VERDICTS)
    set_setting("ntfy_verify_ssl", str(data.ntfy_verify_ssl))

    logger.info(
        f"Notification settings updated by '{admin['username']}' "
        f"(telegram={data.tg_enabled}, ntfy={data.ntfy_enabled})"
    )
    return {"ok": True}


@app.post("/api/v1/settings/notifications/test")
def test_notification_channel(body: NotificationTestIn, admin: dict = Depends(require_admin)):
    s = get_all_settings()
    try:
        return notifier.test_channel(body.channel.strip().lower(), body.config, s)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


# --- Settings API: Dedicated LLM Section (LM Studio, Ollama, OpenAI-compatible) ---

@app.get("/api/v1/settings/llm")
def get_llm_settings(admin: dict = Depends(require_admin)):
    s = get_all_settings()
    return {
        "provider": s.get("lm_provider", "lmstudio"),
        "url": s.get("lm_url", ""),
        "api_key": s.get("lm_api_key", ""),
        "model": s.get("lm_model", ""),
        "temperature": float(s.get("lm_temperature", "0.2")),
        "concurrency": int(s.get("lm_concurrency", "1")),
        "max_context_tokens": int(s.get("lm_max_context_tokens", "128000")),
        "request_interval_sec": int(s.get("lm_request_interval_sec", "0")),
        "use_system_prompt": parse_bool(s.get("lm_use_system_prompt", "True")),
        "system_prompt": s.get("lm_system_prompt", DEFAULT_SYSTEM_PROMPT),
    }


@app.put("/api/v1/settings/llm")
def update_llm_settings(data: LlmSettingsIn, admin: dict = Depends(require_admin)):
    provider = (data.provider or "lmstudio").strip().lower()
    if provider not in VALID_LLM_PROVIDERS:
        raise HTTPException(status_code=400, detail="Неподдерживаемый провайдер LLM")
    if not data.url.strip():
        raise HTTPException(status_code=400, detail="Укажите URL сервера LLM")
    if data.max_context_tokens < 1024 or data.max_context_tokens > 4000000:
        raise HTTPException(status_code=400, detail="Контекст модели должен быть от 1024 до 4000000 токенов")
    if data.concurrency < 1 or data.concurrency > 16:
        raise HTTPException(status_code=400, detail="Количество потоков LLM должно быть от 1 до 16")
    if data.request_interval_sec < 0 or data.request_interval_sec > 600:
        raise HTTPException(status_code=400, detail="Интервал между запросами к LLM должен быть от 0 до 600 секунд")
    temp = max(0.0, min(2.0, float(data.temperature)))
    prev_interval = int(get_all_settings().get("lm_request_interval_sec", "0") or 0)

    set_setting("lm_provider", provider)
    set_setting("lm_url", data.url.strip())
    set_setting("lm_api_key", data.api_key.strip())
    set_setting("lm_model", data.model.strip())
    set_setting("lm_temperature", str(temp))
    set_setting("lm_concurrency", str(int(data.concurrency)))
    set_setting("lm_max_context_tokens", str(int(data.max_context_tokens)))
    set_setting("lm_request_interval_sec", str(int(data.request_interval_sec)))
    if int(data.request_interval_sec) < prev_interval:
        # При уменьшении интервала сбрасываем ранее зарезервированный слот, чтобы новое значение применилось сразу
        set_setting("lm_next_allowed_ts", "0")
    set_setting("lm_use_system_prompt", str(data.use_system_prompt))
    set_setting("lm_system_prompt", data.system_prompt)

    logger.info(
        f"LLM settings updated by '{admin['username']}' "
        f"(provider={provider}, concurrency={data.concurrency}, interval={data.request_interval_sec}s, url={data.url.strip()})"
    )
    return {"ok": True}


@app.post("/api/v1/settings/llm/test")
def test_llm_connection(data: LlmTestIn, admin: dict = Depends(require_admin)):
    provider = (data.provider or "lmstudio").strip().lower()
    base = data.url.strip().rstrip("/")
    if not base:
        raise HTTPException(status_code=400, detail="Укажите URL сервера LLM")

    # Убираем суффикс /v1/chat/completions или /api/chat, если пользователь вставил полный путь
    for suffix in ("/v1/chat/completions", "/api/chat", "/v1", "/api"):
        if base.endswith(suffix):
            base = base[: -len(suffix)].rstrip("/")

    headers = {"Accept": "application/json"}
    if data.api_key.strip():
        headers["Authorization"] = f"Bearer {data.api_key.strip()}"

    models: List[str] = []
    try:
        if provider == "ollama":
            # Сначала пробуем нативный /api/tags, затем OpenAI-совместимый /v1/models
            resp = requests.get(f"{base}/api/tags", headers=headers, verify=False, timeout=12)
            if resp.ok:
                raw = resp.json()
                models = [m.get("name") for m in raw.get("models", []) if m.get("name")]
            else:
                resp2 = requests.get(f"{base}/v1/models", headers=headers, verify=False, timeout=12)
                if not resp2.ok:
                    raise Exception(f"HTTP {resp.status_code}: {resp.text[:250]}")
                raw2 = resp2.json()
                models = [m.get("id") for m in raw2.get("data", []) if m.get("id")]
        else:
            resp = requests.get(f"{base}/v1/models", headers=headers, verify=False, timeout=12)
            if resp.status_code == 401:
                raise Exception("HTTP 401 Unauthorized — проверьте API Key")
            if not resp.ok:
                raise Exception(f"HTTP {resp.status_code}: {resp.text[:250]}")
            raw = resp.json()
            models = [m.get("id") for m in raw.get("data", []) if m.get("id")]

        return {
            "ok": True,
            "models": models,
            "message": f"Соединение установлено. Доступно моделей: {len(models)}",
        }
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Ошибка подключения к LLM: {e}")


# --- Modules Status & Toggle ---

def _build_module_info(mod_id, display_name, enabled, statuses, active_cnt, total_cnt, now):
    st = statuses.get(mod_id)
    online = False
    worker_state = "offline"
    last_hb = None
    details = "Контейнер не выходил на связь"

    if st:
        last_hb = st["last_heartbeat"]
        details = st["details"]
        try:
            hb_dt = datetime.datetime.fromisoformat(last_hb.replace("Z", "+00:00"))
            if (now - hb_dt).total_seconds() <= 30:
                online = True
                worker_state = st["state"]
        except Exception:
            pass

    return {
        "id": mod_id,
        "name": display_name,
        "enabled": enabled,
        "online": online,
        "worker_state": worker_state,
        "last_heartbeat": last_hb,
        "details": details,
        "servers_active": active_cnt,
        "servers_total": total_cnt,
    }


@app.get("/api/v1/modules")
def list_modules(user: dict = Depends(require_user)):
    s = get_all_settings()
    now = datetime.datetime.now(datetime.timezone.utc)
    with get_db() as conn:
        statuses = {
            r["module_name"]: dict(r)
            for r in conn.execute("SELECT * FROM module_status").fetchall()
        }
        siem_active = conn.execute("SELECT COUNT(*) AS cnt FROM siem_servers WHERE enabled = 1").fetchone()["cnt"]
        siem_total = conn.execute("SELECT COUNT(*) AS cnt FROM siem_servers").fetchone()["cnt"]
        edr_active = conn.execute("SELECT COUNT(*) AS cnt FROM edr_servers WHERE enabled = 1").fetchone()["cnt"]
        edr_total = conn.execute("SELECT COUNT(*) AS cnt FROM edr_servers").fetchone()["cnt"]

    return [
        _build_module_info(
            "siem", "SIEM (MaxPatrol 10)", parse_bool(s.get("siem_enabled", "True")),
            statuses, siem_active, siem_total, now
        ),
        _build_module_info(
            "edr", "EDR (Kaspersky OSMP)", parse_bool(s.get("edr_enabled", "True")),
            statuses, edr_active, edr_total, now
        ),
    ]


@app.post("/api/v1/modules/{module_id}/toggle")
def toggle_module(module_id: str, body: ModuleToggleIn, admin: dict = Depends(require_admin)):
    if module_id not in ("siem", "edr"):
        raise HTTPException(status_code=404, detail="Модуль не поддерживается")
    was_enabled = parse_bool(get_all_settings().get(f"{module_id}_enabled", "True"))
    set_setting(f"{module_id}_enabled", str(body.enabled))
    reset_done = False

    if module_id in ("siem", "edr") and body.enabled and not was_enabled and body.reset_savepoint:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        table_name = "siem_servers" if module_id == "siem" else "edr_servers"
        with get_db() as conn:
            conn.execute(
                f"UPDATE {table_name} SET savepoint_reset_at = %s WHERE enabled = 1",
                (now_iso,),
            )
        reset_done = True

    action = "STARTED" if body.enabled else "STOPPED"
    extra = " (savepoint reset to initial_lookback_min)" if reset_done else ""
    logger.info(f"Module '{module_id}' {action}{extra} by '{admin['username']}'")
    return {"ok": True, "enabled": body.enabled, "savepoint_reset": reset_done}


@app.post("/api/v1/modules/siem/clear-queue")
def clear_siem_queue(admin: dict = Depends(require_admin)):
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    set_setting("siem_clear_queue_at", now_iso)
    logger.info(f"SIEM pending queue clear requested by '{admin['username']}'")
    return {"ok": True, "clear_queue_at": now_iso}


@app.post("/api/v1/modules/edr/clear-queue")
def clear_edr_queue(admin: dict = Depends(require_admin)):
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    set_setting("edr_clear_queue_at", now_iso)
    logger.info(f"EDR pending queue clear requested by '{admin['username']}'")
    return {"ok": True, "clear_queue_at": now_iso}


# --- SIEM Servers CRUD ---

@app.get("/api/v1/settings/siem/servers")
def list_siem_servers(admin: dict = Depends(require_admin)):
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM siem_servers ORDER BY id ASC").fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["token_masked"] = mask_token(d.pop("api_token", ""))
        d["enabled"] = bool(d["enabled"])
        result.append(d)
    return result


@app.post("/api/v1/settings/siem/servers")
def create_siem_server(server: SiemServerIn, admin: dict = Depends(require_admin)):
    if not server.name.strip() or not server.address.strip():
        raise HTTPException(status_code=400, detail="Укажите название и адрес сервера SIEM")
    if not server.api_token.strip():
        raise HTTPException(status_code=400, detail="Укажите API-токен для нового сервера")
    poll_sec = max(5, min(86400, int(server.poll_interval_sec)))
    lookback = max(1, min(10080, int(server.initial_lookback_min)))
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db() as conn:
        row = conn.execute(
            """
            INSERT INTO siem_servers (
                name, address, api_token, poll_interval_sec,
                initial_lookback_min, filter_type, table_list_name, enabled, savepoint_reset_at, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                server.name.strip(),
                server.address.strip(),
                server.api_token.strip(),
                poll_sec,
                lookback,
                server.filter_type.strip().lower(),
                server.table_list_name.strip(),
                1 if server.enabled else 0,
                now,
                now,
            ),
        ).fetchone()
        new_id = int(row["id"])

    logger.info(f"Added SIEM server #{new_id}: {server.name} ({server.address}), poll={poll_sec}s")
    return {"ok": True, "id": new_id}


@app.put("/api/v1/settings/siem/servers/{server_id}")
def update_siem_server(server_id: int, server: SiemServerIn, admin: dict = Depends(require_admin)):
    if not server.name.strip() or not server.address.strip():
        raise HTTPException(status_code=400, detail="Укажите название и адрес сервера SIEM")
    poll_sec = max(5, min(86400, int(server.poll_interval_sec)))
    lookback = max(1, min(10080, int(server.initial_lookback_min)))

    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM siem_servers WHERE id = %s", (server_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Сервер не найден")

        new_token = server.api_token.strip() if server.api_token.strip() else existing["api_token"]
        old_lookback = int(existing["initial_lookback_min"] or 10)
        was_srv_enabled = bool(existing["enabled"])
        existing_reset = existing["savepoint_reset_at"] if "savepoint_reset_at" in existing.keys() else ""
        should_reset = (lookback != old_lookback) or (server.enabled and not was_srv_enabled)
        new_reset_at = (
            datetime.datetime.now(datetime.timezone.utc).isoformat()
            if should_reset
            else (existing_reset or "")
        )
        conn.execute(
            """
            UPDATE siem_servers
            SET name=%s, address=%s, api_token=%s, poll_interval_sec=%s,
                initial_lookback_min=%s, filter_type=%s, table_list_name=%s, enabled=%s, savepoint_reset_at=%s
            WHERE id=%s
            """,
            (
                server.name.strip(),
                server.address.strip(),
                new_token,
                poll_sec,
                lookback,
                server.filter_type.strip().lower(),
                server.table_list_name.strip(),
                1 if server.enabled else 0,
                new_reset_at,
                server_id,
            ),
        )

    reset_note = " (savepoint reset)" if should_reset else ""
    logger.info(f"Updated SIEM server #{server_id}: {server.name} ({server.address}), poll={poll_sec}s{reset_note}")
    return {"ok": True, "savepoint_reset": should_reset}


@app.post("/api/v1/settings/siem/servers/{server_id}/reset-savepoint")
def reset_siem_server_savepoint(server_id: int, admin: dict = Depends(require_admin)):
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db() as conn:
        existing = conn.execute(
            "SELECT name, initial_lookback_min FROM siem_servers WHERE id = %s",
            (server_id,),
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Сервер SIEM не найден")
        conn.execute(
            "UPDATE siem_servers SET savepoint_reset_at = %s WHERE id = %s",
            (now_iso, server_id),
        )
    logger.info(
        f"SIEM server #{server_id} ({existing['name']}) savepoint reset requested by '{admin['username']}' "
        f"(lookback={existing['initial_lookback_min']}m)"
    )
    return {"ok": True, "savepoint_reset_at": now_iso, "lookback_min": existing["initial_lookback_min"]}


@app.delete("/api/v1/settings/siem/servers/{server_id}")
def delete_siem_server(server_id: int, admin: dict = Depends(require_admin)):
    with get_db() as conn:
        cur = conn.execute("DELETE FROM siem_servers WHERE id = %s", (server_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Сервер не найден")
    logger.info(f"Deleted SIEM server #{server_id}")
    return {"ok": True}


# --- EDR Servers CRUD (Kaspersky OSMP) ---

@app.get("/api/v1/settings/edr/servers")
def list_edr_servers(admin: dict = Depends(require_admin)):
    with get_db() as conn:
        rows = conn.execute("SELECT * FROM edr_servers ORDER BY id ASC").fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["token_masked"] = mask_token(d.pop("api_token", ""))
        d["enabled"] = bool(d["enabled"])
        result.append(d)
    return result


@app.post("/api/v1/settings/edr/servers")
def create_edr_server(server: EdrServerIn, admin: dict = Depends(require_admin)):
    if not server.name.strip() or not server.address.strip():
        raise HTTPException(status_code=400, detail="Укажите название и адрес API-сервера EDR")
    if not server.api_token.strip():
        raise HTTPException(status_code=400, detail="Укажите Bearer-токен для нового сервера EDR")
    if not server.tenant_id.strip():
        raise HTTPException(status_code=400, detail="Укажите Tenant ID (обязательный параметр для OSMP API)")
    poll_sec = max(5, min(86400, int(server.poll_interval_sec)))
    lookback = max(1, min(10080, int(server.initial_lookback_min)))
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    with get_db() as conn:
        row = conn.execute(
            """
            INSERT INTO edr_servers (
                name, address, api_token, tenant_id, status_filter,
                poll_interval_sec, initial_lookback_min, enabled, savepoint_reset_at, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (
                server.name.strip(),
                server.address.strip(),
                server.api_token.strip(),
                server.tenant_id.strip(),
                server.status_filter.strip(),
                poll_sec,
                lookback,
                1 if server.enabled else 0,
                now,
                now,
            ),
        ).fetchone()
        new_id = int(row["id"])

    logger.info(f"Added EDR server #{new_id}: {server.name} ({server.address}), poll={poll_sec}s")
    return {"ok": True, "id": new_id}


@app.put("/api/v1/settings/edr/servers/{server_id}")
def update_edr_server(server_id: int, server: EdrServerIn, admin: dict = Depends(require_admin)):
    if not server.name.strip() or not server.address.strip():
        raise HTTPException(status_code=400, detail="Укажите название и адрес API-сервера EDR")
    if not server.tenant_id.strip():
        raise HTTPException(status_code=400, detail="Укажите Tenant ID (обязательный параметр для OSMP API)")
    poll_sec = max(5, min(86400, int(server.poll_interval_sec)))
    lookback = max(1, min(10080, int(server.initial_lookback_min)))

    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM edr_servers WHERE id = %s", (server_id,)
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Сервер EDR не найден")

        new_token = server.api_token.strip() if server.api_token.strip() else existing["api_token"]
        old_lookback = int(existing["initial_lookback_min"] or 10)
        was_srv_enabled = bool(existing["enabled"])
        existing_reset = existing["savepoint_reset_at"] if "savepoint_reset_at" in existing.keys() else ""
        should_reset = (lookback != old_lookback) or (server.enabled and not was_srv_enabled)
        new_reset_at = (
            datetime.datetime.now(datetime.timezone.utc).isoformat()
            if should_reset
            else (existing_reset or "")
        )
        conn.execute(
            """
            UPDATE edr_servers
            SET name=%s, address=%s, api_token=%s, tenant_id=%s, status_filter=%s,
                poll_interval_sec=%s, initial_lookback_min=%s, enabled=%s, savepoint_reset_at=%s
            WHERE id=%s
            """,
            (
                server.name.strip(),
                server.address.strip(),
                new_token,
                server.tenant_id.strip(),
                server.status_filter.strip(),
                poll_sec,
                lookback,
                1 if server.enabled else 0,
                new_reset_at,
                server_id,
            ),
        )

    reset_note = " (savepoint reset)" if should_reset else ""
    logger.info(f"Updated EDR server #{server_id}: {server.name} ({server.address}), poll={poll_sec}s{reset_note}")
    return {"ok": True, "savepoint_reset": should_reset}


@app.post("/api/v1/settings/edr/servers/{server_id}/reset-savepoint")
def reset_edr_server_savepoint(server_id: int, admin: dict = Depends(require_admin)):
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db() as conn:
        existing = conn.execute("SELECT name, initial_lookback_min FROM edr_servers WHERE id = %s", (server_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Сервер EDR не найден")
        conn.execute(
            "UPDATE edr_servers SET savepoint_reset_at = %s WHERE id = %s",
            (now_iso, server_id),
        )
    logger.info(
        f"EDR server #{server_id} ({existing['name']}) savepoint reset requested by '{admin['username']}' "
        f"(lookback={existing['initial_lookback_min']}m)"
    )
    return {"ok": True, "savepoint_reset_at": now_iso, "lookback_min": existing["initial_lookback_min"]}


@app.delete("/api/v1/settings/edr/servers/{server_id}")
def delete_edr_server(server_id: int, admin: dict = Depends(require_admin)):
    with get_db() as conn:
        cur = conn.execute("DELETE FROM edr_servers WHERE id = %s", (server_id,))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Сервер EDR не найден")
    logger.info(f"Deleted EDR server #{server_id}")
    return {"ok": True}


# --- Network Isolation API (v15.0: Kaspersky EDR/OSMP netIsolateOn/Off) ---

def _load_verdict_record(verdict_id: int) -> dict:
    with get_db() as conn:
        row = conn.execute("SELECT * FROM verdicts WHERE id = %s", (verdict_id,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Вердикт не найден")
    return _serialize_verdict(row)


def _guard_duplicate_isolation(verdict_id: int, action: str):
    """Не допускать повторного запуска того же действия, пока предыдущее выполняется."""
    cutoff = (
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=60)
    ).isoformat()
    with get_db() as conn:
        row = conn.execute(
            """
            SELECT id FROM isolation_actions
            WHERE verdict_id = %s AND action = %s
              AND status IN ('PENDING', 'SENT') AND created_at >= %s
            LIMIT 1
            """,
            (verdict_id, action, cutoff),
        ).fetchone()
    if row:
        raise HTTPException(
            status_code=409,
            detail="Такое действие уже выполняется — дождитесь завершения или повторите позже",
        )


def _notify_isolation_records(records: List[dict]):
    """Фоновая доставка уведомлений о записях изоляции (фильтр по статусу внутри)."""
    if not records:
        return
    settings = get_all_settings()
    for rec in records:
        asyncio.create_task(asyncio.to_thread(notifier.dispatch_isolation, rec, settings))


def _execute_isolation(
    *,
    verdict_id: int,
    verdict_source: str,
    verdict_external_id: str,
    verdict_title: str,
    source_kind: str,
    targets: List[Dict[str, Any]],
    action: str,
    timeout_sec: int,
    created_by: str,
    note: str,
) -> List[dict]:
    """Отправка запроса изоляции/снятия по каждому EDR-серверу (свой токен/tenant).

    На каждый сервер создаётся отдельная запись журнала isolation_actions —
    точный аудит и независимые статусы подтверждения.
    """
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    groups = group_targets_by_server(targets)
    created: List[dict] = []

    for sid in sorted(groups.keys()):
        group = groups[sid]
        server = _edr_server_row(sid)
        srv_name = (server or {}).get("name") or f"#{sid}"
        asset_ids = [
            str(t.get("asset_id") or "").strip()
            for t in group if str(t.get("asset_id") or "").strip()
        ]
        if not asset_ids:
            continue

        status = "PENDING"
        full_note = note
        if not server or not (server.get("address") or "").strip():
            status = "FAILED"
            full_note = (note + " | " if note else "") + f"EDR-сервер #{sid} не найден или без адреса"
        else:
            try:
                if action == "deisolate":
                    code, _body, text = net_isolate_off(server, asset_ids)
                else:
                    code, _body, text = net_isolate_on(server, asset_ids, timeout_sec)
                if code in (200, 202):
                    status = "SENT"
                else:
                    status = "FAILED"
                    full_note = (note + " | " if note else "") + f"HTTP {code}: {text[:300]}"
            except Exception as e:
                status = "FAILED"
                full_note = (note + " | " if note else "") + f"Ошибка запроса к EDR: {e}"

        with get_db() as conn:
            row = conn.execute(
                """
                INSERT INTO isolation_actions (
                    verdict_id, verdict_source, verdict_external_id, verdict_title, source_kind,
                    edr_server_id, edr_server_name, assets_json, action, status,
                    isolation_timeout_sec, created_by, created_at, updated_at, note
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    verdict_id, verdict_source, verdict_external_id, verdict_title, source_kind,
                    sid, srv_name, json.dumps(group, ensure_ascii=False), action, status,
                    timeout_sec if action != "deisolate" else 0,
                    created_by, now_iso, now_iso, full_note,
                ),
            ).fetchone()
        rec = _serialize_isolation_action(row)
        created.append(rec)
        logger.info(
            f"Isolation action #{rec['id']} ({action}) -> server '{srv_name}' (#{sid}), "
            f"hosts: {len(asset_ids)}, status: {status}, by '{created_by}'"
        )
    return created


@app.post("/api/v1/verdicts/{verdict_id}/isolate")
async def isolate_verdict_hosts(
    verdict_id: int,
    body: IsolateIn,
    user: dict = Depends(require_permission(ISOLATION_PERMISSION)),
):
    cfg = await asyncio.to_thread(isolation_config)
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="Сетевая изоляция отключена в настройках")

    rec = await asyncio.to_thread(_load_verdict_record, verdict_id)
    targets = verdict_isolation_targets(
        rec.get("assets") or [], rec.get("hosts") or [], body.asset_ids
    )
    if not targets:
        raise HTTPException(
            status_code=400,
            detail=(
                "Нет хостов для изоляции: вердикт не содержит распознанных EDR-активов. "
                "Для SIEM-инцидентов хост должен быть найден в реестре EDR "
                "(кнопка «Искать в EDR» на карточке вердикта)."
            ),
        )

    timeout_sec = int(body.timeout_sec or 0) or int(cfg["timeout_sec"])
    timeout_sec = max(ISOLATION_TIMEOUT_MIN_SEC, min(timeout_sec, ISOLATION_TIMEOUT_MAX_SEC))
    await asyncio.to_thread(_guard_duplicate_isolation, verdict_id, "isolate")

    records = await asyncio.to_thread(
        _execute_isolation,
        verdict_id=verdict_id,
        verdict_source=rec.get("source", ""),
        verdict_external_id=rec.get("external_id", ""),
        verdict_title=rec.get("title", ""),
        source_kind="verdict",
        targets=targets,
        action="isolate",
        timeout_sec=timeout_sec,
        created_by=user["username"],
        note=(body.note or "").strip(),
    )
    for r in records:
        await manager.broadcast("isolation", r)
    _notify_isolation_records(records)
    return {"ok": True, "actions": records}


@app.post("/api/v1/verdicts/{verdict_id}/deisolate")
async def deisolate_verdict_hosts(
    verdict_id: int,
    body: DeisolateIn,
    user: dict = Depends(require_permission(ISOLATION_PERMISSION)),
):
    cfg = await asyncio.to_thread(isolation_config)
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="Сетевая изоляция отключена в настройках")

    rec = await asyncio.to_thread(_load_verdict_record, verdict_id)
    targets = verdict_isolation_targets(
        rec.get("assets") or [], rec.get("hosts") or [], body.asset_ids
    )
    if not targets:
        raise HTTPException(status_code=400, detail="Нет хостов для снятия изоляции")

    await asyncio.to_thread(_guard_duplicate_isolation, verdict_id, "deisolate")

    records = await asyncio.to_thread(
        _execute_isolation,
        verdict_id=verdict_id,
        verdict_source=rec.get("source", ""),
        verdict_external_id=rec.get("external_id", ""),
        verdict_title=rec.get("title", ""),
        source_kind="verdict",
        targets=targets,
        action="deisolate",
        timeout_sec=0,
        created_by=user["username"],
        note=(body.note or "").strip(),
    )
    for r in records:
        await manager.broadcast("isolation", r)
    _notify_isolation_records(records)
    return {"ok": True, "actions": records}


@app.get("/api/v1/verdicts/{verdict_id}/isolation-status")
def get_verdict_isolation_status(verdict_id: int, user: dict = Depends(require_user)):
    """История действий изоляции по вердикту (последние сверху)."""
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM isolation_actions WHERE verdict_id = %s ORDER BY id DESC LIMIT 20",
            (verdict_id,),
        ).fetchall()
    return [_serialize_isolation_action(r) for r in rows]


@app.post("/api/v1/verdicts/{verdict_id}/hosts/resolve")
async def resolve_verdict_hosts(verdict_id: int, user: dict = Depends(require_user)):
    """v15.0: повторный резолвинг SIEM-хостов по актуальному реестру EDR.

    Нужно, когда хост появился в реестре после ingesta инцидента
    (например, EDR-алерт по нему ещё не пришёл).
    """
    rec = _load_verdict_record(verdict_id)
    tokens: List[str] = []
    for h in rec.get("hosts") or []:
        if not isinstance(h, dict):
            continue
        tok = str(h.get("host") or h.get("name") or "").strip()
        if tok and tok not in tokens:
            tokens.append(tok)
    if not tokens:
        return {"ok": True, "hosts": rec.get("hosts") or [], "resolved": 0}

    with get_db() as conn:
        resolved = resolve_host_tokens(conn, tokens)
    new_hosts: List[Dict[str, Any]] = []
    seen_keys = set()
    resolved_count = 0
    for tok in tokens:
        matches = resolved.get(tok) or []
        if matches:
            resolved_count += 1
            for m in matches:
                key = (m["asset_id"], m["edr_server_id"])
                if key not in seen_keys:
                    seen_keys.add(key)
                    m["host"] = tok
                    new_hosts.append(m)
        else:
            new_hosts.append(normalize_host_token(tok))

    hosts_json = json.dumps(new_hosts, ensure_ascii=False)
    with get_db() as conn:
        row = conn.execute(
            "UPDATE verdicts SET hosts_json = %s WHERE id = %s RETURNING *",
            (hosts_json, verdict_id),
        ).fetchone()

    record = _serialize_verdict(row)
    await manager.broadcast("verdict", record)
    logger.info(
        f"Re-resolved SIEM hosts for verdict #{verdict_id}: {resolved_count}/{len(tokens)} found in EDR registry"
    )
    return {"ok": True, "hosts": record["hosts"], "resolved": resolved_count}


@app.get("/api/v1/isolation/log")
def get_isolation_log(
    verdict_id: Optional[int] = Query(default=None),
    action: Optional[str] = Query(default=None),
    status: Optional[str] = Query(default=None),
    limit: int = Query(default=200, le=1000),
    user: dict = Depends(require_user),
):
    """Журнал действий сетевой изоляции (аудит) с фильтрами."""
    query = "SELECT * FROM isolation_actions WHERE 1=1"
    params: List[Any] = []
    if verdict_id:
        query += " AND verdict_id = %s"
        params.append(int(verdict_id))
    if action and action.strip():
        query += " AND action = %s"
        params.append(action.strip().lower())
    if status and status.strip():
        query += " AND status = %s"
        params.append(status.strip().upper())
    query += " ORDER BY id DESC LIMIT %s"
    params.append(int(limit))
    with get_db() as conn:
        rows = conn.execute(query, params).fetchall()
    return [_serialize_isolation_action(r) for r in rows]


def _annotate_isolation_states(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """v15.0: поле `isolated` (true/false/None) в результатах поиска хостов.

    По одному netIsolate/list на каждый EDR-сервер (группировка по
    edr_server_id). При недоступном API/сервере или отсутствии server_id
    поле = None — статус неизвестен (UI показывает кнопку изоляции).
    """
    if not rows:
        return rows
    by_server: Dict[int, List[Dict[str, Any]]] = {}
    for r in rows:
        try:
            sid = int(r.get("edr_server_id") or 0)
        except (TypeError, ValueError):
            sid = 0
        by_server.setdefault(sid, []).append(r)

    for sid, group in by_server.items():
        server = _edr_server_row(sid) if sid else None
        if not server or not (server.get("address") or "").strip():
            for r in group:
                r["isolated"] = None
            continue
        all_ids: List[str] = []
        for r in group:
            for c in (r.get("candidates") or []):
                c = str(c).strip()
                if c and c not in all_ids:
                    all_ids.append(c)
        ok = False
        statuses: Dict[str, Dict[str, Any]] = {}
        if all_ids:
            try:
                code, statuses, _text = net_isolate_list(server, host_ids=all_ids)
                ok = code < 400
                if not ok:
                    statuses = {}
            except Exception as e:
                logger.warning(f"netIsolate/list failed on EDR server #{sid}: {e}")
                ok = False
                statuses = {}
        for r in group:
            cands = [str(c).strip() for c in (r.get("candidates") or []) if str(c).strip()]
            if not cands or not ok:
                r["isolated"] = None
            else:
                r["isolated"] = any(
                    str((statuses.get(c) or {}).get("status") or "") in ISOLATED_STATUSES
                    for c in cands
                )
    return rows


@app.get("/api/v1/isolation/hosts/search")
def search_isolation_hosts(
    q: str = Query(default="", max_length=200),
    live: bool = Query(default=False),
    user: dict = Depends(require_user),
):
    """Поиск хостов: реестр edr_hosts + (live=true) живой поиск в OSMP API v3.

    Для live-поиска IP-адрес уходит в параметр ip, имя/FQDN — в name/fqdn.
    """
    q = (q or "").strip()
    if not q:
        return {"query": q, "registry": [], "live": []}

    with get_db() as conn:
        registry = search_edr_registry(conn, q)
    registry = _annotate_isolation_states(registry)

    live_results: List[Dict[str, Any]] = []
    if live:
        with get_db() as conn:
            servers = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM edr_servers WHERE enabled = 1 ORDER BY id ASC"
                ).fetchall()
            ]
        is_ip = all(p.isdigit() for p in q.split(".")) and q.count(".") == 3
        for srv in servers:
            try:
                items = search_kuma_assets(
                    srv,
                    ip=q if is_ip else "",
                    name="" if is_ip else q,
                    fqdn="" if is_ip else q,
                )
            except Exception as e:
                logger.warning(f"Live asset search failed on '{srv.get('name')}': {e}")
                continue
            for it in items:
                live_results.append({
                    "asset_id": it.get("id") or "",
                    "name": it.get("name") or "",
                    "fqdn": it.get("fqdn") or "",
                    "ip": it.get("ip") or [],
                    "os": it.get("os") or "",
                    "edr_server_id": int(srv["id"]),
                    "edr_server_name": srv.get("name") or "",
                    "matched": True,
                    "asset_type": "host",
                    "candidates": [it.get("id")] if it.get("id") else [],
                    "is_victim": False,
                    "is_attacker": False,
                    "live": True,
                })
    return {"query": q, "registry": registry, "live": _annotate_isolation_states(live_results)}


@app.post("/api/v1/isolation/manual")
async def manual_isolate_host(
    body: ManualIsolateIn,
    user: dict = Depends(require_permission(ISOLATION_PERMISSION)),
):
    """Ручная изоляция / снятие изоляции произвольного хоста по asset_id (без привязки к вердикту)."""
    cfg = isolation_config()
    if not cfg["enabled"]:
        raise HTTPException(status_code=400, detail="Сетевая изоляция отключена в настройках")

    action = (body.action or "isolate").strip().lower()
    if action not in ("isolate", "deisolate"):
        raise HTTPException(status_code=400, detail="Неизвестное действие: используйте isolate или deisolate")

    asset_id = (body.asset_id or "").strip()
    if not asset_id:
        raise HTTPException(status_code=400, detail="Укажите asset_id хоста")

    server_id = int(body.edr_server_id or 0)
    with get_db() as conn:
        if server_id:
            srv = conn.execute("SELECT * FROM edr_servers WHERE id = %s", (server_id,)).fetchone()
        else:
            srv = conn.execute(
                "SELECT * FROM edr_servers WHERE enabled = 1 ORDER BY id ASC LIMIT 1"
            ).fetchone()
            if srv:
                server_id = int(srv["id"])
    if not srv:
        raise HTTPException(
            status_code=400,
            detail="Не найден EDR-сервер для изоляции: настройте сервер или укажите edr_server_id",
        )

    with get_db() as conn:
        host_row = conn.execute(
            "SELECT * FROM edr_hosts WHERE asset_id = %s AND edr_server_id = %s",
            (asset_id, server_id),
        ).fetchone()
    if host_row is not None:
        asset = _row_to_match(host_row)
    else:
        asset = normalize_asset({"ID": asset_id}, server_id, srv["name"])

    timeout_sec = int(body.timeout_sec or 0) or int(cfg["timeout_sec"])
    timeout_sec = max(ISOLATION_TIMEOUT_MIN_SEC, min(timeout_sec, ISOLATION_TIMEOUT_MAX_SEC))

    records = await asyncio.to_thread(
        _execute_isolation,
        verdict_id=0,
        verdict_source="EDR",
        verdict_external_id="",
        verdict_title="Ручное снятие изоляции" if action == "deisolate" else "Ручная изоляция",
        source_kind="manual",
        targets=[asset],
        action=action,
        timeout_sec=timeout_sec,
        created_by=user["username"],
        note=(body.note or "").strip(),
    )
    for r in records:
        await manager.broadcast("isolation", r)
    _notify_isolation_records(records)
    return {"ok": True, "actions": records}


# --- Internal Collector API (protected by HUB_API_KEY) ---

def _common_collector_payload(s: Dict[str, str]):
    return {
        "anonymizer": {
            "enabled": parse_bool(s.get("anon_enabled", "False")),
            "fail_closed": parse_bool(s.get("anon_fail_closed", "True")),
        },
        "retention": {
            "verdict_days": int(s.get("verdict_retention_days", "30")),
            "log_days": int(s.get("log_retention_days", "14")),
        },
        "llm": {
            "provider": s.get("lm_provider", "lmstudio"),
            "url": s.get("lm_url", ""),
            "api_key": s.get("lm_api_key", ""),
            "model": s.get("lm_model", ""),
            "temperature": float(s.get("lm_temperature", "0.2")),
            "concurrency": int(s.get("lm_concurrency", "1")),
            "max_context_tokens": int(s.get("lm_max_context_tokens", "128000")),  # v14.9: бюджет контекста для коллекторов
            "request_interval_sec": int(s.get("lm_request_interval_sec", "0")),
            "use_system_prompt": parse_bool(s.get("lm_use_system_prompt", "True")),
            "system_prompt": s.get("lm_system_prompt", DEFAULT_SYSTEM_PROMPT),
        },
        "telegram": {
            "enabled": parse_bool(s.get("tg_enabled", "False")),
            "token": s.get("tg_token", ""),
            "chat_id": s.get("tg_chat_id", ""),
        },
    }


@app.get("/api/v1/internal/collector-config/siem")
def get_siem_collector_config(x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    s = get_all_settings()
    with get_db() as conn:
        servers = [
            dict(r)
            for r in conn.execute("SELECT * FROM siem_servers ORDER BY id ASC").fetchall()
        ]
    for srv in servers:
        srv["enabled"] = bool(srv["enabled"])

    payload = _common_collector_payload(s)
    payload["module_enabled"] = parse_bool(s.get("siem_enabled", "True"))
    payload["clear_queue_at"] = s.get("siem_clear_queue_at", "")
    payload["servers"] = servers
    return payload


@app.get("/api/v1/internal/collector-config/edr")
def get_edr_collector_config(x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    s = get_all_settings()
    with get_db() as conn:
        servers = [
            dict(r)
            for r in conn.execute("SELECT * FROM edr_servers ORDER BY id ASC").fetchall()
        ]
    for srv in servers:
        srv["enabled"] = bool(srv["enabled"])

    payload = _common_collector_payload(s)
    payload["module_enabled"] = parse_bool(s.get("edr_enabled", "True"))
    payload["clear_queue_at"] = s.get("edr_clear_queue_at", "")
    payload["servers"] = servers
    return payload


@app.get("/api/v1/internal/retry/claim/{module_id}")
def retry_claim(module_id: str, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    mod = module_id.strip().lower()
    if mod not in ("siem", "edr"):
        raise HTTPException(status_code=404, detail="Модуль не найден")
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = (now - datetime.timedelta(minutes=10)).isoformat()
    with get_db() as conn:
        # Коллектор мог умереть между claim и ack — возвращаем запросы в очередь
        conn.execute(
            "UPDATE retry_requests SET status = 'PENDING', claimed_at = '' "
            "WHERE status = 'CLAIMED' AND claimed_at != '' AND claimed_at < %s",
            (cutoff,),
        )
        rows = conn.execute(
            "SELECT id, source, external_id, verdict_id FROM retry_requests "
            "WHERE source = %s AND status = 'PENDING' ORDER BY id ASC LIMIT 20",
            (mod.upper(),),
        ).fetchall()
        items = [dict(r) for r in rows]
        if items:
            ids = [r["id"] for r in rows]
            conn.execute(
                f"UPDATE retry_requests SET status = 'CLAIMED', claimed_at = %s "
                f"WHERE id IN ({','.join(['%s'] * len(ids))})",
                [now.isoformat()] + ids,
            )
    return {"ok": True, "items": items}


@app.post("/api/v1/internal/retry/ack")
async def retry_ack(body: RetryAckIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    note = (body.note or "").strip()[:500]
    record = None
    with get_db() as conn:
        row = conn.execute("SELECT * FROM retry_requests WHERE id = %s", (body.request_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Запрос повторного анализа не найден")
        status = "DONE" if body.ok else "FAILED"
        conn.execute(
            "UPDATE retry_requests SET status = %s, note = %s WHERE id = %s",
            (status, note, body.request_id),
        )
        if not body.ok:
            vrow = conn.execute("SELECT * FROM verdicts WHERE id = %s", (row["verdict_id"],)).fetchone()
            if vrow and (vrow["verdict"] or "").upper() == "PROCESSING":
                conn.execute(
                    "UPDATE verdicts SET verdict = %s, ai_verdict = %s, ai_raw_verdict = %s, analysis = %s WHERE id = %s",
                    (
                        row["prev_verdict"] or "ERROR",
                        row["prev_verdict"] or "ERROR",
                        row["prev_verdict"] or "ERROR",
                        f"Повторный запрос не выполнен: {note or 'коллектор вернул неизвестную ошибку'}",
                        row["verdict_id"],
                    ),
                )
                vrow = conn.execute("SELECT * FROM verdicts WHERE id = %s", (row["verdict_id"],)).fetchone()
                record = _serialize_verdict(vrow)
    if record:
        logger.warning(
            f"Retry request #{body.request_id} failed for {record['source']} {record['inc_key']}: {note}"
        )
        await manager.broadcast("verdict", record)
    return {"ok": True}


@app.post("/api/v1/internal/heartbeat")
def collector_heartbeat(hb: HeartbeatIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO module_status (module_name, state, last_heartbeat, details)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT(module_name) DO UPDATE SET
                state=excluded.state,
                last_heartbeat=excluded.last_heartbeat,
                details=excluded.details
            """,
            (hb.module_name.lower(), hb.state, now, hb.details),
        )
    return {"ok": True}




# --- Anonymizer & Active Directory (DC) API ---

class AnonSettingsIn(BaseModel):
    anon_enabled: bool = False
    anon_fail_closed: bool = True
    anon_mask_ad: bool = True
    anon_mask_ip: bool = True
    anon_ip_scope: str = "private"
    anon_mask_ipv6: bool = True
    anon_mask_mac: bool = True
    anon_mask_sid: bool = True
    anon_mask_email: bool = True
    anon_mask_domain_user: bool = True
    anon_mask_spn: bool = True
    anon_mask_paths: bool = True
    anon_audit_limit: int = 50
    anon_store_original: bool = True
    anon_exclusions: str = ""


class CustomRuleIn(BaseModel):
    original_text: str
    pseudonym: str = ""
    category: str = "term"
    enabled: bool = True


class AdSettingsIn(BaseModel):
    ad_enabled: bool = False
    ad_server: str = ""
    ad_port: int = 389
    ad_use_ssl: bool = False
    ad_start_tls: bool = False
    ad_verify_ssl: bool = False
    ad_bind_dn: str = ""
    ad_bind_password: str = ""
    ad_base_dn: str = ""
    ad_sync_groups: bool = False
    ad_sync_interval_hours: int = 6


class AnonManualTestIn(BaseModel):
    text: str
    sample_llm_reply: str = ""


class InternalAnonymizeIn(BaseModel):
    source: str = "SIEM"
    server_name: str = ""
    inc_key: str = ""
    title: str = ""
    text: str


class InternalDeanonymizeIn(BaseModel):
    request_id: str = ""
    text: str


@app.post("/api/v1/internal/anonymize")
def internal_anonymize(body: InternalAnonymizeIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    s = get_all_settings()
    enabled = parse_bool(s.get("anon_enabled", "False"))
    anon_text, replacements, stats = anonymizer.anonymize_text(body.text, settings=s, force_enable=False)
    req_id = anonymizer.record_llm_request(
        source=body.source,
        server_name=body.server_name,
        inc_key=body.inc_key,
        title=body.title,
        anon_applied=enabled,
        original_prompt=body.text,
        anonymized_prompt=anon_text,
        replacements=replacements,
        stats=stats,
    )
    return {
        "request_id": req_id,
        "anon_applied": enabled,
        "anonymized_text": anon_text,
        "replacements_count": len(replacements),
    }


@app.post("/api/v1/internal/deanonymize")
def internal_deanonymize(body: InternalDeanonymizeIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    extra_repls = anonymizer.get_request_replacements(body.request_id)
    deanon_text = anonymizer.deanonymize_text(body.text, extra_replacements=extra_repls)
    if body.request_id:
        anonymizer.update_llm_audit_response(body.request_id, body.text, deanon_text)
    return {"deanonymized_text": deanon_text}


@app.get("/api/v1/settings/anonymizer")
def get_anonymizer_settings(admin: dict = Depends(require_admin)):
    s = get_all_settings()
    with get_db() as conn:
        rules = [
            dict(r)
            for r in conn.execute("SELECT * FROM anon_custom_rules ORDER BY id DESC").fetchall()
        ]
    for r in rules:
        r["enabled"] = bool(r["enabled"])

    try:
        sync_stats = json.loads(s.get("ad_last_sync_stats") or "{}")
    except Exception:
        sync_stats = {}

    return {
        "anon_enabled": parse_bool(s.get("anon_enabled", "False")),
        "anon_fail_closed": parse_bool(s.get("anon_fail_closed", "True")),
        "anon_mask_ad": parse_bool(s.get("anon_mask_ad", "True")),
        "anon_mask_ip": parse_bool(s.get("anon_mask_ip", "True")),
        "anon_ip_scope": s.get("anon_ip_scope", "private"),
        "anon_mask_ipv6": parse_bool(s.get("anon_mask_ipv6", "True")),
        "anon_mask_mac": parse_bool(s.get("anon_mask_mac", "True")),
        "anon_mask_sid": parse_bool(s.get("anon_mask_sid", "True")),
        "anon_mask_email": parse_bool(s.get("anon_mask_email", "True")),
        "anon_mask_domain_user": parse_bool(s.get("anon_mask_domain_user", "True")),
        "anon_mask_spn": parse_bool(s.get("anon_mask_spn", "True")),
        "anon_mask_paths": parse_bool(s.get("anon_mask_paths", "True")),
        "anon_audit_limit": int(s.get("anon_audit_limit", "50")),
        "anon_store_original": parse_bool(s.get("anon_store_original", "True")),
        "anon_exclusions": s.get("anon_exclusions", ""),
        "custom_rules": rules,
        "ad": {
            "ad_enabled": parse_bool(s.get("ad_enabled", "False")),
            "ad_server": s.get("ad_server", ""),
            "ad_port": int(s.get("ad_port", "389")),
            "ad_use_ssl": parse_bool(s.get("ad_use_ssl", "False")),
            "ad_start_tls": parse_bool(s.get("ad_start_tls", "False")),
            "ad_verify_ssl": parse_bool(s.get("ad_verify_ssl", "False")),
            "ad_bind_dn": s.get("ad_bind_dn", ""),
            "ad_has_password": bool(s.get("ad_bind_password", "")),
            "ad_base_dn": s.get("ad_base_dn", ""),
            "ad_sync_groups": parse_bool(s.get("ad_sync_groups", "False")),
            "ad_sync_interval_hours": int(s.get("ad_sync_interval_hours", "6")),
            "ad_last_sync_at": s.get("ad_last_sync_at", ""),
            "ad_last_sync_status": s.get("ad_last_sync_status", ""),
            "ad_last_sync_stats": sync_stats,
        },
    }


@app.put("/api/v1/settings/anonymizer")
def update_anonymizer_settings(data: AnonSettingsIn, admin: dict = Depends(require_admin)):
    scope = (data.anon_ip_scope or "private").strip().lower()
    if scope not in ("private", "all"):
        scope = "private"
    audit_limit = max(10, min(500, int(data.anon_audit_limit)))

    set_setting("anon_enabled", str(data.anon_enabled))
    set_setting("anon_fail_closed", str(data.anon_fail_closed))
    set_setting("anon_mask_ad", str(data.anon_mask_ad))
    set_setting("anon_mask_ip", str(data.anon_mask_ip))
    set_setting("anon_ip_scope", scope)
    set_setting("anon_mask_ipv6", str(data.anon_mask_ipv6))
    set_setting("anon_mask_mac", str(data.anon_mask_mac))
    set_setting("anon_mask_sid", str(data.anon_mask_sid))
    set_setting("anon_mask_email", str(data.anon_mask_email))
    set_setting("anon_mask_domain_user", str(data.anon_mask_domain_user))
    set_setting("anon_mask_spn", str(data.anon_mask_spn))
    set_setting("anon_mask_paths", str(data.anon_mask_paths))
    set_setting("anon_audit_limit", str(audit_limit))
    set_setting("anon_store_original", str(data.anon_store_original))
    set_setting("anon_exclusions", data.anon_exclusions)

    anonymizer.reload_cache()
    logger.info(f"Anonymizer settings updated by '{admin['username']}' (enabled={data.anon_enabled})")
    return {"ok": True}


@app.post("/api/v1/settings/anonymizer/rules")
def add_custom_anon_rule(rule: CustomRuleIn, admin: dict = Depends(require_admin)):
    orig = rule.original_text.strip()
    if len(orig) < 2:
        raise HTTPException(status_code=400, detail="Исходная фраза должна содержать минимум 2 символа")
    pseudo = rule.pseudonym.strip()
    cat = (rule.category or "term").strip().lower()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()

    try:
        with get_db() as conn:
            conn.execute(
                """
                INSERT INTO anon_custom_rules (original_text, pseudonym, category, enabled, created_at)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (orig, pseudo, cat, 1 if rule.enabled else 0, now),
            )
    except db.IntegrityError:
        raise HTTPException(status_code=400, detail="Такое правило уже существует")

    anonymizer.reload_cache()
    return {"ok": True}


@app.delete("/api/v1/settings/anonymizer/rules/{rule_id}")
def delete_custom_anon_rule(rule_id: int, admin: dict = Depends(require_admin)):
    with get_db() as conn:
        conn.execute("DELETE FROM anon_custom_rules WHERE id = %s", (rule_id,))
    anonymizer.reload_cache()
    return {"ok": True}


@app.put("/api/v1/settings/ad")
def update_ad_settings(data: AdSettingsIn, admin: dict = Depends(require_admin)):
    port = max(1, min(65535, int(data.ad_port)))
    interval_h = max(0, min(720, int(data.ad_sync_interval_hours)))

    set_setting("ad_enabled", str(data.ad_enabled))
    set_setting("ad_server", data.ad_server.strip())
    set_setting("ad_port", str(port))
    set_setting("ad_use_ssl", str(data.ad_use_ssl))
    set_setting("ad_start_tls", str(data.ad_start_tls))
    set_setting("ad_verify_ssl", str(data.ad_verify_ssl))
    set_setting("ad_bind_dn", data.ad_bind_dn.strip())
    if data.ad_bind_password:
        set_setting("ad_bind_password", data.ad_bind_password)
    set_setting("ad_base_dn", data.ad_base_dn.strip())
    set_setting("ad_sync_groups", str(data.ad_sync_groups))
    set_setting("ad_sync_interval_hours", str(interval_h))

    logger.info(f"AD (DC) settings updated by '{admin['username']}' (server={data.ad_server.strip()})")
    return {"ok": True}


@app.post("/api/v1/settings/ad/test")
def test_ad_connection_endpoint(data: AdSettingsIn, admin: dict = Depends(require_admin)):
    s = get_all_settings()
    pw = data.ad_bind_password if data.ad_bind_password else s.get("ad_bind_password", "")
    cfg = {
        "server": data.ad_server.strip(),
        "port": int(data.ad_port),
        "use_ssl": data.ad_use_ssl,
        "start_tls": data.ad_start_tls,
        "verify_ssl": data.ad_verify_ssl,
        "bind_dn": data.ad_bind_dn.strip(),
        "bind_password": pw,
        "base_dn": data.ad_base_dn.strip(),
    }
    try:
        return anonymizer.test_ad_connection(cfg)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/v1/settings/ad/sync")
def sync_ad_now_endpoint(data: Optional[AdSettingsIn] = None, admin: dict = Depends(require_admin)):
    override = None
    if data is not None:
        override = {
            "server": data.ad_server.strip(),
            "port": int(data.ad_port),
            "use_ssl": data.ad_use_ssl,
            "start_tls": data.ad_start_tls,
            "verify_ssl": data.ad_verify_ssl,
            "bind_dn": data.ad_bind_dn.strip(),
            "bind_password": data.ad_bind_password,
            "base_dn": data.ad_base_dn.strip(),
            "sync_groups": data.ad_sync_groups,
        }
    try:
        return anonymizer.sync_from_ad(override_cfg=override)
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/v1/settings/anonymizer/mappings")
def list_anon_mappings(
    search: str = Query(default=""),
    category: str = Query(default="ALL"),
    limit: int = Query(default=200, le=1000),
    admin: dict = Depends(require_admin),
):
    return anonymizer.list_mappings(search=search, category=category, limit=limit)


@app.post("/api/v1/settings/anonymizer/mappings/reset")
def reset_anon_mappings(
    source_filter: str = Query(default="ALL"),
    admin: dict = Depends(require_admin),
):
    anonymizer.reset_mappings(source_filter=source_filter)
    logger.warning(f"Admin '{admin['username']}' reset anonymizer mappings (filter={source_filter})")
    return {"ok": True}


@app.get("/api/v1/settings/anonymizer/audit")
def list_llm_audit(
    limit: Optional[int] = Query(default=None, ge=1, le=500),
    admin: dict = Depends(require_admin),
):
    if limit is None:
        try:
            limit = int(get_all_settings().get("anon_audit_limit", "50"))
        except Exception:
            limit = 50
    limit = max(1, min(500, int(limit)))
    return anonymizer.list_audit_logs(limit=limit)


@app.get("/api/v1/settings/anonymizer/audit/{audit_id}")
def get_llm_audit_detail(audit_id: int, admin: dict = Depends(require_admin)):
    item = anonymizer.get_audit_detail(audit_id)
    if not item:
        raise HTTPException(status_code=404, detail="Запись аудита не найдена")
    return item


@app.delete("/api/v1/settings/anonymizer/audit")
def clear_llm_audit(admin: dict = Depends(require_admin)):
    anonymizer.clear_audit_logs()
    return {"ok": True}


@app.post("/api/v1/settings/anonymizer/test-text")
def manual_anonymizer_test(body: AnonManualTestIn, admin: dict = Depends(require_admin)):
    if not body.text.strip():
        raise HTTPException(status_code=400, detail="Введите текст для проверки анонимизации")
    anon_text, replacements, stats = anonymizer.anonymize_text(body.text, force_enable=True)
    sim_source = body.sample_llm_reply.strip() if body.sample_llm_reply.strip() else anon_text
    deanonymized_text = anonymizer.deanonymize_text(sim_source, extra_replacements=replacements)
    return {
        "anonymized_text": anon_text,
        "deanonymized_text": deanonymized_text,
        "replacements": replacements,
        "stats": stats,
        "replacements_count": len(replacements),
    }




# --- Verdict Logic (Decision Matrix, Rule Hints, Pre-LLM Exclusions & Few-Shot) ---

@app.post("/api/v1/internal/verdict/prepare")
def internal_verdict_prepare(body: InternalVerdictPrepareIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    vcfg = verdict_engine.get_settings()
    source = (body.source or "SIEM").upper()
    title = (body.title or "").strip()
    rule_name = (body.rule_name or title).strip()
    raw_text = body.text or ""
    events_count = int(body.events_count or 0)

    matched_excl = verdict_engine.match_exclusion(source, title, raw_text)
    if matched_excl:
        reason_text = matched_excl["reason_note"] or f"Сработало правило исключения «{matched_excl['name']}»."
        logger.info(
            f"Pre-LLM exclusion '{matched_excl['name']}' matched {source} {body.inc_key} -> [{matched_excl['target_verdict']}]"
        )
        return {
            "skip_llm": True,
            "verdict": matched_excl["target_verdict"],
            "ai_verdict": matched_excl["target_verdict"],
            "ai_raw_verdict": matched_excl["target_verdict"],
            "ai_confidence": 100,
            "verdict_category": matched_excl["category"],
            "verdict_reason": "rule_override",
            "evidence": [f"Правило исключения: {matched_excl['name']}"],
            "missing_data": [],
            "analysis": f"### Автоматическое исключение (без обращения к LLM)\n\n{reason_text}\n\n* **Правило:** `{matched_excl['name']}`\n* **Назначенный статус:** `{matched_excl['target_verdict']}`",
            "rule_name": rule_name,
        }

    matched_hints, allow_auto_fp = verdict_engine.match_hints(source, title, rule_name)
    critical_hits = verdict_engine.detect_critical_hit(title, raw_text, vcfg)

    few_shot_examples: List[Dict[str, Any]] = []
    if vcfg["few_shot_enabled"]:
        few_shot_examples = verdict_engine.fetch_few_shot_examples(
            source, title, rule_name, limit=vcfg["few_shot_limit"]
        )

    enrichment = verdict_engine.build_context_enrichment(
        matched_hints, few_shot_examples, events_count, critical_hits
    )
    combined_prompt = f"{raw_text}\n\n{enrichment}" if enrichment else raw_text

    anon_settings = get_all_settings()
    anon_enabled = parse_bool(anon_settings.get("anon_enabled", "False"))
    anon_text, replacements, stats = anonymizer.anonymize_text(
        combined_prompt, settings=anon_settings, force_enable=False
    )
    req_id = anonymizer.record_llm_request(
        source=source,
        server_name=body.server_name,
        inc_key=body.inc_key,
        title=title,
        anon_applied=anon_enabled,
        original_prompt=combined_prompt,
        anonymized_prompt=anon_text,
        replacements=replacements,
        stats=stats,
    )

    system_addon = verdict_engine.build_system_addon(vcfg)
    return {
        "skip_llm": False,
        "request_id": req_id,
        "anon_applied": anon_enabled,
        "anonymized_text": anon_text,
        "system_addon": system_addon,
        "use_json_mode": bool(vcfg["structured_json"] and vcfg["json_mode_api"]),
        "critical_hit": len(critical_hits) > 0,
        "allow_auto_fp": allow_auto_fp,
        "rule_name": rule_name,
        "matched_hints_count": len(matched_hints),
        "few_shot_count": len(few_shot_examples),
    }


@app.delete("/api/v1/internal/verdict")
async def internal_verdict_delete(
    source: str = Query(...),
    external_id: str = Query(...),
    x_api_key: Optional[str] = Header(default=None),
):
    """v15.3: удаление карточки вердикта коллектором по API-ключу.

    Сценарий fast-fail 403: EDR-коллектор создаёт PENDING-карточку при claim'е
    задачи, но карточка алерта в KEDR удалена (retention) — разбирать нечего,
    и висящий PENDING в интерфейсе только создаёт шум.
    """
    verify_key(x_api_key)
    src = (source or "").upper()
    with get_db() as conn:
        cur = conn.execute(
            "DELETE FROM verdicts WHERE source = %s AND external_id = %s",
            (src, external_id),
        )
        deleted = cur.rowcount
    if deleted > 0:
        logger.info(
            f"Internal API: удалён вердикт {src}/{external_id} по запросу коллектора"
        )
        await manager.broadcast("verdicts_refresh")
    return {"ok": True, "deleted": deleted}


@app.post("/api/v1/internal/verdict/finalize")
def internal_verdict_finalize(body: InternalVerdictFinalizeIn, x_api_key: Optional[str] = Header(default=None)):
    verify_key(x_api_key)
    extra_repls = anonymizer.get_request_replacements(body.request_id)
    deanon_raw = anonymizer.deanonymize_text(body.raw_llm_text, extra_replacements=extra_repls)

    if body.request_id:
        anonymizer.update_llm_audit_response(body.request_id, body.raw_llm_text, deanon_raw)

    parsed = verdict_engine.parse_llm_response(deanon_raw)
    result = verdict_engine.apply_decision_matrix(
        parsed=parsed,
        events_count=int(body.events_count or 0),
        critical_hit=bool(body.critical_hit),
        allow_auto_fp=(body.allow_auto_fp or "default"),
    )
    if result["ai_raw_verdict"] != result["verdict"]:
        logger.info(
            f"Decision matrix adjusted {body.source} '{body.title}': "
            f"{result['ai_raw_verdict']} ({result['ai_confidence']}%) -> {result['verdict']} "
            f"(reason={result['verdict_reason']})"
        )
    return result


@app.get("/api/v1/settings/verdict-logic")
def get_verdict_logic_settings(admin: dict = Depends(require_admin)):
    return {
        "settings": verdict_engine.get_settings(),
        "hints": verdict_engine.list_hints(),
        "exclusions": verdict_engine.list_exclusions(),
    }


@app.put("/api/v1/settings/verdict-logic")
def update_verdict_logic_settings(body: VerdictLogicSettingsIn, admin: dict = Depends(require_admin)):
    verdict_engine.save_settings(body.model_dump())
    logger.info(
        f"Verdict logic updated by '{admin['username']}' "
        f"(btp={body.btp_enabled}, tp_thr={body.tp_threshold}, fp_thr={body.fp_threshold}, "
        f"block_no_ev={body.block_fp_no_events}, block_crit={body.block_fp_critical})"
    )
    return {"ok": True}


@app.post("/api/v1/settings/verdict-logic/test-matrix")
def test_verdict_matrix(body: VerdictTestMatrixIn, admin: dict = Depends(require_admin)):
    fake_parsed = {
        "parsed_ok": True,
        "raw_verdict": (body.raw_verdict or "FP").upper(),
        "confidence": body.confidence,
        "category": "other",
        "evidence": [f"Доказательство #{i+1}" for i in range(max(0, int(body.evidence_count)))],
        "missing_data": [],
        "summary_md": "Тестовая проверка матрицы решений.",
    }
    return verdict_engine.apply_decision_matrix(
        parsed=fake_parsed,
        events_count=body.events_count,
        critical_hit=body.critical_hit,
        allow_auto_fp=body.allow_auto_fp,
    )


@app.post("/api/v1/settings/verdict-logic/hints")
def create_rule_hint(body: RuleHintIn, admin: dict = Depends(require_admin)):
    try:
        new_id = verdict_engine.create_hint(body.model_dump())
        return {"ok": True, "id": new_id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.put("/api/v1/settings/verdict-logic/hints/{hint_id}")
def update_rule_hint(hint_id: int, body: RuleHintIn, admin: dict = Depends(require_admin)):
    try:
        verdict_engine.update_hint(hint_id, body.model_dump())
        return {"ok": True}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/v1/settings/verdict-logic/hints/{hint_id}")
def delete_rule_hint(hint_id: int, admin: dict = Depends(require_admin)):
    try:
        verdict_engine.delete_hint(hint_id)
        return {"ok": True}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


@app.post("/api/v1/settings/verdict-logic/exclusions")
def create_verdict_exclusion(body: VerdictExclusionIn, admin: dict = Depends(require_admin)):
    try:
        new_id = verdict_engine.create_exclusion(body.model_dump())
        logger.info(f"Admin '{admin['username']}' added verdict exclusion #{new_id}: '{body.name}'")
        return {"ok": True, "id": new_id}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.put("/api/v1/settings/verdict-logic/exclusions/{excl_id}")
def update_verdict_exclusion(excl_id: int, body: VerdictExclusionIn, admin: dict = Depends(require_admin)):
    try:
        verdict_engine.update_exclusion(excl_id, body.model_dump())
        return {"ok": True}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.delete("/api/v1/settings/verdict-logic/exclusions/{excl_id}")
def delete_verdict_exclusion(excl_id: int, admin: dict = Depends(require_admin)):
    try:
        verdict_engine.delete_exclusion(excl_id)
        return {"ok": True}
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e))


# --- Settings API: Network Isolation & Role Permissions (v15.0) ---

@app.get("/api/v1/settings/isolation")
def get_isolation_settings(admin: dict = Depends(require_admin)):
    cfg = isolation_config()
    with get_db() as conn:
        role_rows = conn.execute("SELECT DISTINCT role FROM users").fetchall()
    known_roles = sorted(
        {str(r["role"]) for r in role_rows if r["role"]} | set(get_role_permissions().keys())
    )
    return {
        "enabled": cfg["enabled"],
        "timeout_sec": cfg["timeout_sec"],
        "log_retention_days": cfg["retention_days"],
        "available_permissions": list(AVAILABLE_PERMISSIONS),
        "role_permissions": get_role_permissions(),
        "roles": known_roles or ["admin", "analyst"],
        "status_labels": ISOLATION_STATUS_LABELS,
    }


@app.put("/api/v1/settings/isolation")
def update_isolation_settings(data: IsolationSettingsIn, admin: dict = Depends(require_admin)):
    timeout_sec = max(ISOLATION_TIMEOUT_MIN_SEC, min(int(data.timeout_sec), ISOLATION_TIMEOUT_MAX_SEC))
    retention = max(0, min(int(data.log_retention_days), 3650))
    set_setting("isolation_enabled", str(bool(data.enabled)))
    set_setting("isolation_timeout_sec", str(timeout_sec))
    set_setting("isolation_log_retention_days", str(retention))
    logger.info(
        f"Isolation settings updated by '{admin['username']}' "
        f"(enabled={data.enabled}, timeout={timeout_sec}s, retention={retention}d)"
    )
    return {"ok": True}


@app.get("/api/v1/settings/role-permissions")
def get_role_permissions_settings(admin: dict = Depends(require_admin)):
    return {
        "role_permissions": get_role_permissions(),
        "available_permissions": list(AVAILABLE_PERMISSIONS),
    }


@app.put("/api/v1/settings/role-permissions")
def update_role_permissions_settings(data: RolePermissionsIn, admin: dict = Depends(require_admin)):
    valid_perms = set(AVAILABLE_PERMISSIONS)
    cleaned: Dict[str, List[str]] = {}
    for role, perms in (data.role_permissions or {}).items():
        role_key = str(role).strip()
        if not role_key:
            continue
        role_perms: List[str] = []
        for p in perms or []:
            p_str = str(p).strip()
            if not p_str:
                continue
            if p_str == "*":
                role_perms.append("*")
                continue
            if p_str not in valid_perms:
                raise HTTPException(status_code=400, detail=f"Неизвестное разрешение: {p_str}")
            if p_str not in role_perms:
                role_perms.append(p_str)
        cleaned[role_key] = role_perms

    set_setting("role_permissions", json.dumps(cleaned, ensure_ascii=False))
    logger.info(f"Role permissions updated by '{admin['username']}': {cleaned}")
    return {"ok": True, "role_permissions": cleaned}


@app.post("/api/v1/settings/edr/sync-assets")
def sync_edr_assets(admin: dict = Depends(require_admin)):
    """v15.0: наполнение/обновление реестра EDR-хостов через OSMP API v3 (kuma/assets).

    Реестр используется для резолвинга SIEM-хостов до asset_id изоляции.
    """
    with get_db() as conn:
        servers = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM edr_servers WHERE enabled = 1 ORDER BY id ASC"
            ).fetchall()
        ]
    if not servers:
        raise HTTPException(status_code=400, detail="Нет включённых EDR-серверов")

    report: List[Dict[str, Any]] = []
    total = 0
    for srv in servers:
        count = 0
        available = True
        try:
            for page in range(5):  # до 5 страниц × 100 активов на сервер
                items = search_kuma_assets(srv, limit=100, offset=page * 100)
                if not items:
                    break
                assets = [
                    {
                        "asset_id": it.get("id") or "",
                        "name": it.get("name") or "",
                        "fqdn": it.get("fqdn") or "",
                        "ip": it.get("ip") or [],
                        "os": it.get("os") or "",
                    }
                    for it in items
                ]
                with get_db() as conn:
                    upsert_edr_hosts(conn, int(srv["id"]), srv.get("name") or "", assets)
                count += len(items)
        except Exception as e:
            available = False
            logger.warning(f"EDR asset sync failed for '{srv.get('name')}': {e}")
        report.append(
            {
                "server": srv.get("name") or "",
                "server_id": int(srv["id"]),
                "assets": count,
                "available": available,
            }
        )
        total += count

    logger.info(
        f"Admin '{admin['username']}' synced EDR assets: {total} hosts total "
        f"({[(r['server'], r['assets']) for r in report]})"
    )
    return {"ok": True, "total": total, "servers": report}


# --- Logs API & WebSocket Streaming ---

def read_tail_lines(
    path: str,
    lines: int = 300,
    chunk_bytes: int = 131072,
    max_bytes: int = 1048576,
) -> List[str]:
    """Читает хвост лог-файла с конца блоками по 128 КБ (потолок 1 МБ)."""
    if not os.path.exists(path):
        return []
    try:
        file_size = os.path.getsize(path)
        if file_size == 0:
            return []
        read_pos = file_size
        total_read = 0
        chunks: List[bytes] = []
        newlines = 0
        with open(path, "rb") as f:
            while read_pos > 0 and total_read < max_bytes:
                step = min(chunk_bytes, read_pos, max_bytes - total_read)
                read_pos -= step
                f.seek(read_pos)
                data = f.read(step)
                chunks.append(data)
                total_read += len(data)
                newlines += data.count(b"\n")
                if newlines > lines:
                    break
        raw = b"".join(reversed(chunks))
        if read_pos > 0:
            # Отбрасываем первую потенциально обрезанную строку/UTF-8 символ
            nl_idx = raw.find(b"\n")
            if nl_idx != -1:
                raw = raw[nl_idx + 1 :]
        text = raw.decode("utf-8", errors="replace")
        return text.splitlines()[-lines:]
    except Exception as e:
        return [f"[error reading log: {e}]"]


def _safe_stat(path: str):
    try:
        return os.stat(path)
    except OSError:
        return None


def _read_log_append(path: str, pos: int, max_chunk: int = 262144):
    with open(path, "rb") as f:
        f.seek(pos)
        data = f.read(max_chunk)
        new_pos = f.tell()
    if not data:
        return new_pos, []
    text = data.decode("utf-8", errors="replace")
    return new_pos, [ln for ln in text.splitlines() if ln]


@app.get("/api/v1/logs/{service}")
def get_logs_tail(
    service: str,
    lines: int = Query(default=300, le=2000),
    user: dict = Depends(require_user),
):
    if service not in ALLOWED_LOG_SERVICES:
        raise HTTPException(status_code=404, detail="Unknown service")
    path = ALLOWED_LOG_SERVICES[service]
    return {"service": service, "lines": read_tail_lines(path, lines)}


@app.post("/api/v1/logs/cleanup")
def manual_cleanup_logs(admin: dict = Depends(require_admin)):
    res = cleanup_expired_logs()
    return {"ok": True, **res}


@app.websocket("/ws/logs/{service}")
async def ws_logs_stream(ws: WebSocket, service: str):
    user = await asyncio.to_thread(get_user_by_session_token, ws.cookies.get(SESSION_COOKIE_NAME))
    if not user or service not in ALLOWED_LOG_SERVICES:
        await ws.close(code=1008)
        return

    await ws.accept()
    path = ALLOWED_LOG_SERVICES[service]
    pos = 0
    last_inode = None

    try:
        initial = await asyncio.to_thread(read_tail_lines, path, 300)
        await ws.send_text(json.dumps({"type": "snapshot", "lines": initial}, ensure_ascii=False))
        st0 = await asyncio.to_thread(_safe_stat, path)
        if st0 is not None:
            pos = st0.st_size
            last_inode = st0.st_ino

        while True:
            await asyncio.sleep(0.5)
            st = await asyncio.to_thread(_safe_stat, path)
            if st is None:
                continue

            if last_inode != st.st_ino or st.st_size < pos:
                pos = 0
                last_inode = st.st_ino

            if st.st_size > pos:
                pos, new_lines = await asyncio.to_thread(_read_log_append, path, pos)
                if new_lines:
                    await ws.send_text(
                        json.dumps({"type": "append", "lines": new_lines}, ensure_ascii=False)
                    )
    except WebSocketDisconnect:
        pass
    except Exception:
        pass


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    raw_token = ws.cookies.get(SESSION_COOKIE_NAME)
    user = await asyncio.to_thread(get_user_by_session_token, raw_token, False)
    if not user:
        await ws.close(code=1008)
        return

    await manager.connect(ws)
    try:
        while True:
            try:
                raw = await asyncio.wait_for(ws.receive_text(), timeout=20.0)
                if raw == "ping" or '"ping"' in raw:
                    if not await asyncio.to_thread(get_user_by_session_token, raw_token, False):
                        await ws.send_text('{"type":"session_expired"}')
                        await ws.close(code=1008)
                        break
                    await ws.send_text('{"type":"pong"}')
            except asyncio.TimeoutError:
                if not await asyncio.to_thread(get_user_by_session_token, raw_token, False):
                    await ws.send_text('{"type":"session_expired"}')
                    await ws.close(code=1008)
                    break
                await ws.send_text('{"type":"ping"}')
    except WebSocketDisconnect:
        manager.disconnect(ws)
    except Exception:
        manager.disconnect(ws)
