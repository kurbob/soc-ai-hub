import os
import re
import time
import json
import html
import logging
import logging.handlers
import datetime
import threading
import traceback
import urllib.parse
from contextlib import contextmanager
import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool
import requests
from requests.adapters import HTTPAdapter, Retry

DATA_DIR = os.getenv("DATA_DIR", "/app/data")
SHARED_DIR = os.getenv("SHARED_DIR", "/app/shared")
LOGS_DIR = os.path.join(SHARED_DIR, "logs")
HUB_KEY_FILE = os.path.join(SHARED_DIR, ".hub_api_key")
HUB_URL = os.getenv("HUB_URL", "http://hub:8000").rstrip("/")

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(LOGS_DIR, exist_ok=True)

LOG_PATH = os.path.join(LOGS_DIR, "siem-collector.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [siem] %(message)s",
    handlers=[
        logging.handlers.RotatingFileHandler(
            LOG_PATH, maxBytes=10_000_000, backupCount=2, encoding="utf-8"
        ),
        logging.StreamHandler(),
    ],
)

requests.packages.urllib3.disable_warnings()

wake_worker_event = threading.Event()
_MODULE_ENABLED = True
_pool = None
_pool_lock = threading.Lock()


def get_database_url():
    url = (os.getenv("DATABASE_URL") or "").strip()
    if url:
        return url
    user = urllib.parse.quote(os.getenv("POSTGRES_USER", "soc_hub"), safe="")
    password = urllib.parse.quote(os.getenv("POSTGRES_PASSWORD", "change-me-pg-password"), safe="")
    host = os.getenv("POSTGRES_HOST", "postgres").strip()
    port = os.getenv("POSTGRES_PORT", "5432").strip()
    dbname = urllib.parse.quote(os.getenv("POSTGRES_DB", "soc_hub"), safe="")
    return f"postgresql://{user}:{password}@{host}:{port}/{dbname}"


def get_qdb_pool():
    global _pool
    if _pool is not None and not _pool.closed:
        return _pool
    with _pool_lock:
        if _pool is not None and not _pool.closed:
            return _pool
        _pool = ConnectionPool(
            conninfo=get_database_url(),
            min_size=1,
            max_size=6,
            timeout=30.0,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=True,
        )
        return _pool


@contextmanager
def get_qdb():
    with get_qdb_pool().connection() as conn:
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise


def init_qdb():
    last_err = None
    for attempt in range(1, 31):
        try:
            with get_qdb() as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS siem_tasks (
                        id BIGSERIAL PRIMARY KEY,
                        server_id INTEGER NOT NULL,
                        server_name TEXT NOT NULL,
                        server_address TEXT NOT NULL,
                        server_token TEXT NOT NULL,
                        external_id TEXT NOT NULL,
                        inc_id TEXT NOT NULL,
                        inc_key TEXT NOT NULL,
                        title TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        inc_url TEXT NOT NULL,
                        raw_meta_json TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'PENDING',
                        verdict TEXT NOT NULL DEFAULT 'PENDING',
                        analysis TEXT NOT NULL DEFAULT '',
                        events_analyzed INTEGER NOT NULL DEFAULT 0,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        hub_synced SMALLINT NOT NULL DEFAULT 0,
                        tg_sent SMALLINT NOT NULL DEFAULT 0,
                        enqueued_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        ai_verdict TEXT NOT NULL DEFAULT '',
                        ai_raw_verdict TEXT NOT NULL DEFAULT '',
                        ai_confidence INTEGER NOT NULL DEFAULT -1,
                        verdict_category TEXT NOT NULL DEFAULT '',
                        verdict_reason TEXT NOT NULL DEFAULT '',
                        evidence_json TEXT NOT NULL DEFAULT '[]',
                        missing_data_json TEXT NOT NULL DEFAULT '[]',
                        rule_name TEXT NOT NULL DEFAULT '',
                        hosts_json TEXT NOT NULL DEFAULT '[]',
                        retry_after TEXT NOT NULL DEFAULT '',
                        UNIQUE(server_id, inc_id)
                    )
                    """
                )
                for idx_sql in (
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_pending ON siem_tasks(retry_after, id) WHERE status = 'PENDING'",
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_unsynced ON siem_tasks(id) WHERE hub_synced = 0",
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_ext_id ON siem_tasks(external_id)",
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_processing ON siem_tasks(updated_at) WHERE status = 'PROCESSING'",
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_tg ON siem_tasks(id) WHERE status IN ('DONE', 'FAILED') AND tg_sent = 0",
                    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_retention ON siem_tasks(updated_at) WHERE status IN ('DONE', 'FAILED')",
                ):
                    conn.execute(idx_sql)
                conn.execute("UPDATE siem_tasks SET status = 'PENDING', retry_after = '' WHERE status = 'PROCESSING'")
            return
        except Exception as e:
            last_err = e
            logging.warning(f"Ожидание PostgreSQL для siem_tasks ({attempt}/30): {e}")
            time.sleep(2)
    raise RuntimeError(f"Не удалось инициализировать siem_tasks в PostgreSQL: {last_err}")


init_qdb()


def get_hub_api_key():
    if os.path.exists(HUB_KEY_FILE):
        try:
            with open(HUB_KEY_FILE, "r", encoding="utf-8") as f:
                key = f.read().strip()
                if key:
                    return key
        except Exception:
            pass
    return os.getenv("HUB_API_KEY", "").strip()


def hub_request(method, path, json_body=None, timeout=15):
    url = f"{HUB_URL}{path}"
    for attempt in range(2):
        headers = {"X-API-Key": get_hub_api_key()}
        resp = requests.request(method, url, headers=headers, json=json_body, timeout=timeout)
        if resp.status_code == 401 and attempt == 0:
            time.sleep(0.5)
            continue
        return resp
    return resp


def send_heartbeat(state, details=""):
    try:
        hub_request(
            "POST",
            "/api/v1/internal/heartbeat",
            json_body={"module_name": "siem", "state": state, "details": details},
            timeout=5,
        )
    except Exception:
        pass


def fetch_collector_config():
    resp = hub_request("GET", "/api/v1/internal/collector-config/siem", timeout=10)
    if not resp.ok:
        raise Exception(f"Hub config HTTP {resp.status_code}: {resp.text}")
    return resp.json()


def parse_iso_dt(raw_value):
    s = str(raw_value).strip().replace("Z", "+00:00")
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def make_request(method, url, headers=None, data=None, timeout=360):
    with requests.Session() as session:
        retries = Retry(total=5, backoff_factor=1, status_forcelist=[502, 503, 504])
        session.mount("https://", HTTPAdapter(max_retries=retries))
        session.mount("http://", HTTPAdapter(max_retries=retries))
        response = session.request(
            method, url, headers=headers, data=data, verify=False, timeout=timeout
        )
    if response.ok or (method == "POST" and response.status_code == 400):
        return response
    raise Exception(f"Request {method} {url} failed with {response.status_code} - {response.text}")


def get_incidents_paginated(access_token, core_address, savepoint, server_name="SIEM", max_pages=20):
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"}
    url = f"https://{core_address}/api/v2/incidents"
    limit = 50
    offset = 0
    all_incidents = []
    seen_ids = set()
    skipped_old = 0

    if savepoint.tzinfo is None:
        savepoint_utc = savepoint.replace(tzinfo=datetime.timezone.utc)
    else:
        savepoint_utc = savepoint.astimezone(datetime.timezone.utc)

    for page_idx in range(1, max_pages + 1):
        payload = {
            "offset": offset,
            "limit": limit,
            "groups": {"filterType": "no_filter"},
            "timeFrom": savepoint_utc.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
            "timeTo": None,
            "filterTimeType": "creation",
            "filter": {
                "select": ["key", "name", "category", "type", "status", "created", "assigned"],
                "where": '(status != "Closed")',
                "orderby": [{"field": "created", "sortOrder": "ascending"}],
            },
            "queryIds": ["all_incidents"],
        }
        raw_resp = make_request("POST", url, headers=headers, data=json.dumps(payload))
        if not raw_resp.ok:
            logging.warning(
                f"[{server_name}] SIEM API HTTP {raw_resp.status_code} (page={page_idx}): {raw_resp.text[:300]}"
            )
            break

        resp = json.loads(raw_resp.text)
        batch = resp.get("incidents", [])
        if not batch:
            break

        new_in_page = 0
        for inc in batch:
            inc_id = str(inc.get("id", ""))
            if inc_id and inc_id in seen_ids:
                continue
            if inc_id:
                seen_ids.add(inc_id)
            new_in_page += 1

            raw_created = inc.get("created")
            if raw_created:
                try:
                    inc_dt = parse_iso_dt(raw_created).astimezone(datetime.timezone.utc)
                    if inc_dt < savepoint_utc:
                        skipped_old += 1
                        continue
                except Exception:
                    pass
            all_incidents.append(inc)

        if len(batch) < limit or new_in_page == 0:
            break
        offset += limit

    all_incidents.sort(key=lambda x: str(x.get("created") or ""))
    if skipped_old:
        logging.info(
            f"[{server_name}] Отсеяно старых инцидентов (ранее {savepoint_utc.strftime('%Y-%m-%dT%H:%M:%SZ')}): {skipped_old}"
        )
    return all_incidents


def get_table_blacklist(access_token, core_address, table_list_name):
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"}
    lists_url = f"https://{core_address}/api/events/v2/table_lists?kind=registry"
    table_lists = json.loads(make_request("GET", lists_url, headers=headers).text)
    filter_list_token = [tl["token"] for tl in table_lists if tl["name"] == table_list_name][0]
    payload = {
        "offset": 0,
        "limit": 100,
        "filter": {
            "select": ["_last_changed", "name"],
            "where": "",
            "orderBy": [{"field": "_last_changed", "sortOrder": "descending"}],
            "timeZone": 180,
        },
    }
    search_url = f"https://{core_address}/api/events/v2/table_lists/{filter_list_token}/content/search"
    return json.loads(make_request("POST", search_url, headers=headers, data=json.dumps(payload)).text)


# v14.9: максимум событий, выгружаемых из MaxPatrol API по инциденту за один запрос.
# Локальное усечение — по бюджету промпта (pack_prompt_by_budget), а не по лимиту API.
SIEM_EVENTS_FETCH_LIMIT = 500


def get_incident_events_v2(access_token, core_address, incident_id, created_ts=None, limit=SIEM_EVENTS_FETCH_LIMIT):
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {access_token}"}
    now_ts = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    time_from = (int(created_ts) - 86400) if created_ts else (now_ts - 86400 * 7)
    time_to = now_ts + 3600

    url = f"https://{core_address}/api/events/v2/events?incidentId={incident_id}&limit={limit}&offset=0"
    payload = {
        "filter": {
            "aggregateBy": [],
            "aliases": None,
            "distributeBy": [],
            "groupBy": [],
            "orderBy": [{"field": "time", "sortOrder": "descending"}],
            "select": ["time", "event_src.host", "text", "body", "uuid", "correlation_name"],
            "top": None,
            "where": "",
        },
        "groupValues": [],
        "timeFrom": time_from,
        "timeTo": time_to,
    }
    resp = json.loads(make_request("POST", url, headers=headers, data=json.dumps(payload)).text)
    return resp.get("events", [])


def parse_verdict_from_text(ai_text):
    m = re.search(r"VERDICT\s*:\s*(TP|FP|SUSPICIOUS)", ai_text, re.IGNORECASE)
    if m:
        verdict = m.group(1).upper()
        cleaned = re.sub(
            r"^.*VERDICT\s*:\s*(TP|FP|SUSPICIOUS).*?\n+",
            "",
            ai_text,
            count=1,
            flags=re.IGNORECASE,
        )
        return verdict, cleaned.strip() or ai_text
    return "SUSPICIOUS", ai_text


def prepare_verdict_for_llm(llm_cfg, user_content, meta=None, events_count=0):
    meta = meta or {}
    anon_cfg = llm_cfg.get("_anon_cfg") or {}
    fail_closed = bool(anon_cfg.get("fail_closed", True))
    # v14.6: ретраим prepare — сразу после перезапуска контейнеров хаб может
    # быть ещё не готов (Uvicorn занят портом, инициализация БД/миграции) и
    # одиночный запрос с timeout=25 падал в fail-closed с "Read timed out".
    # Fail-closed остаётся финальной защитой после исчерпания попыток.
    last_err = None
    for attempt in range(3):
        try:
            resp = hub_request(
                "POST",
                "/api/v1/internal/verdict/prepare",
                json_body={
                    "source": meta.get("source", "SIEM"),
                    "server_name": meta.get("server_name", ""),
                    "inc_key": meta.get("inc_key", ""),
                    "title": meta.get("title", ""),
                    "rule_name": meta.get("rule_name", meta.get("title", "")),
                    "text": user_content,
                    "events_count": int(events_count or 0),
                },
                timeout=30,
            )
            if not resp.ok:
                raise Exception(f"Hub verdict/prepare HTTP {resp.status_code}: {resp.text[:200]}")
            return resp.json()
        except Exception as e:
            last_err = e
            if attempt < 2:
                logging.warning(f"Hub verdict/prepare attempt {attempt+1}/3 failed: {e}; retry in 3s")
                time.sleep(3)
    e = last_err
    if fail_closed and anon_cfg.get("enabled", False):
        raise Exception(f"Сервис подготовки/анонимизации недоступен (fail-closed): {e}")
    logging.warning(f"Hub verdict/prepare failed, falling back to plain prompt: {e}")
    return {
        "skip_llm": False,
        "request_id": "",
        "anonymized_text": user_content,
        "system_addon": "",
        "use_json_mode": False,
        "critical_hit": False,
        "allow_auto_fp": "default",
        "rule_name": meta.get("title", ""),
    }


def finalize_verdict_from_llm(prep, raw_llm_text, events_count=0, meta=None):
    meta = meta or {}
    # v15.5.1: защита от None — хаб требует строку (HTTP 422 «raw_llm_text
    # Input should be a valid string» при null), а parse_verdict_from_text
    # не принимает None (re.search -> TypeError NoneType).
    raw_llm_text = raw_llm_text if isinstance(raw_llm_text, str) else ""
    # v14.5: ретраим хаб перед локальным fallback — сразу после перезапуска
    # контейнеров хаб может быть ещё не готов, и первый вердикт сохранялся
    # сырым JSON от упрощённого локального парсера.
    last_err = None
    for attempt in range(3):
        try:
            resp = hub_request(
                "POST",
                "/api/v1/internal/verdict/finalize",
                json_body={
                    "request_id": prep.get("request_id", ""),
                    "raw_llm_text": raw_llm_text,
                    "events_count": int(events_count or 0),
                    "critical_hit": bool(prep.get("critical_hit", False)),
                    "allow_auto_fp": prep.get("allow_auto_fp", "default"),
                    "title": meta.get("title", ""),
                    "source": meta.get("source", "SIEM"),
                },
                timeout=30,
            )
            if resp.ok:
                res = resp.json()
                res["rule_name"] = prep.get("rule_name") or meta.get("title", "")
                return res
            last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
        except Exception as e:
            last_err = str(e)
        if attempt < 2:
            logging.warning(f"Hub verdict/finalize попытка {attempt + 1}/3 не удалась: {last_err}; повтор через 3 сек")
            time.sleep(3)
    logging.warning(f"Hub verdict/finalize недоступен после 3 попыток, using local fallback: {last_err}")
    v, cleaned = parse_verdict_from_text(raw_llm_text)
    return {
        "verdict": v,
        "ai_verdict": v,
        "ai_raw_verdict": v,
        "ai_confidence": -1,
        "verdict_category": "other",
        "verdict_reason": "",
        "evidence": [],
        "missing_data": [],
        "analysis": cleaned,
        "rule_name": meta.get("title", ""),
    }


LLM_RATE_LIMIT_ADVISORY_KEY = 0x534F434C_4C4D524C


def wait_for_llm_rate_limit(interval_sec, provider="llm"):
    """Глобальный rate-limit между всеми воркерами SIEM и EDR через PostgreSQL.

    Атомарно резервирует следующий разрешённый момент отправки запроса в
    app_settings['lm_next_allowed_ts'] (под pg_advisory_xact_lock), чтобы при
    ограничении провайдера (например, 1 запрос в 60 секунд) суммарно оба
    коллектора не превышали лимит.
    """
    try:
        interval = max(0, min(600, int(interval_sec or 0)))
    except (TypeError, ValueError):
        interval = 0
    if interval <= 0:
        return

    wait_sec = 0.0
    try:
        with get_qdb() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (LLM_RATE_LIMIT_ADVISORY_KEY,))
            now_ts = time.time()
            row = conn.execute(
                "SELECT value FROM app_settings WHERE key = 'lm_next_allowed_ts'"
            ).fetchone()
            try:
                next_allowed = float(row["value"]) if row and row.get("value") else 0.0
            except (TypeError, ValueError):
                next_allowed = 0.0
            # Сбрасываем слишком далёкий слот, если интервал уменьшили через UI;
            # при конкуренции воркеров (несколько потоков в очереди) слоты выстраиваются
            # с шагом interval: t0, t0+interval, t0+2*interval...
            send_at = max(now_ts, next_allowed)
            wait_sec = max(0.0, send_at - now_ts)
            new_next = send_at + interval
            conn.execute(
                """
                INSERT INTO app_settings (key, value) VALUES ('lm_next_allowed_ts', %s)
                ON CONFLICT (key) DO UPDATE SET value = excluded.value
                """,
                (f"{new_next:.3f}",),
            )
    except Exception as e:
        logging.warning(f"LLM rate-limit reservation failed ({e}); sleeping fallback {interval}s")
        wait_sec = float(interval)

    if wait_sec > 0.05:
        logging.info(
            f"LLM rate-limit ({provider}): ожидание {wait_sec:.1f} с перед отправкой запроса (интервал={interval}с)"
        )
        time.sleep(wait_sec)


def call_llm_with_retry(llm_cfg, user_content, meta=None, events_count=0, max_retries=3):
    meta = meta or {}
    prep = prepare_verdict_for_llm(llm_cfg, user_content, meta=meta, events_count=events_count)

    if prep.get("skip_llm"):
        logging.info(
            f"[{meta.get('server_name', '')}] Pre-LLM exclusion matched {meta.get('inc_key', '')} -> [{prep.get('verdict')}]"
        )
        return {
            "verdict": prep.get("verdict", "FP"),
            "ai_verdict": prep.get("ai_verdict", prep.get("verdict", "FP")),
            "ai_raw_verdict": prep.get("ai_raw_verdict", prep.get("verdict", "FP")),
            "ai_confidence": int(prep.get("ai_confidence", 100)),
            "verdict_category": prep.get("verdict_category", "rule_noise"),
            "verdict_reason": prep.get("verdict_reason", "rule_override"),
            "evidence": prep.get("evidence", []),
            "missing_data": prep.get("missing_data", []),
            "analysis": prep.get("analysis", ""),
            "rule_name": prep.get("rule_name", meta.get("title", "")),
            "llm_called": False,  # v14.9: LLM не вызывался (pre-LLM исключение) — пометки бюджета неприменимы
        }

    provider = (llm_cfg.get("provider") or "lmstudio").strip().lower()
    base_url = (llm_cfg.get("url") or "").strip().rstrip("/")
    if not base_url:
        raise ValueError("URL сервера LLM не задан в разделе «Настройки → Настройки LLM»")

    prompt_to_send = prep.get("anonymized_text", user_content)
    system_addon = prep.get("system_addon", "")
    use_json_mode = bool(prep.get("use_json_mode", False))

    api_key = (llm_cfg.get("api_key") or "").strip()
    model = (llm_cfg.get("model") or "").strip()
    temperature = float(llm_cfg.get("temperature", 0.2))

    sys_parts = []
    if llm_cfg.get("use_system_prompt", True) and llm_cfg.get("system_prompt"):
        sys_parts.append(llm_cfg["system_prompt"].strip())
    if system_addon:
        sys_parts.append(system_addon.strip())

    messages = []
    if sys_parts:
        messages.append({"role": "system", "content": "\n\n".join(sys_parts)})
    messages.append({"role": "user", "content": prompt_to_send})

    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    if provider == "ollama" and base_url.endswith("/api/chat"):
        use_native_ollama = True
        endpoint = base_url
    elif base_url.endswith("/v1/chat/completions"):
        use_native_ollama = False
        endpoint = base_url
    else:
        use_native_ollama = False
        clean_base = base_url[:-3] if base_url.endswith("/v1") else base_url
        endpoint = f"{clean_base}/v1/chat/completions"

    last_err = None
    ctx_shrinks = 0  # v15.5: счётчик авто-урезаний промпта при HTTP 400 «context length»

    def _shrink_ctx_prompt(reason: str) -> None:
        # v15.5/v15.5.2: общий код авто-урезания user-промпта при переполнении
        # контекста (вызывается из ветки HTTP 400/422 с маркерами и из ветки
        # пустого ответа с finish_reason=length)
        nonlocal prompt_to_send, ctx_shrinks
        ctx_shrinks += 1
        factor = 0.85 if ctx_shrinks == 1 else 0.7
        new_len = max(int(len(prompt_to_send) * factor), 1024)
        prompt_to_send = prompt_to_send[:new_len] + (
            "\n\n[ВНИМАНИЕ: промпт обрезан из-за лимита контекста модели; "
            "хвост событий не передан]"
        )
        for m in messages:
            if m.get("role") == "user":
                m["content"] = prompt_to_send
        logging.warning(
            f"LLM ({provider}) отклонил промпт как превышающий контекст ({reason}) — "
            f"авто-урезание {ctx_shrinks}/2 до {len(prompt_to_send)} симв., повтор"
        )
    for attempt in range(1, max_retries + 2):
        try:
            if use_native_ollama:
                if not model:
                    raise ValueError("Для Ollama обязательно укажите имя модели в настройках LLM")
                payload = {
                    "model": model,
                    "messages": messages,
                    "stream": False,
                    "options": {"temperature": temperature},
                }
                if use_json_mode:
                    payload["format"] = "json"
            else:
                payload = {
                    "messages": messages,
                    "temperature": temperature,
                }
                if model:
                    payload["model"] = model
                if use_json_mode:
                    payload["response_format"] = {"type": "json_object"}

            # Общий rate-limit (SIEM + EDR через PostgreSQL) перед каждым запросом в LLM
            wait_for_llm_rate_limit(llm_cfg.get("request_interval_sec", 0), provider=provider)

            response = requests.post(
                endpoint,
                headers=headers,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                verify=False,
                timeout=720,
            )

            if provider == "ollama" and not use_native_ollama and response.status_code == 404:
                clean_base = base_url[:-3] if base_url.endswith("/v1") else base_url
                endpoint = f"{clean_base}/api/chat"
                use_native_ollama = True
                continue

            # v15.5: переполнение окна контекста (LM Studio/OpenAI/Ollama) — раньше
            # это был фатальный ValueError без ретрая: задача падала и зацикливалась
            # на том же oversized-промпте (повторный запрос из UI → снова 400).
            # Теперь: авто-урезание user-промпта (85%, затем 70%) и повтор в рамках
            # того же цикла. Проверка ДО json_mode-ветки, чтобы ключевые слова
            # не пересекались; исчерпав 2 сжатия, ведём себя как раньше (fail-fast).
            if response.status_code in (400, 422) and ctx_shrinks < 2:
                err_low = response.text.lower()
                if any(k in err_low for k in (
                    "context length", "maximum context", "input tokens",
                    "reduce the length", "context_length_exceeded", "too many tokens",
                )):
                    _shrink_ctx_prompt("HTTP 400/422: context length")
                    continue

            if use_json_mode and response.status_code in (400, 422):
                err_low = response.text.lower()
                if any(k in err_low for k in ("response_format", "json_object", "format", "schema", "unsupported")):
                    logging.warning(f"LLM ({provider}) rejected json_mode, retrying without response_format")
                    use_json_mode = False
                    continue

            if response.status_code in (429, 502, 503, 504):
                raise Exception(f"HTTP {response.status_code}: {response.text[:300]}")
            if not response.ok:
                raise ValueError(f"LLM ({provider}) HTTP {response.status_code}: {response.text[:300]}")

            data = response.json()
            if "choices" in data and data["choices"]:
                raw_answer = data["choices"][0]["message"]["content"]
            elif "message" in data and isinstance(data["message"], dict):
                raw_answer = data["message"].get("content", "")
            else:
                raise ValueError(f"Неожиданный формат ответа LLM: {str(data)[:300]}")

            # v15.5.1: LM Studio может вернуть HTTP 200 с content: null —
            # раньше None улетал в finalize (хаб 422), затем падал
            # parse_verdict_from_text (TypeError NoneType) и ретраи
            # зацикливались на том же. Теперь пустой ответ — повторяемая
            # ошибка с внятным сообщением, общий retry-цикл повторит запрос.
            if not isinstance(raw_answer, str) or not raw_answer.strip():
                finish_reason = ""
                try:
                    finish_reason = data["choices"][0].get("finish_reason") or ""
                except Exception:
                    pass
                # v15.5.2: HTTP 200 + content=null + finish_reason=length — промпт
                # съел всё окно контекста, LM Studio не вернул 400, но генерировать
                # нечем. Повтор того же промпта бессмыслен (детерминированно) —
                # урезаем так же, как при HTTP 400/422.
                if finish_reason == "length" and ctx_shrinks < 2:
                    _shrink_ctx_prompt("finish_reason=length")
                    continue
                raise Exception(
                    f"LLM вернул пустой ответ (content=null/empty"
                    + (f", finish_reason={finish_reason}" if finish_reason else "")
                    + f") — промпт {len(prompt_to_send)} симв., повтор запроса"
                )

            vres = finalize_verdict_from_llm(prep, raw_answer, events_count=events_count, meta=meta)
            vres["llm_called"] = True  # v14.9: LLM вызывался — пометки бюджета и events_analyzed применимы
            if ctx_shrinks > 0:
                # v15.5: пометка в UI (missing_data) — хвост событий не передался
                md = vres.get("missing_data")
                if not isinstance(md, list):
                    md = []
                vres["missing_data"] = list(md) + [
                    f"LLM отклонил промпт как превышающий контекст модели "
                    f"({ctx_shrinks}× авто-урезание) — хвост событий не передан"
                ]
            return vres
        except ValueError:
            raise
        except Exception as e:
            last_err = e
            if attempt <= max_retries:
                wait_sec = attempt * 4
                logging.warning(f"LLM retry {attempt}/{max_retries} in {wait_sec}s: {e}")
                time.sleep(wait_sec)
            else:
                break

    raise Exception(f"LLM failed after {max_retries} attempts: {last_err}")


# --- v14.9: упаковка промпта в бюджет контекста модели (токенов) ---
# v15.5: коэффициент 3.0 («замерено ~3.0–4.0») оказался завышен для боевого
# контента KEDR/MaxPatrol (hex-UUID, пути, командные строки, JSON): фактический
# замер ~2.83–2.86 симв./токен, из-за чего «полный» бюджет (~374K симв.)
# превышал окно модели в токенах — LM Studio отдавал HTTP 400 context length,
# задача падала и повторялась с тем же oversized-промптом. Ставим 2.5:
# недооценка симв./токен безопасна — промпт получается меньше бюджета,
# а не больше (запас ~12–14% при фактических 2.83–2.86 симв./токен).
PROMPT_CHARS_PER_TOKEN = 2.5
PROMPT_RESERVE_FACTOR = 2  # резерв системного промпта: его размер × 2
LLM_RESPONSE_RESERVE_TOKENS = 2048  # резерв под ответ модели


def compute_prompt_budget_chars(llm_cfg):
    """Бюджет символов для user-промпта: окно контекста минус резерв системного
    промпта (×2 его размера) и резерв ответа модели."""
    try:
        ctx_tokens = int(llm_cfg.get("max_context_tokens", 128000))
    except (TypeError, ValueError):
        ctx_tokens = 128000
    ctx_tokens = max(ctx_tokens, 1024)
    sys_prompt = ""
    if llm_cfg.get("use_system_prompt", True):
        sys_prompt = (llm_cfg.get("system_prompt") or "").strip()
    reserve_tokens = int(len(sys_prompt) / PROMPT_CHARS_PER_TOKEN * PROMPT_RESERVE_FACTOR)
    reserve_tokens += LLM_RESPONSE_RESERVE_TOKENS
    avail_tokens = max(ctx_tokens - reserve_tokens, 1024)
    return int(avail_tokens * PROMPT_CHARS_PER_TOKEN)


def pack_prompt_by_budget(llm_cfg, fixed_blocks, event_texts):
    """Последовательно упаковывает блоки промпта в символьный бюджет.

    fixed_blocks: список (text, label); первый блок всегда включается (заголовок),
    остальные — целиком или пропускаются с пометкой. event_texts: включаются по
    порядку, пока следующее не перестанет помещаться — дальше жёсткая остановка
    на границе бюджета. Возвращает (user_content, included_events, notes).
    """
    budget_chars = compute_prompt_budget_chars(llm_cfg)
    sep = "\n\n"
    parts = []
    used = 0
    notes = []

    for i, (text, label) in enumerate(fixed_blocks):
        extra = len(text) + (len(sep) if parts else 0)
        if i > 0 and used + extra > budget_chars:
            notes.append(f"Блок «{label}» пропущен: не поместился в бюджет контекста модели")
            continue
        parts.append(text)
        used += extra

    included = 0
    for text in event_texts:
        extra = len(text) + (len(sep) if parts else 0)
        if used + extra > budget_chars:
            break  # бюджет исчерпан — остальные события не передаём
        parts.append(text)
        used += extra
        included += 1

    dropped = len(event_texts) - included
    if dropped > 0:
        try:
            ctx_tokens = int(llm_cfg.get("max_context_tokens", 128000))
        except (TypeError, ValueError):
            ctx_tokens = 128000
        notes.insert(
            0,
            f"Превышен бюджет контекста модели ({ctx_tokens} токенов): "
            f"передано {included} из {len(event_texts)} событий, {dropped} отброшено",
        )
    if notes:
        logging.warning(
            f"Бюджет промпта v14.9: занято {used} из {budget_chars} симв., "
            f"передано {included}/{len(event_texts)} событий, пометок: {len(notes)}"
        )
    return sep.join(parts), included, notes


def ask_lm_studio_with_retry(llm_cfg, server_name, incident, events, max_retries=3):
    header_text = (
        f"Сервер SIEM: {server_name}\n"
        f"Инцидент: {incident.get('key')} — {incident.get('name')} (Severity: {incident.get('severity')})"
    )
    event_texts = []
    for idx, ev in enumerate(events, 1):
        raw_body = ev.get("body") or ev.get("text") or ""
        event_texts.append(
            f"--- Событие #{idx} ---\n"
            f"Время: {ev.get('time', '')}\n"
            f"Хост: {ev.get('event_src.host', '')}\n"
            f"Описание: {ev.get('text', '')}\n"
            f"Сырой лог: {raw_body}"
        )
    # v14.9: промпт упаковывается в бюджет контекста модели; события — по порядку до исчерпания бюджета
    user_content, included, notes = pack_prompt_by_budget(
        llm_cfg, [(header_text, "Заголовок инцидента")], event_texts
    )
    meta = {
        "source": "SIEM",
        "server_name": server_name,
        "inc_key": str(incident.get("key", "")),
        "title": str(incident.get("name", "")),
        "rule_name": str(incident.get("name", "")),
    }
    vres = call_llm_with_retry(
        llm_cfg, user_content, meta=meta, events_count=included, max_retries=max_retries
    )
    if vres.get("llm_called", True):
        vres["events_included"] = included  # events_analyzed = сколько событий реально ушло в LLM
        if notes:
            md = vres.get("missing_data")
            if not isinstance(md, list):
                md = []
            vres["missing_data"] = list(md) + list(notes)
    return vres


def extract_incident_hosts(events, limit=20):
    """v15.0: уникальные хосты из событий инцидента (event_src.host) для изоляции.

    Токен может быть именем хоста, FQDN или IP — хаб резолвит их по реестру
    EDR-активов. Ограничиваем количество, чтобы не раздувать payload.
    """
    hosts = []
    seen = set()
    for ev in events or []:
        if not isinstance(ev, dict):
            continue
        h = str(ev.get("event_src.host") or "").strip()
        if not h:
            continue
        key = h.lower()
        if key in seen:
            continue
        seen.add(key)
        hosts.append(h)
        if len(hosts) >= limit:
            break
    return hosts


def send_task_to_hub(task_row):
    payload = {
        "source": "SIEM",
        "server_name": task_row["server_name"],
        "server_id": int(task_row["server_id"] or 0),  # v15.0: маршрутизация изоляции
        "external_id": task_row["external_id"],
        "inc_key": task_row["inc_key"],
        "title": task_row["title"],
        "severity": task_row["severity"],
        "verdict": task_row["verdict"],
        "analysis": task_row["analysis"],
        "events_analyzed": task_row["events_analyzed"],
        "created_at": task_row["created_at"],
        "inc_url": task_row["inc_url"],
        "rule_name": task_row.get("rule_name") or task_row["title"],
        "ai_verdict": task_row.get("ai_verdict") or task_row["verdict"],
        "ai_raw_verdict": task_row.get("ai_raw_verdict") or task_row["verdict"],
        "ai_confidence": int(task_row.get("ai_confidence") if task_row.get("ai_confidence") is not None else -1),
        "verdict_category": task_row.get("verdict_category") or "",
        "verdict_reason": task_row.get("verdict_reason") or "",
        "evidence": json.loads(task_row.get("evidence_json") or "[]"),
        "missing_data": json.loads(task_row.get("missing_data_json") or "[]"),
        # v15.0: хосты инцидента (event_src.host) — хаб резолвит в EDR-активы
        "hosts": json.loads(task_row.get("hosts_json") or "[]"),
    }
    resp = hub_request("POST", "/api/v1/verdicts", json_body=payload, timeout=15)
    return resp.ok


def send_tg_verdict(tg_cfg, task_row):
    if not (tg_cfg.get("enabled") and tg_cfg.get("token") and tg_cfg.get("chat_id")):
        return True
    verdict = task_row["verdict"]
    if verdict in ("PENDING", "PROCESSING"):
        return True

    emoji = {"TP": "🔴", "SUSPICIOUS": "🟡", "FP": "🟢", "ERROR": "⚠️"}.get(verdict, "🤖")
    header = (
        f'{emoji} <b>[{verdict}]</b> [{html.escape(task_row["server_name"])}] '
        f'<a href="{html.escape(task_row["inc_url"])}">{html.escape(task_row["inc_key"])}</a>\n'
        f'<b>{html.escape(task_row["title"])}</b>\n'
        f'Опасность: {html.escape(task_row["severity"])}'
    )
    safe_body = html.escape(task_row["analysis"])
    chunks = [safe_body[i : i + 3400] for i in range(0, len(safe_body), 3400)] or ["Нет текста"]

    tg_url = f"https://api.telegram.org/bot{tg_cfg['token']}/sendMessage"
    for idx, chunk in enumerate(chunks):
        text = (
            f"{header}\n\n{chunk}"
            if idx == 0
            else f"<i>(продолжение {idx + 1}/{len(chunks)})</i>\n\n{chunk}"
        )
        try:
            r = requests.post(
                tg_url,
                data={"chat_id": tg_cfg["chat_id"], "text": text, "parse_mode": "HTML"},
                verify=False,
                timeout=60,
            )
            if not r.ok:
                return False
        except Exception as e:
            logging.warning(f"Telegram send error: {e}")
            return False
        time.sleep(1.5)
    return True


def get_savepoint_path(server_id):
    return os.path.join(DATA_DIR, f"savepoint_srv_{server_id}.txt")


def get_savepoint_reset_marker_path(server_id):
    return os.path.join(DATA_DIR, f"savepoint_srv_{server_id}.reset")


def get_clear_queue_marker_path():
    return os.path.join(DATA_DIR, "siem_queue_cleared.meta")


def apply_clear_queue_if_needed(hub_clear_at):
    marker_val = (hub_clear_at or "").strip()
    if not marker_val:
        return
    mpath = get_clear_queue_marker_path()
    applied = ""
    if os.path.exists(mpath):
        try:
            with open(mpath, "r", encoding="utf-8") as f:
                applied = f.read().strip()
        except Exception:
            applied = ""
    if marker_val == applied:
        return
    with get_qdb() as conn:
        cur = conn.execute("DELETE FROM siem_tasks WHERE status = 'PENDING'")
        removed = int(cur.rowcount or 0)
    with open(mpath, "w", encoding="utf-8") as f:
        f.write(marker_val)
    logging.info(f"Очередь PENDING задач SIEM очищена по запросу из веб-интерфейса (удалено: {removed})")


def load_savepoint(server):
    srv_id = server["id"]
    srv_name = server.get("name", f"id={srv_id}")
    sp_path = get_savepoint_path(srv_id)
    reset_path = get_savepoint_reset_marker_path(srv_id)
    lookback = max(1, int(server.get("initial_lookback_min", 10)))
    now_utc = datetime.datetime.now(datetime.timezone.utc)

    hub_reset_at = (server.get("savepoint_reset_at") or "").strip()
    applied_reset_at = ""
    if os.path.exists(reset_path):
        try:
            with open(reset_path, "r", encoding="utf-8") as f:
                applied_reset_at = f.read().strip()
        except Exception:
            applied_reset_at = ""

    # Если модуль включен заново, изменен lookback или нажат ручной сброс — сбрасываем savepoint
    if hub_reset_at and hub_reset_at != applied_reset_at:
        fresh_sp = now_utc - datetime.timedelta(minutes=lookback)
        save_savepoint(srv_id, fresh_sp.isoformat())
        with open(reset_path, "w", encoding="utf-8") as f:
            f.write(hub_reset_at)
        logging.info(
            f"[{srv_name}] Сброс временной метки (savepoint) — первый опрос за последние {lookback} мин "
            f"(с {fresh_sp.isoformat()})"
        )
        return fresh_sp

    if os.path.exists(sp_path):
        try:
            with open(sp_path, "r", encoding="utf-8") as f:
                raw = f.read().strip()
            if raw:
                dt = parse_iso_dt(raw)
                # Сохраняем точку восстановления до 30 дней при длительных сбоях сети
                if (now_utc - dt).days <= 30:
                    return dt
        except Exception:
            pass

    fresh_sp = now_utc - datetime.timedelta(minutes=lookback)
    if hub_reset_at:
        with open(reset_path, "w", encoding="utf-8") as f:
            f.write(hub_reset_at)
    return fresh_sp


def save_savepoint(server_id, dt_iso):
    with open(get_savepoint_path(server_id), "w", encoding="utf-8") as f:
        f.write(str(dt_iso))


def cleanup_deleted_server_files(all_server_ids):
    for fname in os.listdir(DATA_DIR):
        for prefix, suffix in (("savepoint_srv_", ".txt"), ("savepoint_srv_", ".reset")):
            if fname.startswith(prefix) and fname.endswith(suffix):
                sid_part = fname[len(prefix) : -len(suffix)]
                if sid_part.isdigit() and int(sid_part) not in all_server_ids:
                    try:
                        os.remove(os.path.join(DATA_DIR, fname))
                        logging.info(f"Удален устаревший файл метки удаленного сервера SIEM: {fname}")
                    except Exception:
                        pass


def get_queue_counts():
    with get_qdb() as conn:
        pending = conn.execute(
            "SELECT COUNT(*) AS c FROM siem_tasks WHERE status IN ('PENDING', 'PROCESSING')"
        ).fetchone()["c"]
        unsynced = conn.execute(
            "SELECT COUNT(*) AS c FROM siem_tasks WHERE hub_synced = 0"
        ).fetchone()["c"]
    return int(pending), int(unsynced)


def enqueue_incidents(server, inc_list):
    if not inc_list:
        return 0
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    added = 0
    with get_qdb() as conn:
        for inc in inc_list:
            inc_id = str(inc["id"])
            ext_id = f"srv{server['id']}:{inc_id}"
            inc_key = str(inc.get("key", inc_id))
            title = str(inc.get("name", "SIEM Incident"))
            severity = str(inc.get("severity", "Unknown"))
            created_at = str(inc.get("created", now))
            inc_url = f"https://{server['address']}/#/incident/incidents/view/{inc_id}"

            cur = conn.execute(
                """
                INSERT INTO siem_tasks (
                    server_id, server_name, server_address, server_token,
                    external_id, inc_id, inc_key, title, severity,
                    created_at, inc_url, raw_meta_json, status, verdict,
                    analysis, hub_synced, enqueued_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'PENDING', 'PENDING', %s, 0, %s, %s)
                ON CONFLICT (server_id, inc_id) DO NOTHING
                """,
                (
                    server["id"],
                    server["name"],
                    server["address"],
                    server["api_token"].strip(),
                    ext_id,
                    inc_id,
                    inc_key,
                    title,
                    severity,
                    created_at,
                    inc_url,
                    json.dumps(inc, ensure_ascii=False),
                    "Инцидент поставлен в очередь на разбор LLM...",
                    now,
                    now,
                ),
            )
            if cur.rowcount and cur.rowcount > 0:
                added += 1
            else:
                conn.execute(
                    "UPDATE siem_tasks SET server_token=%s, server_address=%s, server_name=%s WHERE server_id=%s AND inc_id=%s",
                    (server["api_token"].strip(), server["address"], server["name"], server["id"], inc_id),
                )
    if added > 0:
        wake_worker_event.set()
    return added


def collect_for_server(server):
    srv_name = server["name"]
    address = server["address"]
    token = server.get("api_token", "").strip()
    if not token:
        logging.warning(f"[{srv_name}] Пропуск: не задан API-токен")
        return

    collect_start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=5)
    savepoint = load_savepoint(server)

    try:
        raw_inc_list = get_incidents_paginated(token, address, savepoint, server_name=srv_name)
        logging.info(f"[{srv_name}] Получено инцидентов: {len(raw_inc_list)} (с {savepoint.isoformat()})")

        inc_list = raw_inc_list
        ftype = (server.get("filter_type") or "").lower()
        tname = (server.get("table_list_name") or "").strip()
        if ftype in ("bl", "wl") and tname:
            table_filter = get_table_blacklist(token, address, tname)
            names = {item["name"] for item in table_filter.get("items", [])}
            if ftype == "bl":
                inc_list = [i for i in inc_list if i["name"] not in names]
            else:
                inc_list = [i for i in inc_list if i["name"] in names]

        added = enqueue_incidents(server, inc_list)
        if added > 0:
            logging.info(f"[{srv_name}] Добавлено новых инцидентов в локальную очередь: {added}")

        # Сдвигаем savepoint только ПОСЛЕ надежной записи инцидентов в SQLite-очередь
        if raw_inc_list:
            valid_dts = []
            for item in raw_inc_list:
                raw_c = item.get("created")
                if raw_c:
                    try:
                        valid_dts.append(parse_iso_dt(raw_c).astimezone(datetime.timezone.utc))
                    except Exception:
                        pass
            if valid_dts:
                last_dt = max(valid_dts)
                new_sp = (last_dt + datetime.timedelta(seconds=1)).isoformat()
            else:
                new_sp = collect_start.isoformat()
        else:
            new_sp = collect_start.isoformat()
        save_savepoint(server["id"], new_sp)

    except Exception as e:
        logging.error(f"[{srv_name}] Ошибка опроса SIEM ({address}): {e}\n{traceback.format_exc()}")


# v15.4: если задача надолго застревает в PROCESSING (краш контейнера/воркера,
# исключение между claim и финализацией), она там навсегда: init_qdb() сбрасывает
# PROCESSING -> PENDING только при старте контейнера. Reaper в main_loop()
# периодически возвращает зависшие задачи в очередь.
STALE_PROCESSING_MIN = 60      # максимум, сколько задача может находиться в PROCESSING
REAP_INTERVAL_SEC = 60         # период вызова reaper'а в main_loop
REAP_RETRY_AFTER_SEC = 300     # задержка перед повторным claim'ом возвращённой задачи


def cleanup_old_tasks(retention_days):
    """Удаляет завершённые и синхронизированные задачи старше retention_days."""
    try:
        days = int(retention_days or 0)
    except (TypeError, ValueError):
        return 0
    if days <= 0:
        return 0
    cutoff = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()
    deleted = 0
    try:
        while True:
            with get_qdb() as conn:
                cur = conn.execute(
                    """
                    WITH victims AS (
                        SELECT id FROM siem_tasks
                        WHERE status IN ('DONE', 'FAILED') AND hub_synced = 1 AND updated_at < %s
                        LIMIT 1000
                    )
                    DELETE FROM siem_tasks USING victims
                    WHERE siem_tasks.id = victims.id
                    """,
                    (cutoff,),
                )
                n = int(cur.rowcount or 0)
            deleted += n
            if n < 1000:
                break
        if deleted > 0:
            logging.info(f"Retention siem_tasks: удалено {deleted} завершённых задач старше {days} дн.")
    except Exception as e:
        logging.warning(f"Ошибка retention-очистки siem_tasks: {e}")
    return deleted


def _requeue_task_after_transient_failure(task_id, delay_sec):
    try:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        retry_at = (now_dt + datetime.timedelta(seconds=delay_sec)).isoformat()
        with get_qdb() as conn:
            conn.execute(
                """
                UPDATE siem_tasks
                SET status='PENDING', verdict='PENDING',
                    analysis=%s, retry_after=%s, hub_synced=0, updated_at=%s
                WHERE id=%s AND status='PROCESSING'
                """,
                (
                    "Транзиентный сбой при получении конфигурации хаба — задача возвращена в очередь.",
                    retry_at,
                    now_dt.isoformat(),
                    task_id,
                ),
            )
    except Exception as e:
        logging.warning(f"Не удалось вернуть задачу #{task_id} в очередь после транзиентного сбоя: {e}")


def reap_stale_processing_tasks():
    try:
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        cutoff = (now_dt - datetime.timedelta(minutes=STALE_PROCESSING_MIN)).isoformat()
        requeue_at = (now_dt + datetime.timedelta(seconds=REAP_RETRY_AFTER_SEC)).isoformat()
        with get_qdb() as conn:
            cur = conn.execute(
                """
                UPDATE siem_tasks
                SET status='PENDING', verdict='PENDING',
                    analysis=%s, retry_after=%s, hub_synced=0, updated_at=%s
                WHERE status='PROCESSING' AND updated_at < %s
                """,
                (
                    f"Reap: задача застряла в PROCESSING более {STALE_PROCESSING_MIN} мин — возвращена в очередь.",
                    requeue_at,
                    now_dt.isoformat(),
                    cutoff,
                ),
            )
            requeued = int(cur.rowcount or 0)
        if requeued:
            logging.warning(f"Reaper: {requeued} зависших задач PROCESSING возвращено в очередь")
            wake_worker_event.set()
        return requeued
    except Exception as e:
        logging.warning(f"Reaper: ошибка возврата зависших PROCESSING-задач: {e}")
        return 0


def claim_next_siem_task():
    with get_qdb() as conn:
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        row = conn.execute(
            """
            WITH next_task AS (
                SELECT id FROM siem_tasks
                WHERE status = 'PENDING'
                  AND (retry_after IS NULL OR retry_after = '' OR retry_after <= %s)
                ORDER BY id ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE siem_tasks t
            SET status='PROCESSING', verdict='PROCESSING',
                analysis='Выполняется анализ событий в LLM...',
                hub_synced=0, updated_at=%s
            FROM next_task
            WHERE t.id = next_task.id
            RETURNING t.*
            """,
            (now, now),
        ).fetchone()
        return dict(row) if row else None


def llm_worker_loop(worker_id, stop_event):
    logging.info(f"SIEM LLM worker #{worker_id} started")
    while not stop_event.is_set():
        # v15.3: модуль остановлен через веб-интерфейс — не claim'им новые
        # задачи, пока main_loop() не поднимет флаг обратно (задержка ≤5 секунд).
        if not _MODULE_ENABLED:
            wake_worker_event.wait(timeout=5.0)
            wake_worker_event.clear()
            continue

        try:
            task = claim_next_siem_task()
            if not task:
                wake_worker_event.wait(timeout=2.0)
                wake_worker_event.clear()
                continue

            wake_worker_event.set()

            try:
                if send_task_to_hub(task):
                    with get_qdb() as conn:
                        conn.execute(
                            "UPDATE siem_tasks SET hub_synced=1 WHERE id=%s AND status='PROCESSING'",
                            (task["id"],),
                        )
            except Exception:
                pass

            try:
                cfg = fetch_collector_config()
            except Exception as cfg_err:
                # v15.4: хаб недоступен — не теряем уже claim'нутую задачу
                # (раньше исключение уходило во внешний handler, а задача
                # навсегда оставалась в PROCESSING).
                logging.warning(
                    f"[W{worker_id}][{task['server_name']}] Не удалось получить конфигурацию "
                    f"хаба ({cfg_err}) — инцидент ID={task['inc_id']} возвращён в очередь"
                )
                _requeue_task_after_transient_failure(task["id"], 120)
                continue
            llm_cfg = cfg.get("llm", {})
            llm_cfg["_anon_cfg"] = cfg.get("anonymizer", {})
            inc_meta = json.loads(task["raw_meta_json"])

            logging.info(f"[W{worker_id}][{task['server_name']}] Разбор инцидента {task['inc_key']}...")
            try:
                created_dt = parse_iso_dt(task["created_at"])
                created_ts = int(created_dt.timestamp())
                events = get_incident_events_v2(
                    task["server_token"],
                    task["server_address"],
                    task["inc_id"],
                    created_ts=created_ts,
                    limit=SIEM_EVENTS_FETCH_LIMIT,  # v14.9: тянем до 500 событий, режем по бюджету промпта локально
                )
                # v15.0: уникальные хосты из событий — для сетевой изоляции в хабе
                hosts_val = extract_incident_hosts(events)
                if not events:
                    vres = {
                        "verdict": "ERROR",
                        "ai_verdict": "ERROR",
                        "ai_raw_verdict": "ERROR",
                        "ai_confidence": -1,
                        "verdict_category": "insufficient_data",
                        "verdict_reason": "insufficient_data",
                        "evidence": [],
                        "missing_data": ["В SIEM не найдено событий по данному инциденту"],
                        "analysis": "В SIEM не найдено событий по данному инциденту.",
                        "rule_name": task["title"],
                    }
                else:
                    vres = ask_lm_studio_with_retry(
                        llm_cfg, task["server_name"], inc_meta, events
                    )

                verdict = vres["verdict"]
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                with get_qdb() as conn:
                    conn.execute(
                        """
                        UPDATE siem_tasks
                        SET status='DONE', verdict=%s, analysis=%s, events_analyzed=%s,
                            ai_verdict=%s, ai_raw_verdict=%s, ai_confidence=%s,
                            verdict_category=%s, verdict_reason=%s, evidence_json=%s,
                            missing_data_json=%s, rule_name=%s, hosts_json=%s,
                            hub_synced=0, updated_at=%s
                        WHERE id=%s
                        """,
                        (
                            verdict,
                            vres["analysis"],
                            int(vres.get("events_included", len(events))),  # v14.9: сколько событий реально ушло в LLM
                            vres.get("ai_verdict", verdict),
                            vres.get("ai_raw_verdict", verdict),
                            int(vres.get("ai_confidence", -1)),
                            vres.get("verdict_category", ""),
                            vres.get("verdict_reason", ""),
                            json.dumps(vres.get("evidence", []), ensure_ascii=False),
                            json.dumps(vres.get("missing_data", []), ensure_ascii=False),
                            vres.get("rule_name", task["title"]),
                            json.dumps(hosts_val, ensure_ascii=False),  # v15.0: хосты для изоляции
                            now,
                            task["id"],
                        ),
                    )
                conf_info = f" ({vres.get('ai_confidence')}%)" if vres.get("ai_confidence", -1) >= 0 else ""
                logging.info(f"[W{worker_id}][{task['server_name']}] Вердикт [{verdict}{conf_info}] готов для {task['inc_key']}")

            except Exception as inc_err:
                logging.error(f"[W{worker_id}][{task['server_name']}] Ошибка обработки {task['inc_key']}: {inc_err}")
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                with get_qdb() as conn:
                    conn.execute(
                        """
                        UPDATE siem_tasks
                        SET status='FAILED', verdict='ERROR', analysis=%s,
                            events_analyzed=0, hub_synced=0, updated_at=%s
                        WHERE id=%s
                        """,
                        (f"Ошибка обработки: `{inc_err}`", now, task["id"]),
                    )

        except Exception as e:
            logging.error(f"SIEM LLM worker #{worker_id} loop error: {e}")
            time.sleep(3)
    logging.info(f"SIEM LLM worker #{worker_id} stopped")


class LlmWorkerPool:
    def __init__(self):
        self.workers = []
        self.next_id = 1
        self.current_target = 0

    def reconcile(self, desired_count):
        desired = max(1, min(16, int(desired_count or 1)))
        self.workers = [(wid, th, ev) for wid, th, ev in self.workers if th.is_alive()]
        if desired != self.current_target:
            logging.info(f"SIEM LLM concurrency set to {desired} thread(s)")
            self.current_target = desired

        while len(self.workers) < desired:
            wid = self.next_id
            self.next_id += 1
            ev = threading.Event()
            th = threading.Thread(target=llm_worker_loop, args=(wid, ev), daemon=True)
            th.start()
            self.workers.append((wid, th, ev))
            wake_worker_event.set()

        while len(self.workers) > desired:
            wid, th, ev = self.workers.pop()
            ev.set()
            wake_worker_event.set()


def delivery_worker_loop():
    logging.info("SIEM delivery worker started")
    while True:
        try:
            with get_qdb() as conn:
                unsynced = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM siem_tasks WHERE hub_synced = 0 ORDER BY id ASC LIMIT 20"
                    ).fetchall()
                ]
                tg_pending = [
                    dict(r)
                    for r in conn.execute(
                        "SELECT * FROM siem_tasks WHERE status IN ('DONE', 'FAILED') AND tg_sent = 0 ORDER BY id ASC LIMIT 10"
                    ).fetchall()
                ]

            if not unsynced and not tg_pending:
                time.sleep(1.0)
                continue

            for row in unsynced:
                try:
                    if send_task_to_hub(row):
                        with get_qdb() as conn:
                            conn.execute(
                                "UPDATE siem_tasks SET hub_synced = 1, tg_sent = 1 WHERE id = %s AND updated_at = %s",
                                (row["id"], row["updated_at"]),
                            )
                except Exception as e:
                    logging.warning(f"Hub delivery retry for {row['inc_key']}: {e}")
                    time.sleep(2)
                    break

            if tg_pending:
                try:
                    cfg = fetch_collector_config()
                    tg_cfg = cfg.get("telegram", {})
                    for row in tg_pending:
                        if send_tg_verdict(tg_cfg, row):
                            with get_qdb() as conn:
                                conn.execute("UPDATE siem_tasks SET tg_sent = 1 WHERE id = %s", (row["id"],))
                except Exception:
                    pass

        except Exception as e:
            logging.error(f"SIEM delivery loop error: {e}")
            time.sleep(3)


def poll_retry_requests():
    """Обработка запросов на повторный анализ из хаба (кнопка "Перезапросить" у ERROR-карточек)."""
    try:
        resp = hub_request("GET", "/api/v1/internal/retry/claim/siem", timeout=15)
        if not resp.ok:
            return
        reqs = (resp.json() or {}).get("items", [])
    except Exception as e:
        logging.warning(f"[RETRY] Не удалось получить запросы на повторный анализ: {e}")
        return

    for r in reqs:
        rid = r.get("id")
        ext_id = str(r.get("external_id") or "")
        try:
            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            with get_qdb() as conn:
                cur = conn.execute(
                    """
                    UPDATE siem_tasks
                    SET status='PENDING', verdict='PENDING',
                        analysis='Повторный запрос из веб-интерфейса: повторная выгрузка событий и анализ в LLM...',
                        hub_synced=0, updated_at=%s
                    WHERE external_id=%s AND status IN ('DONE', 'FAILED')
                    """,
                    (now, ext_id),
                )
                requeued = bool(cur.rowcount and cur.rowcount > 0)
                already = False
                if not requeued:
                    already = conn.execute(
                        "SELECT 1 FROM siem_tasks WHERE external_id=%s LIMIT 1", (ext_id,)
                    ).fetchone() is not None

            if requeued:
                wake_worker_event.set()
                hub_request("POST", "/api/v1/internal/retry/ack", json_body={"request_id": rid, "ok": True}, timeout=15)
                logging.info(f"[RETRY] {ext_id}: задача возвращена в очередь на повторный анализ")
            elif already:
                hub_request("POST", "/api/v1/internal/retry/ack", json_body={"request_id": rid, "ok": True, "note": "Задача уже обрабатывается"}, timeout=15)
                logging.info(f"[RETRY] {ext_id}: задача уже в работе — сброс не требуется")
            else:
                hub_request("POST", "/api/v1/internal/retry/ack", json_body={"request_id": rid, "ok": False, "note": "Задача не найдена в локальной очереди коллектора (возможно, очередь очищалась)"}, timeout=15)
                logging.warning(f"[RETRY] {ext_id}: задача не найдена в очереди — повторный запрос отклонён")
        except Exception as e:
            logging.error(f"[RETRY] Ошибка обработки запроса #{rid} ({ext_id}): {e}")
            try:
                hub_request("POST", "/api/v1/internal/retry/ack", json_body={"request_id": rid, "ok": False, "note": str(e)[:300]}, timeout=15)
            except Exception:
                pass


def main_loop():
    global _MODULE_ENABLED  # v15.3: «Стоп» в веб-интерфейсе останавливает и LLM-воркеров

    logging.info("SIEM collector container started (durable queue mode)")
    worker_pool = LlmWorkerPool()
    worker_pool.reconcile(1)
    threading.Thread(target=delivery_worker_loop, daemon=True).start()

    next_poll = {}
    last_enabled_state = None
    last_hb_ts = 0
    last_retry_ts = 0
    last_reap_ts = 0  # v15.4: периодический reaper зависших PROCESSING
    last_retention_ts = 0

    while True:
        try:
            cfg = fetch_collector_config()
            module_enabled = cfg.get("module_enabled", True)
            _MODULE_ENABLED = bool(module_enabled)  # v15.3: флаг виден LLM-воркерам
            servers = cfg.get("servers", [])
            apply_clear_queue_if_needed(cfg.get("clear_queue_at", ""))
            cleanup_deleted_server_files({s["id"] for s in servers})
            worker_pool.reconcile(cfg.get("llm", {}).get("concurrency", 1))

            if last_enabled_state is None or last_enabled_state != module_enabled:
                if last_enabled_state is False and module_enabled:
                    next_poll.clear()
                logging.info(
                    "Модуль SIEM ЗАПУЩЕН" if module_enabled else "Модуль SIEM ОСТАНОВЛЕН через веб-интерфейс"
                )
                last_enabled_state = module_enabled

            now_ts = time.time()
            active_servers = [s for s in servers if s.get("enabled")]
            pending_cnt, unsynced_cnt = get_queue_counts()

            # v15.4: раз в REAP_INTERVAL_SEC возвращаем зависшие PROCESSING в очередь
            if now_ts - last_reap_ts >= REAP_INTERVAL_SEC:
                reap_stale_processing_tasks()
                last_reap_ts = now_ts

            if now_ts - last_retention_ts >= 1800:
                ret_days = (cfg.get("retention") or {}).get("verdict_days", 30)
                cleanup_old_tasks(ret_days)
                last_retention_ts = now_ts

            if not module_enabled:
                if now_ts - last_hb_ts >= 5:
                    send_heartbeat("stopped", f"Остановлен (в очереди: {pending_cnt})")
                    last_hb_ts = now_ts
                time.sleep(3)
                continue

            if not active_servers:
                if now_ts - last_hb_ts >= 10:
                    send_heartbeat("running", "Ожидание добавления серверов SIEM в настройках")
                    last_hb_ts = now_ts
                time.sleep(3)
                continue

            if now_ts - last_hb_ts >= 5:
                q_note = f" | В очереди LLM: {pending_cnt}" if pending_cnt else ""
                send_heartbeat("running", f"Серверов: {len(active_servers)}{q_note}")
                last_hb_ts = now_ts

            active_ids = {s["id"] for s in active_servers}
            for stale_id in list(next_poll.keys()):
                if stale_id not in active_ids:
                    del next_poll[stale_id]

            for srv in active_servers:
                sid = srv["id"]
                interval = max(5, int(srv.get("poll_interval_sec", 60)))
                if now_ts >= next_poll.get(sid, 0):
                    collect_for_server(srv)
                    next_poll[sid] = time.time() + interval

            if now_ts - last_retry_ts >= 5:
                poll_retry_requests()
                last_retry_ts = now_ts

            time.sleep(2)

        except Exception as e:
            logging.error(f"Ошибка связи с Hub ({HUB_URL}): {e}")
            time.sleep(5)


if __name__ == "__main__":
    main_loop()
