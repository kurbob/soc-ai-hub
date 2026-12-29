"""Единый слой доступа к PostgreSQL для soc-hub и очередей коллекторов (psycopg 3 + ConnectionPool).

Все модули хаба (app.py, anonymizer.py, verdict_engine.py, isolation.py)
используют один общий пул соединений с row_factory=dict_row.
Очереди коллекторов также хранятся в PostgreSQL (таблицы siem_tasks, edr_tasks).
"""

import logging
import os
import threading
import urllib.parse
from contextlib import contextmanager
from typing import Iterator, Optional

import psycopg
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool, PoolTimeout

logger = logging.getLogger("soc-hub.db")

IntegrityError = psycopg.IntegrityError
OperationalError = psycopg.OperationalError
UniqueViolation = psycopg.errors.UniqueViolation

# Фиксированный bigint-ключ для транзакционного pg_advisory_xact_lock при
# генерации новых псевдонимов в anonym_mappings (один ключ исключает deadlock).
ANON_MAPPING_ADVISORY_LOCK_KEY = 0x534F4341_4E4F4E31

_DEFAULT_MIN_SIZE = 2
_DEFAULT_MAX_SIZE = 15
_DEFAULT_TIMEOUT = 30.0

_pool: Optional[ConnectionPool] = None
_pool_lock = threading.Lock()


def get_database_url() -> str:
    url = (os.getenv("DATABASE_URL") or "").strip()
    if url:
        return url
    user = urllib.parse.quote(os.getenv("POSTGRES_USER", "soc_hub"), safe="")
    password = urllib.parse.quote(os.getenv("POSTGRES_PASSWORD", "change-me-pg-password"), safe="")
    host = os.getenv("POSTGRES_HOST", "postgres").strip()
    port = os.getenv("POSTGRES_PORT", "5432").strip()
    dbname = urllib.parse.quote(os.getenv("POSTGRES_DB", "soc_hub"), safe="")
    return f"postgresql://{user}:{password}@{host}:{port}/{dbname}"


def init_pool(
    conninfo: Optional[str] = None,
    min_size: int = _DEFAULT_MIN_SIZE,
    max_size: int = _DEFAULT_MAX_SIZE,
    timeout: float = _DEFAULT_TIMEOUT,
) -> ConnectionPool:
    global _pool
    if _pool is not None and not _pool.closed:
        return _pool
    with _pool_lock:
        if _pool is not None and not _pool.closed:
            return _pool
        dsn = conninfo or get_database_url()
        pool = ConnectionPool(
            conninfo=dsn,
            min_size=min_size,
            max_size=max_size,
            timeout=timeout,
            kwargs={"row_factory": dict_row, "autocommit": False},
            open=True,
        )
        _pool = pool
        logger.info(
            "PostgreSQL connection pool initialized (min_size=%d, max_size=%d)",
            min_size,
            max_size,
        )
        return pool


def get_pool() -> ConnectionPool:
    if _pool is None or _pool.closed:
        return init_pool()
    return _pool


def close_pool() -> None:
    global _pool
    with _pool_lock:
        if _pool is not None and not _pool.closed:
            try:
                _pool.close()
                logger.info("PostgreSQL connection pool closed")
            except Exception as e:
                logger.warning("Error closing PostgreSQL pool: %s", e)
        _pool = None


@contextmanager
def get_conn() -> Iterator[psycopg.Connection]:
    """Взять соединение из пула в рамках одной транзакции.

    При нормальном выходе делает commit(), при исключении — rollback().
    """
    pool = get_pool()
    with pool.connection() as conn:
        try:
            yield conn
            conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise


def db_size_mb() -> float:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT pg_database_size(current_database()) / 1048576.0 AS mb"
        ).fetchone()
    return float(row["mb"]) if row else 0.0


SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS verdicts (
        id BIGSERIAL PRIMARY KEY,
        source TEXT NOT NULL,
        server_name TEXT NOT NULL DEFAULT '',
        external_id TEXT NOT NULL,
        inc_key TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL DEFAULT 'Unknown',
        verdict TEXT NOT NULL,
        analysis TEXT NOT NULL,
        events_analyzed INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        analyzed_at TEXT NOT NULL,
        inc_url TEXT NOT NULL DEFAULT '',
        is_read SMALLINT NOT NULL DEFAULT 0,
        read_by TEXT NOT NULL DEFAULT '',
        read_at TEXT NOT NULL DEFAULT '',
        ai_verdict TEXT NOT NULL DEFAULT '',
        ai_raw_verdict TEXT NOT NULL DEFAULT '',
        ai_confidence INTEGER NOT NULL DEFAULT -1,
        verdict_category TEXT NOT NULL DEFAULT '',
        verdict_reason TEXT NOT NULL DEFAULT '',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        missing_data_json TEXT NOT NULL DEFAULT '[]',
        analyst_verdict TEXT NOT NULL DEFAULT '',
        analyst_note TEXT NOT NULL DEFAULT '',
        analyst_by TEXT NOT NULL DEFAULT '',
        analyst_at TEXT NOT NULL DEFAULT '',
        rule_name TEXT NOT NULL DEFAULT '',
        server_id INTEGER NOT NULL DEFAULT 0,
        assets_json TEXT NOT NULL DEFAULT '[]',
        hosts_json TEXT NOT NULL DEFAULT '[]',
        UNIQUE(source, external_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS retry_requests (
        id BIGSERIAL PRIMARY KEY,
        source TEXT NOT NULL,
        external_id TEXT NOT NULL,
        verdict_id BIGINT NOT NULL,
        prev_verdict TEXT NOT NULL DEFAULT 'ERROR',
        requested_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        claimed_at TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'PENDING',
        note TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS edr_hosts (
        asset_id TEXT NOT NULL,
        edr_server_id INTEGER NOT NULL,
        edr_server_name TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL DEFAULT '',
        fqdn TEXT NOT NULL DEFAULT '',
        ip_json TEXT NOT NULL DEFAULT '[]',
        os TEXT NOT NULL DEFAULT '',
        last_seen_at TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (asset_id, edr_server_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS isolation_actions (
        id BIGSERIAL PRIMARY KEY,
        verdict_id BIGINT NOT NULL DEFAULT 0,
        verdict_source TEXT NOT NULL DEFAULT '',
        verdict_external_id TEXT NOT NULL DEFAULT '',
        verdict_title TEXT NOT NULL DEFAULT '',
        source_kind TEXT NOT NULL DEFAULT 'verdict',
        edr_server_id INTEGER NOT NULL DEFAULT 0,
        edr_server_name TEXT NOT NULL DEFAULT '',
        assets_json TEXT NOT NULL DEFAULT '[]',
        action TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        isolation_timeout_sec INTEGER NOT NULL DEFAULT 0,
        created_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS module_status (
        module_name TEXT PRIMARY KEY,
        state TEXT NOT NULL,
        last_heartbeat TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS siem_servers (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        address TEXT NOT NULL,
        api_token TEXT NOT NULL,
        poll_interval_sec INTEGER NOT NULL DEFAULT 60,
        initial_lookback_min INTEGER NOT NULL DEFAULT 10,
        filter_type TEXT NOT NULL DEFAULT '',
        table_list_name TEXT NOT NULL DEFAULT '',
        enabled SMALLINT NOT NULL DEFAULT 1,
        savepoint_reset_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS edr_servers (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        address TEXT NOT NULL,
        api_token TEXT NOT NULL,
        tenant_id TEXT NOT NULL DEFAULT '',
        status_filter TEXT NOT NULL DEFAULT '',
        poll_interval_sec INTEGER NOT NULL DEFAULT 30,
        initial_lookback_min INTEGER NOT NULL DEFAULT 10,
        enabled SMALLINT NOT NULL DEFAULT 1,
        savepoint_reset_at TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'admin',
        totp_secret TEXT NOT NULL DEFAULT '',
        totp_enabled SMALLINT NOT NULL DEFAULT 0,
        is_active SMALLINT NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        last_login_at TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_sessions (
        token_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        last_activity_at TEXT NOT NULL DEFAULT '',
        ip_addr TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mfa_challenges (
        challenge_hash TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at TEXT NOT NULL,
        ip_addr TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webauthn_credentials (
        id SERIAL PRIMARY KEY,
        user_id INTEGER NOT NULL,
        credential_id TEXT NOT NULL UNIQUE,
        public_key_pem TEXT NOT NULL,
        alg INTEGER NOT NULL DEFAULT -7,
        sign_count BIGINT NOT NULL DEFAULT 0,
        aaguid TEXT NOT NULL DEFAULT '',
        device_name TEXT NOT NULL DEFAULT 'Устройство',
        transports_json TEXT NOT NULL DEFAULT '[]',
        backup_eligible SMALLINT NOT NULL DEFAULT 0,
        backup_state SMALLINT NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        last_used_at TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS webauthn_challenges (
        challenge_hash TEXT PRIMARY KEY,
        challenge_b64 TEXT NOT NULL,
        kind TEXT NOT NULL,
        user_id INTEGER,
        rp_id TEXT NOT NULL,
        origin TEXT NOT NULL,
        expires_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS anon_mappings (
        id BIGSERIAL PRIMARY KEY,
        category TEXT NOT NULL,
        original_norm TEXT NOT NULL,
        original_display TEXT NOT NULL,
        pseudonym TEXT NOT NULL,
        source_info TEXT NOT NULL DEFAULT 'ALGO',
        created_at TEXT NOT NULL,
        UNIQUE(category, original_norm)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS anon_counters (
        category TEXT PRIMARY KEY,
        next_seq BIGINT NOT NULL DEFAULT 1
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS anon_custom_rules (
        id SERIAL PRIMARY KEY,
        original_text TEXT NOT NULL UNIQUE,
        pseudonym TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT 'term',
        enabled SMALLINT NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS verdict_rule_hints (
        id SERIAL PRIMARY KEY,
        source TEXT NOT NULL DEFAULT 'ALL',
        rule_pattern TEXT NOT NULL,
        hint_text TEXT NOT NULL,
        allow_auto_fp TEXT NOT NULL DEFAULT 'default',
        suggested_verdict TEXT NOT NULL DEFAULT '',
        enabled SMALLINT NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS verdict_exclusions (
        id SERIAL PRIMARY KEY,
        name TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'ALL',
        rule_pattern TEXT NOT NULL DEFAULT '',
        match_text TEXT NOT NULL DEFAULT '',
        target_verdict TEXT NOT NULL DEFAULT 'FP',
        category TEXT NOT NULL DEFAULT 'rule_noise',
        reason_note TEXT NOT NULL DEFAULT '',
        hits_count INTEGER NOT NULL DEFAULT 0,
        last_hit_at TEXT NOT NULL DEFAULT '',
        enabled SMALLINT NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS llm_audit_log (
        id BIGSERIAL PRIMARY KEY,
        request_id TEXT NOT NULL UNIQUE,
        source TEXT NOT NULL,
        server_name TEXT NOT NULL DEFAULT '',
        inc_key TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL DEFAULT '',
        anon_applied SMALLINT NOT NULL DEFAULT 0,
        original_prompt TEXT NOT NULL DEFAULT '',
        anonymized_prompt TEXT NOT NULL,
        raw_llm_response TEXT NOT NULL DEFAULT '',
        deanonymized_response TEXT NOT NULL DEFAULT '',
        replacements_json TEXT NOT NULL DEFAULT '[]',
        stats_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        completed_at TEXT NOT NULL DEFAULT ''
    )
    """,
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
    """,
    """
    CREATE TABLE IF NOT EXISTS edr_tasks (
        id BIGSERIAL PRIMARY KEY,
        server_id INTEGER NOT NULL,
        server_name TEXT NOT NULL,
        server_address TEXT NOT NULL,
        server_token TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        external_id TEXT NOT NULL,
        alert_id TEXT NOT NULL,
        query_id TEXT NOT NULL,
        inc_key TEXT NOT NULL,
        title TEXT NOT NULL,
        severity TEXT NOT NULL,
        created_at TEXT NOT NULL,
        raw_alert_json TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        verdict TEXT NOT NULL DEFAULT 'PENDING',
        analysis TEXT NOT NULL DEFAULT '',
        events_analyzed INTEGER NOT NULL DEFAULT 0,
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
        assets_json TEXT NOT NULL DEFAULT '[]',
        events_retries INTEGER NOT NULL DEFAULT 0,
        retry_after TEXT NOT NULL DEFAULT '',
        UNIQUE(server_id, alert_id)
    )
    """,
)

INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_retry_requests_status ON retry_requests(source, status)",
    "CREATE INDEX IF NOT EXISTS idx_edr_hosts_server ON edr_hosts(edr_server_id)",
    "CREATE INDEX IF NOT EXISTS idx_edr_hosts_name ON edr_hosts(lower(name))",
    "CREATE INDEX IF NOT EXISTS idx_isolation_actions_verdict ON isolation_actions(verdict_id, id)",
    "CREATE INDEX IF NOT EXISTS idx_isolation_actions_status ON isolation_actions(status, updated_at)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_webauthn_user ON webauthn_credentials(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_anon_pseudo ON anon_mappings(pseudonym)",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_pending ON siem_tasks(retry_after, id) WHERE status = 'PENDING'",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_unsynced ON siem_tasks(id) WHERE hub_synced = 0",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_ext_id ON siem_tasks(external_id)",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_processing ON siem_tasks(updated_at) WHERE status = 'PROCESSING'",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_tg ON siem_tasks(id) WHERE status IN ('DONE', 'FAILED') AND tg_sent = 0",
    "CREATE INDEX IF NOT EXISTS idx_siem_tasks_retention ON siem_tasks(updated_at) WHERE status IN ('DONE', 'FAILED')",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_pending ON edr_tasks(retry_after, id) WHERE status = 'PENDING'",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_unsynced ON edr_tasks(id) WHERE hub_synced = 0",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_ext_id ON edr_tasks(external_id)",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_alert_id ON edr_tasks(alert_id)",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_processing ON edr_tasks(updated_at) WHERE status = 'PROCESSING'",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_tg ON edr_tasks(id) WHERE status IN ('DONE', 'FAILED') AND tg_sent = 0",
    "CREATE INDEX IF NOT EXISTS idx_edr_tasks_retention ON edr_tasks(updated_at) WHERE status IN ('DONE', 'FAILED')",
)

VERDICT_INDEX_STATEMENTS = (
    "CREATE INDEX IF NOT EXISTS idx_verdicts_analyzed_id ON verdicts(analyzed_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_source_analyzed_id ON verdicts(source, analyzed_at DESC, id DESC)",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_few_shot ON verdicts(source, analyst_verdict, rule_name)",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_unread ON verdicts(is_read) WHERE is_read = 0",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_retention ON verdicts(analyzed_at) WHERE verdict NOT IN ('PENDING', 'PROCESSING')",
)


def init_schema() -> None:
    """Создаёт все 21 таблицу (включая anon_counters) и базовые индексы."""
    with get_conn() as conn:
        for stmt in SCHEMA_STATEMENTS:
            conn.execute(stmt)
        for stmt in INDEX_STATEMENTS:
            conn.execute(stmt)


def ensure_verdict_indexes() -> None:
    """Создаёт индексы на verdicts (вызывается в фоновой инициализации)."""
    with get_conn() as conn:
        for stmt in VERDICT_INDEX_STATEMENTS:
            conn.execute(stmt)

