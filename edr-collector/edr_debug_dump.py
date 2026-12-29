# -*- coding: utf-8 -*-
"""Диагностический дамп сырых ответов API KEDR по алерту (v15.1).

Не зависит от edr_collector.py: только стандартная библиотека + requests/urllib3.
Параметры подключения к серверу берутся из последней задачи с этим alert_id
в таблице edr_tasks PostgreSQL (server_address, server_token, tenant_id,
query_id).

Использование:
    python edr_debug_dump.py <alert_id> [server_name]

Результат:
    - stdout: краткая сводка по каждой попытке (HTTP-статус, ключи ответа);
    - файл edr_alert_dump_<alert_id>.json рядом со скриптом — полные сырые
      ответы всех попыток.

Зачем: если коллектор сообщил «события не найдены», дамп показывает фактическую
структуру ответа KEDR — по ней можно добавить нужный ключ в EVENT_LIST_KEYS
edr_collector.py или уточнить стратегии запроса.
"""
import json
import os
import sys
import urllib.parse

try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    print("Требуется пакет psycopg: pip install 'psycopg[binary]'")
    sys.exit(1)

try:
    import requests
    import urllib3
    urllib3.disable_warnings()
except ImportError:
    print("Требуется пакет requests: pip install requests")
    sys.exit(1)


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


def load_task(alert_id, server_name=None):
    with psycopg.connect(get_database_url(), row_factory=dict_row) as conn:
        rows = conn.execute(
            "SELECT * FROM edr_tasks WHERE alert_id = %s ORDER BY id DESC",
            (str(alert_id),),
        ).fetchall()
    if server_name:
        rows = [r for r in rows if (r["server_name"] or "").lower() == str(server_name).lower()]
    if not rows:
        print("Задача с alert_id=" + str(alert_id) + " не найдена в таблице edr_tasks")
        sys.exit(1)
    return dict(rows[0])


def build_url(address):
    address = (address or "").strip()
    if not address:
        raise ValueError("Пустой адрес сервера EDR в задаче")
    if not address.startswith(("http://", "https://")):
        address = "https://" + address
    return address.rstrip("/") + "/xdr/api/v1/alerts"


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)
    alert_id = str(sys.argv[1]).strip()
    server_name = sys.argv[2] if len(sys.argv) > 2 else None
    task = load_task(alert_id, server_name)
    url = build_url(task["server_address"])
    token = task["server_token"]
    tenant_id = task["tenant_id"]
    query_id = str(task["query_id"] or "").strip()

    attempts = [
        ("uuid-full", {"tenantID": tenant_id, "id": query_id, "idType": "uuid", "withEvents": "true", "withAffected": "true"}),
        ("uuid-min", {"tenantID": tenant_id, "id": query_id, "idType": "uuid"}),
    ]
    aid = str(task["alert_id"] or "").strip()
    if aid.isdigit() and aid != query_id:
        attempts.append(("serial", {"tenantID": tenant_id, "id": aid, "idType": "serial", "withEvents": "true", "withAffected": "true"}))

    results = []
    session = requests.Session()
    for name, params in attempts:
        print("[" + name + "] GET " + url)
        print("    params=" + json.dumps(params, ensure_ascii=False))
        try:
            resp = session.get(
                url,
                headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                params=params,
                verify=False,
                timeout=30,
            )
            try:
                body = resp.json()
            except ValueError:
                body = resp.text[:5000]
            results.append({"attempt": name, "params": params, "status": resp.status_code, "response": body})
            if isinstance(body, dict):
                keys = ", ".join(str(k) + "(" + type(v).__name__ + ")" for k, v in list(body.items())[:25])
                print("    -> HTTP " + str(resp.status_code) + ", ключи: " + (keys or "(пусто)"))
            else:
                print("    -> HTTP " + str(resp.status_code) + ", тип: " + type(body).__name__)
        except Exception as e:
            results.append({"attempt": name, "params": params, "error": str(e)})
            print("    -> ошибка: " + str(e))

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "edr_alert_dump_" + alert_id + ".json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump({"alert_id": alert_id, "server": task["server_name"], "url": url, "attempts": results}, f, ensure_ascii=False, indent=2, default=str)
    print("")
    print("Сырые ответы сохранены: " + out)


if __name__ == "__main__":
    main()