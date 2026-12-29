"""v15.0: Сетевая изоляция хостов через API Kaspersky EDR / OSMP (KUMA).

Хаб выступает оркестратором изоляции:
  * резолвит хосты (свободные токены SIEM или структурированные активы EDR)
    в идентификаторы активов EDR;
  * вызывает эндпоинты netIsolateOn / netIsolateOff (XDR API v1, Bearer-токен);
  * подтверждает фактический статус через netIsolate/list и ведёт журнал
    isolation_actions (аудит: кто, когда, какой хост, какой сервер).

Контракт API (подтверждён по OpenAPI-спецификации KUMA/XDR 2.2,
base URL сервера из спеки: https://host/xdr):
  POST {base}/xdr/api/v1/responses/netIsolateOn
      {"tenantID": str, "assets": [uuid...], "params": {
          "isolationTimeoutSec": int,
          "exclusions"?: [...],
          "exclusionsConflictBehavior": "add"|"skip"|"replace"|"fail"}}  -> 202
      (повторный вызов обновляет таймаут/исключения уже изолированного хоста)
  POST {base}/xdr/api/v1/responses/netIsolateOff
      {"tenantID": str, "assets": [uuid...]}  -> 202
  POST {base}/xdr/api/v1/responses/netIsolate/list
      {"hostIDs"?: [uuid...], "limit": int, "offset": int}
      -> 200 {"networkIsolations": [{"hostID": uuid,
             "status": "notFound"|"noData"|"enabling"|"enabled"|"disabling"|
                       "disabled"|"failed", "params"?: {...}}], "total": int}
      (hostIDs не задан — все хосты всех доступных тенантов, только EDR-активы)
  GET {base}/xdr/api/v3/kuma/assets?fqdn=&ip=&mac=&edrEnabled=
      -> {"items": [Asset{id, name, fqdn, ipAddresses[], macAddresses[], os, ...}]}
      (OSMP API v3 — используется для ручного поиска/синхронизации активов)

Нюанс идентификаторов (из спеки): netIsolateOn.assets — «OSMP IDs»,
а Host.ID — «Kuma asset ID, if not presented osmpID». Поэтому для каждого
актива держим список ID-кандидатов (asset_id, HostInfo.ID, ExternalIDs) и
на этапе подтверждения статуса подбираем рабочий ID через netIsolate/list.
"""

import json
import logging
import datetime
from typing import Any, Dict, List, Optional, Tuple

import requests

try:
    import urllib3

    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except Exception:  # pragma: no cover
    pass

logger = logging.getLogger("soc-hub")

EDR_REQUEST_TIMEOUT = 20          # секунд на один запрос к OSMP
ISOLATION_TIMEOUT_MIN_SEC = 60    # минимальный таймаут изоляции
ISOLATION_TIMEOUT_MAX_SEC = 86400  # максимальный таймаут изоляции (24 ч)
KUMA_ASSETS_LIMIT_DEFAULT = 100

# Русские метки статусов изоляции (hostID -> status) для UI
ISOLATION_STATUS_LABELS = {
    "notFound": "Не найден в EDR",
    "noData": "Изоляции нет",
    "enabling": "Применяется…",
    "enabled": "Изолирован",
    "disabling": "Снимается…",
    "disabled": "Не изолирован",
    "failed": "Ошибка применения",
}

# Статусы, означающие «изоляция реально работает» (для подтверждения isolate)
ISOLATED_STATUSES = ("enabled", "enabling")
# Статусы, означающие «изоляции нет» (для подтверждения deisolate)
FREE_STATUSES = ("disabled", "noData", "notFound")


def normalize_base_url(address: str) -> str:
    """Адрес сервера EDR -> базовый URL (тот же паттерн, что в коллекторе)."""
    addr = (address or "").strip().rstrip("/")
    if not addr.startswith("http://") and not addr.startswith("https://"):
        addr = f"https://{addr}"
    return addr


def edr_request(
    method: str,
    address: str,
    token: str,
    path: str,
    params: Optional[dict] = None,
    json_body: Optional[dict] = None,
    timeout: int = EDR_REQUEST_TIMEOUT,
) -> Tuple[int, Optional[Any], str]:
    """Запрос к XDR API v1 / OSMP API v3 с Bearer-авторизацией.

    Возвращает (status_code, распарсенное_json_или_None, текст_ответа).
    """
    base = normalize_base_url(address)
    url = f"{base}{path}"
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if json_body is not None:
        headers["Content-Type"] = "application/json"
    resp = requests.request(
        method,
        url,
        headers=headers,
        params=params,
        json=json_body,
        verify=False,  # самоподписанные сертификаты OSMP — как в коллекторе
        timeout=timeout,
    )
    body_text = resp.text or ""
    body = None
    try:
        body = resp.json()
    except Exception:
        pass
    return resp.status_code, body, body_text


def net_isolate_on(
    server: Dict[str, Any],
    asset_ids: List[str],
    timeout_sec: int,
    exclusions: Optional[List[dict]] = None,
    conflict_behavior: str = "add",
) -> Tuple[int, Optional[Any], str]:
    """Включить/обновить сетевую изоляцию хостов (netIsolateOn -> 202)."""
    payload: Dict[str, Any] = {
        "tenantID": (server.get("tenant_id") or "").strip(),
        "assets": list(asset_ids),
        "params": {
            "isolationTimeoutSec": int(timeout_sec),
            # exclusionsConflictBehavior обязателен по схеме NetworkIsolationParams
            "exclusionsConflictBehavior": conflict_behavior,
        },
    }
    if exclusions:
        payload["params"]["exclusions"] = exclusions
    return edr_request(
        "POST",
        server.get("address", ""),
        (server.get("api_token") or "").strip(),
        "/xdr/api/v1/responses/netIsolateOn",
        json_body=payload,
    )


def net_isolate_off(
    server: Dict[str, Any],
    asset_ids: List[str],
) -> Tuple[int, Optional[Any], str]:
    """Снять сетевую изоляцию с хостов (netIsolateOff -> 202)."""
    payload = {
        "tenantID": (server.get("tenant_id") or "").strip(),
        "assets": list(asset_ids),
    }
    return edr_request(
        "POST",
        server.get("address", ""),
        (server.get("api_token") or "").strip(),
        "/xdr/api/v1/responses/netIsolateOff",
        json_body=payload,
    )


def net_isolate_list(
    server: Dict[str, Any],
    host_ids: Optional[List[str]] = None,
) -> Tuple[int, Dict[str, Dict[str, Any]], str]:
    """Статусы изоляции хостов (netIsolate/list -> 200).

    Возвращает (status_code, {hostID: {"status": str, "params": dict|None}}, текст).
    """
    payload: Dict[str, Any] = {"limit": 0, "offset": 0}
    if host_ids:
        payload["hostIDs"] = list(host_ids)
    status_code, body, text = edr_request(
        "POST",
        server.get("address", ""),
        (server.get("api_token") or "").strip(),
        "/xdr/api/v1/responses/netIsolate/list",
        json_body=payload,
    )
    result: Dict[str, Dict[str, Any]] = {}
    if isinstance(body, dict):
        for item in body.get("networkIsolations") or []:
            if not isinstance(item, dict):
                continue
            hid = str(item.get("hostID") or "")
            if hid:
                result[hid] = {
                    "status": str(item.get("status") or ""),
                    "params": item.get("params"),
                }
    return status_code, result, text


def search_kuma_assets(
    server: Dict[str, Any],
    name: str = "",
    fqdn: str = "",
    ip: str = "",
    mac: str = "",
    edr_enabled: bool = True,
    limit: int = KUMA_ASSETS_LIMIT_DEFAULT,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Поиск активов через OSMP API v3 (GET /xdr/api/v3/kuma/assets).

    Возвращает список нормализованных активов [{id, name, fqdn, ip[], os}].
    При недоступности эндпоинта (404/403 на старых версиях) — пустой список
    и warning в лог: режим реестра при этом продолжает работать.
    """
    params: Dict[str, Any] = {"edrEnabled": str(bool(edr_enabled)).lower()}
    if name:
        params["name"] = name
    if fqdn:
        params["fqdn"] = fqdn
    if ip:
        params["ip"] = ip
    if mac:
        params["mac"] = mac
    if limit:
        params["limit"] = limit
        params["offset"] = offset

    status_code, body, text = edr_request(
        "GET",
        server.get("address", ""),
        (server.get("api_token") or "").strip(),
        "/xdr/api/v3/kuma/assets",
        params=params,
    )
    if status_code >= 400:
        logger.warning(
            f"KUMA assets search failed (HTTP {status_code}) on "
            f"{server.get('name', '?')}: {text[:300]}"
        )
        return []
    items = body.get("items") if isinstance(body, dict) else (body if isinstance(body, list) else [])
    out: List[Dict[str, Any]] = []
    for a in items or []:
        if not isinstance(a, dict):
            continue
        out.append(
            {
                "id": str(a.get("id") or a.get("ID") or ""),
                "name": str(a.get("name") or a.get("Name") or ""),
                "fqdn": str(a.get("fqdn") or a.get("Fqdn") or ""),
                "ip": [str(x) for x in (a.get("ipAddresses") or a.get("IpAddress") or []) if x],
                "os": str(a.get("os") or a.get("OS") or ""),
            }
        )
    return out
# --- Нормализация активов EDR (Alert.Assets[] -> единый вид хаба) ---


def _external_id_candidates(host_info: Dict[str, Any]) -> List[str]:
    """ID-кандидаты из Host.ExternalIDs (форма поля не гарантирована спекой)."""
    out: List[str] = []
    ext = host_info.get("ExternalIDs") or host_info.get("externalIDs")
    if isinstance(ext, dict):
        ext = list(ext.values())
    if isinstance(ext, list):
        for item in ext:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
            elif isinstance(item, dict):
                for key in ("ID", "id", "Value", "value", "ExternalID", "externalID"):
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        out.append(val.strip())
    return out


def normalize_asset(
    raw: Dict[str, Any],
    edr_server_id: int = 0,
    edr_server_name: str = "",
) -> Dict[str, Any]:
    """Сырой актив EDR (Alert.Assets[]: ID/Name/Type/IsVictim/HostInfo) -> вид хаба.

    Единая структура для verdicts.assets_json / verdicts.hosts_json / edr_hosts:
    {asset_id, name, ip[], fqdn, os, is_victim, is_attacker, candidates[],
     edr_server_id, edr_server_name, matched, asset_type}
    """
    if not isinstance(raw, dict):
        raw = {}

    def _g(*keys, default=None):
        for k in keys:
            if k in raw and raw[k] is not None:
                return raw[k]
        lower_map = {str(k).lower(): v for k, v in raw.items()}
        for k in keys:
            if k.lower() in lower_map and lower_map[k.lower()] is not None:
                return lower_map[k.lower()]
        return default

    def _gi(*keys, default=None):
        # Поисковые поля (IpAddress/Fqdn/OS/DisplayName) по спеке OSMP лежат
        # внутри HostInfo (Asset.HostInfo -> Host), а не на верхнем уровне.
        for k in keys:
            if k in host_info and host_info[k] is not None:
                return host_info[k]
        lower_map = {str(k).lower(): v for k, v in host_info.items()}
        for k in keys:
            if k.lower() in lower_map and lower_map[k.lower()] is not None:
                return lower_map[k.lower()]
        return default

    asset_id = str(_g("ID", "id", "AssetID", "asset_id", default="") or "")
    name = str(_g("Name", "name", "DisplayName", "display_name", default="") or "")

    host_info = _g("HostInfo", "hostInfo", default={})
    if not isinstance(host_info, dict):
        host_info = {}

    ip_raw = _g("IpAddress", "ipAddresses", "ip", "IP", default=None)
    if ip_raw is None:
        ip_raw = _gi("IpAddress", "ipAddresses", "ip", "IP", default=[])
    if isinstance(ip_raw, str):
        ip_raw = [ip_raw]
    ip_list = [str(x) for x in (ip_raw if isinstance(ip_raw, list) else []) if str(x).strip()]

    fqdn_raw = _g("Fqdn", "fqdn", default=None)
    if fqdn_raw is None:
        fqdn_raw = _gi("Fqdn", "fqdn", default=[])
    if isinstance(fqdn_raw, str):
        fqdn_raw = [fqdn_raw]
    fqdn_list = [str(x) for x in (fqdn_raw if isinstance(fqdn_raw, list) else []) if str(x).strip()]

    os_name = str(_g("OS", "os", default=None) or _gi("OS", "os", default="") or "")
    asset_type = str(_g("Type", "type", default="host") or "host").lower()

    # Кандидаты ID для netIsolateOn: основной Asset.ID, затем HostInfo.ID и ExternalIDs
    candidates: List[str] = []
    for cand in (
        asset_id,
        str(host_info.get("ID") or host_info.get("id") or ""),
        *_external_id_candidates(host_info),
    ):
        if cand and cand not in candidates:
            candidates.append(cand)

    if not name and host_info:
        name = str(_gi("DisplayName", "displayName", default="") or "")

    return {
        "asset_id": asset_id,
        "name": name,
        "ip": ip_list,
        "fqdn": fqdn_list[0] if fqdn_list else "",
        "os": os_name,
        "is_victim": bool(_g("IsVictim", "isVictim", default=False)),
        "is_attacker": bool(_g("IsAttacker", "isAttacker", default=False)),
        "candidates": candidates,
        "edr_server_id": int(edr_server_id or 0),
        "edr_server_name": edr_server_name or "",
        "matched": True,  # активы из EDR-алертов считаются достоверными
        "asset_type": asset_type,
    }


def normalize_host_token(token: str) -> Dict[str, Any]:
    """Свободный токен хоста из SIEM (event_src.host) -> «пустой» актив без asset_id."""
    tok = (token or "").strip()
    is_ip = False
    parts = tok.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        is_ip = True
    return {
        "asset_id": "",
        "name": "" if is_ip else tok,
        "ip": [tok] if is_ip else [],
        "fqdn": "" if is_ip else tok,
        "os": "",
        "is_victim": False,
        "is_attacker": False,
        "candidates": [],
        "edr_server_id": 0,
        "edr_server_name": "",
        "matched": False,
        "asset_type": "host",
        "host": tok,
    }
# --- Реестр известных EDR-хостов (для резолвинга SIEM-хостов) ---


def upsert_edr_hosts(conn, server_id: int, server_name: str, assets: List[Dict[str, Any]]):
    """Обновить реестр edr_hosts из нормализованных активов EDR."""
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    for a in assets:
        if not isinstance(a, dict):
            continue
        asset_id = str(a.get("asset_id") or "").strip()
        if not asset_id:
            continue
        name = str(a.get("name") or "")
        fqdn = str(a.get("fqdn") or "")
        ips = a.get("ip") if isinstance(a.get("ip"), list) else []
        os_name = str(a.get("os") or "")
        conn.execute(
            """
            INSERT INTO edr_hosts (
                asset_id, edr_server_id, edr_server_name, name, fqdn, ip_json, os, last_seen_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT(asset_id, edr_server_id) DO UPDATE SET
                edr_server_name = excluded.edr_server_name,
                name = CASE WHEN excluded.name != '' THEN excluded.name ELSE edr_hosts.name END,
                fqdn = CASE WHEN excluded.fqdn != '' THEN excluded.fqdn ELSE edr_hosts.fqdn END,
                ip_json = CASE WHEN excluded.ip_json != '[]' THEN excluded.ip_json ELSE edr_hosts.ip_json END,
                os = CASE WHEN excluded.os != '' THEN excluded.os ELSE edr_hosts.os END,
                last_seen_at = excluded.last_seen_at
            """,
            (
                asset_id,
                int(server_id or 0),
                server_name or "",
                name,
                fqdn,
                json.dumps([str(x) for x in ips], ensure_ascii=False),
                os_name,
                now,
            ),
        )


def _row_to_match(r) -> Dict[str, Any]:
    return {
        "asset_id": r["asset_id"],
        "name": r["name"],
        "fqdn": r["fqdn"],
        "ip": json.loads(r["ip_json"] or "[]"),
        "os": r["os"],
        "edr_server_id": r["edr_server_id"],
        "edr_server_name": r["edr_server_name"],
        "candidates": [r["asset_id"]],
        "is_victim": False,
        "is_attacker": False,
        "matched": True,
        "asset_type": "host",
    }


def resolve_host_tokens(conn, tokens: List[str], limit_per_token: int = 3) -> Dict[str, List[Dict[str, Any]]]:
    """Матчинг свободных токенов хостов (SIEM) по реестру edr_hosts.

    Токен может быть именем хоста, FQDN или IP. Возвращает
    {токен: [совпадения в виде нормализованных активов]}.
    """
    out: Dict[str, List[Dict[str, Any]]] = {}
    for tok in tokens:
        t = (tok or "").strip().lower()
        if not t:
            continue
        rows = conn.execute(
            """
            SELECT asset_id, edr_server_id, edr_server_name, name, fqdn, ip_json, os
            FROM edr_hosts
            WHERE lower(name) = %s
               OR lower(fqdn) = %s
               OR lower(fqdn) LIKE %s
               OR lower(ip_json) LIKE %s
            ORDER BY last_seen_at DESC
            LIMIT %s
            """,
            (t, t, t + ".%", f'%"{t}"%', limit_per_token),
        ).fetchall()
        out[tok] = [_row_to_match(r) for r in rows]
    return out


def search_edr_registry(conn, q: str, limit: int = 50) -> List[Dict[str, Any]]:
    """Поиск хостов в реестре (для ручной изоляции): name/fqdn/ip, LIKE."""
    t = (q or "").strip().lower()
    if not t:
        return []
    rows = conn.execute(
        """
        SELECT asset_id, edr_server_id, edr_server_name, name, fqdn, ip_json, os
        FROM edr_hosts
        WHERE lower(name) LIKE %s
           OR lower(fqdn) LIKE %s
           OR lower(ip_json) LIKE %s
        ORDER BY last_seen_at DESC
        LIMIT %s
        """,
        (f"%{t}%", f"%{t}%", f"%{t}%", limit),
    ).fetchall()
    return [_row_to_match(r) for r in rows]


# --- Сбор целей изоляции из вердикта ---


def verdict_isolation_targets(
    assets: List[Dict[str, Any]],
    hosts: List[Dict[str, Any]],
    wanted_asset_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Цели изоляции для вердикта: активы EDR + зарезолвленные SIEM-хосты.

    Отбрасываются записи без asset_id (нерезолвленные) и не-хостовые активы
    (Type=user). wanted_asset_ids — необязательный фильтр «изолировать только
    выбранные» (иначе — все доступные).
    """
    wanted = {str(x).strip() for x in (wanted_asset_ids or []) if str(x).strip()}
    targets: List[Dict[str, Any]] = []
    seen_ids = set()
    for entry in list(assets or []) + list(hosts or []):
        if not isinstance(entry, dict):
            continue
        if str(entry.get("asset_type") or "host").lower() != "host":
            continue
        asset_id = str(entry.get("asset_id") or "").strip()
        if not asset_id:
            continue  # SIEM-хост не резолвится — не цель
        if wanted and asset_id not in wanted:
            continue
        if asset_id in seen_ids:
            continue
        seen_ids.add(asset_id)
        targets.append(entry)
    return targets


def group_targets_by_server(targets: List[Dict[str, Any]]) -> Dict[int, List[Dict[str, Any]]]:
    """Группировка целей по EDR-серверу (свой токен/tenant у каждого)."""
    groups: Dict[int, List[Dict[str, Any]]] = {}
    for t in targets:
        sid = int(t.get("edr_server_id") or 0)
        groups.setdefault(sid, []).append(t)
    return groups