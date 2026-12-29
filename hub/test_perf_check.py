#!/usr/bin/env python3
"""Нагрузочный smoke-тест soc-hub: 10 параллельных prepare-запросов + UI-пробы."""

import argparse
import concurrent.futures
import os
import statistics
import sys
import time
import urllib3
from typing import Dict, List, Tuple

import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _timed(session: requests.Session, method: str, url: str, **kwargs) -> Tuple[int, float, str]:
    t0 = time.perf_counter()
    try:
        resp = session.request(method, url, verify=False, timeout=30, **kwargs)
        ms = (time.perf_counter() - t0) * 1000.0
        return resp.status_code, ms, (resp.text[:160] if not resp.ok else "")
    except Exception as e:
        return 0, (time.perf_counter() - t0) * 1000.0, str(e)[:160]


def _worker_prepare(base_url: str, api_key: str, idx: int) -> Tuple[int, float, str]:
    payload = {
        "source": "SIEM",
        "server_name": "perf-test",
        "inc_key": f"PERF-{idx}",
        "title": f"Perf check synthetic incident #{idx}",
        "rule_name": "PerfCheckRule",
        "text": (
            f"Host WS-PERF-{idx:02d}.corp.local IP 10.20.{idx}.15 "
            f"user CORP\\perfuser{idx} mail perf{idx}@corp.local "
            f"SID S-1-5-21-1111111111-2222222222-3333333333-{1000 + idx}"
        ),
        "events_count": 3,
    }
    return _timed(
        requests.Session(),
        "POST",
        f"{base_url}/api/v1/internal/verdict/prepare",
        headers={"X-API-Key": api_key},
        json=payload,
    )


def _ui_probe(base_url: str, cookie: str, orig_siem: bool, label: str) -> Tuple[str, int, float, str]:
    s = requests.Session()
    s.cookies.set("soc_session", cookie)
    if label == "GET /api/v1/modules":
        code, ms, err = _timed(s, "GET", f"{base_url}/api/v1/modules")
    elif label == "GET /api/v1/verdicts":
        code, ms, err = _timed(s, "GET", f"{base_url}/api/v1/verdicts?limit=100")
    else:
        code, ms, err = _timed(
            s,
            "POST",
            f"{base_url}/api/v1/modules/siem/toggle",
            json={"enabled": orig_siem, "reset_savepoint": False},
        )
    return label, code, ms, err


def _login_session(base_url: str, username: str, password: str) -> str:
    s = requests.Session()
    r = s.post(
        f"{base_url}/api/v1/auth/login",
        json={"username": username, "password": password},
        verify=False,
        timeout=15,
    )
    if not r.ok:
        raise RuntimeError(f"Login failed HTTP {r.status_code}: {r.text[:200]}")
    if r.json().get("requires_totp"):
        raise RuntimeError("TOTP enabled on account; pass --session-cookie instead.")
    tok = s.cookies.get("soc_session")
    if not tok:
        raise RuntimeError("No soc_session cookie returned on login")
    return tok


def main() -> int:
    ap = argparse.ArgumentParser(description="SOC AI Hub concurrent load/latency check")
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--api-key", default=os.getenv("HUB_API_KEY", ""))
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--username", default=os.getenv("ADMIN_USERNAME", "admin"))
    ap.add_argument("--password", default=os.getenv("ADMIN_PASSWORD", ""))
    ap.add_argument("--session-cookie", default="")
    args = ap.parse_args()

    base = args.base_url.rstrip("/")
    if not args.api_key:
        print("ERROR: specify --api-key or HUB_API_KEY env", file=sys.stderr)
        return 1
    cookie = args.session_cookie or _login_session(base, args.username, args.password)

    s_init = requests.Session()
    s_init.cookies.set("soc_session", cookie)
    m_resp = s_init.get(f"{base}/api/v1/modules", verify=False, timeout=15)
    m_resp.raise_for_status()
    orig_siem = next((bool(m.get("enabled", True)) for m in m_resp.json() if m.get("id") == "siem"), True)

    print(f"[perf] Target: {base} | workers={args.workers} | orig_siem_enabled={orig_siem}")
    worker_res: List[Tuple[int, float, str]] = []
    ui_res: Dict[str, List[Tuple[int, float, str]]] = {
        "GET /api/v1/modules": [],
        "GET /api/v1/verdicts": [],
        "POST /api/v1/modules/siem/toggle": [],
    }

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers + 6) as pool:
        wfuts = [pool.submit(_worker_prepare, base, args.api_key, i) for i in range(args.workers)]
        ufuts = [pool.submit(_ui_probe, base, cookie, orig_siem, lbl) for _ in range(3) for lbl in ui_res]
        for f in concurrent.futures.as_completed(wfuts):
            worker_res.append(f.result())
        for f in concurrent.futures.as_completed(ufuts):
            lbl, code, ms, err = f.result()
            ui_res[lbl].append((code, ms, err))
    wall_ms = (time.perf_counter() - t0) * 1000.0

    wt = [m for _c, m, _e in worker_res]
    wok = sum(1 for c, _m, _e in worker_res if c == 200)
    print(f"\n[perf] Worker prepare: {wok}/{len(worker_res)} OK | wall={wall_ms:.1f} ms | min={min(wt):.1f} avg={statistics.mean(wt):.1f} max={max(wt):.1f} ms")
    for c, _m, err in worker_res:
        if c != 200:
            print(f"  ERR status={c}: {err}")

    all_ok = wok == len(worker_res)
    print("\n[perf] Concurrent UI endpoints:")
    for lbl, rows in ui_res.items():
        ok = sum(1 for c, _m, _e in rows if c == 200)
        ts = [m for _c, m, _e in rows]
        all_ok = all_ok and (ok == len(rows))
        print(f"  - {lbl:34s} | {ok}/{len(rows)} OK | min={min(ts):.1f} avg={statistics.mean(ts):.1f} max={max(ts):.1f} ms")
        for c, _m, err in rows:
            if c != 200:
                print(f"      ERR status={c}: {err}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
