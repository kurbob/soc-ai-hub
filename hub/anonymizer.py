import os
import re
import ssl
import json
import uuid
import bisect
import logging
import datetime
import threading
import time
import ipaddress
from typing import Optional, List, Dict, Any, Tuple, Callable

import db

try:
    import ldap3
    from ldap3 import Server, Connection, ALL, SUBTREE, Tls
    HAS_LDAP3 = True
except ImportError:
    HAS_LDAP3 = False

logger = logging.getLogger("soc-hub.anonymizer")

DEFAULT_EXCLUSIONS = [
    "system",
    "local service",
    "network service",
    "nt authority",
    "builtin",
    "administrator",
    "administrators",
    "guest",
    "krbtgt",
    "defaultaccount",
    "wdagutilityaccount",
    "nobody",
    "root",
    "everyone",
    "authenticated users",
    "domain admins",
    "domain users",
    "enterprise admins",
    "schema admins",
    "localhost",
    "public",
    "default",
    "all users",
    "programdata",
    "windows",
    "system32",
    "syswow64",
    "powershell.exe",
    "cmd.exe",
    "explorer.exe",
    "lsass.exe",
    "svchost.exe",
    "services.exe",
    "winlogon.exe",
    "csrss.exe",
    "conhost.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "taskhostw.exe",
    "spoolsv.exe",
]

INTERNAL_IPV4_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
]

SKIP_IPV4_NETS = [
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
]

IPV4_CIDR_RE = re.compile(
    r"(?<![0-9.])((?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d))(?:/(3[0-2]|[12]?\d))?(?![0-9.])"
)

IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4})(?![0-9a-fA-F:])"
)

MAC_RE = re.compile(
    r"(?<![0-9a-fA-F:-])([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})(?![0-9a-fA-F:-])"
)

SID_RE = re.compile(
    r"\b(S-1-5-21-\d+-\d+-\d+)(?:-(\d+))?\b",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(
    r"(?<![\w.-])([a-zA-Z0-9._%+-]{2,64})@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})(?![\w.-])"
)


KNOWN_SPN_CLASSES = {
    "host", "http", "https", "mssqlsvc", "ldap", "gc", "cifs", "termsrv",
    "restrictedkrbhost", "wsman", "dns", "krbtgt", "exchangemdb", "exchangerfr",
    "exchangeab", "smtp", "imap", "pop", "ftp", "nfs", "rpc", "tapinego",
    "afpserver", "vnc", "cmrcservice", "dfsr", "ntfrs", "winrm", "spooler",
    "kadmin", "iscsi", "postgres", "mongod", "oracle", "vmrc", "hyper-v", "scvmm",
}

SPN_RE = re.compile(
    r"(?<![:/\w\\.-])([a-zA-Z][a-zA-Z0-9_.-]{1,40})/([a-zA-Z0-9._-]+)(?::([a-zA-Z0-9._$-]{1,40}))?(?:/([a-zA-Z0-9._-]+))?(?![\w./-])"
)

DOMAIN_USER_RE = re.compile(
    r"(?<![\w\\.-])([a-zA-Z0-9_-]{2,32})\\([a-zA-Z0-9._$-]{2,64})(?![\w\\.-])"
)

WIN_PROFILE_RE = re.compile(
    r"([a-zA-Z]:\\Users\\)([^\\/:*?\"<>|\r\n]+)",
    re.IGNORECASE,
)

LINUX_HOME_RE = re.compile(
    r"(/home/)([a-zA-Z0-9._-]+)",
)

# v15.4-hotfix: класс «плотных» символов из lookaround'ов словарного паттерна
# (?<![\wа-яА-ЯёЁ-]) ... (?![\wа-яА-ЯёЁ-])
_TIGHT_RE = re.compile(r"[\wа-яА-ЯёЁ-]")
_TIGHT_HEAD_RE = re.compile(r"[\wа-яА-ЯёЁ-]+")


class _DictScanIndex:
    """Токен-индекс fwd-словаря O(tokens) вместо O(chars x len(lengths)).

    Ключи словаря разбиваются на три корзины по первому «плотному» токену
    (последовательность символов из [\\wа-яА-ЯёЁ-]):
      - single_keys: однотокенные ключи (95%+ словаря AD: user/host/server/
        domain_netbios/group) — проверяются ОДНИМ hash-lookup за токен;
      - multi_by_head: многотокенные ключи, начинающиеся с плотного токена
        (FQDN, ФИО, e-mail, SPN) — проверяются только при совпадении первого
        токена;
      - special_by_first: ключи, начинающиеся с неплотного символа (+7..., (...).

    Семантика совпадает с (?<![\\wа-яА-ЯёЁ-])(k1|...|kN)(?![\\wа-яА-ЯёЁ-]):
    обход слева направо, в каждой допустимой позиции выбирается самый длинный
    совпавший ключ с валидными границами, матчи непересекающиеся.
    """

    __slots__ = ("single_keys", "multi_by_head", "special_by_first", "run_re")

    def __init__(self, keys):
        single_keys = set()
        multi_tmp: Dict[str, List[str]] = {}
        special_tmp: Dict[str, List[str]] = {}
        for k in keys:
            kl = k.lower()
            if len(kl) < 2:
                continue
            m = _TIGHT_HEAD_RE.match(kl)
            if m is None:
                special_tmp.setdefault(kl[0], []).append(kl)
            elif m.end() == len(kl):
                single_keys.add(kl)
            else:
                multi_tmp.setdefault(m.group(0), []).append(kl)

        self.single_keys = single_keys
        self.multi_by_head = {
            h: sorted(set(ls), key=len, reverse=True) for h, ls in multi_tmp.items()
        }
        self.special_by_first = {
            c: sorted(set(ls), key=len, reverse=True) for c, ls in special_tmp.items()
        }
        if self.special_by_first:
            sp_chars = "".join(re.escape(c) for c in sorted(self.special_by_first.keys()))
            self.run_re = re.compile(r"[\wа-яА-ЯёЁ-]+|[" + sp_chars + r"]", re.IGNORECASE)
        else:
            self.run_re = _TIGHT_HEAD_RE


def _iter_dict_matches(text: str, index: _DictScanIndex, fwd: Dict[str, Any]):
    """Генератор (st, en, matched_str) за один C-проход токенизации."""
    n = len(text)
    tl = text.lower()
    use_tl = len(tl) == n  # str.lower() не всегда 1:1 по длине (U+0130 и т.п.)
    scan_src = tl if use_tl else text
    single_keys = index.single_keys
    multi_by_head = index.multi_by_head
    special_by_first = index.special_by_first
    has_special = bool(special_by_first)
    tight_match = _TIGHT_RE.match

    last_end = -1
    prev_tight_end = -1
    for m in index.run_re.finditer(scan_src):
        st, en = m.span()
        if st < last_end:
            continue
        if has_special and en - st == 1:
            c0 = scan_src[st] if use_tl else scan_src[st].lower()
            candidates = special_by_first.get(c0)
            if candidates is not None:
                if st == prev_tight_end:
                    continue
                for cand in candidates:
                    lc = len(cand)
                    if n - st < lc:
                        continue
                    en2 = st + lc
                    if en2 < n and tight_match(scan_src[en2]):
                        continue
                    if use_tl:
                        if not tl.startswith(cand, st):
                            continue
                    elif text[st:en2].lower() != cand:
                        continue
                    if cand in fwd:
                        yield (st, en2, text[st:en2])
                        last_end = en2
                        break
                continue

        prev_tight_end = en
        tok = scan_src[st:en] if use_tl else scan_src[st:en].lower()

        multi = multi_by_head.get(tok)
        if multi is not None:
            matched = False
            for cand in multi:
                lc = len(cand)
                if n - st < lc:
                    continue
                en2 = st + lc
                if en2 < n and tight_match(scan_src[en2]):
                    continue
                if use_tl:
                    if not tl.startswith(cand, st):
                        continue
                elif text[st:en2].lower() != cand:
                    continue
                if cand in fwd:
                    yield (st, en2, text[st:en2])
                    last_end = en2
                    matched = True
                    break
            if matched:
                continue

        if tok in single_keys and tok in fwd:
            yield (st, en, text[st:en])
            last_end = en


def _parse_bool(val: Any) -> bool:
    return str(val).strip().lower() in ("true", "1", "yes", "y")


def _extract_sid_str(raw_sid: Any) -> str:
    if not raw_sid:
        return ""
    if isinstance(raw_sid, str):
        return raw_sid.strip()
    if isinstance(raw_sid, bytes) and len(raw_sid) >= 8:
        try:
            rev = raw_sid[0]
            sub_cnt = raw_sid[1]
            id_auth = int.from_bytes(raw_sid[2:8], "big")
            subs = []
            for i in range(sub_cnt):
                off = 8 + i * 4
                if off + 4 <= len(raw_sid):
                    subs.append(str(int.from_bytes(raw_sid[off : off + 4], "little")))
            return f"S-{rev}-{id_auth}-" + "-".join(subs)
        except Exception:
            return ""
    return str(raw_sid).strip()


class AnonymizerEngine:
    def __init__(self, db_path: str = ""):
        self._lock = threading.RLock()
        self._forward_dict: Dict[str, Tuple[str, str, str]] = {}
        self._reverse_dict: Dict[str, str] = {}
        # v15.4-hotfix: вместо гигантской альтернативы _compiled_dict_re —
        # линейный индекс _DictScanIndex (см. его докстринг: инцидент prepare)
        self._dict_scan_index: Optional[_DictScanIndex] = None
        self._compiled_rev_re: Optional[re.Pattern] = None
        self._rev_dirty: bool = True
        self._exclusions: set = set(DEFAULT_EXCLUSIONS)
        # v14.8: кэш словаря загружается в фоне (startup_background_init)
        # или лениво при первом обращении.
        self._cache_loaded: bool = False
        self._cache_load_lock = threading.Lock()
        self._ad_sync_running = False
        self._init_defaults()

    def init_audit_storage(self):
        """Совместимый no-op: таблица llm_audit_log живёт в общей БД PostgreSQL."""
        return

    def _init_defaults(self):
        defaults = {
            "anon_enabled": "False",
            "anon_fail_closed": "True",
            "anon_mask_ad": "True",
            "anon_mask_ip": "True",
            "anon_ip_scope": "private",
            "anon_mask_ipv6": "True",
            "anon_mask_mac": "True",
            "anon_mask_sid": "True",
            "anon_mask_email": "True",
            "anon_mask_domain_user": "True",
            "anon_mask_spn": "True",
            "anon_mask_paths": "True",
            "anon_audit_limit": "50",
            "anon_store_original": "True",
            "anon_exclusions": "\n".join(DEFAULT_EXCLUSIONS),
            "ad_enabled": "False",
            "ad_server": "",
            "ad_port": "389",
            "ad_use_ssl": "False",
            "ad_start_tls": "False",
            "ad_verify_ssl": "False",
            "ad_bind_dn": "",
            "ad_bind_password": "",
            "ad_base_dn": "",
            "ad_sync_groups": "False",
            "ad_sync_interval_hours": "6",
            "ad_last_sync_at": "",
            "ad_last_sync_status": "Синхронизация еще не выполнялась",
            "ad_last_sync_stats": "{}",
            "ad_next_retry_at": "",
        }
        with db.get_conn() as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO app_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING",
                    [(k, str(v)) for k, v in defaults.items()],
                )

    def _get_settings(self) -> Dict[str, str]:
        with db.get_conn() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        return {r["key"]: r["value"] for r in rows}

    def ensure_cache_loaded(self):
        """v14.8: потокобезопасная ленивая загрузка кэша словаря анонимайзера
        (вместо import-time загрузки, блокировавшей бинд порта Uvicorn)."""
        if self._cache_loaded:
            return
        with self._cache_load_lock:
            if not self._cache_loaded:
                self.reload_cache()

    def reload_cache(self):
        # v14.8: валидация исключений и чтение словаря — БЕЗ удержания _lock
        # (раньше гигантский SELECT + компиляция regex держали лок на весь
        # reload, блокируя anonymize/deanonymize на минуты). Атомарная замена
        # ссылок и компиляция forward-regex — под коротким локом.
        with db.get_conn() as conn:
            s_rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
            s = {r["key"]: r["value"] for r in s_rows}
            raw_excl = s.get("anon_exclusions", "")
            excl_set = set(DEFAULT_EXCLUSIONS)
            for line in raw_excl.splitlines():
                w = line.strip().lower()
                if w:
                    excl_set.add(w)

            rows = conn.execute(
                "SELECT category, original_norm, original_display, pseudonym, source_info FROM anon_mappings"
            ).fetchall()
            custom_rows = conn.execute(
                "SELECT original_text, pseudonym, category FROM anon_custom_rules WHERE enabled = 1"
            ).fetchall()

            fwd: Dict[str, Tuple[str, str, str]] = {}
            rev: Dict[str, str] = {}

            for r in rows:
                cat = r["category"]
                orig_norm = r["original_norm"]
                orig_disp = r["original_display"]
                pseudo = r["pseudonym"]
                rev[pseudo.lower()] = orig_disp
                if cat in (
                    "domain_dns",
                    "domain_netbios",
                    "host",
                    "server",
                    "fqdn",
                    "user",
                    "person",
                    "phone",
                    "group",
                    "term",
                    "sid_domain",
                ):
                    if orig_norm not in excl_set and len(orig_norm) >= 2:
                        fwd[orig_norm] = (orig_disp, pseudo, cat)

            for cr in custom_rows:
                orig = cr["original_text"].strip()
                if not orig:
                    continue
                norm = orig.lower()
                pseudo = (cr["pseudonym"] or "").strip()
                if not pseudo:
                    with self._lock:
                        pseudo = self._get_or_create_mapping_in_conn(
                            conn, cr["category"] or "term", norm, orig, "term", source_info="CUSTOM"
                        )
                fwd[norm] = (orig, pseudo, cr["category"] or "term")
                rev[pseudo.lower()] = orig

        # v15.4-hotfix: индекс вместо гигантской альтернативы — сборка O(sum(len(k)))
        # и без блокировки _lock (как и прежний re.compile); скан family 9 теперь
        # O(text) при любом размере словаря (инцидент prepare-таймаутов).
        new_index: Optional[_DictScanIndex] = None
        if fwd:
            new_index = _DictScanIndex(fwd.keys())
        with self._lock:
            self._exclusions = excl_set
            self._forward_dict = fwd
            self._reverse_dict = rev
            self._dict_scan_index = new_index
            self._compiled_rev_re = None
            self._rev_dirty = True
            self._cache_loaded = True

    def _alloc_seq_range_in_conn(self, conn, category: str, count: int) -> int:
        """O(1) резервирование диапазона [start, start + count) через anon_counters.

        Вызывается под pg_advisory_xact_lock(ANON_MAPPING_ADVISORY_LOCK_KEY).
        При первом обращении к категории инициализируется из COUNT(*)+1 один раз.
        """
        if count <= 0:
            return 1
        row = conn.execute(
            "SELECT next_seq FROM anon_counters WHERE category = %s FOR UPDATE",
            (category,),
        ).fetchone()
        if row is None:
            cnt_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM anon_mappings WHERE category = %s",
                (category,),
            ).fetchone()
            start = int(cnt_row["cnt"]) + 1
            conn.execute(
                """
                INSERT INTO anon_counters (category, next_seq)
                VALUES (%s, %s)
                ON CONFLICT (category) DO UPDATE
                    SET next_seq = GREATEST(anon_counters.next_seq, EXCLUDED.next_seq)
                """,
                (category, start + count),
            )
            return start
        start = int(row["next_seq"])
        conn.execute(
            "UPDATE anon_counters SET next_seq = %s WHERE category = %s",
            (start + count, category),
        )
        return start

    def _next_seq_in_conn(self, conn, category: str) -> int:
        return self._alloc_seq_range_in_conn(conn, category, 1)

    def _format_pseudonym(self, prefix: str, seq: int) -> str:
        if prefix == "zone":
            return f"zone-{seq:04d}.example"
        if prefix == "ntdom":
            return f"ntdom-{seq:04d}"
        if prefix == "srv":
            return f"srv-{seq:04d}"
        if prefix == "host":
            return f"host-{seq:04d}"
        if prefix == "user":
            return f"user-{seq:04d}"
        if prefix == "person":
            return f"person-{seq:04d}"
        if prefix == "phone":
            return f"phone-{seq:04d}"
        if prefix == "grp":
            return f"grp-{seq:04d}"
        if prefix == "ipv6":
            return f"2001:db8::{seq:x}"
        if prefix == "mac":
            b1 = (seq >> 16) & 0xFF
            b2 = (seq >> 8) & 0xFF
            b3 = seq & 0xFF
            return f"02:00:00:{b1:02x}:{b2:02x}:{b3:02x}"
        if prefix == "sid_domain":
            return f"S-1-5-21-1000000000-1000000000-{1000000000 + seq}"
        return f"{prefix}-{seq:04d}"

    def _get_or_create_mapping_in_conn(
        self,
        conn,
        category: str,
        original_norm: str,
        original_display: str,
        prefix: str,
        source_info: str = "ALGO",
        collect_rev: Optional[Dict[str, str]] = None,
    ) -> str:
        # Быстрый SELECT без advisory lock
        row = conn.execute(
            "SELECT pseudonym FROM anon_mappings WHERE category = %s AND original_norm = %s",
            (category, original_norm),
        ).fetchone()
        if row:
            return row["pseudonym"]

        # Короткий транзакционный advisory lock: исключает выдачу одного и того же
        # seq/pseudonym разным original_norm при параллельной работе воркеров.
        conn.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (db.ANON_MAPPING_ADVISORY_LOCK_KEY,),
        )
        row = conn.execute(
            "SELECT pseudonym FROM anon_mappings WHERE category = %s AND original_norm = %s",
            (category, original_norm),
        ).fetchone()
        if row:
            return row["pseudonym"]

        seq = self._next_seq_in_conn(conn, category)
        pseudo = self._format_pseudonym(prefix, seq)
        while conn.execute(
            "SELECT 1 FROM anon_mappings WHERE pseudonym = %s LIMIT 1", (pseudo,)
        ).fetchone():
            seq += 1
            pseudo = self._format_pseudonym(prefix, seq)

        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        ins_row = conn.execute(
            """
            INSERT INTO anon_mappings (category, original_norm, original_display, pseudonym, source_info, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON CONFLICT (category, original_norm) DO NOTHING
            RETURNING pseudonym
            """,
            (category, original_norm, original_display, pseudo, source_info, now),
        ).fetchone()
        if ins_row is None:
            row = conn.execute(
                "SELECT pseudonym FROM anon_mappings WHERE category = %s AND original_norm = %s",
                (category, original_norm),
            ).fetchone()
            winner = row["pseudonym"] if row else pseudo
        else:
            winner = ins_row["pseudonym"]

        if collect_rev is not None:
            collect_rev[winner.lower()] = original_display
        else:
            self._reverse_dict[winner.lower()] = original_display
            self._rev_dirty = True
        return winner

    def _map_ipv4_with_subnet(
        self,
        conn,
        ip_str: str,
        cidr_suffix: Optional[str] = None,
        collect_rev: Optional[Dict[str, str]] = None,
    ) -> str:
        parts = ip_str.split(".")
        subnet_prefix = ".".join(parts[:3])
        last_octet = int(parts[3])

        sub_row = conn.execute(
            "SELECT pseudonym FROM anon_mappings WHERE category = 'subnet24' AND original_norm = %s",
            (subnet_prefix,),
        ).fetchone()
        if sub_row:
            fake_prefix = sub_row["pseudonym"]
        else:
            conn.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (db.ANON_MAPPING_ADVISORY_LOCK_KEY,),
            )
            sub_row = conn.execute(
                "SELECT pseudonym FROM anon_mappings WHERE category = 'subnet24' AND original_norm = %s",
                (subnet_prefix,),
            ).fetchone()
            if sub_row:
                fake_prefix = sub_row["pseudonym"]
            else:
                seq = self._next_seq_in_conn(conn, "subnet24")
                second_octet = 18 + ((seq // 256) % 2)
                third_octet = seq % 256
                fake_prefix = f"198.{second_octet}.{third_octet}"
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                ins_sub = conn.execute(
                    """
                    INSERT INTO anon_mappings (category, original_norm, original_display, pseudonym, source_info, created_at)
                    VALUES ('subnet24', %s, %s, %s, 'ALGO', %s)
                    ON CONFLICT (category, original_norm) DO NOTHING
                    RETURNING pseudonym
                    """,
                    (subnet_prefix, f"{subnet_prefix}.0/24", fake_prefix, now),
                ).fetchone()
                if ins_sub is None:
                    sub_row = conn.execute(
                        "SELECT pseudonym FROM anon_mappings WHERE category = 'subnet24' AND original_norm = %s",
                        (subnet_prefix,),
                    ).fetchone()
                    if sub_row:
                        fake_prefix = sub_row["pseudonym"]

        fake_ip = f"{fake_prefix}.{last_octet}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn.execute(
            """
            INSERT INTO anon_mappings (category, original_norm, original_display, pseudonym, source_info, created_at)
            VALUES ('ipv4', %s, %s, %s, 'ALGO', %s)
            ON CONFLICT (category, original_norm) DO NOTHING
            """,
            (ip_str, ip_str, fake_ip, now),
        )
        if collect_rev is not None:
            collect_rev[fake_ip.lower()] = ip_str
        else:
            self._reverse_dict[fake_ip.lower()] = ip_str
            self._rev_dirty = True

        if cidr_suffix is not None:
            full_orig = f"{ip_str}/{cidr_suffix}"
            full_fake = f"{fake_ip}/{cidr_suffix}"
            if collect_rev is not None:
                collect_rev[full_fake.lower()] = full_orig
            else:
                self._reverse_dict[full_fake.lower()] = full_orig
                self._rev_dirty = True
            return full_fake
        return fake_ip

    def _is_target_ipv4(self, ip_str: str, scope: str) -> bool:
        try:
            ip = ipaddress.ip_address(ip_str)
            if ip.version != 4:
                return False
            if any(ip in net for net in SKIP_IPV4_NETS):
                return False
            if scope == "all":
                return True
            return any(ip in net for net in INTERNAL_IPV4_NETS)
        except ValueError:
            return False

    def _anonymize_spn_host_or_domain(
        self,
        conn,
        raw_target: str,
        is_krbtgt: bool = False,
        collect_rev: Optional[Dict[str, str]] = None,
    ) -> str:
        # v15.4: collect_rev — см. _get_or_create_mapping_in_conn
        t_clean = raw_target.strip()
        if not t_clean:
            return t_clean

        if IPV4_CIDR_RE.fullmatch(t_clean):
            return self._map_ipv4_with_subnet(conn, t_clean, None, collect_rev=collect_rev)

        existing = self._forward_dict.get(t_clean.lower())
        if existing:
            return existing[1]

        if "." in t_clean:
            if is_krbtgt:
                return self._get_or_create_mapping_in_conn(
                    conn, "domain_dns", t_clean.lower(), t_clean, "zone", "ALGO", collect_rev=collect_rev
                )
            host_part, dom_part = t_clean.split(".", 1)
            h_entry = self._forward_dict.get(host_part.lower())
            if h_entry:
                fake_host = h_entry[1]
            elif host_part.lower() in self._exclusions:
                fake_host = host_part
            else:
                fake_host = self._get_or_create_mapping_in_conn(
                    conn, "host", host_part.lower(), host_part, "host", "ALGO", collect_rev=collect_rev
                )

            d_entry = self._forward_dict.get(dom_part.lower())
            if d_entry:
                fake_dom = d_entry[1]
            elif dom_part.lower() in self._exclusions:
                fake_dom = dom_part
            else:
                fake_dom = self._get_or_create_mapping_in_conn(
                    conn, "domain_dns", dom_part.lower(), dom_part, "zone", "ALGO", collect_rev=collect_rev
                )

            fake_fqdn = f"{fake_host}.{fake_dom}"
            if collect_rev is not None:
                collect_rev[fake_fqdn.lower()] = t_clean
            else:
                self._reverse_dict[fake_fqdn.lower()] = t_clean
                self._rev_dirty = True
            return fake_fqdn

        if t_clean.lower() in self._exclusions:
            return t_clean
        if is_krbtgt:
            return self._get_or_create_mapping_in_conn(
                conn, "domain_netbios", t_clean.lower(), t_clean, "ntdom", "ALGO", collect_rev=collect_rev
            )
        return self._get_or_create_mapping_in_conn(
            conn, "host", t_clean.lower(), t_clean, "host", "ALGO", collect_rev=collect_rev
        )

    def _select_existing_mappings(
        self, conn, pairs: List[Tuple[str, str]], chunk_size: int = 1000
    ) -> Dict[Tuple[str, str], str]:
        """Пакетный SELECT существующих (category, original_norm) -> pseudonym."""
        found: Dict[Tuple[str, str], str] = {}
        for i in range(0, len(pairs), chunk_size):
            chunk = pairs[i : i + chunk_size]
            values_sql = ",".join("(%s, %s)" for _ in chunk)
            params = [x for pair in chunk for x in pair]
            rows = conn.execute(
                f"""
                SELECT m.category, m.original_norm, m.pseudonym
                FROM anon_mappings m
                JOIN (VALUES {values_sql}) AS v(category, original_norm)
                  ON m.category = v.category AND m.original_norm = v.original_norm
                """,
                params,
            ).fetchall()
            for r in rows:
                found[(r["category"], r["original_norm"])] = r["pseudonym"]
        return found

    def _batch_resolve_pending(
        self,
        conn,
        pending: List[Tuple[str, str, str, str]],
        mapping_cache: Dict[Tuple[str, str], Any],
        rev_updates: Dict[str, str],
        now: str,
        missing_sentinel: Any,
        chunk_size: int = 1000,
    ) -> None:
        """Пакетный резолв новых псевдонимов в PostgreSQL (см. pg_advisory_xact_lock + ON CONFLICT)."""
        pairs = [(p[0], p[1]) for p in pending]
        existing = self._select_existing_mappings(conn, pairs, chunk_size=chunk_size)
        mapping_cache.update(existing)

        to_create = [p for p in pending if (p[0], p[1]) not in mapping_cache]
        if not to_create:
            return

        # Короткий транзакционный lock только когда реально нужно вставить новые ключи
        conn.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (db.ANON_MAPPING_ADVISORY_LOCK_KEY,),
        )

        # Перечитываем только отсутствовавшие — соседний воркер мог успеть вставить
        recheck = self._select_existing_mappings(
            conn, [(p[0], p[1]) for p in to_create], chunk_size=chunk_size
        )
        mapping_cache.update(recheck)
        to_create = [p for p in to_create if (p[0], p[1]) not in mapping_cache]
        if not to_create:
            return

        # O(1) выделение базовых seq через anon_counters вместо полного COUNT(*)
        needed_by_cat: Dict[str, int] = {}
        for cat, _norm, _disp, _pref in to_create:
            needed_by_cat[cat] = needed_by_cat.get(cat, 0) + 1
        seq_by_cat: Dict[str, int] = {
            cat: self._alloc_seq_range_in_conn(conn, cat, cnt)
            for cat, cnt in needed_by_cat.items()
        }

        assigned: List[Tuple[str, str, str, str]] = []
        for cat, norm, disp, pref in to_create:
            cur = seq_by_cat.get(cat, 1)
            pseudo = self._format_pseudonym(pref, cur)
            seq_by_cat[cat] = cur + 1
            assigned.append((cat, norm, disp, pseudo))

        # Батч-проверка коллизий псевдонимов в БД через ANY(%s)
        pref_by_key = {(p[0], p[1]): p[3] for p in to_create}
        for _ in range(5):
            cand_pseudos = [a[3] for a in assigned]
            busy_rows = conn.execute(
                "SELECT pseudonym FROM anon_mappings WHERE pseudonym = ANY(%s)",
                (cand_pseudos,),
            ).fetchall()
            busy = {r["pseudonym"] for r in busy_rows}
            if not any(a[3] in busy for a in assigned):
                break
            new_assigned: List[Tuple[str, str, str, str]] = []
            seen_now: set = set()
            for cat, norm, disp, pseudo in assigned:
                if pseudo in busy or pseudo in seen_now:
                    pref = pref_by_key[(cat, norm)]
                    cur = seq_by_cat.get(cat, 1)
                    pseudo = self._format_pseudonym(pref, cur)
                    while pseudo in busy or pseudo in seen_now:
                        cur += 1
                        pseudo = self._format_pseudonym(pref, cur)
                    seq_by_cat[cat] = cur + 1
                seen_now.add(pseudo)
                new_assigned.append((cat, norm, disp, pseudo))
            assigned = new_assigned

        # Пакетная вставка новых псевдонимов одним INSERT ... ON CONFLICT DO NOTHING
        inserted_map: Dict[Tuple[str, str], str] = {}
        disp_by_key = {(cat, norm): disp for cat, norm, disp, _pseudo in assigned}
        for i in range(0, len(assigned), chunk_size):
            chunk = assigned[i : i + chunk_size]
            values_sql = ",".join("(%s, %s, %s, %s, 'ALGO', %s)" for _ in chunk)
            params: List[Any] = []
            for cat, norm, disp, pseudo in chunk:
                params.extend((cat, norm, disp, pseudo, now))
            ret_rows = conn.execute(
                f"""
                INSERT INTO anon_mappings
                    (category, original_norm, original_display, pseudonym, source_info, created_at)
                VALUES {values_sql}
                ON CONFLICT (category, original_norm) DO NOTHING
                RETURNING category, original_norm, pseudonym
                """,
                params,
            ).fetchall()
            for r in ret_rows:
                k = (r["category"], r["original_norm"])
                p = r["pseudonym"]
                inserted_map[k] = p
                mapping_cache[k] = p
                rev_updates[p.lower()] = disp_by_key[k]

        conflicts = [(cat, norm) for cat, norm, _d, _p in assigned if (cat, norm) not in inserted_map]
        if conflicts:
            winners = self._select_existing_mappings(conn, conflicts, chunk_size=chunk_size)
            for k in conflicts:
                w = winners.get(k)
                if w:
                    mapping_cache[k] = w
                    rev_updates[w.lower()] = disp_by_key[k]
                else:
                    mapping_cache[k] = missing_sentinel

    def _batch_resolve_ipv4(
        self,
        conn,
        ip_list: List[str],
        ipv4_cache: Dict[str, str],
        rev_updates: Dict[str, str],
        now: str,
        chunk_size: int = 1000,
    ) -> None:
        """Пакетный резолв IPv4-адресов и их подсетей /24 в PostgreSQL."""
        uniq_ips = list(dict.fromkeys(ip_list))
        if not uniq_ips:
            return
        # 1. Быстрый батч-SELECT уже существующих ipv4 (без advisory lock)
        existing_ips = self._select_existing_mappings(
            conn, [("ipv4", ip) for ip in uniq_ips], chunk_size=chunk_size
        )
        for (_, ip), fake_ip in existing_ips.items():
            ipv4_cache[ip] = fake_ip
            rev_updates[fake_ip.lower()] = ip

        missing_ips = [ip for ip in uniq_ips if ip not in ipv4_cache]
        if not missing_ips:
            return

        # 2. Батч-SELECT существующих подсетей /24 для оставшихся IP
        prefixes_by_ip = {ip: ".".join(ip.split(".")[:3]) for ip in missing_ips}
        uniq_prefixes = list(dict.fromkeys(prefixes_by_ip.values()))
        sub_map: Dict[str, str] = {}
        existing_subs = self._select_existing_mappings(
            conn, [("subnet24", pfx) for pfx in uniq_prefixes], chunk_size=chunk_size
        )
        for (_, pfx), fake_pfx in existing_subs.items():
            sub_map[pfx] = fake_pfx

        missing_subs = [pfx for pfx in uniq_prefixes if pfx not in sub_map]
        if missing_subs:
            conn.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (db.ANON_MAPPING_ADVISORY_LOCK_KEY,),
            )
            recheck_subs = self._select_existing_mappings(
                conn, [("subnet24", pfx) for pfx in missing_subs], chunk_size=chunk_size
            )
            for (_, pfx), fake_pfx in recheck_subs.items():
                sub_map[pfx] = fake_pfx
            missing_subs = [pfx for pfx in missing_subs if pfx not in sub_map]
            if missing_subs:
                start = self._alloc_seq_range_in_conn(conn, "subnet24", len(missing_subs))
                sub_rows: List[Tuple[str, str, str, str]] = []
                for idx, pfx in enumerate(missing_subs):
                    seq = start + idx
                    second_octet = 18 + ((seq // 256) % 2)
                    third_octet = seq % 256
                    fake_pfx = f"198.{second_octet}.{third_octet}"
                    sub_rows.append((pfx, f"{pfx}.0/24", fake_pfx, now))
                for i in range(0, len(sub_rows), chunk_size):
                    chunk = sub_rows[i : i + chunk_size]
                    values_sql = ",".join("('subnet24', %s, %s, %s, 'ALGO', %s)" for _ in chunk)
                    params = [x for row in chunk for x in row]
                    ret = conn.execute(
                        f"""
                        INSERT INTO anon_mappings
                            (category, original_norm, original_display, pseudonym, source_info, created_at)
                        VALUES {values_sql}
                        ON CONFLICT (category, original_norm) DO NOTHING
                        RETURNING original_norm, pseudonym
                        """,
                        params,
                    ).fetchall()
                    for r in ret:
                        sub_map[r["original_norm"]] = r["pseudonym"]
                still_missing = [pfx for pfx in missing_subs if pfx not in sub_map]
                if still_missing:
                    winners = self._select_existing_mappings(
                        conn, [("subnet24", pfx) for pfx in still_missing], chunk_size=chunk_size
                    )
                    for (_, pfx), fake_pfx in winners.items():
                        sub_map[pfx] = fake_pfx

        # 3. Пакетная вставка новых ipv4
        new_ip_rows: List[Tuple[str, str, str, str]] = []
        for ip in missing_ips:
            pfx = prefixes_by_ip[ip]
            fake_pfx = sub_map.get(pfx)
            if not fake_pfx:
                continue
            last_octet = int(ip.split(".")[3])
            fake_ip = f"{fake_pfx}.{last_octet}"
            ipv4_cache[ip] = fake_ip
            rev_updates[fake_ip.lower()] = ip
            new_ip_rows.append((ip, ip, fake_ip, now))
        for i in range(0, len(new_ip_rows), chunk_size):
            chunk = new_ip_rows[i : i + chunk_size]
            values_sql = ",".join("('ipv4', %s, %s, %s, 'ALGO', %s)" for _ in chunk)
            params = [x for row in chunk for x in row]
            conn.execute(
                f"""
                INSERT INTO anon_mappings
                    (category, original_norm, original_display, pseudonym, source_info, created_at)
                VALUES {values_sql}
                ON CONFLICT (category, original_norm) DO NOTHING
                """,
                params,
            )

    def anonymize_text(
        self,
        text: str,
        settings: Optional[Dict[str, str]] = None,
        force_enable: bool = False,
    ) -> Tuple[str, List[Dict[str, str]], Dict[str, int]]:
        if not text:
            return text, [], {}

        s = settings if settings is not None else self._get_settings()
        if not force_enable and not _parse_bool(s.get("anon_enabled", "False")):
            return text, [], {}

        mask_ad = _parse_bool(s.get("anon_mask_ad", "True"))
        mask_ip = _parse_bool(s.get("anon_mask_ip", "True"))
        ip_scope = (s.get("anon_ip_scope") or "private").strip().lower()
        mask_ipv6 = _parse_bool(s.get("anon_mask_ipv6", "True"))
        mask_mac = _parse_bool(s.get("anon_mask_mac", "True"))
        mask_sid = _parse_bool(s.get("anon_mask_sid", "True"))
        mask_email = _parse_bool(s.get("anon_mask_email", "True"))
        mask_dom_user = _parse_bool(s.get("anon_mask_domain_user", "True"))
        mask_spn = _parse_bool(s.get("anon_mask_spn", "True"))
        mask_paths = _parse_bool(s.get("anon_mask_paths", "True"))

        # v14.8: ленивая загрузка кэша словаря — без неё mask_ad молча
        # пропускал бы AD-сущности (дыра при fail_closed)
        if not self._cache_loaded:
            self.ensure_cache_loaded()

        t_start = time.monotonic()

        # v15.4: Фаза A — regex-скан БЕЗ удержания _lock и открытой DB-транзакции.
        # До v15.4 весь скан шёл внутри `with self._lock, self._get_db() as conn:`:
        # write-транзакция, открытая первым же INSERT в anon_mappings, блокировала
        # всех остальных писателей хаба ("database is locked" у heartbeat/claim/
        # retention на промптах 200-370 КБ), а _lock сериализовал anonymize
        # соседних коллекторов на минуты. Ссылки кэша (_forward_dict/_exclusions/
        # _dict_scan_index) атомарно заменяются в reload_cache, поэтому снимок
        # под коротким локом безопасен.
        with self._lock:
            fwd = self._forward_dict
            excl = self._exclusions
            dict_matcher = self._dict_scan_index

        # Принятые span'ы (отсортированы по началу, не пересекаются) — проверка
        # перекрытий O(log n) через bisect вместо прежнего O(n^2) линейного обхода.
        accepted: List[Tuple[int, int]] = []
        accepted_starts: List[int] = []
        # Задачи DB-фазы: (мета span'а (st, en, orig, cat), resolver(conn)).
        # resolver выполняется в фазе B на thread-local соединении вызывающего
        # потока и возвращает псевдоним (либо None — span не добавлять).
        tasks: List[Tuple[Tuple[int, int, str, str], Callable[[Any], Optional[str]]]] = []
        # Локальное memo (category, norm, "") -> pseudo: убирает повторные SELECT
        # для дублирующихся сущностей в пределах одного промпта (в EDR-loge
        # одни и те же хосты/учётки повторяются десятки раз).
        memo: Dict[Tuple[str, str, str], str] = {}
        # Правки _reverse_dict копятся здесь и применяются под одним коротким
        # _lock'ом после DB-фазы (фаза B идёт без _lock).
        rev_updates: Dict[str, str] = {}
        spans: List[Tuple[int, int, str, str, str]] = []

        def overlaps(st: int, en: int) -> bool:
            # accepted отсортирован по началу и не пересекается: кандидат может
            # пересекаться только с предыдущим (по началу) или со следующим span'ом
            i = bisect.bisect_left(accepted_starts, st)
            if i > 0 and accepted[i - 1][1] > st:
                return True
            if i < len(accepted_starts) and accepted_starts[i] < en:
                return True
            return False

        def add_accepted(st: int, en: int) -> None:
            # v15.4-hotfix: bisect.insort_right() возвращает None (вставляет на
            # месте) — индекс вставки нужно получать bisect.bisect_right() и
            # вставлять в оба списка на одной позиции. Прежний код давал
            # TypeError ('NoneType' object cannot be interpreted as an integer)
            # на первой найденной сущности -> 500 на /internal/verdict/prepare.
            i = bisect.bisect_right(accepted_starts, st)
            accepted_starts.insert(i, st)
            accepted.insert(i, (st, en))

        # v15.4-hotfix (инцидент prepare-таймаутов): батч-резолв вместо
        # post-by-post. На 371K-промпте с dict-паттерном (~5-15K сущностей: все
        # уникальные user/host/domain) прежний резолв давал до
        # 2*N*(SELECT + INSERT + seq + collision-SELECT) ≈ 28K запросов при
        # db_ms=5713 и таймауте коллектора в 30s (scan+db > budget -> FAILED).
        # Теперь:
        #   1) все уникальные (category, norm) резолвятся 1 SELECT'ом
        #      (VALUES + row-value IN) + 1 GROUP BY COUNT(*) для базового seq
        #      (как _next_seq_in_conn: COUNT(*)+1, не MAX(id)); атомарно для
        #      одного writer-conn с busy_timeout=60, гонка вставок закрыта
        #      прежним IntegrityError -> повторный SELECT / ленивый fallback;
        #   2) колбэк задачи вызывается ровно один раз в исходном порядке
        #      (resolve_mapping/rev_updates/fake_spn == orig_full no-op —
        #      поведение идентично);
        #   3) колбэкам без вставок (нет ни одного нового ключа) — ленивый
        #      per-task fallback: прежнее поведение для path-семейств, которые
        #      могут отбросить span по exception'у резолвера.
        _MISSING = object()
        # Кэш всех ключей anon_mappings (category, norm) -> итоговый псевдоним
        # (str; из SELECT Фазы B или только что назначенный батчем) + _MISSING
        # для ключей, уже обработанных другой семьёй (SPN помечает own
        # "__spn__"-ns, чтобы ленивый fallback не дублировал резолв)
        mapping_cache: Dict[Tuple[str, str], Any] = {}
        pending: List[Tuple[str, str, str, str]] = []
        pending_set: set = set()
        pending_ipv4: List[str] = []
        pending_ipv4_set: set = set()
        ipv4_cache: Dict[str, str] = {}
        fam_ms: Dict[str, float] = {}

        def _can_batch(category: str, norm: str) -> bool:
            # v15.4 (F2-fix): может ли ключ идти в батч Фазы B.
            # Старое условие `_pseudo_or_none(...) is _MISSING` было ВСЕГДА
            # false: хелпер сглаживал _MISSING в None, а отсутствующий ключ —
            # тоже None. Итог: pending оставался пустым, Фаза B не работала,
            # resolve_mapping возвращал "" для всех новых маппингов
            # (email -> '@', SID -> '-RID', path_user -> '').
            return mapping_cache.get((category, norm)) is not _MISSING

        def resolve_mapping(conn, category: str, norm: str, display: str, prefix: str) -> str:
            # v15.4 (F3-fix): Фаза B пишет в mapping_cache строковый псевдоним
            # (ранее — int seq, который возвращался как псевдоним наружу).
            # Для всего остального (None/_MISSING — хвост гонки после
            # IntegrityError батча, ленивые семейства) — per-key резолв как в
            # v15.3, с collect_rev (rev_updates пополняется и на ленивом пути).
            key = (category, norm, "")
            pseudo = memo.get(key)
            if pseudo is not None:
                return pseudo
            v = mapping_cache.get((category, norm))
            if isinstance(v, str):
                pseudo = v
            else:
                pseudo = self._get_or_create_mapping_in_conn(
                    conn, category, norm, display, prefix, "ALGO", collect_rev=rev_updates
                )
            memo[key] = pseudo
            return pseudo

        # --- Сем. 1: SID (резолв псевдонима отложен в DB-фазу) ---
        if mask_sid:
            _tf = time.monotonic()
            for m in SID_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                dom_sid = m.group(1)
                rid = m.group(2)
                orig_full = m.group(0)
                add_accepted(st, en)
                # v15.4 (F6-fix): SID-домены тоже идут в батч Фазы B
                if (dom_sid.lower() not in fwd and ("sid_domain", dom_sid.lower()) not in pending_set
                        and _can_batch("sid_domain", dom_sid.lower())):
                    pending.append(("sid_domain", dom_sid.lower(), dom_sid, "sid_domain"))
                    pending_set.add(("sid_domain", dom_sid.lower()))

                def resolver(conn, dom_sid=dom_sid, rid=rid, orig_full=orig_full):
                    entry = fwd.get(dom_sid.lower())
                    fake_dom = entry[1] if entry else resolve_mapping(
                        conn, "sid_domain", dom_sid.lower(), dom_sid, "sid_domain"
                    )
                    fake_sid = f"{fake_dom}-{rid}" if rid is not None else fake_dom
                    rev_updates[fake_sid.lower()] = orig_full
                    return fake_sid

                tasks.append(((st, en, orig_full, "sid"), resolver))
            fam_ms["sid"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 2: IPv4 / IPv4-CIDR (батч в Фазе B) ---
        if mask_ip:
            _tf = time.monotonic()
            for m in IPV4_CIDR_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                ip_part = m.group(1)
                cidr_part = m.group(2)
                if not self._is_target_ipv4(ip_part, ip_scope):
                    continue
                add_accepted(st, en)
                orig_full = m.group(0)
                if ip_part not in pending_ipv4_set:
                    pending_ipv4_set.add(ip_part)
                    pending_ipv4.append(ip_part)

                def resolver(conn, ip_part=ip_part, cidr_part=cidr_part):
                    key = ("__ipv4map__", ip_part, cidr_part or "")
                    fake = memo.get(key)
                    if fake is None:
                        cached_ip = ipv4_cache.get(ip_part)
                        if cached_ip is not None:
                            if cidr_part is not None:
                                fake = f"{cached_ip}/{cidr_part}"
                                rev_updates[fake.lower()] = f"{ip_part}/{cidr_part}"
                            else:
                                fake = cached_ip
                        else:
                            fake = self._map_ipv4_with_subnet(conn, ip_part, cidr_part, collect_rev=rev_updates)
                        memo[key] = fake
                    return fake

                tasks.append(((st, en, orig_full, "ipv4"), resolver))
            fam_ms["ipv4"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 3: IPv6 ---
        if mask_ipv6:
            _tf = time.monotonic()
            for m in IPV6_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                raw_v6 = m.group(1)
                try:
                    addr = ipaddress.ip_address(raw_v6)
                    if addr.version != 6 or addr.is_loopback or addr.is_unspecified:
                        continue
                    if addr in ipaddress.ip_network("2001:db8::/32"):
                        continue
                    norm_v6 = addr.compressed.lower()
                except ValueError:
                    continue
                add_accepted(st, en)
                # v15.4 (F6-fix): IPv6-ключи тоже идут в батч Фазы B
                if (norm_v6 not in fwd and ("ipv6", norm_v6) not in pending_set
                        and _can_batch("ipv6", norm_v6)):
                    pending.append(("ipv6", norm_v6, raw_v6, "ipv6"))
                    pending_set.add(("ipv6", norm_v6))

                def resolver(conn, norm_v6=norm_v6, raw_v6=raw_v6):
                    entry = fwd.get(norm_v6)
                    if entry:
                        return entry[1]
                    return resolve_mapping(conn, "ipv6", norm_v6, raw_v6, "ipv6")

                tasks.append(((st, en, raw_v6, "ipv6"), resolver))
            fam_ms["ipv6"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 4: MAC ---
        if mask_mac:
            _tf = time.monotonic()
            for m in MAC_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                raw_mac = m.group(1)
                norm_mac = raw_mac.lower().replace("-", ":")
                if norm_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") or norm_mac.startswith("02:00:00:"):
                    continue
                add_accepted(st, en)
                # v15.4 (F6-fix): MAC-ключи тоже идут в батч Фазы B
                if (norm_mac not in fwd and ("mac", norm_mac) not in pending_set
                        and _can_batch("mac", norm_mac)):
                    pending.append(("mac", norm_mac, raw_mac, "mac"))
                    pending_set.add(("mac", norm_mac))

                def resolver(conn, norm_mac=norm_mac, raw_mac=raw_mac):
                    entry = fwd.get(norm_mac)
                    if entry:
                        return entry[1]
                    return resolve_mapping(conn, "mac", norm_mac, raw_mac, "mac")

                tasks.append(((st, en, raw_mac, "mac"), resolver))
            fam_ms["mac"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 5: e-mail (обе части в кэше —span'ом сразу, без DB) ---
        if mask_email:
            _tf = time.monotonic()
            for m in EMAIL_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                full_mail = m.group(0)
                local_part = m.group(1)
                dom_part = m.group(2)
                local_low = local_part.lower()
                dom_low = dom_part.lower()
                if local_low in excl:
                    continue
                add_accepted(st, en)
                u_entry = fwd.get(local_low)
                d_entry = fwd.get(dom_low)
                if u_entry is not None and d_entry is not None:
                    fake_mail = f"{u_entry[1]}@{d_entry[1]}"
                    rev_updates[fake_mail.lower()] = full_mail
                    spans.append((st, en, full_mail, fake_mail, "email"))
                    continue

                if (local_low not in fwd and "user", local_low) not in pending_set \
                        and _can_batch("user", local_low):
                    pending.append(("user", local_low, local_part, "user"))
                    pending_set.add(("user", local_low))
                if (dom_low not in fwd and "domain_dns", dom_low) not in pending_set \
                        and _can_batch("domain_dns", dom_low):
                    pending.append(("domain_dns", dom_low, dom_part, "zone"))
                    pending_set.add(("domain_dns", dom_low))

                def resolver(conn, local_part=local_part, dom_part=dom_part, full_mail=full_mail):
                    u_entry = fwd.get(local_part.lower())
                    fake_user = u_entry[1] if u_entry else resolve_mapping(conn, "user", local_part.lower(), local_part, "user")
                    d_entry = fwd.get(dom_part.lower())
                    fake_dom = d_entry[1] if d_entry else resolve_mapping(conn, "domain_dns", dom_part.lower(), dom_part, "zone")
                    fake_mail = f"{fake_user}@{fake_dom}"
                    rev_updates[fake_mail.lower()] = full_mail
                    return fake_mail

                tasks.append(((st, en, full_mail, "email"), resolver))
            fam_ms["email"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 6: SPN (service/host[:port][/realm]) ---
        if mask_spn:
            _tf = time.monotonic()
            for m in SPN_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                svc_class = m.group(1)
                target_part = m.group(2)
                port_or_inst = m.group(3)
                realm_part = m.group(4)

                svc_low = svc_class.lower()
                is_known_svc = svc_low in KNOWN_SPN_CLASSES
                has_dot = "." in target_part
                in_dict = target_part.lower() in fwd

                if not (is_known_svc or has_dot or in_dict):
                    continue
                # v15.4: исключенная одноимённая цель — resolver' был бы no-op'ом
                # (зеркалит _anonymize_spn_host_or_domain), region не резервируем
                # (как и до v15.4, span не добавлялся)
                if not has_dot and target_part.lower() in excl:
                    continue

                # Сем. 6 через _anonymize_spn_host_or_domain (host / domain_dns
                # /domain_netbios — ветки внутри), батч не затрагивает: ключ
                # помечаем как обработанный, чтобы ленивый fallback не вызывал
                # его повторно (_MISSING вместо None — см. resolve_mapping)
                mapping_cache[("__spn__", target_part.lower())] = _MISSING
                if realm_part is not None:
                    mapping_cache[("__spn__", realm_part.lower())] = _MISSING

                add_accepted(st, en)
                orig_full = m.group(0)

                def resolver(conn, svc_class=svc_class, target_part=target_part, port_or_inst=port_or_inst, realm_part=realm_part, orig_full=orig_full):
                    fake_target = self._anonymize_spn_host_or_domain(
                        conn, target_part, is_krbtgt=(svc_class.lower() == "krbtgt"), collect_rev=rev_updates
                    )
                    fake_spn = f"{svc_class}/{fake_target}"
                    if port_or_inst is not None:
                        fake_spn += f":{port_or_inst}"
                    if realm_part is not None:
                        fake_realm = self._anonymize_spn_host_or_domain(
                            conn, realm_part, is_krbtgt=True, collect_rev=rev_updates
                        )
                        fake_spn += f"/{fake_realm}"

                    if fake_spn == orig_full:
                        return None  # no-op SPN — span не добавляем (как до v15.4)
                    rev_updates[fake_spn.lower()] = orig_full
                    return fake_spn

                tasks.append(((st, en, orig_full, "spn"), resolver))
            fam_ms["spn"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 7: DOMAIN\user ---
        if mask_dom_user:
            _tf = time.monotonic()
            for m in DOMAIN_USER_RE.finditer(text):
                st, en = m.span()
                if overlaps(st, en):
                    continue
                dom_part = m.group(1)
                user_part = m.group(2)
                if user_part.lower() in excl or dom_part.lower() in ("nt authority", "builtin"):
                    continue
                orig_full = m.group(0)
                add_accepted(st, en)
                is_comp = user_part.endswith("$")
                clean_u = user_part[:-1] if is_comp else user_part
                d_entry = fwd.get(dom_part.lower())
                u_entry = fwd.get(clean_u.lower())
                if d_entry is not None and u_entry is not None:
                    fake_u = f"{u_entry[1]}$" if is_comp else u_entry[1]
                    fake_pair = f"{d_entry[1]}\\{fake_u}"
                    rev_updates[fake_pair.lower()] = orig_full
                    spans.append((st, en, orig_full, fake_pair, "domain_user"))
                    continue

                if (dom_part.lower() not in fwd and "domain_netbios", dom_part.lower()) not in pending_set \
                        and _can_batch("domain_netbios", dom_part.lower()):
                    pending.append(("domain_netbios", dom_part.lower(), dom_part, "ntdom"))
                    pending_set.add(("domain_netbios", dom_part.lower()))
                u_cat = "host" if is_comp else "user"
                if (clean_u.lower() not in fwd and u_cat, clean_u.lower()) not in pending_set \
                        and _can_batch(u_cat, clean_u.lower()):
                    pending.append((u_cat, clean_u.lower(), clean_u, u_cat))
                    pending_set.add((u_cat, clean_u.lower()))

                def resolver(conn, dom_part=dom_part, clean_u=clean_u, is_comp=is_comp, orig_full=orig_full):
                    d_entry = fwd.get(dom_part.lower())
                    fake_dom = d_entry[1] if d_entry else resolve_mapping(conn, "domain_netbios", dom_part.lower(), dom_part, "ntdom")
                    u_entry = fwd.get(clean_u.lower())
                    if u_entry:
                        fake_u = f"{u_entry[1]}$" if is_comp else u_entry[1]
                    else:
                        base_fake = resolve_mapping(
                            conn,
                            "host" if is_comp else "user",
                            clean_u.lower(),
                            clean_u,
                            "host" if is_comp else "user",
                        )
                        fake_u = f"{base_fake}$" if is_comp else base_fake
                    fake_pair = f"{fake_dom}\\{fake_u}"
                    rev_updates[fake_pair.lower()] = orig_full
                    return fake_pair

                tasks.append(((st, en, orig_full, "domain_user"), resolver))
            fam_ms["dom_user"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 8: имена пользователей в профилях/путях (C:\Users\..., /home/...) ---
        if mask_paths:
            _tf = time.monotonic()
            for rx in (WIN_PROFILE_RE, LINUX_HOME_RE):
                for m in rx.finditer(text):
                    st, en = m.span(2)
                    if overlaps(st, en):
                        continue
                    uname = m.group(2)
                    if uname.lower() in excl or len(uname) < 2:
                        continue
                    u_entry = fwd.get(uname.lower())
                    if u_entry is not None:
                        spans.append((st, en, uname, u_entry[1], "path_user"))
                        add_accepted(st, en)
                        continue
                    add_accepted(st, en)

                    if ("user", uname.lower()) not in pending_set \
                            and _can_batch("user", uname.lower()):
                        pending.append(("user", uname.lower(), uname, "user"))
                        pending_set.add(("user", uname.lower()))

                    def resolver(conn, uname=uname):
                        return resolve_mapping(conn, "user", uname.lower(), uname, "user")

                    tasks.append(((st, en, uname, "path_user"), resolver))
            fam_ms["paths"] = (time.monotonic() - _tf) * 1000.0

        # --- Сем. 9: AD-словарь (чистый lookup в fwd-кэше, без DB) ---
        if mask_ad and dict_matcher is not None:
            _tf = time.monotonic()
            for st, en, matched_str in _iter_dict_matches(text, dict_matcher, fwd):
                if overlaps(st, en):
                    continue
                entry = fwd.get(matched_str.lower())
                if not entry:
                    continue
                _, pseudo, cat = entry
                spans.append((st, en, matched_str, pseudo, cat))
                add_accepted(st, en)
            fam_ms["dict"] = (time.monotonic() - _tf) * 1000.0

        t_scan_done = time.monotonic()

        # Фаза B — пакетный резолв маппингов в PostgreSQL ВНЕ self._lock
        if tasks:
            with db.get_conn() as conn:
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                if pending:
                    self._batch_resolve_pending(
                        conn, pending, mapping_cache, rev_updates, now, _MISSING
                    )
                if pending_ipv4:
                    self._batch_resolve_ipv4(
                        conn, pending_ipv4, ipv4_cache, rev_updates, now
                    )
                for meta, resolver in tasks:
                    pseudo = resolver(conn)
                    if pseudo is not None:
                        st, en, orig, cat = meta
                        spans.append((st, en, orig, pseudo, cat))
        if rev_updates:
            with self._lock:
                self._reverse_dict.update(rev_updates)
                self._rev_dirty = True

        t_db_done = time.monotonic()

        def log_perf(build_ms: float) -> None:
            total_ms = (time.monotonic() - t_start) * 1000.0
            scan_ms = (t_scan_done - t_start) * 1000.0
            db_ms = (t_db_done - t_scan_done) * 1000.0
            msg = (
                "anonymize_text perf: chars=%d spans=%d tasks=%d "
                "scan_ms=%.1f db_ms=%.1f build_ms=%.1f total_ms=%.1f"
            )
            args = (len(text), len(spans), len(tasks), scan_ms, db_ms, build_ms, total_ms)
            if total_ms >= 1000 or len(text) >= 50000:
                if scan_ms >= 1000 and fam_ms:
                    breakdown = " ".join(f"{k}={v:.0f}" for k, v in sorted(fam_ms.items(), key=lambda x: -x[1]))
                    logger.info(msg + " | scan_breakdown_ms: %s", *args, breakdown)
                else:
                    logger.info(msg, *args)
            else:
                logger.debug(msg, *args)

        if not spans:
            log_perf(0.0)
            return text, [], {}

        spans.sort(key=lambda x: x[0])

        out_parts: List[str] = []
        cursor = 0
        unique_replacements: Dict[str, Dict[str, str]] = {}
        stats: Dict[str, int] = {}

        for st, en, orig, pseudo, cat in spans:
            out_parts.append(text[cursor:st])
            out_parts.append(pseudo)
            cursor = en
            stats[cat] = stats.get(cat, 0) + 1
            key = f"{orig}->{pseudo}"
            if key not in unique_replacements:
                unique_replacements[key] = {
                    "original": orig,
                    "pseudonym": pseudo,
                    "category": cat,
                }

        out_parts.append(text[cursor:])
        log_perf((time.monotonic() - t_db_done) * 1000.0)
        return "".join(out_parts), list(unique_replacements.values()), stats

    def _build_rev_regex(self, rev_map: Dict[str, str]) -> Optional[re.Pattern]:
        if not rev_map:
            return None
        sorted_pseudos = sorted(rev_map.keys(), key=lambda x: (-len(x), x))
        colon_pseudos = [re.escape(p) for p in sorted_pseudos if ":" in p]
        # v15.4 (F10-fix): SID-псевдонимы (S-1-...) — отдельная ветка. В БД
        # хранится база SID без RID, а в тексте он стоит как "база-RID";
        # общая std-ветка с lookahead (?![a-zA-Z0-9_-]) запрещала совпадение
        # перед "-" -> SID, восстановленный из БД, не деанонимизировался
        # (in-process маскировалось ключом rev_updates с полным fake+RID).
        # Для SID разрешаем хвостовой "-" (продолжение RID), но не алфавит/цифры.
        sid_pseudos = [
            re.escape(p) for p in sorted_pseudos
            if ":" not in p and p.upper().startswith("S-1-")
        ]
        std_pseudos = [
            re.escape(p) for p in sorted_pseudos
            if ":" not in p and not p.upper().startswith("S-1-")
        ]

        branches = []
        if std_pseudos:
            branches.append(r"(?<![a-zA-Z0-9_-])(?:" + "|".join(std_pseudos) + r")(?![a-zA-Z0-9_-])")
        if colon_pseudos:
            branches.append(r"(?<![a-zA-Z0-9_:-])(?:" + "|".join(colon_pseudos) + r")(?![a-zA-Z0-9_:-])")
        if sid_pseudos:
            branches.append(r"(?<![a-zA-Z0-9_-])(?:" + "|".join(sid_pseudos) + r")(?![a-zA-Z0-9])")

        return re.compile("|".join(branches), re.IGNORECASE) if branches else None

    def deanonymize_text(
        self,
        text: str,
        extra_replacements: Optional[List[Dict[str, str]]] = None,
    ) -> str:
        if not text:
            return text

        # v14.8: ленивая загрузка кэша, чтобы сразу после старта хаба не
        # восстанавливать вердикты по пустому словарю
        if not self._cache_loaded:
            self.ensure_cache_loaded()

        with self._lock:
            if self._rev_dirty or self._compiled_rev_re is None:
                self._compiled_rev_re = self._build_rev_regex(self._reverse_dict)
                self._rev_dirty = False
            base_rx = self._compiled_rev_re
            rev_snapshot = self._reverse_dict.copy()

        # Применяем кэшированный основной regex без удержания блокировки
        out = text
        if base_rx is not None and rev_snapshot:
            out = base_rx.sub(lambda m: rev_snapshot.get(m.group(0).lower(), m.group(0)), out)

        # Точечная дообработка extra_replacements только для ключей, которых ещё нет в основном словаре
        if extra_replacements:
            missing: Dict[str, str] = {}
            for item in extra_replacements:
                p = (item.get("pseudonym") or "").strip().lower()
                o = item.get("original") or ""
                if p and o and p not in rev_snapshot:
                    missing[p] = o
            if missing:
                extra_rx = self._build_rev_regex(missing)
                if extra_rx is not None:
                    out = extra_rx.sub(lambda m: missing.get(m.group(0).lower(), m.group(0)), out)

        return out

    def trim_audit_log(self, audit_limit: Optional[int] = None) -> int:
        """Тримминг кольцевого буфера llm_audit_log через CTE (PostgreSQL)."""
        if audit_limit is None:
            s = self._get_settings()
            try:
                audit_limit = max(10, min(500, int(s.get("anon_audit_limit", "50"))))
            except Exception:
                audit_limit = 50
        with db.get_conn() as conn:
            cnt = conn.execute("SELECT COUNT(*) AS c FROM llm_audit_log").fetchone()["c"]
            if cnt <= audit_limit:
                return 0
            cur = conn.execute(
                """
                WITH keep AS (
                    SELECT id FROM llm_audit_log ORDER BY id DESC LIMIT %s
                )
                DELETE FROM llm_audit_log
                WHERE id < (SELECT MIN(id) FROM keep)
                """,
                (audit_limit,),
            )
            return int(cur.rowcount or 0)

    def record_llm_request(
        self,
        source: str,
        server_name: str,
        inc_key: str,
        title: str,
        anon_applied: bool,
        original_prompt: str,
        anonymized_prompt: str,
        replacements: List[Dict[str, str]],
        stats: Dict[str, int],
    ) -> str:
        req_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        s = self._get_settings()
        store_orig = _parse_bool(s.get("anon_store_original", "True"))
        try:
            audit_limit = max(10, min(500, int(s.get("anon_audit_limit", "50"))))
        except Exception:
            audit_limit = 50

        orig_to_save = original_prompt if store_orig else "[Сохранение исходного текста отключено в настройках]"

        with db.get_conn() as conn:
            conn.execute(
                """
                INSERT INTO llm_audit_log (
                    request_id, source, server_name, inc_key, title,
                    anon_applied, original_prompt, anonymized_prompt,
                    replacements_json, stats_json, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    req_id,
                    source.upper(),
                    server_name,
                    inc_key,
                    title,
                    1 if anon_applied else 0,
                    orig_to_save,
                    anonymized_prompt,
                    json.dumps(replacements, ensure_ascii=False),
                    json.dumps(stats, ensure_ascii=False),
                    now,
                ),
            )
            cnt = conn.execute("SELECT COUNT(*) AS c FROM llm_audit_log").fetchone()["c"]
            if cnt > audit_limit:
                conn.execute(
                    """
                    WITH keep AS (
                        SELECT id FROM llm_audit_log ORDER BY id DESC LIMIT %s
                    )
                    DELETE FROM llm_audit_log
                    WHERE id < (SELECT MIN(id) FROM keep)
                    """,
                    (audit_limit,),
                )
        return req_id

    def update_llm_audit_response(
        self,
        request_id: str,
        raw_llm_response: str,
        deanonymized_response: str,
    ):
        if not request_id:
            return
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with db.get_conn() as conn:
            conn.execute(
                """
                UPDATE llm_audit_log
                SET raw_llm_response = %s, deanonymized_response = %s, completed_at = %s
                WHERE request_id = %s
                """,
                (raw_llm_response, deanonymized_response, now, request_id),
            )

    def get_request_replacements(self, request_id: str) -> List[Dict[str, str]]:
        if not request_id:
            return []
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT replacements_json FROM llm_audit_log WHERE request_id = %s",
                (request_id,),
            ).fetchone()
        if not row:
            return []
        try:
            return json.loads(row["replacements_json"] or "[]")
        except Exception:
            return []

    def list_audit_logs(self, limit: int = 50) -> List[dict]:
        with db.get_conn() as conn:
            rows = conn.execute(
                """
                SELECT id, request_id, source, server_name, inc_key, title,
                       anon_applied, stats_json, replacements_json, created_at, completed_at,
                       LENGTH(anonymized_prompt) AS prompt_len,
                       CASE WHEN raw_llm_response != '' THEN 1 ELSE 0 END AS has_response
                FROM llm_audit_log
                ORDER BY id DESC LIMIT %s
                """,
                (limit,),
            ).fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["anon_applied"] = bool(d["anon_applied"])
            d["has_response"] = bool(d["has_response"])
            try:
                d["stats"] = json.loads(d.pop("stats_json") or "{}")
            except Exception:
                d["stats"] = {}
            try:
                repls = json.loads(d.pop("replacements_json") or "[]")
                d["replacements_count"] = len(repls)
            except Exception:
                d["replacements_count"] = 0
            res.append(d)
        return res

    def get_audit_detail(self, audit_id: int) -> Optional[dict]:
        with db.get_conn() as conn:
            row = conn.execute(
                "SELECT * FROM llm_audit_log WHERE id = %s", (audit_id,)
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["anon_applied"] = bool(d["anon_applied"])
        try:
            d["replacements"] = json.loads(d.pop("replacements_json") or "[]")
        except Exception:
            d["replacements"] = []
        try:
            d["stats"] = json.loads(d.pop("stats_json") or "{}")
        except Exception:
            d["stats"] = {}
        return d

    def clear_audit_logs(self):
        with db.get_conn() as conn:
            conn.execute("DELETE FROM llm_audit_log")

    def list_mappings(self, search: str = "", category: str = "", limit: int = 200) -> Dict[str, Any]:
        with db.get_conn() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM anon_mappings").fetchone()
            cat_rows = conn.execute(
                "SELECT category, COUNT(*) AS cnt FROM anon_mappings GROUP BY category ORDER BY cnt DESC"
            ).fetchall()

            sql = "SELECT id, category, original_display, pseudonym, source_info, created_at FROM anon_mappings WHERE 1=1"
            params: List[Any] = []
            if category and category != "ALL":
                sql += " AND category = %s"
                params.append(category)
            if search.strip():
                sql += " AND (original_norm LIKE %s OR LOWER(pseudonym) LIKE %s)"
                q = f"%{search.strip().lower()}%"
                params.extend([q, q])
            sql += " ORDER BY id DESC LIMIT %s"
            params.append(limit)
            rows = conn.execute(sql, params).fetchall()

        return {
            "total": int(total_row["cnt"]),
            "by_category": {r["category"]: int(r["cnt"]) for r in cat_rows},
            "items": [dict(r) for r in rows],
        }

    def reset_mappings(self, source_filter: str = "ALL"):
        with db.get_conn() as conn:
            if source_filter and source_filter != "ALL":
                conn.execute("DELETE FROM anon_mappings WHERE source_info = %s", (source_filter,))
            else:
                conn.execute("DELETE FROM anon_mappings")
            conn.execute("DELETE FROM anon_counters")
        self.reload_cache()

    def _connect_ad(self, cfg: Dict[str, Any]):
        if not HAS_LDAP3:
            raise RuntimeError("Библиотека ldap3 не установлена в контейнере hub")

        host = (cfg.get("server") or "").strip()
        if not host:
            raise ValueError("Не указан адрес контроллера домена (DC)")

        port = int(cfg.get("port") or 389)
        use_ssl = bool(cfg.get("use_ssl", False))
        start_tls = bool(cfg.get("start_tls", False))
        verify_ssl = bool(cfg.get("verify_ssl", False))
        bind_dn = (cfg.get("bind_dn") or "").strip()
        bind_pw = cfg.get("bind_password") or ""

        if not bind_dn or not bind_pw:
            raise ValueError("Укажите учетные данные (Bind DN / UPN и пароль) для подключения к DC")

        tls_obj = None
        if use_ssl or start_tls:
            tls_obj = Tls(validate=ssl.CERT_REQUIRED if verify_ssl else ssl.CERT_NONE)

        server = Server(host, port=port, use_ssl=use_ssl, tls=tls_obj, get_info=ALL, connect_timeout=15)
        conn = Connection(
            server,
            user=bind_dn,
            password=bind_pw,
            auto_bind=False,
            receive_timeout=30,
        )
        conn.open()
        if start_tls and not use_ssl:
            conn.start_tls()
        if not conn.bind():
            err_desc = conn.result.get("description", "bind failed")
            err_msg = conn.result.get("message", "")
            conn.unbind()
            raise ConnectionError(f"Ошибка авторизации на DC: {err_desc} {err_msg}".strip())

        return server, conn

    def test_ad_connection(self, cfg: Dict[str, Any]) -> Dict[str, Any]:
        server, conn = self._connect_ad(cfg)
        try:
            default_nc = ""
            forest_nc = ""
            if server.info and server.info.other:
                dnc = server.info.other.get("defaultNamingContext")
                if dnc:
                    default_nc = dnc[0] if isinstance(dnc, list) else str(dnc)
                fnc = server.info.other.get("rootDomainNamingContext")
                if fnc:
                    forest_nc = fnc[0] if isinstance(fnc, list) else str(fnc)
            return {
                "ok": True,
                "default_naming_context": default_nc,
                "root_domain_naming_context": forest_nc,
                "message": f"Успешное подключение к DC ({cfg.get('server')}). Base DN: {default_nc or 'не определен'}",
            }
        finally:
            try:
                conn.unbind()
            except Exception:
                pass

    def sync_from_ad(self, override_cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        # v14.8: защита от параллельных синков (housekeeping + ручная кнопка)
        if self._ad_sync_running:
            raise RuntimeError("AD sync is already running")
        self._ad_sync_running = True
        s = self._get_settings()
        cfg = {
            "server": s.get("ad_server", ""),
            "port": int(s.get("ad_port", "389")),
            "use_ssl": _parse_bool(s.get("ad_use_ssl", "False")),
            "start_tls": _parse_bool(s.get("ad_start_tls", "False")),
            "verify_ssl": _parse_bool(s.get("ad_verify_ssl", "False")),
            "bind_dn": s.get("ad_bind_dn", ""),
            "bind_password": s.get("ad_bind_password", ""),
            "base_dn": s.get("ad_base_dn", ""),
            "sync_groups": _parse_bool(s.get("ad_sync_groups", "False")),
        }
        if override_cfg:
            for k, v in override_cfg.items():
                if k == "bind_password" and not v:
                    continue
                cfg[k] = v

        try:
            server, ldap_conn = self._connect_ad(cfg)
        except Exception:
            self._ad_sync_running = False
            raise
        stats = {
            "domains": 0,
            "users": 0,
            "persons": 0,
            "hosts": 0,
            "servers": 0,
            "phones": 0,
            "groups": 0,
        }

        try:
            base_dn = (cfg.get("base_dn") or "").strip()
            if not base_dn and server.info and server.info.other:
                dnc = server.info.other.get("defaultNamingContext")
                if dnc:
                    base_dn = dnc[0] if isinstance(dnc, list) else str(dnc)
            if not base_dn:
                raise ValueError("Не удалось автоматически определить Base DN; укажите его вручную (например, DC=corp,DC=local)")

            # v14.8: обход DC больше НЕ держит _lock и одну длинную write-
            # транзакцию: раньше весь LDAP-поиск (минуты на реальном DC) шёл
            # под локом и открытой транзакцией, блокируя anonymize/deanonymize
            # коллекторов ("Read timed out" на /verdict/prepare). Маппинги
            # применяются с периодическими коммитами (каждые 500 записей), а
            # _get_or_create_mapping_in_conn защищён от гонки вставок.
            with db.get_conn() as db_conn:
                db_op_count = 0  # v14.8: счётчик периодических коммитов
                dc_parts = [
                    part.split("=", 1)[1].strip()
                    for part in base_dn.split(",")
                    if part.strip().lower().startswith("dc=")
                ]
                domain_dns = ".".join(dc_parts)
                domain_zone_pseudo = ""
                if domain_dns and domain_dns.lower() not in self._exclusions:
                    domain_zone_pseudo = self._get_or_create_mapping_in_conn(
                        db_conn, "domain_dns", domain_dns.lower(), domain_dns, "zone", "AD_DC"
                    )
                    stats["domains"] += 1

                if dc_parts and len(dc_parts[0]) >= 2 and dc_parts[0].lower() not in self._exclusions:
                    self._get_or_create_mapping_in_conn(
                        db_conn, "domain_netbios", dc_parts[0].lower(), dc_parts[0].upper(), "ntdom", "AD_DC"
                    )

                dom_entries = ldap_conn.extend.standard.paged_search(
                    search_base=base_dn,
                    search_filter="(objectClass=domainDNS)",
                    search_scope=SUBTREE,
                    attributes=["name", "dc", "objectSid"],
                    paged_size=100,
                    generator=True,
                )
                for entry in dom_entries:
                    if entry.get("type") != "searchResEntry":
                        continue
                    attrs = entry.get("attributes", {})
                    sid_str = _extract_sid_str(attrs.get("objectSid"))
                    if sid_str.startswith("S-1-5-21-"):
                        self._get_or_create_mapping_in_conn(
                            db_conn, "sid_domain", sid_str.lower(), sid_str, "sid_domain", "AD_DC"
                        )

                user_entries = ldap_conn.extend.standard.paged_search(
                    search_base=base_dn,
                    search_filter="(&(objectCategory=person)(objectClass=user))",
                    search_scope=SUBTREE,
                    attributes=[
                        "sAMAccountName",
                        "userPrincipalName",
                        "displayName",
                        "cn",
                        "givenName",
                        "sn",
                        "middleName",
                        "mail",
                        "telephoneNumber",
                        "mobile",
                        "objectSid",
                    ],
                    paged_size=500,
                    generator=True,
                )
                for entry in user_entries:
                    if entry.get("type") != "searchResEntry":
                        continue
                    attrs = entry.get("attributes", {})
                    sam = str(attrs.get("sAMAccountName") or "").strip()
                    if not sam or sam.endswith("$") or len(sam) < 2:
                        continue
                    if sam.lower() in self._exclusions:
                        continue

                    self._get_or_create_mapping_in_conn(
                        db_conn, "user", sam.lower(), sam, "user", "AD_DC"
                    )
                    stats["users"] += 1

                    sid_str = _extract_sid_str(attrs.get("objectSid"))
                    if sid_str.startswith("S-1-5-21-"):
                        m_sid = SID_RE.match(sid_str)
                        if m_sid:
                            self._get_or_create_mapping_in_conn(
                                db_conn, "sid_domain", m_sid.group(1).lower(), m_sid.group(1), "sid_domain", "AD_DC"
                            )

                    fio_candidates = set()
                    for field in ("displayName", "cn"):
                        val = str(attrs.get(field) or "").strip()
                        if val and val.lower() != sam.lower() and len(val) >= 4:
                            fio_candidates.add(val)

                    sn = str(attrs.get("sn") or "").strip()
                    gn = str(attrs.get("givenName") or "").strip()
                    mn = str(attrs.get("middleName") or "").strip()
                    if sn and gn:
                        fio_candidates.add(f"{sn} {gn}")
                        fio_candidates.add(f"{gn} {sn}")
                        if mn:
                            fio_candidates.add(f"{sn} {gn} {mn}")

                    if fio_candidates:
                        primary_fio = max(fio_candidates, key=len)
                        person_pseudo = self._get_or_create_mapping_in_conn(
                            db_conn, "person", primary_fio.lower(), primary_fio, "person", "AD_DC"
                        )
                        for variant in fio_candidates:
                            v_norm = variant.lower()
                            if v_norm in self._exclusions or len(v_norm) < 4:
                                continue
                            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                            db_conn.execute(
                                """
                                INSERT INTO anon_mappings (category, original_norm, original_display, pseudonym, source_info, created_at)
                                VALUES ('person', %s, %s, %s, 'AD_DC', %s)
                                ON CONFLICT (category, original_norm) DO NOTHING
                                """,
                                (v_norm, variant, person_pseudo, now),
                            )
                        stats["persons"] += 1

                    for p_field in ("telephoneNumber", "mobile"):
                        raw_ph = str(attrs.get(p_field) or "").strip()
                        if raw_ph and len(raw_ph) >= 5:
                            self._get_or_create_mapping_in_conn(
                                db_conn, "phone", raw_ph.lower(), raw_ph, "phone", "AD_DC"
                            )
                            stats["phones"] += 1

                    db_op_count += 1
                    if db_op_count % 500 == 0:
                        db_conn.commit()

                comp_entries = ldap_conn.extend.standard.paged_search(
                    search_base=base_dn,
                    search_filter="(objectCategory=computer)",
                    search_scope=SUBTREE,
                    attributes=["name", "cn", "dNSHostName", "sAMAccountName", "operatingSystem", "objectSid"],
                    paged_size=500,
                    generator=True,
                )
                for entry in comp_entries:
                    if entry.get("type") != "searchResEntry":
                        continue
                    attrs = entry.get("attributes", {})
                    cname = str(attrs.get("name") or attrs.get("cn") or "").strip()
                    if not cname:
                        sam_c = str(attrs.get("sAMAccountName") or "").strip()
                        cname = sam_c[:-1] if sam_c.endswith("$") else sam_c
                    if not cname or len(cname) < 2 or cname.lower() in self._exclusions:
                        continue

                    os_name = str(attrs.get("operatingSystem") or "").lower()
                    is_server = "server" in os_name
                    cat = "server" if is_server else "host"
                    prefix = "srv" if is_server else "host"

                    host_pseudo = self._get_or_create_mapping_in_conn(
                        db_conn, cat, cname.lower(), cname, prefix, "AD_DC"
                    )
                    if is_server:
                        stats["servers"] += 1
                    else:
                        stats["hosts"] += 1

                    dns_host = str(attrs.get("dNSHostName") or "").strip()
                    if dns_host and "." in dns_host:
                        _, d_part = dns_host.split(".", 1)
                        d_pseudo = domain_zone_pseudo or self._get_or_create_mapping_in_conn(
                            db_conn, "domain_dns", d_part.lower(), d_part, "zone", "AD_DC"
                        )
                        fqdn_pseudo = f"{host_pseudo}.{d_pseudo}"
                        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                        db_conn.execute(
                            """
                            INSERT INTO anon_mappings (category, original_norm, original_display, pseudonym, source_info, created_at)
                            VALUES ('fqdn', %s, %s, %s, 'AD_DC', %s)
                            ON CONFLICT (category, original_norm) DO NOTHING
                            """,
                            (dns_host.lower(), dns_host, fqdn_pseudo, now),
                        )

                    db_op_count += 1
                    if db_op_count % 500 == 0:
                        db_conn.commit()

                if cfg.get("sync_groups"):
                    grp_entries = ldap_conn.extend.standard.paged_search(
                        search_base=base_dn,
                        search_filter="(objectClass=group)",
                        search_scope=SUBTREE,
                        attributes=["name", "cn"],
                        paged_size=500,
                        generator=True,
                    )
                    for entry in grp_entries:
                        if entry.get("type") != "searchResEntry":
                            continue
                        attrs = entry.get("attributes", {})
                        gname = str(attrs.get("name") or attrs.get("cn") or "").strip()
                        if not gname or len(gname) < 3 or gname.lower() in self._exclusions:
                            continue
                        self._get_or_create_mapping_in_conn(
                            db_conn, "group", gname.lower(), gname, "grp", "AD_DC"
                        )
                        stats["groups"] += 1
                        db_op_count += 1
                        if db_op_count % 500 == 0:
                            db_conn.commit()

                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                summary = (
                    f"Доменов: {stats['domains']}, УЗ: {stats['users']}, ФИО: {stats['persons']}, "
                    f"Серверов: {stats['servers']}, Хостов: {stats['hosts']}, Телефонов: {stats['phones']}"
                )
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_last_sync_at', %s) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (now,),
                )
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_last_sync_status', %s) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (f"Успешно: {summary}",),
                )
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_last_sync_stats', %s) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (json.dumps(stats, ensure_ascii=False),),
                )
                # v15.4: успех — сбрасываем retry-маркер
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_next_retry_at', '') ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                )

            self.reload_cache()
            logger.info(f"AD sync completed: {stats}")
            return {"ok": True, "stats": stats, "message": f"Синхронизация завершена. {summary}"}

        except Exception as e:
            err_msg = f"Ошибка синхронизации с DC: {e}"
            logger.error(err_msg)
            with db.get_conn() as db_conn:
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_last_sync_status', %s) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (err_msg,),
                )
                # v15.4: retry-маркер — без него при недоступном DC синк
                # повторялся на каждом housekeeping-тике (раз в 30 минут).
                # Бэкофф 1 час; при успехе маркер сбрасывается.
                retry_at = (
                    datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
                ).isoformat()
                db_conn.execute(
                    "INSERT INTO app_settings (key, value) VALUES ('ad_next_retry_at', %s) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (retry_at,),
                )
            raise
        finally:
            self._ad_sync_running = False
            try:
                ldap_conn.unbind()
            except Exception:
                pass
