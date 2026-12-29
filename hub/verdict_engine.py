import re
import json
import logging
import datetime
from typing import Any, Dict, List, Optional, Tuple

import db

logger = logging.getLogger("soc-hub.verdict_engine")

DEFAULT_CRITICAL_PATTERNS = [
    "t1003",
    "lsass",
    "dcsync",
    "ntds.dit",
    "krbtgt",
    "t1558",
    "kerberoast",
    "asreproast",
    "t1486",
    "ransomware",
    "t1021",
    "golden ticket",
    "pass-the-hash",
    "domain controller",
]

VALID_CLASSIFICATIONS = ("TP", "BTP", "FP", "SUSPICIOUS")
VALID_CATEGORIES = (
    "malware",
    "credential_access",
    "lateral_movement",
    "persistence",
    "privilege_escalation",
    "defense_evasion",
    "exfiltration",
    "command_and_control",
    "execution",
    "recon",
    "legit_admin",
    "legit_app",
    "scheduled_task",
    "scanner",
    "rule_noise",
    "insufficient_data",
    "other",
)

REASON_LABELS_RU = {
    "": "",
    "low_confidence_tp": "Низкая уверенность для TP",
    "low_confidence_fp": "Низкая уверенность для FP/BTP",
    "insufficient_data": "Недостаточно событий (auto-FP запрещен)",
    "critical_guardrail": "Критичный актив/техника (auto-FP запрещен)",
    "hint_denied_auto_fp": "Запрет auto-FP по подсказке правила",
    "no_evidence": "Модель не привела доказательств",
    "rule_override": "Исключение сработало до LLM",
    "unparsed_output": "Не удалось строго разобрать ответ LLM",
}


def _parse_bool(val: Any) -> bool:
    return str(val).strip().lower() in ("true", "1", "yes", "y")


def _clamp_int(val: Any, default: int, lo: int, hi: int) -> int:
    try:
        n = int(val)
    except Exception:
        return default
    return max(lo, min(hi, n))


class VerdictEngine:
    def __init__(self, db_path: str = ""):
        self._init_defaults()

    def _init_defaults(self):
        defaults = {
            "vlogic_btp_enabled": "True",
            "vlogic_structured_json": "True",
            "vlogic_json_mode_api": "True",
            "vlogic_tp_threshold": "75",
            "vlogic_fp_threshold": "80",
            "vlogic_require_evidence": "True",
            "vlogic_block_fp_no_events": "True",
            "vlogic_block_fp_critical": "True",
            "vlogic_critical_patterns": "\n".join(DEFAULT_CRITICAL_PATTERNS),
            "vlogic_few_shot_enabled": "True",
            "vlogic_few_shot_limit": "3",
        }
        with db.get_conn() as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO app_settings (key, value) VALUES (%s, %s) ON CONFLICT (key) DO NOTHING",
                    [(k, str(v)) for k, v in defaults.items()],
                )

    def get_settings(self) -> Dict[str, Any]:
        with db.get_conn() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        s = {r["key"]: r["value"] for r in rows}
        return {
            "btp_enabled": _parse_bool(s.get("vlogic_btp_enabled", "True")),
            "structured_json": _parse_bool(s.get("vlogic_structured_json", "True")),
            "json_mode_api": _parse_bool(s.get("vlogic_json_mode_api", "True")),
            "tp_threshold": _clamp_int(s.get("vlogic_tp_threshold", "75"), 75, 0, 100),
            "fp_threshold": _clamp_int(s.get("vlogic_fp_threshold", "80"), 80, 0, 100),
            "require_evidence": _parse_bool(s.get("vlogic_require_evidence", "True")),
            "block_fp_no_events": _parse_bool(s.get("vlogic_block_fp_no_events", "True")),
            "block_fp_critical": _parse_bool(s.get("vlogic_block_fp_critical", "True")),
            "critical_patterns": s.get("vlogic_critical_patterns", "\n".join(DEFAULT_CRITICAL_PATTERNS)),
            "few_shot_enabled": _parse_bool(s.get("vlogic_few_shot_enabled", "True")),
            "few_shot_limit": _clamp_int(s.get("vlogic_few_shot_limit", "3"), 3, 1, 5),
        }

    def save_settings(self, data: Dict[str, Any]) -> None:
        mapping = {
            "vlogic_btp_enabled": str(bool(data.get("btp_enabled", True))),
            "vlogic_structured_json": str(bool(data.get("structured_json", True))),
            "vlogic_json_mode_api": str(bool(data.get("json_mode_api", True))),
            "vlogic_tp_threshold": str(_clamp_int(data.get("tp_threshold", 75), 75, 0, 100)),
            "vlogic_fp_threshold": str(_clamp_int(data.get("fp_threshold", 80), 80, 0, 100)),
            "vlogic_require_evidence": str(bool(data.get("require_evidence", True))),
            "vlogic_block_fp_no_events": str(bool(data.get("block_fp_no_events", True))),
            "vlogic_block_fp_critical": str(bool(data.get("block_fp_critical", True))),
            "vlogic_critical_patterns": str(data.get("critical_patterns", "")),
            "vlogic_few_shot_enabled": str(bool(data.get("few_shot_enabled", True))),
            "vlogic_few_shot_limit": str(_clamp_int(data.get("few_shot_limit", 3), 3, 1, 5)),
        }
        with db.get_conn() as conn:
            with conn.cursor() as cur:
                cur.executemany(
                    "INSERT INTO app_settings (key, value) VALUES (%s, %s) "
                    "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                    list(mapping.items()),
                )

    # --- CRUD: Rule Hints ---

    def list_hints(self) -> List[Dict[str, Any]]:
        with db.get_conn() as conn:
            rows = conn.execute("SELECT * FROM verdict_rule_hints ORDER BY id DESC").fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            res.append(d)
        return res

    def create_hint(self, data: Dict[str, Any]) -> int:
        pat = (data.get("rule_pattern") or "").strip()
        hint_text = (data.get("hint_text") or "").strip()
        if len(pat) < 2:
            raise ValueError("Укажите шаблон имени правила (минимум 2 символа)")
        if len(hint_text) < 4:
            raise ValueError("Укажите текст подсказки для LLM")
        source = (data.get("source") or "ALL").strip().upper()
        if source not in ("ALL", "SIEM", "EDR"):
            source = "ALL"
        allow_fp = (data.get("allow_auto_fp") or "default").strip().lower()
        if allow_fp not in ("default", "allow", "deny"):
            allow_fp = "default"
        sug = (data.get("suggested_verdict") or "").strip().upper()
        if sug not in ("", "TP", "BTP", "FP", "SUSPICIOUS"):
            sug = ""
        enabled = 1 if data.get("enabled", True) else 0
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with db.get_conn() as conn:
            row = conn.execute(
                """
                INSERT INTO verdict_rule_hints (source, rule_pattern, hint_text, allow_auto_fp, suggested_verdict, enabled, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (source, pat, hint_text, allow_fp, sug, enabled, now),
            ).fetchone()
            return int(row["id"])

    def update_hint(self, hint_id: int, data: Dict[str, Any]) -> None:
        pat = (data.get("rule_pattern") or "").strip()
        hint_text = (data.get("hint_text") or "").strip()
        if len(pat) < 2:
            raise ValueError("Укажите шаблон имени правила (минимум 2 символа)")
        if len(hint_text) < 4:
            raise ValueError("Укажите текст подсказки для LLM")
        source = (data.get("source") or "ALL").strip().upper()
        if source not in ("ALL", "SIEM", "EDR"):
            source = "ALL"
        allow_fp = (data.get("allow_auto_fp") or "default").strip().lower()
        if allow_fp not in ("default", "allow", "deny"):
            allow_fp = "default"
        sug = (data.get("suggested_verdict") or "").strip().upper()
        if sug not in ("", "TP", "BTP", "FP", "SUSPICIOUS"):
            sug = ""
        enabled = 1 if data.get("enabled", True) else 0
        with db.get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE verdict_rule_hints
                SET source=%s, rule_pattern=%s, hint_text=%s, allow_auto_fp=%s, suggested_verdict=%s, enabled=%s
                WHERE id=%s
                """,
                (source, pat, hint_text, allow_fp, sug, enabled, hint_id),
            )
            if cur.rowcount == 0:
                raise LookupError("Подсказка не найдена")

    def delete_hint(self, hint_id: int) -> None:
        with db.get_conn() as conn:
            cur = conn.execute("DELETE FROM verdict_rule_hints WHERE id = %s", (hint_id,))
            if cur.rowcount == 0:
                raise LookupError("Подсказка не найдена")

    # --- CRUD: Pre-LLM Deterministic Exclusions ---

    def list_exclusions(self) -> List[Dict[str, Any]]:
        with db.get_conn() as conn:
            rows = conn.execute("SELECT * FROM verdict_exclusions ORDER BY id DESC").fetchall()
        res = []
        for r in rows:
            d = dict(r)
            d["enabled"] = bool(d["enabled"])
            res.append(d)
        return res

    def create_exclusion(self, data: Dict[str, Any]) -> int:
        name = (data.get("name") or "").strip()
        rule_pat = (data.get("rule_pattern") or "").strip()
        match_text = (data.get("match_text") or "").strip()
        if not name:
            raise ValueError("Укажите название правила исключения")
        if not rule_pat and not match_text:
            raise ValueError("Укажите шаблон имени правила и/или подстроку для совпадения в контексте")
        source = (data.get("source") or "ALL").strip().upper()
        if source not in ("ALL", "SIEM", "EDR"):
            source = "ALL"
        target_v = (data.get("target_verdict") or "FP").strip().upper()
        if target_v not in VALID_CLASSIFICATIONS:
            target_v = "FP"
        category = (data.get("category") or "rule_noise").strip().lower()
        reason_note = (data.get("reason_note") or "").strip()
        enabled = 1 if data.get("enabled", True) else 0
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with db.get_conn() as conn:
            row = conn.execute(
                """
                INSERT INTO verdict_exclusions (name, source, rule_pattern, match_text, target_verdict, category, reason_note, enabled, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (name, source, rule_pat, match_text, target_v, category, reason_note, enabled, now),
            ).fetchone()
            return int(row["id"])

    def update_exclusion(self, excl_id: int, data: Dict[str, Any]) -> None:
        name = (data.get("name") or "").strip()
        rule_pat = (data.get("rule_pattern") or "").strip()
        match_text = (data.get("match_text") or "").strip()
        if not name:
            raise ValueError("Укажите название правила исключения")
        if not rule_pat and not match_text:
            raise ValueError("Укажите шаблон имени правила и/или подстроку для совпадения в контексте")
        source = (data.get("source") or "ALL").strip().upper()
        if source not in ("ALL", "SIEM", "EDR"):
            source = "ALL"
        target_v = (data.get("target_verdict") or "FP").strip().upper()
        if target_v not in VALID_CLASSIFICATIONS:
            target_v = "FP"
        category = (data.get("category") or "rule_noise").strip().lower()
        reason_note = (data.get("reason_note") or "").strip()
        enabled = 1 if data.get("enabled", True) else 0
        with db.get_conn() as conn:
            cur = conn.execute(
                """
                UPDATE verdict_exclusions
                SET name=%s, source=%s, rule_pattern=%s, match_text=%s, target_verdict=%s, category=%s, reason_note=%s, enabled=%s
                WHERE id=%s
                """,
                (name, source, rule_pat, match_text, target_v, category, reason_note, enabled, excl_id),
            )
            if cur.rowcount == 0:
                raise LookupError("Исключение не найдено")

    def delete_exclusion(self, excl_id: int) -> None:
        with db.get_conn() as conn:
            cur = conn.execute("DELETE FROM verdict_exclusions WHERE id = %s", (excl_id,))
            if cur.rowcount == 0:
                raise LookupError("Исключение не найдено")

    # --- Pre-LLM Matching & Context Building ---

    def match_exclusion(self, source: str, title: str, context_text: str) -> Optional[Dict[str, Any]]:
        src_up = (source or "SIEM").upper()
        title_low = (title or "").lower()
        text_low = (context_text or "").lower()
        cfg = self.get_settings()

        with db.get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM verdict_exclusions WHERE enabled = 1 ORDER BY id ASC"
            ).fetchall()
            for r in rows:
                r_src = (r["source"] or "ALL").upper()
                if r_src != "ALL" and r_src != src_up:
                    continue
                r_pat = (r["rule_pattern"] or "").strip().lower()
                m_txt = (r["match_text"] or "").strip().lower()
                if r_pat and r_pat not in title_low:
                    continue
                if m_txt and m_txt not in text_low:
                    continue
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                conn.execute(
                    "UPDATE verdict_exclusions SET hits_count = hits_count + 1, last_hit_at = %s WHERE id = %s",
                    (now, r["id"]),
                )
                target_v = (r["target_verdict"] or "FP").upper()
                if target_v == "BTP" and not cfg["btp_enabled"]:
                    target_v = "FP"
                return {
                    "id": r["id"],
                    "name": r["name"],
                    "target_verdict": target_v,
                    "category": r["category"] or "rule_noise",
                    "reason_note": r["reason_note"] or "",
                }
        return None

    def match_hints(self, source: str, title: str, rule_name: str = "") -> Tuple[List[Dict[str, Any]], str]:
        src_up = (source or "SIEM").upper()
        haystack = f"{title or ''}\n{rule_name or ''}".lower()
        matched: List[Dict[str, Any]] = []
        allow_auto_fp = "default"

        with db.get_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM verdict_rule_hints WHERE enabled = 1 ORDER BY id ASC"
            ).fetchall()
        for r in rows:
            r_src = (r["source"] or "ALL").upper()
            if r_src != "ALL" and r_src != src_up:
                continue
            pat = (r["rule_pattern"] or "").strip().lower()
            if not pat or pat not in haystack:
                continue
            matched.append(dict(r))
            flag = (r["allow_auto_fp"] or "default").lower()
            if flag == "deny":
                allow_auto_fp = "deny"
            elif flag == "allow" and allow_auto_fp != "deny":
                allow_auto_fp = "allow"

        return matched, allow_auto_fp

    def detect_critical_hit(self, title: str, context_text: str, cfg: Optional[Dict[str, Any]] = None) -> List[str]:
        s = cfg if cfg is not None else self.get_settings()
        raw_pats = s.get("critical_patterns") or ""
        haystack = f"{title or ''}\n{context_text or ''}".lower()
        hits: List[str] = []
        for line in raw_pats.splitlines():
            p = line.strip().lower()
            if len(p) >= 2 and p in haystack:
                hits.append(line.strip())
                if len(hits) >= 5:
                    break
        return hits

    def fetch_few_shot_examples(
        self,
        source: str,
        title: str,
        rule_name: str = "",
        limit: int = 3,
    ) -> List[Dict[str, Any]]:
        src_up = (source or "SIEM").upper()
        target_rule = (rule_name or title or "").strip()
        if not target_rule:
            return []

        with db.get_conn() as conn:
            rows = conn.execute(
                """
                SELECT inc_key, title, ai_verdict, analyst_verdict, analyst_note, verdict_category, analysis
                FROM verdicts
                WHERE source = %s
                  AND analyst_verdict != ''
                  AND (LOWER(rule_name) = LOWER(%s) OR LOWER(title) = LOWER(%s))
                ORDER BY analyst_at DESC, id DESC
                LIMIT %s
                """,
                (src_up, target_rule, target_rule, limit),
            ).fetchall()

        examples: List[Dict[str, Any]] = []
        for r in rows:
            snippet = (r["analysis"] or "").strip().replace("\r\n", "\n")
            if len(snippet) > 360:
                snippet = snippet[:360] + "..."
            examples.append(
                {
                    "inc_key": r["inc_key"],
                    "title": r["title"],
                    "analyst_verdict": r["analyst_verdict"],
                    "category": r["verdict_category"] or "other",
                    "analyst_note": (r["analyst_note"] or "").strip(),
                    "snippet": snippet,
                }
            )
        return examples

    def build_system_addon(self, cfg: Dict[str, Any]) -> str:
        if not cfg.get("structured_json", True):
            return ""
        btp_enabled = cfg.get("btp_enabled", True)
        if btp_enabled:
            allowed_line = '"TP" | "BTP" | "FP" | "SUSPICIOUS"'
            tax_block = (
                "- TP (True Positive): подтвержденная или высоковероятная злонамеренная активность при достаточных признаках.\n"
                "- BTP (Benign True Positive): правило сработало корректно, но активность легитимна (администрирование, штатные скрипты, 1С, мониторинг, сканер ИБ).\n"
                "- FP (False Positive): ошибочное/шумовое срабатывание, подтвержденное признаками легитимности.\n"
                "- SUSPICIOUS: признаки неоднозначны ИЛИ не хватает данных (например, пустой список событий, обрезана командная строка)."
            )
        else:
            allowed_line = '"TP" | "FP" | "SUSPICIOUS"'
            tax_block = (
                "- TP (True Positive): подтвержденная или высоковероятная злонамеренная активность при достаточных признаках.\n"
                "- FP (False Positive): ложное, шумовое или подтвержденное легитимное срабатывание (штатные утилиты/1С/администрирование).\n"
                "- SUSPICIOUS: признаки неоднозначны ИЛИ не хватает данных (например, пустой список событий, обрезана командная строка)."
            )

        return (
            "\n\n=== ОБЯЗАТЕЛЬНЫЙ ФОРМАТ ОТВЕТА (СТРОГИЙ JSON) ===\n"
            "Верни ТОЛЬКО валидный JSON-объект без пояснений до или после него:\n"
            "{\n"
            f'  "verdict": {allowed_line},\n'
            '  "confidence": 0-100,\n'
            '  "category": "malware|credential_access|lateral_movement|persistence|privilege_escalation|defense_evasion|exfiltration|command_and_control|execution|recon|legit_admin|legit_app|scheduled_task|scanner|rule_noise|insufficient_data|other",\n'
            '  "evidence": ["краткий факт 1 из лога/метаданных", "факт 2"],\n'
            '  "missing_data": ["чего не хватает для точного вывода, либо []"],\n'
            '  "summary_md": "Краткий разбор в Markdown: 1) Что произошло 2) Почему такой вердикт 3) Рекомендуемые действия"\n'
            "}\n"
            "Критерии вердикта:\n"
            f"{tax_block}\n"
            "Не ставь FP/BTP без конкретных признаков легитимности. Сохраняй все псевдонимы (user-XXXX, host-XXXX, srv-XXXX, zone-XXXX.example, IP 198.18.x.x) без изменений."
        )

    def build_context_enrichment(
        self,
        matched_hints: List[Dict[str, Any]],
        few_shot_examples: List[Dict[str, Any]],
        events_count: int,
        critical_hits: List[str],
    ) -> str:
        sections: List[str] = []
        if events_count == 0:
            sections.append(
                "[СИСТЕМНАЯ ЗАМЕТКА] Входящий алерт не содержит массива сырых событий (events_count=0). "
                "Опирайся на метаданные/Assets/Observables и явно укажи недостающие данные в поле missing_data."
            )
        if critical_hits:
            sections.append(
                f"[СИСТЕМНАЯ ЗАМЕТКА] Обнаружены маркеры повышенного риска: {', '.join(critical_hits)}. "
                "Проверяй активность с особой осторожностью."
            )
        if matched_hints:
            hint_lines = []
            for h in matched_hints:
                extra = f" (ориентир: {h['suggested_verdict']})" if h.get("suggested_verdict") else ""
                hint_lines.append(f"- [{h['rule_pattern']}]{extra}: {h['hint_text']}")
            sections.append("[КОНТЕКСТ ПРАВИЛА ОТ SOC-КОМАНДЫ]\n" + "\n".join(hint_lines))
        if few_shot_examples:
            ex_lines = []
            for idx, ex in enumerate(few_shot_examples, 1):
                note_part = f" | Комментарий аналитика: {ex['analyst_note']}" if ex["analyst_note"] else ""
                ex_lines.append(
                    f"Пример #{idx} ({ex['inc_key']}): итог аналитика = {ex['analyst_verdict']} "
                    f"(категория: {ex['category']}){note_part}\nКраткий разбор: {ex['snippet']}"
                )
            sections.append(
                "[ПРОШЛЫЕ РЕШЕНИЯ АНАЛИТИКОВ ПО ЭТОМУ ЖЕ ПРАВИЛУ — ИСПОЛЬЗУЙ КАК ОРИЕНТИР]\n"
                + "\n\n".join(ex_lines)
            )
        return "\n\n".join(sections)

    # --- Parsing & Decision Matrix Post-Processing ---

    def _extract_json_dict(self, text: str) -> Optional[Dict[str, Any]]:
        if not text:
            return None
        s = text.strip()
        s_clean = re.sub(r"<think>[\s\S]*?</think>", "", s, flags=re.IGNORECASE).strip()
        candidates = [s_clean]

        for m in re.finditer(r"```(?:json)?\s*([\s\S]*?)```", s_clean, flags=re.IGNORECASE):
            candidates.append(m.group(1).strip())

        first_brace = s_clean.find("{")
        last_brace = s_clean.rfind("}")
        if first_brace != -1 and last_brace > first_brace:
            candidates.append(s_clean[first_brace : last_brace + 1])

        for cand in candidates:
            if not cand.startswith("{"):
                continue
            try:
                obj = json.loads(cand)
                if isinstance(obj, dict) and ("verdict" in obj or "summary_md" in obj):
                    return obj
            except Exception:
                continue
        return None

    def _clean_str_list(self, val: Any, limit: int = 12) -> List[str]:
        if isinstance(val, list):
            out = []
            for item in val:
                txt = str(item or "").strip()
                if txt:
                    out.append(txt[:400])
                if len(out) >= limit:
                    break
            return out
        if isinstance(val, str) and val.strip():
            return [val.strip()[:400]]
        return []

    def parse_llm_response(self, text: str) -> Dict[str, Any]:
        obj = self._extract_json_dict(text)
        if obj is not None:
            raw_v = str(obj.get("verdict") or "SUSPICIOUS").strip().upper()
            if raw_v not in VALID_CLASSIFICATIONS:
                raw_v = "SUSPICIOUS"

            conf_raw = obj.get("confidence")
            confidence: Optional[int] = None
            if conf_raw is not None and conf_raw != "":
                try:
                    c_num = float(str(conf_raw).replace("%", "").strip())
                    if 0.0 < c_num <= 1.0:
                        c_num *= 100.0
                    confidence = max(0, min(100, int(round(c_num))))
                except Exception:
                    confidence = None

            cat = str(obj.get("category") or "other").strip().lower()
            if cat not in VALID_CATEGORIES:
                cat = "other"

            evidence = self._clean_str_list(obj.get("evidence"))
            missing = self._clean_str_list(obj.get("missing_data"))
            summary_md = str(obj.get("summary_md") or obj.get("analysis") or "").strip()
            if not summary_md:
                summary_md = text.strip()

            return {
                "parsed_ok": True,
                "raw_verdict": raw_v,
                "confidence": confidence,
                "category": cat,
                "evidence": evidence,
                "missing_data": missing,
                "summary_md": summary_md,
            }

        s_clean = re.sub(r"<think>[\s\S]*?</think>", "", (text or ""), flags=re.IGNORECASE).strip()
        head = "\n".join(s_clean.splitlines()[:4])
        m = re.search(r"VERDICT\s*:\s*(TP|BTP|FP|SUSPICIOUS)\b", head, flags=re.IGNORECASE)
        if m:
            raw_v = m.group(1).upper()
            cleaned = re.sub(
                r"^[^\n]*VERDICT\s*:\s*(TP|BTP|FP|SUSPICIOUS)\b[^\n]*\n*",
                "",
                s_clean,
                count=1,
                flags=re.IGNORECASE,
            ).strip()
            return {
                "parsed_ok": True,
                "raw_verdict": raw_v,
                "confidence": None,
                "category": "other",
                "evidence": [],
                "missing_data": [],
                "summary_md": cleaned or s_clean,
            }

        return {
            "parsed_ok": False,
            "raw_verdict": "SUSPICIOUS",
            "confidence": None,
            "category": "insufficient_data",
            "evidence": [],
            "missing_data": ["Не удалось извлечь структурированный вердикт из ответа модели"],
            "summary_md": s_clean or (text or "").strip(),
        }

    def apply_decision_matrix(
        self,
        parsed: Dict[str, Any],
        events_count: int,
        critical_hit: bool,
        allow_auto_fp: str = "default",
        cfg: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        s = cfg if cfg is not None else self.get_settings()
        raw_v = parsed.get("raw_verdict", "SUSPICIOUS")
        if raw_v not in VALID_CLASSIFICATIONS:
            raw_v = "SUSPICIOUS"

        confidence = parsed.get("confidence")
        category = parsed.get("category") or "other"
        evidence = list(parsed.get("evidence") or [])
        missing_data = list(parsed.get("missing_data") or [])
        summary_md = parsed.get("summary_md") or ""

        effective_raw = raw_v
        if effective_raw == "BTP" and not s["btp_enabled"]:
            effective_raw = "FP"
            if category == "other":
                category = "legit_app"

        final_v = effective_raw
        reason = ""

        if not parsed.get("parsed_ok", True):
            final_v = "SUSPICIOUS"
            reason = "unparsed_output"
        elif final_v in ("TP", "BTP", "FP") and s["require_evidence"] and len(evidence) == 0 and confidence is not None:
            final_v = "SUSPICIOUS"
            reason = "no_evidence"
        elif final_v == "TP" and confidence is not None and confidence < s["tp_threshold"]:
            final_v = "SUSPICIOUS"
            reason = "low_confidence_tp"
        elif final_v in ("FP", "BTP"):
            if allow_auto_fp == "deny":
                final_v = "SUSPICIOUS"
                reason = "hint_denied_auto_fp"
            elif confidence is not None and confidence < s["fp_threshold"]:
                final_v = "SUSPICIOUS"
                reason = "low_confidence_fp"
            elif allow_auto_fp != "allow":
                if s["block_fp_no_events"] and int(events_count or 0) == 0:
                    final_v = "SUSPICIOUS"
                    reason = "insufficient_data"
                    if "Сырые события (Events) отсутствуют" not in missing_data:
                        missing_data.append("Сырые события (Events) отсутствуют")
                elif s["block_fp_critical"] and critical_hit:
                    final_v = "SUSPICIOUS"
                    reason = "critical_guardrail"

        if final_v == "SUSPICIOUS" and reason == "insufficient_data" and category == "other":
            category = "insufficient_data"

        return {
            "verdict": final_v,
            "ai_verdict": final_v,
            "ai_raw_verdict": raw_v,
            "ai_confidence": -1 if confidence is None else int(confidence),
            "verdict_category": category,
            "verdict_reason": reason,
            "reason_label": REASON_LABELS_RU.get(reason, reason),
            "evidence": evidence,
            "missing_data": missing_data,
            "analysis": summary_md,
        }
