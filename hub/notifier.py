import base64
import time
import json
import html
import logging
from typing import Dict, Any, List, Optional

import requests

logger = logging.getLogger("soc-hub.notifier")

DEFAULT_NOTIFY_VERDICTS = "TP,BTP,SUSPICIOUS,FP,ERROR"


def _parse_bool(val: Any) -> bool:
    return str(val).strip().lower() in ("true", "1", "yes", "y")


def _verdict_allowed(verdict: str, allowed_csv: str) -> bool:
    v = (verdict or "").strip().upper()
    if v in ("PENDING", "PROCESSING", ""):
        return False
    raw = (allowed_csv or DEFAULT_NOTIFY_VERDICTS).strip()
    if not raw:
        return True
    allowed = {x.strip().upper() for x in raw.split(",") if x.strip()}
    return v in allowed


class BaseNotificationChannel:
    channel_id: str = ""
    display_name: str = ""

    def is_enabled(self, settings: Dict[str, str]) -> bool:
        raise NotImplementedError

    def send_verdict(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        raise NotImplementedError

    def send_isolation(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        raise NotImplementedError

    def send_test(self, config: Dict[str, Any], stored_settings: Dict[str, str]) -> Dict[str, Any]:
        raise NotImplementedError


def _isolation_result_fields(record: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """v15.0: общие поля сообщения об изоляции; None — событие не для уведомления."""
    action = str(record.get("action") or "isolate").lower()
    status = str(record.get("status") or "").upper()
    if status not in ("CONFIRMED", "FAILED"):
        return None  # уведомляем только о итоговом статусе
    assets = record.get("assets") or []
    hosts_line = ", ".join(
        str((a or {}).get("name") or (a or {}).get("asset_id") or "?")
        for a in assets if isinstance(a, dict)
    )[:400] or "—"
    return {
        "action": action,
        "status": status,
        "emoji": ("🔒" if action == "isolate" else "🔓") if status == "CONFIRMED" else "⚠️",
        "word": "Изоляция хоста" if action == "isolate" else "Снятие изоляции хоста",
        "status_word": "выполнено" if status == "CONFIRMED" else "ошибка",
        "hosts": hosts_line,
        "server": str(record.get("edr_server_name") or ""),
        "verdict_title": str(record.get("verdict_title") or "")[:200],
        "by": str(record.get("created_by") or ""),
        "note": str(record.get("note") or ""),
    }


class TelegramChannel(BaseNotificationChannel):
    channel_id = "telegram"
    display_name = "Telegram"

    def is_enabled(self, settings: Dict[str, str]) -> bool:
        return (
            _parse_bool(settings.get("tg_enabled", "False"))
            and bool((settings.get("tg_token") or "").strip())
            and bool((settings.get("tg_chat_id") or "").strip())
        )

    def _post_chunks(self, token: str, chat_id: str, header_html: str, body_text: str):
        safe_body = html.escape(body_text or "Нет описания")
        chunks = [safe_body[i : i + 3400] for i in range(0, len(safe_body), 3400)] or ["Нет текста"]
        tg_url = f"https://api.telegram.org/bot{token}/sendMessage"

        for idx, chunk in enumerate(chunks):
            text = (
                f"{header_html}\n\n{chunk}"
                if idx == 0
                else f"<i>(продолжение {idx + 1}/{len(chunks)})</i>\n\n{chunk}"
            )
            for _ in range(3):
                resp = requests.post(
                    tg_url,
                    data={
                        "chat_id": chat_id,
                        "text": text,
                        "parse_mode": "HTML",
                        "disable_web_page_preview": "true",
                    },
                    verify=False,
                    timeout=30,
                )
                if resp.status_code == 429:
                    retry_after = 5
                    try:
                        retry_after = int(resp.json().get("parameters", {}).get("retry_after", 5))
                    except Exception:
                        pass
                    time.sleep(min(retry_after + 1, 30))
                    continue
                if not resp.ok:
                    raise Exception(f"Telegram HTTP {resp.status_code}: {resp.text[:300]}")
                break
            if len(chunks) > 1:
                time.sleep(1.2)

    def send_verdict(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        if not self.is_enabled(settings):
            return
        verdict = str(record.get("verdict", "SUSPICIOUS")).upper()
        if not _verdict_allowed(verdict, settings.get("tg_verdicts", DEFAULT_NOTIFY_VERDICTS)):
            return

        token = settings["tg_token"].strip()
        chat_id = settings["tg_chat_id"].strip()
        source = str(record.get("source", "SIEM")).upper()
        srv_name = str(record.get("server_name") or "").strip()
        inc_key = str(record.get("inc_key", ""))
        title = str(record.get("title", ""))
        severity = str(record.get("severity", "Unknown"))
        inc_url = str(record.get("inc_url") or "").strip()
        analysis = str(record.get("analysis") or "")

        emoji = {"TP": "🔴", "BTP": "🔵", "SUSPICIOUS": "🟡", "FP": "🟢", "ERROR": "⚠️"}.get(verdict, "🤖")
        srv_tag = f" [{html.escape(srv_name)}]" if srv_name else ""
        key_html = (
            f'<a href="{html.escape(inc_url)}">{html.escape(inc_key)}</a>'
            if inc_url
            else f"<code>{html.escape(inc_key)}</code>"
        )
        conf = record.get("ai_confidence", -1)
        conf_tag = f" · {conf}%" if isinstance(conf, int) and conf >= 0 and not record.get("analyst_verdict") else ""
        reason = str(record.get("verdict_reason") or "").strip()
        reason_tag = f" · {html.escape(reason)}" if reason else ""
        header = (
            f"{emoji} <b>[{verdict}{conf_tag}{reason_tag}]</b> [{html.escape(source)}]{srv_tag} {key_html}\n"
            f"<b>{html.escape(title)}</b>\n"
            f"Критичность: {html.escape(severity)}"
        )
        self._post_chunks(token, chat_id, header, analysis)

    def send_isolation(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        if not self.is_enabled(settings):
            return
        f = _isolation_result_fields(record)
        if not f:
            return
        token = settings["tg_token"].strip()
        chat_id = settings["tg_chat_id"].strip()
        srv_tag = f" [{html.escape(f['server'])}]" if f["server"] else ""
        verdict_line = f"Вердикт: {html.escape(f['verdict_title'])}\n" if f["verdict_title"] else ""
        by_line = f"Выполнил: {html.escape(f['by'])}" if f["by"] else ""
        header = (
            f"{f['emoji']} <b>[{html.escape(f['word'])} · {html.escape(f['status_word'])}]</b>{srv_tag}\n"
            f"Хост(ы): <code>{html.escape(f['hosts'])}</code>\n"
            f"{verdict_line}{by_line}"
        )
        body = f["note"] or "Сетевая изоляция: операция завершена."
        self._post_chunks(token, chat_id, header, body)

    def send_test(self, config: Dict[str, Any], stored_settings: Dict[str, str]) -> Dict[str, Any]:
        token = (config.get("tg_token") or "").strip() or (stored_settings.get("tg_token") or "").strip()
        chat_id = (config.get("tg_chat_id") or "").strip() or (stored_settings.get("tg_chat_id") or "").strip()
        if not token or not chat_id:
            raise ValueError("Укажите Bot Token и Chat ID для проверки Telegram")

        header = "🧪 <b>[TEST] [SOC AI Hub]</b> Проверка уведомлений Telegram"
        body = "Тестовое сообщение успешно доставлено из модуля уведомлений SOC AI Hub."
        self._post_chunks(token, chat_id, header, body)
        return {"ok": True, "message": "Тестовое сообщение отправлено в Telegram"}


class NtfyChannel(BaseNotificationChannel):
    channel_id = "ntfy"
    display_name = "ntfy"

    def is_enabled(self, settings: Dict[str, str]) -> bool:
        return (
            _parse_bool(settings.get("ntfy_enabled", "False"))
            and bool((settings.get("ntfy_url") or "").strip())
            and bool((settings.get("ntfy_topic") or "").strip())
        )

    def _publish(
        self,
        base_url: str,
        topic: str,
        title: str,
        message: str,
        priority: int = 3,
        tags: Optional[List[str]] = None,
        click_url: str = "",
        token: str = "",
        username: str = "",
        password: str = "",
        verify_ssl: bool = False,
    ):
        clean_base = base_url.strip().rstrip("/")
        clean_topic = topic.strip().strip("/")
        if clean_base.endswith(f"/{clean_topic}"):
            clean_base = clean_base[: -(len(clean_topic) + 1)].rstrip("/")

        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        elif username and password:
            b64 = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {b64}"

        payload: Dict[str, Any] = {
            "topic": clean_topic,
            "title": title[:250],
            "message": message[:4000],
            "priority": priority,
            "markdown": True,
        }
        if tags:
            payload["tags"] = tags
        if click_url:
            payload["click"] = click_url

        resp = requests.post(
            clean_base,
            headers=headers,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            verify=verify_ssl,
            timeout=20,
        )
        if not resp.ok:
            raise Exception(f"ntfy HTTP {resp.status_code}: {resp.text[:300]}")

    def send_verdict(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        if not self.is_enabled(settings):
            return
        verdict = str(record.get("verdict", "SUSPICIOUS")).upper()
        if not _verdict_allowed(verdict, settings.get("ntfy_verdicts", DEFAULT_NOTIFY_VERDICTS)):
            return

        source = str(record.get("source", "SIEM")).upper()
        srv_name = str(record.get("server_name") or "").strip()
        inc_key = str(record.get("inc_key", ""))
        raw_title = str(record.get("title", ""))
        severity = str(record.get("severity", "Unknown"))
        inc_url = str(record.get("inc_url") or "").strip()
        analysis = str(record.get("analysis") or "")

        prio_map = {"TP": 5, "SUSPICIOUS": 4, "ERROR": 4, "BTP": 2, "FP": 2}
        tags_map = {
            "TP": ["rotating_light", "shield"],
            "SUSPICIOUS": ["warning"],
            "BTP": ["information_source", "white_check_mark"],
            "FP": ["white_check_mark"],
            "ERROR": ["x"],
        }

        srv_prefix = f"[{srv_name}] " if srv_name else ""
        conf = record.get("ai_confidence", -1)
        conf_tag = f" · {conf}%" if isinstance(conf, int) and conf >= 0 and not record.get("analyst_verdict") else ""
        notif_title = f"[{verdict}{conf_tag}] [{source}] {srv_prefix}{inc_key}: {raw_title}"
        notif_body = (
            f"**Источник:** {source} {f'({srv_name})' if srv_name else ''}\n"
            f"**Критичность:** {severity}\n\n"
            f"{analysis}"
        )

        self._publish(
            base_url=settings["ntfy_url"],
            topic=settings["ntfy_topic"],
            title=notif_title,
            message=notif_body,
            priority=prio_map.get(verdict, 3),
            tags=tags_map.get(verdict, ["bell"]),
            click_url=inc_url,
            token=(settings.get("ntfy_token") or "").strip(),
            username=(settings.get("ntfy_username") or "").strip(),
            password=(settings.get("ntfy_password") or "").strip(),
            verify_ssl=_parse_bool(settings.get("ntfy_verify_ssl", "False")),
        )

    def send_isolation(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        if not self.is_enabled(settings):
            return
        f = _isolation_result_fields(record)
        if not f:
            return
        notif_title = f"{f['emoji']} [{f['word']} · {f['status_word']}] {f['hosts']}"
        lines = [f"**Сервер EDR:** {f['server'] or '—'}"]
        if f["verdict_title"]:
            lines.append(f"**Вердикт:** {f['verdict_title']}")
        if f["by"]:
            lines.append(f"**Выполнил:** {f['by']}")
        lines.append("")
        lines.append(f["note"] or "Сетевая изоляция: операция завершена.")
        self._publish(
            base_url=settings["ntfy_url"],
            topic=settings["ntfy_topic"],
            title=notif_title,
            message="\n".join(lines),
            priority=5 if f["status"] == "FAILED" else 4,
            tags=[
                "rotating_light" if f["status"] == "FAILED" else ("lock" if f["action"] == "isolate" else "unlock"),
                "warning" if f["status"] == "FAILED" else "white_check_mark",
            ],
            token=(settings.get("ntfy_token") or "").strip(),
            username=(settings.get("ntfy_username") or "").strip(),
            password=(settings.get("ntfy_password") or "").strip(),
            verify_ssl=_parse_bool(settings.get("ntfy_verify_ssl", "False")),
        )

    def send_test(self, config: Dict[str, Any], stored_settings: Dict[str, str]) -> Dict[str, Any]:
        url = (config.get("ntfy_url") or "").strip() or (stored_settings.get("ntfy_url") or "").strip()
        topic = (config.get("ntfy_topic") or "").strip() or (stored_settings.get("ntfy_topic") or "").strip()
        if not url or not topic:
            raise ValueError("Укажите URL сервера ntfy и Topic для проверки")

        token = (config.get("ntfy_token") or "").strip() or (stored_settings.get("ntfy_token") or "").strip()
        username = (config.get("ntfy_username") or "").strip()
        password = (config.get("ntfy_password") or "").strip() or (stored_settings.get("ntfy_password") or "").strip()
        verify_ssl = bool(config.get("ntfy_verify_ssl", False))

        self._publish(
            base_url=url,
            topic=topic,
            title="[TEST] [SOC AI Hub] Проверка уведомлений ntfy",
            message="Тестовое уведомление успешно доставлено из **SOC AI Hub**.",
            priority=3,
            tags=["white_check_mark", "shield"],
            token=token,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
        )
        return {"ok": True, "message": f"Тестовое уведомление отправлено в ntfy (топик: {topic})"}


class NotificationDispatcher:
    def __init__(self):
        self.channels: Dict[str, BaseNotificationChannel] = {
            "telegram": TelegramChannel(),
            "ntfy": NtfyChannel(),
        }

    def dispatch_verdict(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        for ch_id, channel in self.channels.items():
            try:
                if channel.is_enabled(settings):
                    channel.send_verdict(record, settings)
            except Exception as e:
                logger.error(f"Notification delivery failed on channel '{ch_id}': {e}")

    def dispatch_isolation(self, record: Dict[str, Any], settings: Dict[str, str]) -> None:
        """v15.0: уведомление о результате действия сетевой изоляции."""
        for ch_id, channel in self.channels.items():
            try:
                if channel.is_enabled(settings):
                    channel.send_isolation(record, settings)
            except Exception as e:
                logger.error(f"Isolation notification delivery failed on channel '{ch_id}': {e}")

    def test_channel(self, channel_id: str, config: Dict[str, Any], stored_settings: Dict[str, str]) -> Dict[str, Any]:
        ch = self.channels.get(channel_id)
        if not ch:
            raise ValueError(f"Неизвестный канал уведомлений: {channel_id}")
        return ch.send_test(config, stored_settings)
