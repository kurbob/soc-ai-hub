# SOC AI Hub — Русская документация

[English](README.md) | **Русский**

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-18-336791.svg)](https://www.postgresql.org/)
[![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](docker-compose.yml)

**SOC AI Hub** — self-hosted веб-дашборд и стек коллекторов для ИИ-триажа алертов **Positive Technologies MaxPatrol 10 (SIEM)** и **Kaspersky OSMP / EDR**. Система собирает инциденты и события, анонимизирует чувствительные данные перед отправкой в LLM (LM Studio, Ollama, vLLM или облачные OpenAI-совместимые API), применяет детерминированную матрицу решений, хранит всё в **PostgreSQL 18** и поддерживает **сетевую изоляцию хостов**, **2FA (TOTP + Passkeys/WebAuthn)** и уведомления в **Telegram / ntfy**.

> **Языки интерфейса:** встроенный переключатель **RU / EN** доступен на экране входа и в разделе **Настройки → Общие настройки**.

---

## Архитектура

```text
                       HTTPS :8443 (HTTP :8080 -> редирект)
                                        |
                              [ soc-proxy (nginx) ]
                                        |
                               [ soc-hub (FastAPI) ]
                        /           |            \
                       /            |             \
       [ soc-postgres (PG 18) ]  [ shared_data ]  [ Web UI / WebSocket ]
        20 таблиц + очереди       логи и API-ключ   RU/EN + 4 темы
              /           \
             /             \
[ soc-siem-collector ]   [ soc-edr-collector ]
   MaxPatrol 10 API        Kaspersky OSMP API
   (очередь siem_tasks)    (очередь edr_tasks)
              \             /
               \           /
        OpenAI-совместимый LLM API
     (общий глобальный rate-limit через PG)
```

---

## Основные возможности

- **Единое хранилище PostgreSQL 18** — 20 таблиц (вердикты, пользователи, сессии, MFA, passkeys, словари анонимизации и аудит LLM, подсказки правил, исключения, журнал изоляции, а также надёжные очереди `siem_tasks` и `edr_tasks` с `FOR UPDATE SKIP LOCKED`).
- **Анонимизация и синхронизация с AD** — детерминированная замена имён хостов, пользователей, IP и доменов на псевдонимы перед вызовом LLM. Опциональная синхронизация с Active Directory (LDAP/LDAPS), защита от коллизий через `pg_advisory_xact_lock` и режим fail-closed.
- **Общий rate-limit для LLM** — настраиваемая пауза (`0..600` сек) между запросами к LLM, единая для SIEM и EDR через PostgreSQL (`lm_request_interval_sec`).
- **Контроль окна контекста** — автоматическая упаковка событий в бюджет `LM_MAX_CONTEXT_TOKENS` (с резервом под системный промпт и ответ).
- **Движок вердиктов** — сочетание оценки LLM с подсказками по правилам, исключениями до LLM и матрицей решений.
- **Сетевая изоляция хостов (RBAC)** — постановка и снятие изоляции в Kaspersky OSMP прямо из карточки вердикта с разграничением прав и аудитом.
- **Безопасность** — HTTPS-прокси (автогенерация SAN-сертификата), таймаут сессии, **TOTP 2FA**, вход по **Passkey / WebAuthn**, 4 темы оформления (`SOC Pro`, `Classic`, `Techno Glass`, `Editorial`).
- **Уведомления и логи** — **Telegram**, **ntfy** и потоковый просмотр логов всех сервисов через WebSocket.

---

## Документация

| Раздел | Русский | English |
|---|---|---|
| Быстрый старт | [QUICKSTART_RU.md](QUICKSTART_RU.md) | [QUICKSTART_EN.md](QUICKSTART_EN.md) |
| Архитектура и схема БД | [ARCHITECTURE_RU.md](ARCHITECTURE_RU.md) | [ARCHITECTURE_EN.md](ARCHITECTURE_EN.md) |
| FAQ и устранение неполадок | [FAQ_RU.md](FAQ_RU.md) | [FAQ_EN.md](FAQ_EN.md) |
| Политика безопасности | [SECURITY.md](SECURITY.md) | [SECURITY.md](SECURITY.md) |

---

## Лицензия и уведомления

- **Лицензия проекта:** [Apache License 2.0](LICENSE) (`Copyright 2026 kurbob`).
- **Зависимости LGPL-3.0:** устанавливаются через `pip` при сборке Docker-образов (без модификации):
  - [`psycopg`](https://www.psycopg.org/) (драйвер и пул соединений PostgreSQL, LGPL-3.0)
  - [`ldap3`](https://github.com/cannatag/ldap3) (клиент LDAP/AD, LGPL-3.0)
- **Дисклеймер по товарным знакам:** **Kaspersky** (Kaspersky OSMP / EDR), **Positive Technologies** (MaxPatrol 10), **Microsoft** (Active Directory), **OpenAI** и **Telegram** являются товарными знаками соответствующих правообладателей. Проект является независимой open-source интеграцией и не аффилирован с указанными вендорами.

> **Отказ от ответственности:** Это неофициальный проект сообщества, созданный в образовательных целях и для автоматизации. Он не аффилирован, не одобрен и не поддерживается компаниями Positive Technologies или «Лаборатория Касперского» (Kaspersky Lab).
>
> **Disclaimer:** This is an unofficial community project created for educational and automation purposes. It is not affiliated with, endorsed, or supported by Positive Technologies or Kaspersky Lab.
